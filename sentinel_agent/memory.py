"""Persistent session state, history compaction, and async memory consolidation.

Covers three core Context & Memory pillars:
1. Persistent Session State: ADK ``DatabaseSessionService`` + Vertex AI Search / SQLite
   persistent runbook store.
2. History Compaction: ADK ``EventsCompactionConfig`` + deterministic token-budget
   sliding-window compactor.
3. Async Memory Operations: Non-blocking ``asyncio.create_task`` background memory
   extraction, PII redaction, and persistence into Vertex AI Memory Bank / SQLite.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sqlite3
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel_agent.config import SentinelConfig, load_config
from sentinel_agent.observability import TRACING, get_structured_logger, log_structured
from sentinel_agent.pii_redaction import redact_pii

_LOGGER = get_structured_logger("sentinel_agent.memory")


class PersistentRunbookStore:
    """Persistent incident runbook store backed by Vertex AI Search with SQLite persistence."""

    def __init__(self, seed_path: Path, db_path: Path | None = None) -> None:
        self._seed_path = seed_path
        self._db_path = db_path or (Path(tempfile.gettempdir()) / "sentinel_runbooks.sqlite3")
        self._init_sqlite()

    def _init_sqlite(self) -> None:
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS runbooks (
                    runbook_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    service TEXT NOT NULL,
                    severity_default TEXT NOT NULL,
                    keywords_json TEXT NOT NULL,
                    diagnostic_steps_json TEXT NOT NULL,
                    safe_mitigation_steps_json TEXT NOT NULL,
                    requires_human_approval INTEGER NOT NULL
                )
                """
            )
            if self._seed_path.exists():
                entries = json.loads(self._seed_path.read_text(encoding="utf-8"))
                for item in entries:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO runbooks (
                            runbook_id, title, service, severity_default,
                            keywords_json, diagnostic_steps_json,
                            safe_mitigation_steps_json, requires_human_approval
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            item["runbook_id"],
                            item["title"],
                            item["service"],
                            item["severity_default"],
                            json.dumps(item.get("keywords", [])),
                            json.dumps(item.get("diagnostic_steps", [])),
                            json.dumps(item.get("safe_mitigation_steps", [])),
                            1 if item.get("requires_human_approval") else 0,
                        ),
                    )
            conn.commit()

    def search(
        self,
        *,
        query: str,
        service_name: str | None = None,
        top_k: int = 3,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Search Vertex AI Search if configured, else query the persistent SQLite store."""
        cfg = load_config()
        if cfg.project_id and cfg.vertex_search_data_store_id:
            vertex_hits = self._search_vertex_ai(
                project_id=cfg.project_id,
                data_store_id=cfg.vertex_search_data_store_id,
                query=query,
                top_k=top_k,
            )
            if vertex_hits:
                return "vertex_ai_search", vertex_hits

        return "sqlite_runbook_store", self._search_sqlite(
            query=query, service_name=service_name, top_k=top_k
        )

    def _search_vertex_ai(
        self,
        *,
        project_id: str,
        data_store_id: str,
        query: str,
        top_k: int,
    ) -> list[dict[str, Any]]:
        try:
            from google.cloud import discoveryengine_v1 as discoveryengine  # type: ignore

            client = discoveryengine.SearchServiceClient()
            serving_config = (
                f"projects/{project_id}/locations/global/collections/default_collection/"
                f"dataStores/{data_store_id}/servingConfigs/default_search"
            )
            response = client.search(
                request=discoveryengine.SearchRequest(
                    serving_config=serving_config,
                    query=query,
                    page_size=top_k,
                )
            )
            results: list[dict[str, Any]] = []
            for result in response.results:
                data = dict(result.document.struct_data)
                if "runbook_id" in data:
                    data.setdefault("relevance_score", 0.9)
                    results.append(data)
            return results
        except Exception:  # noqa: BLE001
            return []

    def _search_sqlite(
        self,
        *,
        query: str,
        service_name: str | None,
        top_k: int,
    ) -> list[dict[str, Any]]:
        tokens = {t.lower() for t in query.replace("-", " ").split() if len(t) >= 2}
        with sqlite3.connect(self._db_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM runbooks").fetchall()

        scored: list[dict[str, Any]] = []
        for row in rows:
            if service_name and row["service"].lower() != service_name.strip().lower():
                continue
            keywords = [k.lower() for k in json.loads(row["keywords_json"])]
            searchable = f"{row['title']} {row['service']} {' '.join(keywords)}".lower()
            hits = sum(1 for tok in tokens if tok in searchable)
            if hits == 0 and not service_name:
                continue
            score = round(min(1.0, (hits + (1 if service_name else 0)) / max(1, len(tokens))), 2)
            scored.append(
                {
                    "runbook_id": row["runbook_id"],
                    "title": row["title"],
                    "service": row["service"],
                    "severity_default": row["severity_default"],
                    "diagnostic_steps": json.loads(row["diagnostic_steps_json"]),
                    "safe_mitigation_steps": json.loads(row["safe_mitigation_steps_json"]),
                    "requires_human_approval": bool(row["requires_human_approval"]),
                    "relevance_score": max(0.1, score),
                }
            )
        scored.sort(key=lambda r: r["relevance_score"], reverse=True)
        return scored[:top_k]


@dataclass
class CompactionResult:
    """Result of sliding-window / token-budget history compaction."""

    compacted_messages: list[dict[str, str]]
    summary_inserted: bool
    dropped_turn_count: int
    estimated_tokens: int


class HistoryCompactor:
    """Manages context bloat via token-budget sliding window and deterministic summarization."""

    def __init__(self, max_tokens: int = 4000, overlap_turns: int = 2) -> None:
        self.max_tokens = max_tokens
        self.overlap_turns = overlap_turns

    @staticmethod
    def estimate_tokens(messages: list[dict[str, str]]) -> int:
        return sum(max(1, len(m.get("content", "")) // 4) for m in messages)

    def compact(self, messages: list[dict[str, str]]) -> CompactionResult:
        """Compact older turns into a single system summary when token budget is exceeded."""
        current_tokens = self.estimate_tokens(messages)
        if current_tokens <= self.max_tokens or len(messages) <= self.overlap_turns + 1:
            return CompactionResult(
                compacted_messages=list(messages),
                summary_inserted=False,
                dropped_turn_count=0,
                estimated_tokens=current_tokens,
            )

        keep_tail = messages[-self.overlap_turns :]
        older = messages[: -self.overlap_turns]
        bullet_lines = [
            f"- [{m.get('role', 'user')}] {redact_pii(m.get('content', '')[:120]).redacted_text}"
            for m in older
        ]
        summary_msg = {
            "role": "system",
            "content": (
                f"COMPACTED SESSION SUMMARY ({len(older)} earlier turns condensed):\n"
                + "\n".join(bullet_lines)
            ),
        }
        compacted = [summary_msg, *keep_tail]
        return CompactionResult(
            compacted_messages=compacted,
            summary_inserted=True,
            dropped_turn_count=len(older),
            estimated_tokens=self.estimate_tokens(compacted),
        )


@dataclass
class MemoryRecord:
    """A single PII-scrubbed long-term memory entry."""

    session_id: str
    user_id: str
    summary: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class AsyncMemoryConsolidator:
    """Runs expensive memory consolidation as non-blocking background asyncio tasks.

    Every memory payload passes through ``redact_pii`` BEFORE being persisted to
    SQLite or Vertex AI Memory Bank.
    """

    def __init__(self, db_path: Path | None = None) -> None:
        self._db_path = db_path or (Path(tempfile.gettempdir()) / "sentinel_memories.sqlite3")
        self._pending_tasks: set[asyncio.Task[MemoryRecord]] = set()
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS memories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def schedule_consolidation(
        self,
        *,
        session_id: str,
        user_id: str,
        raw_transcript: str,
    ) -> asyncio.Task[MemoryRecord]:
        """Fire-and-forget async memory consolidation so the UI/agent turn is never blocked."""
        task = asyncio.create_task(
            self._consolidate_worker(
                session_id=session_id,
                user_id=user_id,
                raw_transcript=raw_transcript,
            )
        )
        self._pending_tasks.add(task)
        task.add_done_callback(self._pending_tasks.discard)
        return task

    async def _consolidate_worker(
        self,
        *,
        session_id: str,
        user_id: str,
        raw_transcript: str,
    ) -> MemoryRecord:
        with TRACING.start_span(
            "memory.async_consolidate",
            {"session_id": session_id, "user_id": user_id},
        ):
            await asyncio.sleep(0)  # Yield to event loop so response delivery is never blocked.
            redacted = redact_pii(raw_transcript)
            condensed = redacted.redacted_text.strip()[:1000]
            record = MemoryRecord(session_id=session_id, user_id=user_id, summary=condensed)
            await asyncio.to_thread(self._persist_record, record)
            log_structured(
                _LOGGER,
                logging.INFO,
                "Background memory consolidation completed",
                event_type="memory_consolidated",
                session_id=session_id,
                pii_redactions=redacted.redaction_count,
            )
            return record

    def _persist_record(self, record: MemoryRecord) -> None:
        with sqlite3.connect(self._db_path) as conn:
            conn.execute(
                (
                    "INSERT INTO memories (session_id, user_id, summary, created_at) "
                    "VALUES (?, ?, ?, ?)"
                ),
                (record.session_id, record.user_id, record.summary, record.created_at),
            )
            conn.commit()

    async def flush(self) -> list[MemoryRecord]:
        """Await all in-flight background consolidation tasks (used in tests and shutdown)."""
        if not self._pending_tasks:
            return []
        return list(await asyncio.gather(*list(self._pending_tasks)))

    def list_memories(self, session_id: str) -> list[MemoryRecord]:
        """Retrieve persisted memories for a session."""
        with sqlite3.connect(self._db_path) as conn:
            rows = conn.execute(
                (
                    "SELECT session_id, user_id, summary, created_at "
                    "FROM memories WHERE session_id = ?"
                ),
                (session_id,),
            ).fetchall()
        return [
            MemoryRecord(session_id=r[0], user_id=r[1], summary=r[2], created_at=r[3]) for r in rows
        ]


def build_adk_compaction_config(cfg: SentinelConfig | None = None) -> Any:
    """Build ADK EventsCompactionConfig when google-adk is installed."""
    config = cfg or load_config()
    try:
        from google.adk.apps.app import EventsCompactionConfig  # type: ignore[import-untyped]

        return EventsCompactionConfig(
            compaction_interval=config.compaction_interval,
            overlap_size=config.compaction_overlap,
        )
    except Exception:  # noqa: BLE001
        return {
            "compaction_interval": config.compaction_interval,
            "overlap_size": config.compaction_overlap,
        }


def build_session_service(cfg: SentinelConfig | None = None) -> Any:
    """Build a persistent ADK DatabaseSessionService (SQLite / Cloud SQL)."""
    config = cfg or load_config()
    try:
        from google.adk.sessions import DatabaseSessionService  # type: ignore[import-untyped]

        return DatabaseSessionService(db_url=config.session_db_url)
    except Exception:  # noqa: BLE001
        return None


def build_memory_service(cfg: SentinelConfig | None = None) -> Any:
    """Build ADK VertexAiMemoryBankService when Agent Engine ID is configured."""
    config = cfg or load_config()
    if not (config.project_id and config.agent_engine_id):
        return None
    try:
        from google.adk.memory import VertexAiMemoryBankService  # type: ignore[import-untyped]

        return VertexAiMemoryBankService(
            project=config.project_id,
            location=config.location,
            agent_engine_id=config.agent_engine_id,
        )
    except Exception:  # noqa: BLE001
        return None
