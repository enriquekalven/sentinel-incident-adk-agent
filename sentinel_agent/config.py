"""Centralized runtime configuration and strategic model routing."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class ModelRoutingConfig:
    """Strategic model routing tiers separating fast extraction from deep reasoning.

    - ``fast_model`` (Flash): Used for low-latency triage, tool routing, and runbook lookup.
    - ``reasoning_model`` (Pro): Used for root-cause synthesis, remediation planning, and
      self-evaluation critique.
    """

    fast_model: str = field(
        default_factory=lambda: os.getenv("SENTINEL_FAST_MODEL", "gemini-2.5-flash")
    )
    reasoning_model: str = field(
        default_factory=lambda: os.getenv("SENTINEL_REASONING_MODEL", "gemini-2.5-pro")
    )

    def select_model(self, task_complexity: str) -> str:
        """Select the optimal Gemini model based on task complexity."""
        normalized = task_complexity.strip().lower()
        if normalized in {"planning", "remediation", "critique", "self_eval", "root_cause"}:
            return self.reasoning_model
        return self.fast_model


@dataclass(frozen=True)
class SentinelConfig:
    """Application settings loaded exclusively from environment variables (no secrets)."""

    project_id: str = field(default_factory=lambda: os.getenv("GOOGLE_CLOUD_PROJECT", ""))
    location: str = field(default_factory=lambda: os.getenv("GOOGLE_CLOUD_LOCATION", "us-central1"))
    session_db_url: str = field(
        default_factory=lambda: os.getenv(
            "SENTINEL_SESSION_DB_URL", "sqlite+aiosqlite:///./.sentinel_sessions.db"
        )
    )
    vertex_search_data_store_id: str = field(
        default_factory=lambda: os.getenv("SENTINEL_VERTEX_SEARCH_DATA_STORE_ID", "")
    )
    agent_engine_id: str = field(default_factory=lambda: os.getenv("SENTINEL_AGENT_ENGINE_ID", ""))
    compaction_interval: int = field(
        default_factory=lambda: int(os.getenv("SENTINEL_COMPACTION_INTERVAL", "6"))
    )
    compaction_overlap: int = field(
        default_factory=lambda: int(os.getenv("SENTINEL_COMPACTION_OVERLAP", "2"))
    )
    max_context_tokens: int = field(
        default_factory=lambda: int(os.getenv("SENTINEL_MAX_CONTEXT_TOKENS", "24000"))
    )
    enable_cloud_dlp: bool = field(
        default_factory=lambda: os.getenv("SENTINEL_ENABLE_CLOUD_DLP", "false").lower() == "true"
    )
    enable_model_armor: bool = field(
        default_factory=lambda: os.getenv("SENTINEL_ENABLE_MODEL_ARMOR", "false").lower() == "true"
    )
    model_armor_template_id: str = field(
        default_factory=lambda: os.getenv("SENTINEL_MODEL_ARMOR_TEMPLATE_ID", "")
    )
    enable_gcp_trace_export: bool = field(
        default_factory=lambda: os.getenv("SENTINEL_ENABLE_GCP_TRACE_EXPORT", "false").lower()
        == "true"
    )
    log_level: str = field(default_factory=lambda: os.getenv("SENTINEL_LOG_LEVEL", "INFO"))
    pagerduty_secret_id: str = field(
        default_factory=lambda: os.getenv(
            "SENTINEL_PAGERDUTY_SECRET_ID", "sentinel-pagerduty-token"
        )
    )
    ticketing_secret_id: str = field(
        default_factory=lambda: os.getenv(
            "SENTINEL_TICKETING_SECRET_ID", "sentinel-ticketing-token"
        )
    )
    models: ModelRoutingConfig = field(default_factory=ModelRoutingConfig)


def load_config() -> SentinelConfig:
    """Return a fresh SentinelConfig snapshot from environment variables."""
    return SentinelConfig()
