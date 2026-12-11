"""Active PII redaction pipeline using Google Cloud DLP with deterministic regex fallback.

Applied to BOTH structured logs and persistent memory consolidation before any
data is written to Cloud Logging, SQLite, or Vertex AI Memory Bank.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from sentinel_agent.config import load_config

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "API_KEY",
        re.compile(r"\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})\b"),
    ),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE_NUMBER", re.compile(r"\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")),
    ("IP_ADDRESS", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
]


@dataclass(frozen=True)
class RedactionResult:
    """Outcome of a PII scrubbing pass."""

    redacted_text: str
    redaction_count: int
    info_types_found: list[str] = field(default_factory=list)
    engine: str = "regex_fallback"


def _redact_with_cloud_dlp(text: str, project_id: str) -> RedactionResult:
    """De-identify sensitive data using Google Cloud Sensitive Data Protection (DLP)."""
    from google.cloud import dlp_v2  # type: ignore[import-untyped]

    dlp_client = dlp_v2.DlpServiceClient()
    parent = f"projects/{project_id}/locations/global"
    inspect_config = {
        "info_types": [
            {"name": "EMAIL_ADDRESS"},
            {"name": "PHONE_NUMBER"},
            {"name": "US_SOCIAL_SECURITY_NUMBER"},
            {"name": "CREDIT_CARD_NUMBER"},
            {"name": "IP_ADDRESS"},
            {"name": "GCP_API_KEY"},
        ]
    }
    deidentify_config = {
        "info_type_transformations": {
            "transformations": [
                {
                    "primitive_transformation": {
                        "replace_with_info_type_config": {},
                    }
                }
            ]
        }
    }
    response = dlp_client.deidentify_content(
        request={
            "parent": parent,
            "deidentify_config": deidentify_config,
            "inspect_config": inspect_config,
            "item": {"value": text},
        }
    )
    summaries = list(response.overview.transformation_summaries)
    found_types = [s.info_type.name for s in summaries if getattr(s, "info_type", None)]
    total_count = sum(
        sum(r.count for r in s.results) for s in summaries if getattr(s, "results", None)
    )
    return RedactionResult(
        redacted_text=response.item.value,
        redaction_count=int(total_count),
        info_types_found=sorted(set(found_types)),
        engine="google_cloud_dlp",
    )


def redact_pii(text: str, *, use_cloud_dlp: bool | None = None) -> RedactionResult:
    """Scrub PII and secrets from text using Cloud DLP (if enabled) or regex fallback."""
    if not text:
        return RedactionResult(redacted_text=text, redaction_count=0)

    cfg = load_config()
    dlp_enabled = cfg.enable_cloud_dlp if use_cloud_dlp is None else use_cloud_dlp
    if dlp_enabled and cfg.project_id:
        try:
            return _redact_with_cloud_dlp(text, cfg.project_id)
        except Exception:  # noqa: BLE001
            pass

    scrubbed = text
    total_hits = 0
    types_found: list[str] = []
    for info_type, pattern in _PII_PATTERNS:
        scrubbed, count = pattern.subn(f"[REDACTED_{info_type}]", scrubbed)
        if count > 0:
            total_hits += count
            types_found.append(info_type)

    return RedactionResult(
        redacted_text=scrubbed,
        redaction_count=total_hits,
        info_types_found=types_found,
        engine="regex_fallback",
    )


def redact_payload(payload: Any) -> Any:
    """Recursively scrub PII from strings inside nested dicts, lists, and tuples."""
    if isinstance(payload, str):
        return redact_pii(payload).redacted_text
    if isinstance(payload, dict):
        return {k: redact_payload(v) for k, v in payload.items()}
    if isinstance(payload, list):
        return [redact_payload(item) for item in payload]
    if isinstance(payload, tuple):
        return tuple(redact_payload(item) for item in payload)
    return payload
