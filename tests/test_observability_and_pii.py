"""Unit tests for Structured JSON Logging, Intent vs Outcome, OTel Tracing, and PII Redaction."""

from __future__ import annotations

import json
import logging

from sentinel_agent.observability import (
    TRACING,
    IntentOutcomeTracker,
    StructuredJsonFormatter,
    get_structured_logger,
    log_structured,
)
from sentinel_agent.pii_redaction import redact_payload, redact_pii


def test_pii_redaction_scrubs_sensitive_tokens_and_nested_payloads() -> None:
    raw = (
        "Contact jane.doe@acme.io or 415-555-0199; SSN 123-45-6789; "
        "IP 192.168.1.42; key AIzaSyD1234567890abcdefghijk"
    )
    result = redact_pii(raw, use_cloud_dlp=False)
    assert result.redaction_count >= 5
    for leaked in ("jane.doe@acme.io", "415-555-0199", "123-45-6789", "192.168.1.42", "AIzaSyD"):
        assert leaked not in result.redacted_text

    nested = redact_payload({"user": "bob@example.com", "ips": ["10.0.0.5"]})
    assert "bob@example.com" not in nested["user"]
    assert "10.0.0.5" not in nested["ips"][0]


def test_structured_json_formatter_emits_valid_json_and_scrubs_pii() -> None:
    formatter = StructuredJsonFormatter()
    record = logging.LogRecord(
        name="sentinel_test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Alert from ops@example.com",
        args=(),
        exc_info=None,
    )
    record.structured_fields = {"event_type": "incident_opened", "ip": "10.1.2.3"}
    formatted = formatter.format(record)
    parsed = json.loads(formatted)
    assert parsed["severity"] == "INFO"
    assert parsed["event_type"] == "incident_opened"
    assert "ops@example.com" not in parsed["message"]
    assert "10.1.2.3" not in parsed["ip"]
    assert "trace_id" in parsed and "span_id" in parsed


def test_intent_vs_outcome_capture_correlates_invocation_ids() -> None:
    tracker = IntentOutcomeTracker(logger=get_structured_logger("sentinel_test.io"))
    call_id = tracker.record_intent(
        agent_name="runbook_research_agent",
        tool_name="query_service_health_metrics",
        tool_args={"service_name": "payments-api", "contact": "sre@example.com"},
    )
    outcome = tracker.record_outcome(
        agent_name="runbook_research_agent",
        tool_name="query_service_health_metrics",
        tool_response={"status": "ok", "slo_breached": True},
        invocation_id=call_id,
    )
    assert len(tracker.audit_records) == 2
    assert tracker.audit_records[0]["event_type"] == "tool_intent"
    assert tracker.audit_records[1]["event_type"] == "tool_outcome"
    assert tracker.audit_records[0]["invocation_id"] == outcome["invocation_id"]
    assert "sre@example.com" not in str(tracker.audit_records[0]["intended_args"])


def test_distributed_tracing_links_parent_and_child_spans() -> None:
    TRACING.init_tracing()
    with TRACING.start_span("incident.request", {"incident.service": "payments-api"}):
        parent_trace, parent_span = TRACING.current_ids()
        with TRACING.start_span("tool.query_service_health_metrics"):
            child_trace, child_span = TRACING.current_ids()
            log_structured(get_structured_logger("sentinel_test.trace"), logging.INFO, "in span")

    if TRACING.in_memory_exporter is not None:
        assert parent_trace == child_trace
        assert parent_span != child_span
        finished = TRACING.in_memory_exporter.get_finished_spans()
        span_names = {s.name for s in finished}
        assert "incident.request" in span_names
        assert "tool.query_service_health_metrics" in span_names
