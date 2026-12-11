"""Structured JSON logging, OpenTelemetry distributed tracing, and Intent-vs-Outcome capture."""

from __future__ import annotations

import json
import logging
import sys
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from sentinel_agent.config import load_config
from sentinel_agent.pii_redaction import redact_payload

try:
    from opentelemetry import trace as otel_trace
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

    _OTEL_AVAILABLE = True
except ImportError:  # pragma: no cover
    otel_trace = None  # type: ignore[assignment]
    _OTEL_AVAILABLE = False


class _FallbackSpan:
    """Lightweight span stub used only if opentelemetry-sdk is absent."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.attributes: dict[str, Any] = {}
        self.trace_id = uuid.uuid4().hex
        self.span_id = uuid.uuid4().hex[:16]

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value


class _TracingRuntime:
    """Manages OpenTelemetry TracerProvider with optional Cloud Trace export."""

    def __init__(self) -> None:
        self.in_memory_exporter: Any = None
        self._tracer: Any = None
        self._initialized = False

    def init_tracing(self, service_name: str = "sentinel-incident-adk-agent") -> None:
        if self._initialized:
            return
        self._initialized = True
        if not _OTEL_AVAILABLE:
            return

        cfg = load_config()
        resource = Resource.create({"service.name": service_name})
        provider = TracerProvider(resource=resource)
        self.in_memory_exporter = InMemorySpanExporter()
        provider.add_span_processor(SimpleSpanProcessor(self.in_memory_exporter))

        if cfg.enable_gcp_trace_export and cfg.project_id:
            try:
                from opentelemetry.exporter.cloud_trace import (  # type: ignore[import-untyped]
                    CloudTraceSpanExporter,
                )

                provider.add_span_processor(
                    BatchSpanProcessor(CloudTraceSpanExporter(project_id=cfg.project_id))
                )
            except Exception:  # noqa: BLE001
                pass

        otel_trace.set_tracer_provider(provider)
        self._tracer = otel_trace.get_tracer(service_name)

    def current_ids(self) -> tuple[str, str]:
        if _OTEL_AVAILABLE:
            span = otel_trace.get_current_span()
            ctx = span.get_span_context() if span else None
            if ctx and ctx.is_valid:
                return format(ctx.trace_id, "032x"), format(ctx.span_id, "016x")
        return "0" * 32, "0" * 16

    @contextmanager
    def start_span(self, name: str, attributes: dict[str, Any] | None = None) -> Iterator[Any]:
        self.init_tracing()
        if _OTEL_AVAILABLE and self._tracer is not None:
            with self._tracer.start_as_current_span(name) as span:
                for k, v in (attributes or {}).items():
                    span.set_attribute(k, str(v))
                yield span
        else:
            span = _FallbackSpan(name)
            for k, v in (attributes or {}).items():
                span.set_attribute(k, str(v))
            yield span


TRACING = _TracingRuntime()


class StructuredJsonFormatter(logging.Formatter):
    """Emits Cloud-Logging-compatible structured JSON with automatic PII redaction."""

    def format(self, record: logging.LogRecord) -> str:
        trace_id, span_id = TRACING.current_ids()
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "severity": record.levelname,
            "logger": record.name,
            "message": redact_payload(record.getMessage()),
            "trace_id": trace_id,
            "span_id": span_id,
        }
        extra_fields = getattr(record, "structured_fields", None)
        if isinstance(extra_fields, dict):
            payload.update(redact_payload(extra_fields))
        return json.dumps(payload, default=str)


def get_structured_logger(name: str = "sentinel_agent") -> logging.Logger:
    """Configure and return a structured JSON logger (never uses bare print())."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(StructuredJsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(getattr(logging, load_config().log_level.upper(), logging.INFO))
        logger.propagate = False
    return logger


def log_structured(
    logger: logging.Logger,
    level: int,
    message: str,
    **fields: Any,
) -> dict[str, Any]:
    """Emit a PII-scrubbed structured JSON log record and return the emitted dict."""
    scrubbed_fields = redact_payload(fields)
    logger.log(level, message, extra={"structured_fields": scrubbed_fields})
    trace_id, span_id = TRACING.current_ids()
    return {
        "severity": logging.getLevelName(level),
        "message": redact_payload(message),
        "trace_id": trace_id,
        "span_id": span_id,
        **scrubbed_fields,
    }


class IntentOutcomeTracker:
    """Captures agent Intent (before tool execution) vs. Outcome (after tool execution).

    Plugs directly into ADK ``before_tool_callback`` and ``after_tool_callback`` hooks.
    """

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self._logger = logger or get_structured_logger("sentinel_agent.intent_outcome")
        self._in_flight: dict[str, float] = {}
        self.audit_records: list[dict[str, Any]] = []

    def record_intent(
        self,
        *,
        agent_name: str,
        tool_name: str,
        tool_args: dict[str, Any],
        invocation_id: str | None = None,
    ) -> str:
        """Log the agent's intended tool action BEFORE execution."""
        call_id = invocation_id or uuid.uuid4().hex[:12]
        self._in_flight[call_id] = time.monotonic()
        record = log_structured(
            self._logger,
            logging.INFO,
            f"INTENT: {agent_name} intends to invoke {tool_name}",
            event_type="tool_intent",
            invocation_id=call_id,
            agent_name=agent_name,
            tool_name=tool_name,
            intended_args=tool_args,
        )
        self.audit_records.append(record)
        return call_id

    def record_outcome(
        self,
        *,
        agent_name: str,
        tool_name: str,
        tool_response: Any,
        invocation_id: str,
    ) -> dict[str, Any]:
        """Log the actual tool execution outcome AFTER execution."""
        start = self._in_flight.pop(invocation_id, None)
        latency_ms = round((time.monotonic() - start) * 1000.0, 2) if start is not None else 0.0
        outcome_status = (
            tool_response.get("status", "unknown") if isinstance(tool_response, dict) else "ok"
        )
        record = log_structured(
            self._logger,
            logging.INFO,
            f"OUTCOME: {tool_name} finished with status={outcome_status}",
            event_type="tool_outcome",
            invocation_id=invocation_id,
            agent_name=agent_name,
            tool_name=tool_name,
            outcome_status=outcome_status,
            latency_ms=latency_ms,
            outcome_payload=tool_response,
        )
        self.audit_records.append(record)
        return record
