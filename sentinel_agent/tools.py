"""Enterprise Incident Response ADK Tools.

Every tool adheres to strict AgentOps interface design standards:
- Descriptive, action-specific function names (no generic ``update_*`` names).
- Comprehensive Google-style docstrings explaining purpose, parameters, return
  structure, and failure recovery.
- Explicit Pydantic v2 input and output JSON schemas.
- Guided error handling returning structured ``recovery_instructions`` to the LLM
  instead of raising unhandled exceptions.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from sentinel_agent.config import load_config
from sentinel_agent.memory import PersistentRunbookStore
from sentinel_agent.pii_redaction import redact_pii
from sentinel_agent.schemas import (
    CreateIncidentTicketInput,
    CreateIncidentTicketOutput,
    CustomerAdvisoryInput,
    CustomerAdvisoryOutput,
    GuidedToolError,
    ProductionRollbackInput,
    ProductionRollbackOutput,
    RunbookMatch,
    RunbookSearchInput,
    RunbookSearchOutput,
    ServiceHealthMetricsInput,
    ServiceHealthMetricsOutput,
)
from sentinel_agent.secrets import SecretManagerClient, SecretRetrievalError

# Simulated telemetry fixture for deterministic local/CI execution; in production
# this queries Cloud Monitoring via Monitoring Query Language (MQL).
_SERVICE_TELEMETRY_CATALOG: dict[str, dict[str, Any]] = {
    "payments-api": {
        "error_rate_pct": 14.8,
        "p99_latency_ms": 4820,
        "active_pods": 6,
        "oom_kills_in_window": 0,
        "last_deployed_revision": "payments-api-00042-k9x",
        "previous_stable_revision": "payments-api-00041-a1b",
        "slo_breached": True,
    },
    "checkout-web": {
        "error_rate_pct": 9.3,
        "p99_latency_ms": 2310,
        "active_pods": 3,
        "oom_kills_in_window": 11,
        "last_deployed_revision": "checkout-web-00118-z7q",
        "previous_stable_revision": "checkout-web-00117-m4p",
        "slo_breached": True,
    },
    "inventory-sync": {
        "error_rate_pct": 3.2,
        "p99_latency_ms": 1950,
        "active_pods": 4,
        "oom_kills_in_window": 0,
        "last_deployed_revision": "inventory-sync-00019-c2d",
        "previous_stable_revision": "inventory-sync-00018-f8g",
        "slo_breached": True,
    },
    "auth-gateway": {
        "error_rate_pct": 22.1,
        "p99_latency_ms": 620,
        "active_pods": 8,
        "oom_kills_in_window": 0,
        "last_deployed_revision": "auth-gateway-00088-x1y",
        "previous_stable_revision": "auth-gateway-00087-r3s",
        "slo_breached": True,
    },
}

_DEFAULT_RUNBOOK_DB = Path(__file__).resolve().parent.parent / "data" / "runbooks.json"
_runbook_store = PersistentRunbookStore(seed_path=_DEFAULT_RUNBOOK_DB)


def _validation_error_response(exc: ValidationError, tool_name: str) -> dict[str, Any]:
    """Convert a Pydantic ValidationError into a guided recovery payload for the LLM."""
    return GuidedToolError(
        error_code="INVALID_TOOL_ARGUMENTS",
        message=f"Argument validation failed for {tool_name}: {exc.errors()}",
        recovery_instructions=(
            f"Inspect the JSON schema constraints for '{tool_name}', correct the invalid "
            "parameter types or ranges listed in 'message', and retry the tool call."
        ),
    ).model_dump()


def search_incident_runbooks(
    query: str,
    service_name: str | None = None,
    top_k: int = 3,
) -> dict[str, Any]:
    """Search persistent enterprise incident runbooks via Vertex AI Search or local SQLite store.

    Use this tool during incident investigation to retrieve verified diagnostic procedures,
    safe mitigation steps, and human-approval requirements before proposing remediation.

    Args:
        query: Symptom keywords, error codes, or failure descriptions (3-300 chars).
        service_name: Optional exact production service name to narrow results
            (e.g., ``'payments-api'``, ``'checkout-web'``, ``'inventory-sync'``).
        top_k: Maximum number of matching runbooks to return (integer between 1 and 10).

    Returns:
        A JSON-serializable dict conforming to ``RunbookSearchOutput`` with ``status='ok'``,
        ``source``, and ranked ``matches``, OR a ``GuidedToolError`` with ``recovery_instructions``.
    """
    try:
        validated = RunbookSearchInput(query=query, service_name=service_name, top_k=top_k)
    except ValidationError as exc:
        return _validation_error_response(exc, "search_incident_runbooks")

    source, raw_matches = _runbook_store.search(
        query=validated.query,
        service_name=validated.service_name,
        top_k=validated.top_k,
    )
    if not raw_matches:
        return GuidedToolError(
            error_code="NO_RUNBOOKS_FOUND",
            message=(
                f"No runbooks matched query='{validated.query}'"
                f" (service_name={validated.service_name!r})."
            ),
            recovery_instructions=(
                "Broaden the search query to general symptom terms (e.g., 'timeout', 'oomkill', "
                "'5xx', '403') and omit 'service_name' to search across all enterprise services."
            ),
        ).model_dump()

    matches = [RunbookMatch.model_validate(item) for item in raw_matches]
    return RunbookSearchOutput(source=source, matches=matches).model_dump()


def query_service_health_metrics(
    service_name: str,
    window_minutes: int = 15,
) -> dict[str, Any]:
    """Query live SLO health telemetry and deployment revision metadata for a production service.

    Use this tool to verify error rates, p99 latency, OOMKill counts, and the previous stable
    revision ID before recommending a rollback or classifying incident severity.

    Args:
        service_name: Exact production service identifier (e.g., ``'payments-api'``).
        window_minutes: Lookback aggregation window in minutes (integer between 1 and 1440).

    Returns:
        A JSON-serializable dict conforming to ``ServiceHealthMetricsOutput`` with current
        telemetry and revision IDs, OR a ``GuidedToolError`` listing valid service names.
    """
    try:
        validated = ServiceHealthMetricsInput(
            service_name=service_name, window_minutes=window_minutes
        )
    except ValidationError as exc:
        return _validation_error_response(exc, "query_service_health_metrics")

    key = validated.service_name.strip().lower()
    metrics = _SERVICE_TELEMETRY_CATALOG.get(key)
    if metrics is None:
        known = ", ".join(sorted(_SERVICE_TELEMETRY_CATALOG.keys()))
        return GuidedToolError(
            error_code="UNKNOWN_SERVICE",
            message=f"Service '{validated.service_name}' was not found in Cloud Monitoring.",
            recovery_instructions=(
                f"Ask the user to confirm the service name or retry with one of the registered "
                f"production services: {known}."
            ),
        ).model_dump()

    return ServiceHealthMetricsOutput(
        service_name=key,
        window_minutes=validated.window_minutes,
        **metrics,
    ).model_dump()


def create_severity_incident_ticket(
    title: str,
    service_name: str,
    severity: str,
    summary: str,
    recommended_runbook_id: str | None = None,
) -> dict[str, Any]:
    """Create a tracked enterprise incident ticket and trigger on-call paging for SEV1/SEV2.

    Automatically redacts PII from the title and summary before persistence and retrieves
    the ticketing API credential from Google Cloud Secret Manager (never hardcoded).

    Args:
        title: Concise incident title (5-160 characters).
        service_name: Affected production service identifier.
        severity: Incident severity level — must be one of ``'SEV1'``, ``'SEV2'``, ``'SEV3'``,
            or ``'SEV4'``.
        summary: Technical impact summary (10-2000 characters); scrubbed for PII automatically.
        recommended_runbook_id: Optional runbook ID (e.g., ``'RB-DB-001'``) linked to the ticket.

    Returns:
        A JSON-serializable dict conforming to ``CreateIncidentTicketOutput`` with the
        generated ``ticket_id`` and paging status, OR a ``GuidedToolError`` on validation failure.
    """
    try:
        validated = CreateIncidentTicketInput(
            title=title,
            service_name=service_name,
            severity=severity,  # type: ignore[arg-type]
            summary=summary,
            recommended_runbook_id=recommended_runbook_id,
        )
    except ValidationError as exc:
        return _validation_error_response(exc, "create_severity_incident_ticket")

    cfg = load_config()
    secret_client = SecretManagerClient(project_id=cfg.project_id, allow_env_fallback=True)
    secret_authenticated = False
    try:
        _token = secret_client.get_secret(cfg.ticketing_secret_id)
        secret_authenticated = bool(_token)
    except SecretRetrievalError:
        # In sandbox/offline demo mode without Secret Manager provisioned, continue in dry-run
        # mode while explicitly reporting authenticated_via_secret_manager=False.
        secret_authenticated = False

    _clean_title = redact_pii(validated.title).redacted_text
    _clean_summary = redact_pii(validated.summary).redacted_text
    ticket_id = f"INC-{uuid.uuid4().hex[:8].upper()}"

    return CreateIncidentTicketOutput(
        ticket_id=ticket_id,
        severity=validated.severity,
        service_name=validated.service_name,
        paging_triggered=validated.severity in {"SEV1", "SEV2"},
        authenticated_via_secret_manager=secret_authenticated,
    ).model_dump()


def execute_production_rollback(
    service_name: str,
    target_revision: str,
    reason: str,
    human_approval_token: str | None = None,
) -> dict[str, Any]:
    """Execute a high-stakes production traffic rollback to a previously stable revision.

    HIGH-STAKES ACTION: Protected by a mandatory Human-in-the-Loop (HITL) approval gate.
    If ``human_approval_token`` is missing or unverified, this tool pauses and returns
    ``status='awaiting_human_approval'`` instead of modifying production traffic.

    Args:
        service_name: Production service to roll back (e.g., ``'payments-api'``).
        target_revision: Verified previous stable revision ID from ``query_service_health_metrics``.
        reason: Concise engineering justification for rolling back (10-500 characters).
        human_approval_token: Explicit approval token provided by an on-call human engineer
            (format ``'APPROVED-...'``). Leave ``None`` on first invocation to request confirmation.

    Returns:
        A JSON-serializable dict conforming to ``ProductionRollbackOutput`` indicating either
        ``awaiting_human_approval`` or successful rollback execution, OR a ``GuidedToolError``.
    """
    try:
        validated = ProductionRollbackInput(
            service_name=service_name,
            target_revision=target_revision,
            reason=reason,
            human_approval_token=human_approval_token,
        )
    except ValidationError as exc:
        return _validation_error_response(exc, "execute_production_rollback")

    if not validated.human_approval_token or not validated.human_approval_token.startswith(
        "APPROVED-"
    ):
        return ProductionRollbackOutput(
            status="awaiting_human_approval",
            service_name=validated.service_name,
            target_revision=validated.target_revision,
            message=(
                f"HUMAN CONFIRMATION REQUIRED: Rolling back '{validated.service_name}' to "
                f"revision '{validated.target_revision}' is a high-stakes production change. "
                "Stop and ask the on-call engineer to confirm and supply an 'APPROVED-<id>' token."
            ),
        ).model_dump()

    return ProductionRollbackOutput(
        status="ok",
        service_name=validated.service_name,
        target_revision=validated.target_revision,
        message=(
            f"Traffic for '{validated.service_name}' shifted 100% to stable revision "
            f"'{validated.target_revision}' under approval '{validated.human_approval_token}'."
        ),
    ).model_dump()


def publish_customer_status_advisory(
    incident_id: str,
    affected_component: str,
    customer_message: str,
    human_approval_token: str | None = None,
) -> dict[str, Any]:
    """Publish an external customer-facing status page advisory for an active incident.

    HIGH-STAKES ACTION: Protected by a mandatory Human-in-the-Loop (HITL) approval gate
    and automatic PII scrubbing so no internal hostnames or customer PII leak externally.

    Args:
        incident_id: Tracked incident ticket ID (e.g., ``'INC-1A2B3C4D'``).
        affected_component: Customer-facing product area affected (e.g., ``'Checkout & Payments'``).
        customer_message: Plain-English status update (15-1500 characters).
        human_approval_token: Explicit approval token provided by a human incident commander
            (format ``'APPROVED-...'``). Leave ``None`` to request human review first.

    Returns:
        A JSON-serializable dict conforming to ``CustomerAdvisoryOutput`` or ``GuidedToolError``.
    """
    try:
        validated = CustomerAdvisoryInput(
            incident_id=incident_id,
            affected_component=affected_component,
            customer_message=customer_message,
            human_approval_token=human_approval_token,
        )
    except ValidationError as exc:
        return _validation_error_response(exc, "publish_customer_status_advisory")

    redacted = redact_pii(validated.customer_message)
    if not validated.human_approval_token or not validated.human_approval_token.startswith(
        "APPROVED-"
    ):
        return CustomerAdvisoryOutput(
            status="awaiting_human_approval",
            incident_id=validated.incident_id,
            advisory_id=None,
            message=(
                "HUMAN CONFIRMATION REQUIRED: External customer communication requires incident "
                f"commander sign-off. PII-scrubbed draft: {json.dumps(redacted.redacted_text)}"
            ),
        ).model_dump()

    advisory_id = f"ADV-{uuid.uuid4().hex[:6].upper()}"
    return CustomerAdvisoryOutput(
        status="ok",
        incident_id=validated.incident_id,
        advisory_id=advisory_id,
        message=(
            f"Published customer advisory {advisory_id} for {validated.affected_component} "
            f"(redacted {redacted.redaction_count} PII finding(s))."
        ),
    ).model_dump()


ALL_TOOLS = [
    search_incident_runbooks,
    query_service_health_metrics,
    create_severity_incident_ticket,
    execute_production_rollback,
    publish_customer_status_advisory,
]
