"""Unit tests for Tool & Interface Design and Secure Secret Management."""

from __future__ import annotations

import inspect

import pytest

from sentinel_agent.schemas import (
    CreateIncidentTicketInput,
    RunbookSearchInput,
    ServiceHealthMetricsInput,
)
from sentinel_agent.secrets import SecretManagerClient, SecretRetrievalError
from sentinel_agent.tools import (
    ALL_TOOLS,
    create_severity_incident_ticket,
    execute_production_rollback,
    publish_customer_status_advisory,
    query_service_health_metrics,
    search_incident_runbooks,
)


def test_all_tools_have_comprehensive_docstrings_and_descriptive_names() -> None:
    for tool_fn in ALL_TOOLS:
        doc = inspect.getdoc(tool_fn)
        assert doc is not None and len(doc) > 80, f"{tool_fn.__name__} docstring too short"
        assert "Args:" in doc, f"{tool_fn.__name__} missing Args section"
        assert "Returns:" in doc, f"{tool_fn.__name__} missing Returns section"
        assert not tool_fn.__name__.startswith(("update_", "do_", "run_"))


def test_explicit_json_schemas_forbid_extra_fields() -> None:
    schema = RunbookSearchInput.model_json_schema()
    assert schema["additionalProperties"] is False
    assert "query" in schema["properties"]

    metrics_schema = ServiceHealthMetricsInput.model_json_schema()
    assert metrics_schema["additionalProperties"] is False

    ticket_schema = CreateIncidentTicketInput.model_json_schema()
    assert ticket_schema["additionalProperties"] is False


def test_guided_error_handling_on_invalid_arguments_and_unknown_service() -> None:
    bad_args = search_incident_runbooks(query="ab", top_k=99)
    assert bad_args["status"] == "error"
    assert bad_args["error_code"] == "INVALID_TOOL_ARGUMENTS"
    assert "recovery_instructions" in bad_args and len(bad_args["recovery_instructions"]) > 20

    unknown_svc = query_service_health_metrics(service_name="ghost-service")
    assert unknown_svc["status"] == "error"
    assert unknown_svc["error_code"] == "UNKNOWN_SERVICE"
    assert "payments-api" in unknown_svc["recovery_instructions"]


def test_incident_ticket_creation_and_secret_manager_env_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SENTINEL_TICKETING_TOKEN", "ephemeral-ci-test-token")
    result = create_severity_incident_ticket(
        title="Payments API 503 surge",
        service_name="payments-api",
        severity="SEV1",
        summary="Connection pool exhausted impacting customer alice@example.com",
        recommended_runbook_id="RB-DB-001",
    )
    assert result["status"] == "ok"
    assert result["ticket_id"].startswith("INC-")
    assert result["paging_triggered"] is True
    assert result["authenticated_via_secret_manager"] is True


def test_secret_manager_raises_when_secret_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MISSING_SECRET_XYZ", raising=False)
    client = SecretManagerClient(project_id="", allow_env_fallback=True)
    with pytest.raises(SecretRetrievalError):
        client.get_secret("missing-secret-xyz")


def test_high_stakes_tools_enforce_hitl_confirmation() -> None:
    paused = execute_production_rollback(
        service_name="payments-api",
        target_revision="payments-api-00041-a1b",
        reason="High 503 error rate following latest deployment",
    )
    assert paused["status"] == "awaiting_human_approval"

    approved = execute_production_rollback(
        service_name="payments-api",
        target_revision="payments-api-00041-a1b",
        reason="High 503 error rate following latest deployment",
        human_approval_token="APPROVED-SRE-9001",
    )
    assert approved["status"] == "ok"

    advisory_paused = publish_customer_status_advisory(
        incident_id="INC-12345678",
        affected_component="Checkout",
        customer_message="We are investigating intermittent checkout errors for user@corp.com.",
    )
    assert advisory_paused["status"] == "awaiting_human_approval"
    assert "user@corp.com" not in advisory_paused["message"]
