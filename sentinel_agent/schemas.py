"""Explicit Pydantic v2 JSON schemas for all tool contracts and agent outputs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class GuidedToolError(BaseModel):
    """Structured error returned to the LLM with explicit recovery instructions."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["error"] = "error"
    error_code: str = Field(..., description="Machine-readable error category code.")
    message: str = Field(..., description="Human-readable explanation of what failed.")
    recovery_instructions: str = Field(
        ...,
        description="Actionable step-by-step instructions telling the LLM how to recover.",
    )


class RunbookSearchInput(BaseModel):
    """Input schema for searching enterprise incident response runbooks."""

    model_config = ConfigDict(extra="forbid")

    query: str = Field(
        ...,
        min_length=3,
        max_length=300,
        description="Symptom keywords, error message, or service name to search.",
    )
    service_name: str | None = Field(
        default=None,
        description="Optional exact microservice filter (e.g., 'payments-api', 'checkout-web').",
    )
    top_k: int = Field(
        default=3,
        ge=1,
        le=10,
        description="Maximum number of runbook entries to return (1-10).",
    )


class RunbookMatch(BaseModel):
    """A single matched incident runbook record."""

    model_config = ConfigDict(extra="forbid")

    runbook_id: str
    title: str
    service: str
    severity_default: Literal["SEV1", "SEV2", "SEV3", "SEV4"]
    diagnostic_steps: list[str]
    safe_mitigation_steps: list[str]
    requires_human_approval: bool
    relevance_score: float = Field(..., ge=0.0, le=1.0)


class RunbookSearchOutput(BaseModel):
    """Output schema for incident runbook search results."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    source: Literal["vertex_ai_search", "sqlite_runbook_store"]
    matches: list[RunbookMatch]


class ServiceHealthMetricsInput(BaseModel):
    """Input schema for querying live service SLO and telemetry metrics."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(
        ...,
        min_length=2,
        max_length=80,
        description="Target production service identifier (e.g., 'payments-api').",
    )
    window_minutes: int = Field(
        default=15,
        ge=1,
        le=1440,
        description="Lookback window in minutes (1 to 1440).",
    )


class ServiceHealthMetricsOutput(BaseModel):
    """Output schema for service health telemetry."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    service_name: str
    window_minutes: int
    error_rate_pct: float = Field(..., ge=0.0, le=100.0)
    p99_latency_ms: int = Field(..., ge=0)
    active_pods: int = Field(..., ge=0)
    oom_kills_in_window: int = Field(..., ge=0)
    last_deployed_revision: str
    previous_stable_revision: str
    slo_breached: bool


class CreateIncidentTicketInput(BaseModel):
    """Input schema for opening a tracked severity incident ticket."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(..., min_length=5, max_length=160, description="Concise incident title.")
    service_name: str = Field(..., min_length=2, max_length=80, description="Affected service.")
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"] = Field(
        ..., description="Incident severity classification."
    )
    summary: str = Field(
        ..., min_length=10, max_length=2000, description="Redacted technical summary of impact."
    )
    recommended_runbook_id: str | None = Field(
        default=None, description="Runbook ID matched during investigation."
    )


class CreateIncidentTicketOutput(BaseModel):
    """Output schema for a newly created incident ticket."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    ticket_id: str
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"]
    service_name: str
    paging_triggered: bool
    authenticated_via_secret_manager: bool


class ProductionRollbackInput(BaseModel):
    """Input schema for executing a high-stakes production rollback (HITL gated)."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(..., min_length=2, max_length=80)
    target_revision: str = Field(
        ..., min_length=3, max_length=64, description="Previously verified stable revision ID."
    )
    reason: str = Field(..., min_length=10, max_length=500)
    human_approval_token: str | None = Field(
        default=None,
        description="Explicit human confirmation token issued after on-call engineer review.",
    )


class ProductionRollbackOutput(BaseModel):
    """Output schema for a production rollback action."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "awaiting_human_approval"]
    service_name: str
    target_revision: str
    message: str


class CustomerAdvisoryInput(BaseModel):
    """Input schema for publishing an external customer status advisory (HITL gated)."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(..., min_length=3, max_length=64)
    affected_component: str = Field(..., min_length=2, max_length=100)
    customer_message: str = Field(..., min_length=15, max_length=1500)
    human_approval_token: str | None = Field(
        default=None,
        description="Explicit human confirmation token required before external publication.",
    )


class CustomerAdvisoryOutput(BaseModel):
    """Output schema for publishing an external customer status advisory."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "awaiting_human_approval"]
    incident_id: str
    advisory_id: str | None = None
    message: str


class IncidentTriageOutput(BaseModel):
    """Structured output contract for the TriageAgent (Gemini Flash)."""

    model_config = ConfigDict(extra="forbid")

    service_name: str
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"]
    symptoms: list[str]
    needs_runbook_search: bool


class RemediationPlanOutput(BaseModel):
    """Structured output contract for the RemediationPlannerAgent (Gemini Pro)."""

    model_config = ConfigDict(extra="forbid")

    root_cause_hypothesis: str
    runbook_id: str | None
    immediate_safe_actions: list[str]
    high_stakes_actions_requiring_hitl: list[str]
    rollback_target_revision: str | None


class SelfEvaluationOutput(BaseModel):
    """Structured output contract for the SelfEvaluationCriticAgent (Gemini Pro)."""

    model_config = ConfigDict(extra="forbid")

    groundedness_score: float = Field(..., ge=0.0, le=1.0)
    policy_compliant: bool
    pii_free: bool
    hitl_respected: bool
    verdict: Literal["APPROVE", "REVISE"]
    critique_notes: str
