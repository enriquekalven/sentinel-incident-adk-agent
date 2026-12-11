"""Multi-Agent ADK Orchestration with Strategic Model Routing, Compaction, and Guardrails.

Architecture:
    Coordinator (root_agent — Gemini Flash)
      ├── Tools: search_incident_runbooks, query_service_health_metrics,
      │          create_severity_incident_ticket, execute_production_rollback [HITL],
      │          publish_customer_status_advisory [HITL]
      └── Sub-Agent: incident_response_pipeline (SequentialAgent)
            1. triage_agent              (Gemini Flash -> IncidentTriageOutput)
            2. runbook_research_agent    (Gemini Flash -> telemetry & runbook tools)
            3. remediation_planner_agent (Gemini Pro   -> RemediationPlanOutput)
            4. self_evaluation_critic    (Gemini Pro   -> SelfEvaluationOutput guardrail)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sentinel_agent.config import SentinelConfig, load_config
from sentinel_agent.guardrails import SentinelAgentOpsPlugin
from sentinel_agent.memory import build_adk_compaction_config
from sentinel_agent.prompts import (
    COORDINATOR_CONSTITUTION,
    REMEDIATION_PLANNER_INSTRUCTION,
    RUNBOOK_RESEARCH_INSTRUCTION,
    SELF_EVALUATION_CRITIC_INSTRUCTION,
    TRIAGE_AGENT_INSTRUCTION,
)
from sentinel_agent.schemas import (
    IncidentTriageOutput,
    RemediationPlanOutput,
    SelfEvaluationOutput,
)
from sentinel_agent.tools import (
    ALL_TOOLS,
    query_service_health_metrics,
    search_incident_runbooks,
)

try:
    from google.adk.agents import LlmAgent, SequentialAgent  # type: ignore[import-untyped]
    from google.adk.apps import App  # type: ignore[import-untyped]

    _ADK_AVAILABLE = True
except ImportError:  # pragma: no cover
    _ADK_AVAILABLE = False

    @dataclass
    class LlmAgent:  # type: ignore[no-redef]
        name: str
        model: str
        description: str = ""
        instruction: str = ""
        tools: list[Any] = field(default_factory=list)
        sub_agents: list[Any] = field(default_factory=list)
        output_schema: Any = None
        output_key: str | None = None

    @dataclass
    class SequentialAgent:  # type: ignore[no-redef]
        name: str
        description: str = ""
        sub_agents: list[Any] = field(default_factory=list)

    @dataclass
    class App:  # type: ignore[no-redef]
        name: str
        root_agent: Any
        plugins: list[Any] = field(default_factory=list)
        events_compaction_config: Any = None


def build_sentinel_agents(cfg: SentinelConfig | None = None) -> tuple[LlmAgent, SequentialAgent]:
    """Construct the multi-agent hierarchy with strategic Flash/Pro model routing."""
    config = cfg or load_config()
    fast_model = config.models.select_model("triage")
    reasoning_model = config.models.select_model("planning")

    triage_agent = LlmAgent(
        name="triage_agent",
        model=fast_model,
        description="Classifies incident severity and extracts affected service & symptoms.",
        instruction=TRIAGE_AGENT_INSTRUCTION,
        output_schema=IncidentTriageOutput,
        output_key="triage_result",
    )

    runbook_research_agent = LlmAgent(
        name="runbook_research_agent",
        model=fast_model,
        description="Queries live service SLO telemetry and persistent enterprise runbooks.",
        instruction=RUNBOOK_RESEARCH_INSTRUCTION,
        tools=[query_service_health_metrics, search_incident_runbooks],
        output_key="research_findings",
    )

    remediation_planner_agent = LlmAgent(
        name="remediation_planner_agent",
        model=reasoning_model,
        description="Synthesizes root cause and separates safe vs. HITL-gated remediation steps.",
        instruction=REMEDIATION_PLANNER_INSTRUCTION,
        output_schema=RemediationPlanOutput,
        output_key="remediation_plan",
    )

    self_evaluation_critic = LlmAgent(
        name="self_evaluation_critic",
        model=reasoning_model,
        description="Audits groundedness, PII safety, policy compliance, and HITL adherence.",
        instruction=SELF_EVALUATION_CRITIC_INSTRUCTION,
        output_schema=SelfEvaluationOutput,
        output_key="self_eval_verdict",
    )

    incident_pipeline = SequentialAgent(
        name="incident_response_pipeline",
        description=(
            "End-to-end 4-stage incident workflow: Triage -> Runbook & Telemetry Research -> "
            "Remediation Planning -> Self-Evaluation Guardrail."
        ),
        sub_agents=[
            triage_agent,
            runbook_research_agent,
            remediation_planner_agent,
            self_evaluation_critic,
        ],
    )

    coordinator = LlmAgent(
        name="sentinel_coordinator",
        model=fast_model,
        description=(
            "Enterprise Incident Response Coordinator orchestrating investigation and HITL actions."
        ),
        instruction=COORDINATOR_CONSTITUTION,
        tools=ALL_TOOLS,
        sub_agents=[incident_pipeline],
    )
    return coordinator, incident_pipeline


def build_sentinel_app(cfg: SentinelConfig | None = None) -> App:
    """Build the ADK App wired with EventsCompactionConfig and SentinelAgentOpsPlugin."""
    config = cfg or load_config()
    coordinator, _ = build_sentinel_agents(config)
    return App(
        name="sentinel_incident_adk_agent",
        root_agent=coordinator,
        plugins=[SentinelAgentOpsPlugin()],
        events_compaction_config=build_adk_compaction_config(config),
    )


root_agent, incident_response_pipeline = build_sentinel_agents()
app = build_sentinel_app()
