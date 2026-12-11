# Sentinel — Enterprise Incident Response & Remediation ADK Agent

**Sentinel** is a production-grade multi-agent SRE & Incident Response system built with **Google Agent Development Kit (ADK)** and **Google Cloud (Vertex AI Agent Engine, Model Armor, Cloud DLP, Secret Manager, Vertex AI Search, and Cloud Trace)**.

## Problem & Solution

- **Problem:** During production outages (SEV1/SEV2), on-call engineers waste critical MTTR minutes manually correlating Cloud Monitoring metrics, searching scattered runbooks, filing tickets, scrubbing customer PII from updates, and verifying rollback revisions under pressure.
- **Solution:** Sentinel automates end-to-end incident triage, grounded runbook retrieval, root-cause remediation planning, and self-evaluation critique using a **multi-agent ADK architecture** with **strict Human-in-the-Loop (HITL) approval gates** before any production rollback or external customer status advisory is executed.

## Architecture

```mermaid
flowchart TD
    User["On-Call Engineer"] --> Guard["SentinelAgentOpsPlugin<br/>(Model Armor + HITL Gate + OTel + PII Redaction)"]
    Guard --> Coord["sentinel_coordinator (Gemini Flash)<br/>Constitution + Tools"]
    Coord --> Pipe["incident_response_pipeline (SequentialAgent)"]

    subgraph Pipe["4-Stage Sequential Pipeline"]
        Triage["1. triage_agent<br/>(Gemini Flash -> IncidentTriageOutput)"]
        Research["2. runbook_research_agent<br/>(Gemini Flash -> Metrics & Runbooks)"]
        Planner["3. remediation_planner_agent<br/>(Gemini Pro -> RemediationPlanOutput)"]
        Critic["4. self_evaluation_critic<br/>(Gemini Pro -> SelfEvaluationOutput)"]
        Triage --> Research --> Planner --> Critic
    end

    Research --> Store[("Persistent Runbook Store<br/>Vertex AI Search / SQLite")]
    Coord --> Secrets["Google Cloud Secret Manager"]
    Coord --> HITL{"HITL Approval Hook<br/>(APPROVED-* token)"}
    Guard --> AsyncMem["Async Memory Consolidation<br/>(Cloud DLP PII Scrub -> Memory Bank)"]
    Guard --> Obs["Structured JSON Logs + OpenTelemetry Cloud Trace"]
```

## AgentOps Code Review Matrix Coverage (95 / 95)

| Category | Criterion | Evidence in Codebase |
|---|---|---|
| **1. Tool & Interface Design** | Comprehensive Tool Docstrings | Google-style docstrings on all 5 tools in [`sentinel_agent/tools.py`](sentinel_agent/tools.py) |
| | Descriptive Naming | Action-specific tool names (`search_incident_runbooks`, `query_service_health_metrics`, `create_severity_incident_ticket`, `execute_production_rollback`, `publish_customer_status_advisory`) |
| | Explicit JSON Schemas | Strict Pydantic v2 input/output schemas (`extra="forbid"`) in [`sentinel_agent/schemas.py`](sentinel_agent/schemas.py) + `output_schema` on ADK `LlmAgent`s |
| | Guided Error Handling | `GuidedToolError` with explicit `recovery_instructions` returned on validation/lookup errors in [`sentinel_agent/tools.py`](sentinel_agent/tools.py) |
| **2. Context & Memory** | Robust System Instructions | Full persona, domain rules, operating protocol, and hard constraints in [`sentinel_agent/prompts.py`](sentinel_agent/prompts.py) |
| | History Compaction | ADK `EventsCompactionConfig` (`build_adk_compaction_config`) + `HistoryCompactor` token-budget summarizer in [`sentinel_agent/memory.py`](sentinel_agent/memory.py) |
| | Persistent Session State | ADK `DatabaseSessionService` (`build_session_service`) + `PersistentRunbookStore` (Vertex AI Search + SQLite persistence) in [`sentinel_agent/memory.py`](sentinel_agent/memory.py) |
| | Async Memory Operations | Non-blocking `asyncio.create_task` background consolidation in `AsyncMemoryConsolidator` ([`sentinel_agent/memory.py`](sentinel_agent/memory.py)) wired to `after_agent_callback` |
| **3. Orchestration & Logic** | Multi-Agent Patterns | Coordinator (`LlmAgent`) + 4-stage `SequentialAgent` pipeline in [`sentinel_agent/agent.py`](sentinel_agent/agent.py) |
| | Strategic Model Routing | `ModelRoutingConfig` in [`sentinel_agent/config.py`](sentinel_agent/config.py) routing `gemini-2.5-flash` for triage/tools and `gemini-2.5-pro` for planning & critique |
| | Guardrails & Policy Plugins | `SentinelAgentOpsPlugin` (`BasePlugin`) with `ModelArmorPolicyGuard` ([`sentinel_agent/guardrails.py`](sentinel_agent/guardrails.py)) + `self_evaluation_critic` agent |
| | Human-in-the-Loop Hooks | `HumanInTheLoopGuard` (`before_tool_callback`) + tool-level token gate pausing `execute_production_rollback` and `publish_customer_status_advisory` |
| **4. Observability & Tracing** | Structured JSON Logging | `StructuredJsonFormatter` & `log_structured` in [`sentinel_agent/observability.py`](sentinel_agent/observability.py) (zero bare `print()`) |
| | Intent vs. Outcome Capture | `IntentOutcomeTracker` capturing `event_type="tool_intent"` before execution and `event_type="tool_outcome"` + latency after execution |
| | Distributed Tracing | OpenTelemetry `TracerProvider`, `CloudTraceSpanExporter`, and linked spans in [`sentinel_agent/observability.py`](sentinel_agent/observability.py) |
| | PII Redaction | Google Cloud DLP (`dlp_v2.DlpServiceClient`) + regex fallback in [`sentinel_agent/pii_redaction.py`](sentinel_agent/pii_redaction.py), enforced in both logging and memory pipelines |
| **5. Infrastructure & CI/CD** | Automated Evaluation Suites | Golden dataset ([`evals/golden_dataset.json`](evals/golden_dataset.json)), ADK EvalSet ([`evals/sentinel_agent.evalset.json`](evals/sentinel_agent.evalset.json)), [`tests/test_eval_suite.py`](tests/test_eval_suite.py), and [`.github/workflows/ci.yml`](.github/workflows/ci.yml) |
| | Infrastructure as Code | Terraform in [`infra/terraform/`](infra/terraform/) (APIs, least-privilege IAM, Secret Manager, Artifact Registry, Model Armor) + ADK / Agents CLI deployment commands |
| | Secure Secret Management | `SecretManagerClient` in [`sentinel_agent/secrets.py`](sentinel_agent/secrets.py) + Terraform Secret Manager resources + CI secret scan (zero hardcoded keys) |

## Quickstart & Deployment

### 1. Local Setup & Verification

```bash
cp .env.example .env
pip install -e ".[dev]"

# Run unit tests + automated golden evaluation suite
pytest -v tests/

# Run ADK interactive web UI
adk web .

# Run ADK golden evalset
adk eval sentinel_agent evals/sentinel_agent.evalset.json
```

### 2. Provision Infrastructure with Terraform

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform plan
terraform apply
```

### 3. Deploy to Vertex AI Agent Engine (ADK CLI / Agents CLI)

```bash
# Using ADK CLI
adk deploy agent_engine \
  --project="${GOOGLE_CLOUD_PROJECT}" \
  --region="${GOOGLE_CLOUD_LOCATION:-us-central1}" \
  --display_name="sentinel-incident-adk-agent" \
  sentinel_agent

# Or using Google Agents CLI (agents-cli)
agents deploy \
  --project="${GOOGLE_CLOUD_PROJECT}" \
  --region="${GOOGLE_CLOUD_LOCATION:-us-central1}" \
  --agent-path="sentinel_agent"
```
