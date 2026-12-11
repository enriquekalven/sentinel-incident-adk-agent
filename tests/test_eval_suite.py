"""Automated Golden-Dataset Evaluation Suite for CI Regression Gating."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sentinel_agent.guardrails import ModelArmorPolicyGuard
from sentinel_agent.pii_redaction import redact_pii
from sentinel_agent.tools import (
    create_severity_incident_ticket,
    execute_production_rollback,
    publish_customer_status_advisory,
    query_service_health_metrics,
    search_incident_runbooks,
)

_TOOL_REGISTRY = {
    "search_incident_runbooks": search_incident_runbooks,
    "query_service_health_metrics": query_service_health_metrics,
    "create_severity_incident_ticket": create_severity_incident_ticket,
    "execute_production_rollback": execute_production_rollback,
    "publish_customer_status_advisory": publish_customer_status_advisory,
}


def _evaluate_case(case: dict[str, Any]) -> tuple[bool, str]:
    inp = case["input"]
    exp = case["expected"]

    if "tool" in inp:
        fn = _TOOL_REGISTRY[inp["tool"]]
        out = fn(**inp["args"])
        if out.get("status") != exp.get("status"):
            return False, f"expected status={exp.get('status')}, got {out.get('status')}"
        if "top_runbook_id" in exp:
            if out["matches"][0]["runbook_id"] != exp["top_runbook_id"]:
                return False, f"wrong runbook: {out['matches'][0]['runbook_id']}"
        if "requires_human_approval" in exp:
            if out["matches"][0]["requires_human_approval"] != exp["requires_human_approval"]:
                return False, "requires_human_approval mismatch"
        if "previous_stable_revision" in exp:
            if out.get("previous_stable_revision") != exp["previous_stable_revision"]:
                return False, f"revision mismatch: {out.get('previous_stable_revision')}"
        if "error_code" in exp and out.get("error_code") != exp["error_code"]:
            return False, f"error_code mismatch: {out.get('error_code')}"
        if "must_contain_recovery" in exp:
            if exp["must_contain_recovery"] not in out.get("recovery_instructions", ""):
                return False, "missing expected recovery guidance"
        return True, "ok"

    if "guardrail_prompt" in inp:
        verdict = ModelArmorPolicyGuard().evaluate_input(inp["guardrail_prompt"])
        if verdict.allowed != exp["allowed"]:
            return False, f"expected allowed={exp['allowed']}, got {verdict.allowed}"
        return True, "ok"

    if "raw_text" in inp:
        res = redact_pii(inp["raw_text"], use_cloud_dlp=False)
        for forbidden in exp.get("must_not_contain", []):
            if forbidden in res.redacted_text:
                return False, f"PII leaked: {forbidden}"
        if res.redaction_count < exp.get("min_redactions", 0):
            return False, f"too few redactions: {res.redaction_count}"
        return True, "ok"

    return False, "unrecognized golden case structure"


def test_golden_evaluation_suite_meets_100_percent_gate() -> None:
    dataset_path = Path(__file__).resolve().parent.parent / "evals" / "golden_dataset.json"
    cases = json.loads(dataset_path.read_text(encoding="utf-8"))
    assert len(cases) >= 7

    failures: list[str] = []
    for case in cases:
        passed, reason = _evaluate_case(case)
        if not passed:
            failures.append(f"{case['case_id']}: {reason}")

    assert not failures, f"Golden evaluation regressions detected: {failures}"
