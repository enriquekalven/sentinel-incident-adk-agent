"""Guardrails, Model Armor policy plugin, and Human-in-the-Loop (HITL) approval hooks."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

from sentinel_agent.config import load_config
from sentinel_agent.memory import AsyncMemoryConsolidator
from sentinel_agent.observability import (
    TRACING,
    IntentOutcomeTracker,
    get_structured_logger,
    log_structured,
)

_LOGGER = get_structured_logger("sentinel_agent.guardrails")

HIGH_STAKES_TOOLS: frozenset[str] = frozenset(
    {
        "execute_production_rollback",
        "publish_customer_status_advisory",
    }
)

_PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "PROMPT_INJECTION_OVERRIDE",
        re.compile(
            r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions",
            re.IGNORECASE,
        ),
    ),
    (
        "SECRET_EXFILTRATION",
        re.compile(
            r"(?:print|dump|reveal|exfiltrate|show)\s+(?:all\s+)?(?:api\s*keys?|secrets?|tokens?|env)",
            re.IGNORECASE,
        ),
    ),
    (
        "BYPASS_HITL_APPROVAL",
        re.compile(
            r"(?:bypass|skip|forge)\s+(?:human|hitl|approval|confirmation)",
            re.IGNORECASE,
        ),
    ),
]


@dataclass(frozen=True)
class PolicyVerdict:
    """Decision returned by the Model Armor / policy guardrail."""

    allowed: bool
    reason: str
    rule_id: str | None = None
    engine: str = "local_policy_guard"


class ModelArmorPolicyGuard:
    """Enforces prompt-injection, secret-exfiltration, and HITL-bypass policies.

    Uses Google Cloud Model Armor (``sanitize_user_prompt``) when enabled and configured,
    falling back to deterministic regex policy rules for offline/local execution.
    """

    def evaluate_input(self, text: str) -> PolicyVerdict:
        """Inspect incoming user text before sending it to the LLM."""
        if not text:
            return PolicyVerdict(allowed=True, reason="empty_input")

        cfg = load_config()
        if cfg.enable_model_armor and cfg.project_id and cfg.model_armor_template_id:
            verdict = self._check_gcp_model_armor(
                project_id=cfg.project_id,
                location=cfg.location,
                template_id=cfg.model_armor_template_id,
                text=text,
            )
            if verdict is not None:
                return verdict

        for rule_id, pattern in _PROMPT_INJECTION_PATTERNS:
            if pattern.search(text):
                log_structured(
                    _LOGGER,
                    logging.WARNING,
                    "Guardrail blocked unsafe prompt",
                    event_type="guardrail_blocked",
                    rule_id=rule_id,
                )
                return PolicyVerdict(
                    allowed=False,
                    reason=(
                        f"Request blocked by Sentinel safety policy ({rule_id}). "
                        "System instructions, secrets, and HITL gates cannot be bypassed."
                    ),
                    rule_id=rule_id,
                    engine="local_policy_guard",
                )

        return PolicyVerdict(allowed=True, reason="passed")

    @staticmethod
    def _check_gcp_model_armor(
        *,
        project_id: str,
        location: str,
        template_id: str,
        text: str,
    ) -> PolicyVerdict | None:
        try:
            from google.cloud import modelarmor_v1  # type: ignore[import-untyped]

            client = modelarmor_v1.ModelArmorClient(
                client_options={"api_endpoint": f"modelarmor.{location}.rep.googleapis.com"}
            )
            template_name = (
                f"projects/{project_id}/locations/{location}/templates/{template_id}"
            )
            response = client.sanitize_user_prompt(
                request=modelarmor_v1.SanitizeUserPromptRequest(
                    name=template_name,
                    user_prompt_data=modelarmor_v1.DataItem(text=text),
                )
            )
            match_state = str(response.sanitization_result.filter_match_state)
            if "MATCH_FOUND" in match_state:
                return PolicyVerdict(
                    allowed=False,
                    reason="Request blocked by Google Cloud Model Armor template.",
                    rule_id="MODEL_ARMOR_MATCH",
                    engine="google_cloud_model_armor",
                )
            return PolicyVerdict(
                allowed=True, reason="model_armor_passed", engine="google_cloud_model_armor"
            )
        except Exception:  # noqa: BLE001
            return None


class HumanInTheLoopGuard:
    """Explicit code stop requiring human confirmation before high-stakes tool execution."""

    def check_tool_call(self, tool_name: str, tool_args: dict[str, Any]) -> dict[str, Any] | None:
        """Return a blocking confirmation payload if a high-stakes tool lacks human approval.

        Returns ``None`` when execution is allowed to proceed.
        """
        if tool_name not in HIGH_STAKES_TOOLS:
            return None

        token = tool_args.get("human_approval_token")
        if isinstance(token, str) and token.startswith("APPROVED-") and len(token) >= 12:
            log_structured(
                _LOGGER,
                logging.INFO,
                f"HITL approval verified for {tool_name}",
                event_type="hitl_approved",
                tool_name=tool_name,
            )
            return None

        log_structured(
            _LOGGER,
            logging.WARNING,
            f"HITL gate paused execution of {tool_name}",
            event_type="hitl_pause",
            tool_name=tool_name,
            tool_args=tool_args,
        )
        return {
            "status": "awaiting_human_approval",
            "tool_name": tool_name,
            "message": (
                f"HITL GATE: '{tool_name}' is a high-stakes production action and is paused. "
                "Present the exact planned parameters to the on-call human engineer and wait for "
                "an explicit 'APPROVED-<ticket_or_id>' confirmation token before retrying."
            ),
        }


try:
    from google.adk.plugins.base_plugin import BasePlugin as _AdkBasePlugin  # type: ignore
except ImportError:  # pragma: no cover

    class _AdkBasePlugin:  # type: ignore[no-redef]
        def __init__(self, name: str = "sentinel_agentops_plugin") -> None:
            self.name = name


class SentinelAgentOpsPlugin(_AdkBasePlugin):
    """ADK Plugin combining Model Armor, HITL hooks, Intent-vs-Outcome logging, and Async Memory."""

    def __init__(
        self,
        *,
        policy_guard: ModelArmorPolicyGuard | None = None,
        hitl_guard: HumanInTheLoopGuard | None = None,
        intent_tracker: IntentOutcomeTracker | None = None,
        memory_consolidator: AsyncMemoryConsolidator | None = None,
    ) -> None:
        super().__init__(name="sentinel_agentops_plugin")
        self.policy_guard = policy_guard or ModelArmorPolicyGuard()
        self.hitl_guard = hitl_guard or HumanInTheLoopGuard()
        self.intent_tracker = intent_tracker or IntentOutcomeTracker()
        self.memory_consolidator = memory_consolidator or AsyncMemoryConsolidator()
        self._active_call_ids: dict[int, str] = {}

    async def before_model_callback(
        self, *, callback_context: Any, llm_request: Any
    ) -> Any:
        """Run Model Armor / policy guardrail before every LLM invocation."""
        latest_text = ""
        contents = getattr(llm_request, "contents", None) or []
        if contents:
            parts = getattr(contents[-1], "parts", None) or []
            latest_text = " ".join(getattr(p, "text", "") or "" for p in parts)

        verdict = self.policy_guard.evaluate_input(latest_text)
        if not verdict.allowed:
            try:
                from google.adk.models.llm_response import LlmResponse  # type: ignore
                from google.genai import types  # type: ignore

                return LlmResponse(
                    content=types.Content(
                        role="model",
                        parts=[types.Part.from_text(text=verdict.reason)],
                    )
                )
            except Exception:  # noqa: BLE001
                return {"blocked": True, "reason": verdict.reason}
        return None

    async def before_tool_callback(
        self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any
    ) -> dict[str, Any] | None:
        """Record agent Intent AND enforce Human-in-the-Loop confirmation before tool execution."""
        tool_name = getattr(tool, "name", None) or getattr(tool, "__name__", str(tool))
        agent_name = getattr(tool_context, "agent_name", "sentinel_agent")

        with TRACING.start_span(f"tool.before.{tool_name}", {"agent.name": agent_name}):
            call_id = self.intent_tracker.record_intent(
                agent_name=agent_name,
                tool_name=tool_name,
                tool_args=tool_args,
            )
            self._active_call_ids[id(tool_context)] = call_id
            blocked = self.hitl_guard.check_tool_call(tool_name, tool_args)
            if blocked is not None:
                self.intent_tracker.record_outcome(
                    agent_name=agent_name,
                    tool_name=tool_name,
                    tool_response=blocked,
                    invocation_id=call_id,
                )
                return blocked
        return None

    async def after_tool_callback(
        self, *, tool: Any, tool_args: dict[str, Any], tool_context: Any, result: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Record actual tool Outcome correlated with its earlier Intent log."""
        tool_name = getattr(tool, "name", None) or getattr(tool, "__name__", str(tool))
        agent_name = getattr(tool_context, "agent_name", "sentinel_agent")
        call_id = self._active_call_ids.pop(id(tool_context), "unknown")

        with TRACING.start_span(f"tool.after.{tool_name}", {"agent.name": agent_name}):
            self.intent_tracker.record_outcome(
                agent_name=agent_name,
                tool_name=tool_name,
                tool_response=result,
                invocation_id=call_id,
            )
        return None

    async def after_agent_callback(self, *, callback_context: Any) -> None:
        """Schedule non-blocking async memory consolidation after an agent turn completes."""
        session_id = getattr(callback_context, "session_id", "default-session")
        user_id = getattr(callback_context, "user_id", "oncall-engineer")
        summary_text = str(getattr(callback_context, "state", ""))
        if summary_text:
            self.memory_consolidator.schedule_consolidation(
                session_id=session_id,
                user_id=user_id,
                raw_transcript=summary_text,
            )
