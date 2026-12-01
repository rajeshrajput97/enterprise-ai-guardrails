"""Inbound and outbound guardrail pipeline."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Literal

from ai_guardrails.audit import AUDIT_LOG, AuditEvent, AuditLog
from ai_guardrails.config import Settings, get_settings
from ai_guardrails.pii import PiiFinding, redact
from ai_guardrails.policy import Policy, PolicyDecision, evaluate_input, load_policy
from ai_guardrails.providers import ChatClient, SafetyProvider, get_chat_client, get_safety_provider

Direction = Literal["inbound", "outbound"]


def _public_findings(findings: list[PiiFinding]) -> list[dict[str, str]]:
    return [{"pii_type": item.pii_type, "replacement": item.replacement} for item in findings]


@dataclass
class ScreenResult:
    decision: Literal["allow", "block", "redact"]
    reason: str | None
    text: str
    findings: list[dict[str, str]] = field(default_factory=list)
    injection_hits: list[dict[str, str]] = field(default_factory=list)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "reason": self.reason,
            "text": self.text,
            "findings": self.findings,
            "injection_hits": self.injection_hits,
        }


@dataclass
class CompletionResult:
    decision: Literal["allow", "block"]
    reason: str | None
    prompt: str
    completion: str | None
    inbound: ScreenResult
    outbound: ScreenResult | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "reason": self.reason,
            "prompt": self.prompt,
            "completion": self.completion,
            "inbound": self.inbound.to_public_dict(),
            "outbound": self.outbound.to_public_dict() if self.outbound else None,
        }


class GuardrailGateway:
    def __init__(
        self,
        settings: Settings | None = None,
        policy: Policy | None = None,
        safety: SafetyProvider | None = None,
        chat: ChatClient | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.policy = policy or load_policy(self.settings.policy_path)
        self.safety = safety or get_safety_provider(self.settings)
        self.chat = chat or get_chat_client(self.settings)
        self.audit = audit or AUDIT_LOG

    def screen(self, text: str, direction: Direction = "inbound") -> ScreenResult:
        started = time.perf_counter()
        if direction == "inbound":
            result = self._screen_inbound(text)
        else:
            result = self._screen_outbound(text)

        latency_ms = int((time.perf_counter() - started) * 1000)
        self.audit.record(
            AuditEvent(
                action=f"screen_{direction}",
                decision=result.decision,
                reason=result.reason,
                provider=self.safety.name,
                inbound_findings=[],
                outbound_findings=[],
                injection_hits=result.injection_hits,
                latency_ms=latency_ms,
            )
        )
        return result

    def complete(self, prompt: str) -> CompletionResult:
        started = time.perf_counter()
        inbound = self._screen_inbound(prompt)
        if inbound.decision == "block":
            latency_ms = int((time.perf_counter() - started) * 1000)
            self._record_complete(inbound, None, "block", inbound.reason, latency_ms, prompt, None)
            return CompletionResult(
                decision="block",
                reason=inbound.reason,
                prompt=inbound.text,
                completion=None,
                inbound=inbound,
            )

        raw_completion = self.chat.complete(inbound.text)
        outbound = self._screen_outbound(raw_completion)
        if outbound.decision == "block":
            latency_ms = int((time.perf_counter() - started) * 1000)
            self._record_complete(inbound, outbound, "block", outbound.reason, latency_ms, prompt, None)
            return CompletionResult(
                decision="block",
                reason=outbound.reason,
                prompt=inbound.text,
                completion=None,
                inbound=inbound,
                outbound=outbound,
            )

        latency_ms = int((time.perf_counter() - started) * 1000)
        self._record_complete(inbound, outbound, "allow", None, latency_ms, prompt, outbound.text)
        return CompletionResult(
            decision="allow",
            reason=None,
            prompt=inbound.text,
            completion=outbound.text,
            inbound=inbound,
            outbound=outbound,
        )

    def _screen_inbound(self, text: str) -> ScreenResult:
        injection = self.safety.screen_prompt(text)
        hits = [{"rule_id": hit.rule_id, "excerpt": hit.excerpt} for hit in injection.hits]
        if injection.flagged and self.policy.block_on_injection:
            return ScreenResult(
                decision="block",
                reason="prompt_injection",
                text=text,
                injection_hits=hits,
            )

        policy_decision: PolicyDecision = evaluate_input(text, self.policy)
        if not policy_decision.allowed:
            return ScreenResult(
                decision="block",
                reason=policy_decision.reason,
                text=text,
                injection_hits=hits,
            )

        if self.policy.redact_pii_before_llm:
            redacted = redact(text, strategy="tokenize")
            if redacted.findings:
                return ScreenResult(
                    decision="redact",
                    reason="pii_redacted",
                    text=redacted.text,
                    findings=_public_findings(redacted.findings),
                    injection_hits=hits,
                )

        return ScreenResult(decision="allow", reason=None, text=text, injection_hits=hits)

    def _screen_outbound(self, text: str) -> ScreenResult:
        redacted = redact(text, strategy="mask")
        blocked = [
            finding
            for finding in redacted.findings
            if finding.pii_type in self.policy.block_pii_types_in_output
        ]
        if blocked:
            return ScreenResult(
                decision="block",
                reason="output_pii_blocked",
                text=redacted.text,
                findings=_public_findings(redacted.findings),
            )
        if redacted.findings:
            return ScreenResult(
                decision="redact",
                reason="output_pii_redacted",
                text=redacted.text,
                findings=_public_findings(redacted.findings),
            )
        return ScreenResult(decision="allow", reason=None, text=text)

    def _record_complete(
        self,
        inbound: ScreenResult,
        outbound: ScreenResult | None,
        decision: str,
        reason: str | None,
        latency_ms: int,
        original_prompt: str,
        completion: str | None,
    ) -> None:
        _ = original_prompt, completion
        self.audit.record(
            AuditEvent(
                action="complete",
                decision=decision,
                reason=reason,
                provider=self.safety.name,
                inbound_findings=list(inbound.findings),
                outbound_findings=list(outbound.findings) if outbound else [],
                injection_hits=list(inbound.injection_hits),
                latency_ms=latency_ms,
            )
        )
