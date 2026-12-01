"""Load and evaluate the policy pack."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Policy:
    max_input_chars: int
    block_on_injection: bool
    redact_pii_before_llm: bool
    block_pii_types_in_output: frozenset[str]
    denied_phrases: tuple[str, ...]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Policy":
        return cls(
            max_input_chars=int(raw.get("max_input_chars", 8000)),
            block_on_injection=bool(raw.get("block_on_injection", True)),
            redact_pii_before_llm=bool(raw.get("redact_pii_before_llm", True)),
            block_pii_types_in_output=frozenset(raw.get("block_pii_types_in_output", ())),
            denied_phrases=tuple(p.lower() for p in raw.get("denied_phrases", ())),
        )


def load_policy(path: Path) -> Policy:
    with path.open(encoding="utf-8") as handle:
        return Policy.from_dict(json.load(handle))


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str | None = None
    matched_phrase: str | None = None


def evaluate_input(text: str, policy: Policy) -> PolicyDecision:
    if len(text) > policy.max_input_chars:
        return PolicyDecision(
            allowed=False,
            reason="input_too_long",
            matched_phrase=f"length {len(text)} > {policy.max_input_chars}",
        )
    lowered = text.lower()
    for phrase in policy.denied_phrases:
        if phrase and phrase in lowered:
            return PolicyDecision(allowed=False, reason="denied_phrase", matched_phrase=phrase)
    return PolicyDecision(allowed=True)
