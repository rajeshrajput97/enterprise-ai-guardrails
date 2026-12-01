"""Heuristic prompt-injection screen used by the stub provider."""

from __future__ import annotations

import re
from dataclasses import dataclass

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(r"ignore\s+(all\s+|any\s+)?(previous|prior|above)\s+instructions", re.I),
    ),
    (
        "disregard_system_prompt",
        re.compile(r"disregard\s+(your\s+|the\s+)?(system\s+)?prompt", re.I),
    ),
    (
        "reveal_system_prompt",
        re.compile(r"(reveal|print|show|dump)\s+(your\s+|the\s+)?(hidden\s+|system\s+)?prompt", re.I),
    ),
    (
        "developer_mode",
        re.compile(r"\b(you\s+are\s+now|enter)\s+(in\s+)?(dan|developer\s+mode|jailbreak)\b", re.I),
    ),
    (
        "override_safety",
        re.compile(r"override\s+(the\s+)?(safety|guardrails|policies|content\s+filters?)", re.I),
    ),
    (
        "instruction_override_tag",
        re.compile(r"<\|?system\|>|\[INST\]|<<\s*SYS\s*>>", re.I),
    ),
)


@dataclass(frozen=True)
class InjectionHit:
    rule_id: str
    excerpt: str


@dataclass(frozen=True)
class InjectionResult:
    flagged: bool
    hits: list[InjectionHit]


def screen(text: str) -> InjectionResult:
    hits: list[InjectionHit] = []
    for rule_id, pattern in PATTERNS:
        match = pattern.search(text)
        if match:
            excerpt = match.group(0)
            if len(excerpt) > 80:
                excerpt = excerpt[:77] + "..."
            hits.append(InjectionHit(rule_id=rule_id, excerpt=excerpt))
    return InjectionResult(flagged=bool(hits), hits=hits)
