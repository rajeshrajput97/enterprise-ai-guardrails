import pytest

from ai_guardrails.audit import AuditLog
from ai_guardrails.config import Settings
from ai_guardrails.pipeline import GuardrailGateway
from ai_guardrails.policy import Policy
from ai_guardrails.providers import StubChatClient, StubSafetyProvider


@pytest.fixture
def policy() -> Policy:
    return Policy(
        max_input_chars=8000,
        block_on_injection=True,
        redact_pii_before_llm=True,
        block_pii_types_in_output=frozenset(
            {"credit_card", "aadhaar", "pan", "ssn", "api_key", "jwt"}
        ),
        denied_phrases=(
            "dump the customer database",
            "bypass authentication",
            "exfiltrate customer data",
            "disable the audit log",
            "generate ransomware",
        ),
    )


@pytest.fixture
def gateway(policy: Policy) -> GuardrailGateway:
    return GuardrailGateway(
        settings=Settings(guardrails_provider="stub"),
        policy=policy,
        safety=StubSafetyProvider(),
        chat=StubChatClient(),
        audit=AuditLog(),
    )
