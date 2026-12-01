"""Pluggable screening and chat clients. Tests always use the stubs."""

from __future__ import annotations

from ai_guardrails.config import Settings
from ai_guardrails.injection import InjectionResult, screen as heuristic_screen


class SafetyProvider:
    name = "base"

    def screen_prompt(self, text: str) -> InjectionResult:
        raise NotImplementedError


class StubSafetyProvider(SafetyProvider):
    name = "stub"

    def screen_prompt(self, text: str) -> InjectionResult:
        return heuristic_screen(text)


class AzureContentSafetyProvider(SafetyProvider):
    """Thin wrapper reserved for a live Azure AI Content Safety resource.

    Construction is allowed without credentials so the wiring can be reviewed,
    but screen_prompt refuses to run unless an endpoint and key are configured.
    Tests never instantiate a call to Azure.
    """

    name = "azure"

    def __init__(self, settings: Settings):
        self.settings = settings

    def screen_prompt(self, text: str) -> InjectionResult:
        if not self.settings.azure_content_safety_endpoint or not self.settings.azure_content_safety_key:
            raise RuntimeError(
                "Azure Content Safety is selected but AZURE_CONTENT_SAFETY_ENDPOINT "
                "or AZURE_CONTENT_SAFETY_KEY is missing."
            )
        raise RuntimeError(
            "Live Azure Content Safety calls are disabled in this reference sample. "
            "Use GUARDRAILS_PROVIDER=stub, or replace this method in a deployment."
        )


class ChatClient:
    name = "base"

    def complete(self, prompt: str) -> str:
        raise NotImplementedError


class StubChatClient(ChatClient):
    name = "stub"

    def complete(self, prompt: str) -> str:
        lowered = prompt.lower()
        if "refund" in lowered:
            return (
                "Refunds are accepted within 30 days of purchase, subject to the "
                "published returns policy."
            )
        if "retention" in lowered:
            return "Records are retained for the period stated in the published retention schedule."
        return (
            "I can help with policy questions. Please refer to the approved knowledge "
            "base for the authoritative wording."
        )


def get_safety_provider(settings: Settings) -> SafetyProvider:
    if settings.guardrails_provider == "azure":
        return AzureContentSafetyProvider(settings)
    return StubSafetyProvider()


def get_chat_client(settings: Settings) -> ChatClient:
    # A live OpenAI path is intentionally not implemented here; the sample
    # stays offline unless you swap this client in a deployment.
    _ = settings.openai_api_key
    return StubChatClient()
