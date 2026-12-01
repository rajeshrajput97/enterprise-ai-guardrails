"""Runtime configuration. Defaults keep the sample fully offline."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_PATH = ROOT / "data" / "policy.json"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    guardrails_provider: Literal["stub", "azure"] = "stub"
    policy_path: Path = DEFAULT_POLICY_PATH

    azure_content_safety_endpoint: str = ""
    azure_content_safety_key: str = ""
    azure_content_safety_api_version: str = "2024-09-01"

    openai_api_key: str = ""
    openai_chat_model: str = "gpt-4o-mini"


def get_settings() -> Settings:
    return Settings()
