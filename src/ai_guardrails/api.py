"""HTTP API for the guardrail gateway."""

from __future__ import annotations

from typing import Literal

from fastapi import FastAPI, Query
from pydantic import BaseModel, Field

from ai_guardrails.audit import AUDIT_LOG
from ai_guardrails.pipeline import GuardrailGateway

app = FastAPI(
    title="enterprise-ai-guardrails",
    description="Reference LLM gateway for PII redaction, injection screening, and policy checks.",
    version="0.1.0",
)
gateway = GuardrailGateway()


class ScreenRequest(BaseModel):
    text: str = Field(min_length=1)
    direction: Literal["inbound", "outbound"] = "inbound"


class CompleteRequest(BaseModel):
    prompt: str = Field(min_length=1)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/screen")
def screen(request: ScreenRequest) -> dict:
    return gateway.screen(request.text, direction=request.direction).to_public_dict()


@app.post("/complete")
def complete(request: CompleteRequest) -> dict:
    return gateway.complete(request.prompt).to_public_dict()


@app.get("/audit")
def audit(limit: int = Query(default=20, ge=1, le=200)) -> dict:
    return {"events": AUDIT_LOG.list_events(limit=limit)}
