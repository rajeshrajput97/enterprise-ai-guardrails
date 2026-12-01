# enterprise-ai-guardrails

[![CI](https://github.com/rajeshrajput97/enterprise-ai-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/rajeshrajput97/enterprise-ai-guardrails/actions/workflows/ci.yml)

A reference LLM gateway that sits in front of a chat or RAG endpoint. It detects and redacts PII, screens for prompt-injection patterns, applies a small policy pack, filters model output, and writes a structured audit trail.

This is a sample solution for architecture discussions and local demos, not a production control plane and not a record of client work. The default provider is an offline stub so the pipeline and tests run without API keys.

## Business problem

Enterprise assistants see raw user text, and often retrieved documents, before a model is called. That traffic can contain PAN, Aadhaar, payment cards, or contact details, and it is a common place for prompt-injection attempts. A model call with no inspection layer makes it hard to enforce data-handling policy or to explain later what was allowed through.

The usual design is a synchronous gateway on the inbound and outbound path:

- inspect and redact before the prompt reaches the model
- enforce a small, explicit policy pack (size limits, denied phrases, injection handling)
- inspect the completion again so cards, ID numbers, and secrets are not returned
- keep a decision log that security and risk teams can review

## Architecture

```mermaid
flowchart TB
  U[Caller / chat API] --> GW

  subgraph GW[Guardrail gateway]
    N[Normalize and size check]
    INJ[Prompt-injection screen]
    PII[PII detect and redact]
    POL[Policy pack]
    LLM[Chat client]
    OUT[Output filter]
    AUD[(Audit log)]
    N --> INJ --> PII --> POL
    POL -->|allow| LLM --> OUT
    POL -->|block| AUD
    INJ -->|block| AUD
    OUT --> AUD
  end

  subgraph Providers
    S[Local stub]
    ACS[Azure AI Content Safety optional]
    S -.-> INJ
    ACS -.-> INJ
  end

  OUT --> U
```

The screening implementation is pluggable. Tests and the default CLI path use the local stub. An optional Azure AI Content Safety client is sketched for a live deployment, but it is never called unless you set an endpoint and key.

## Design decisions

1. **Pre-model redaction, not just post-model filtering.** PII should not be sent to a hosted model if the policy says it must stay in-tenant. The gateway tokenizes matches (`[EMAIL_1]`, `[PAN_1]`) and keeps the mapping in the audit record, not in the prompt.
2. **Tokens are not rehydrated on the public response path.** The default is safer for an untrusted UI: the caller sees tokens or masked values. A trusted back-office path can look up the audit record if a human needs the original values.
3. **Deterministic detectors first, model-based screening second.** Regex and checksums (Luhn for payment cards) are cheap, explainable, and stable in CI. A hosted classifier can be added for semantic jailbreaks; it is not required to exercise the design.
4. **Fail closed on injection and denied phrases, fail to redact on PII.** A prompt-injection hit or a denied phrase blocks the call. A PII hit redacts and continues, unless you change the policy. That split matches how most enterprise DLP and acceptable-use controls are written.
5. **Policy as data.** Limits and denied phrases live in `data/policy.json` so a review of the rules does not require a code change.

Detectors included in this sample: email, Indian mobile numbers, Aadhaar, PAN, US Social Security numbers, payment cards (Luhn-checked), JWT-shaped tokens, and common API-key prefixes.

## Security notes

- Treat the audit log as sensitive. It can contain original PII and must have the same access control and retention rules as other DLP logs.
- Heuristic injection screens are a first gate, not a complete defence. Combine them with a signed system prompt, tool-call allow lists, and output constraints in a real deployment.
- The Azure path should use a managed identity or a key in Key Vault, private networking to the Content Safety resource, and no PII in application logs outside the controlled audit store.
- This sample stores the audit trail in memory (or prints JSON lines on the CLI). Replace that with an append-only store such as Log Analytics or immutable storage before any shared-environment use.

## Cost and scaling

The hot path is CPU-bound pattern matching and should sit in the same region as the chat API, with a tight timeout. A typical request is a few milliseconds of local screening plus the model latency. If you add Azure AI Content Safety, budget one classify call per inbound message (and optionally per completion) and batch only when the UX can tolerate the extra latency.

Horizontal scale is stateless: run more gateway replicas behind the existing API ingress. Keep policy and detector versions in the audit record so a decision can be replayed after a rule change. Card and ID detection does not need a GPU path.

## Quick start (offline)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
export PYTHONPATH=src

# Screen a line of text (redaction and policy only)
python -m ai_guardrails screen "Please email jane.doe@example.com"

# Full inbound-outbound pass with the stub chat client
python -m ai_guardrails complete "What is the refund window for a standard order?"

# HTTP API
uvicorn ai_guardrails.api:app --app-dir src --port 8000
```

Example API calls:

```bash
curl -X POST http://127.0.0.1:8000/screen \
  -H "Content-Type: application/json" \
  -d '{"text":"Contact jane.doe@example.com","direction":"inbound"}'

curl -X POST http://127.0.0.1:8000/complete \
  -H "Content-Type: application/json" \
  -d '{"prompt":"What is the refund window for a standard order?"}'
```

## Configuration

| Variable | Purpose |
| --- | --- |
| `GUARDRAILS_PROVIDER` | `stub` (default) or `azure` |
| `AZURE_CONTENT_SAFETY_ENDPOINT` / `AZURE_CONTENT_SAFETY_KEY` | Optional Azure AI Content Safety resource |
| `AZURE_CONTENT_SAFETY_API_VERSION` | Azure REST API version |
| `OPENAI_API_KEY` / `OPENAI_CHAT_MODEL` | Optional live chat client for `/complete` |

The stub never leaves the process and is the only path used by tests.

## Project layout

```
src/ai_guardrails/   detectors, policy, pipeline, API
data/                policy pack and sample prompts
tests/               offline unit and API tests
```

## Tests

```bash
pip install -r requirements.txt
pytest -q
```

Tests use the stub provider and do not make network calls. The same command runs in GitHub Actions on every push to `main`.

## License

MIT © 2026 Rajesh Kumar Rajput
