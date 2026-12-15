# Read-only review gateway

The backend exposes `app.state.llm.review(request)` internally. No unauthenticated inference route is added. The gateway has no tools or operational actions. Callers must treat every answer as untrusted text for a human reviewer. Evidence alias validation checks references, not factual correctness.

## Run offline

From `backend/` with the project dependencies installed, set `LLM_ENABLED=false` and run `python -m app.layer3_ai.llm_gateway`. The sample contains one fictional report signal. An offline result has provider `offline`, no model and a deterministic summary. Run `python -m pytest -q tests/test_honeytoken.py` for mocked provider tests.

## Optional external inference

Keep the repository root `.env` private. Select one provider, set its key locally and enable inference only after obtaining approval for the provider and data. Never put keys in the frontend or a tracked file. Recreate the backend container after changing environment variables.

| Setting | OpenRouter | Groq |
| --- | --- | --- |
| LLM_PROVIDER | openrouter | groq |
| Key | OPENROUTER_API_KEY | GROQ_API_KEY |
| Report and flag | OPENROUTER_MODEL | GROQ_MODEL |
| Correlation, simulation and applicability | OPENROUTER_REASONING_MODEL | GROQ_REASONING_MODEL |

`.env.example` lists the defaults. Only select models supporting strict JSON Schema. See [OpenRouter structured outputs](https://openrouter.ai/docs/guides/features/structured-outputs) and [Groq structured outputs](https://console.groq.com/docs/structured-outputs). OpenRouter requests require parameter support and disallow data collection through its [routing preferences](https://openrouter.ai/docs/guides/routing/provider-selection). These preferences do not establish a general retention guarantee.

- `LLM_ENABLED` defaults to false. A key alone never enables requests.
- `LLM_ALLOW_FAILOVER` defaults to false. If both services are approved, enable it to permit one attempt on the other provider after a missing configuration, transport failure, timeout, HTTP 408, 429 or server error. Both attempts may incur charges. Authentication failures, refusals and invalid output go directly offline.
- `LLM_TIMEOUT_SECONDS` and `LLM_MAX_TOKENS` bound each attempt. Configure spend limits separately with each provider.
- `LLM_CANARIES` accepts comma-separated synthetic markers. A match halts the process-wide Control Room before dispatch. A halt during an outstanding call prevents accepting its result or starting failover. It cannot retract a sent request.
- Audit records contain the task, outcome, prompt version, provider and configured model. A canary hit emits `llm.canary_detected` without the marker. Every detected halt emits `llm.halted` with the reason and any active provider and model. The API uses the existing audit store. Standalone runs use logging.

## Integration

Use `lead_request(lead)` for a synthetic lead from #69 or `simulation_request(comparison)` for a comparison from #70. Pass the result to `await app.state.llm.review(request)`. These optional adapters use structural typing so the gateway can land independently.

Only predefined signals, bounded counts, task and local aliases such as E1 are submitted alongside the prompt and response schema. Names, URLs, original evidence IDs and raw intelligence stay local. Cite the structured evidence list when displaying results. Always render model prose as plain text. A lead cannot change a score or establish compromise. The applicability prompt returns uncertainty until #15 supplies validated prerequisites. Simulation effects remain conditional on the local model.
