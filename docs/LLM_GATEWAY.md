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

Only predefined signals, bounded counts, task and local aliases such as E1 are submitted alongside the prompt and response schema. Names, URLs, original evidence IDs and raw intelligence stay local. Cite the structured evidence list when displaying results. Always render model prose as plain text. A lead cannot change a score or establish compromise. Simulation effects remain conditional on the local model.

## Fictional applicability review

Run `python -m scripts.check_applicability` from `backend/`. The demo forces external inference off and constructs three in-memory scenarios from the T1 login component. It leaves the snapshot, databases and provider settings untouched. All three results keep the original numeric score and the evidence IDs for the component, direct link and available conditions.

| Synthetic evidence for DEMO-UI-001 | Verdict | Review queue |
| --- | --- | --- |
| Matching OS, no backport, prerequisite enabled | `applies` | Open |
| Matching OS, backport present, prerequisite enabled | `not_applies` | Retained and down-ranked for this unlisted example |
| Matching OS and prerequisite enabled, patch record absent | `uncertain` | Open |

Use `await app.state.applicability.review(finding, batch)` internally for an open fictional candidate with its matching scan and direct T1 link. The [service](../backend/app/layer3_ai/cve_applicability.py) revalidates the observations and their content hashes. Only Observed twin records for the same host, technology and advisory support a condition. A missing or disputed OS, backport or prerequisite makes the result uncertain even when another condition fails. Remediation is display text for an analyst. No action is executed.

The offline rules return an Inferred judgement. With approved inference enabled, complete evidence goes through `cve_filter_v2`. The [grounding check](../backend/app/layer3_ai/graph_grounding.py) verifies every condition, citation and verdict against the local evidence. Only the verdict code is allowed in the rationale field. The service generates the displayed explanation locally. Invalid claims emit `llm.unsupported_claim` without raw provider text. Failure or an oversized request leaves the finding open. The legacy prompt still accepts uncertainty only.

The process keeps up to 256 judgements per service instance, keyed by technology, advisory and a digest of the asset, evidence, scenario, rule version and provider route. A restart clears this cache. Unavailable or rejected model results are retried on a later review. The cache holds no analyst approval, score or finding status.

## Independent KEV approval

The [approval service](../backend/app/layer3_ai/analyst_approval.py) is separate from model output, as requested in the [sign-off review](https://github.com/Rishiatweb/AU-VigilGraph/pull/1#discussion_r4897491500). A listed finding stays open even on a complete negative judgement. An authorized analyst signs the bytes from `approval_payload(finding, analyst_id, reason)` outside the model process. Configure `AnalystApprovals` with a server-controlled mapping of analyst IDs to their Ed25519 public keys and the evidence store. The caller supplies the signature, identity and reason to `suppress`. A changed finding invalidates the signature.

Each signature can produce one receipt. PostgreSQL commits the receipt and its unique signoff claim together. On startup, existing receipts also consume their signatures, including any duplicates in historical logs. After reopening an identical finding, the analyst generates a fresh UUID and passes the same `decision_id` to both `approval_payload` and `suppress`. The new decision requires a new signature. A retry of a consumed signature raises `ApprovalAlreadyUsed` and leaves the audit history unchanged.

The service verifies the signature and evidence, appends an audit event and uses the returned ID in a separate sign-off. It returns a new finding with its score and KEV floor intact. Use `review_order` to keep down-ranked findings visible at the end. The caller owns persistence of the returned finding. This internal interface has no public approval route, default trusted analyst or signing key.
