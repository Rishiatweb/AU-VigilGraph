# Controlled investigation harness

Implementation status: draft PR #122, tracked in #121. This is not yet the final agent acceptance run.

The harness reads completed, integrity-checked scan snapshots. A host application supplies the scan ID, baseline scan ID and an authorization callback from trusted operator configuration. Agent text must never define that callback or its allowed scans. These tools provide no network collection, shell execution, signing, scanning or mutation capability.

## Tool contract

`ToolCall` accepts `inventory`, `relationships`, `findings`, `evidence`, `drift` and `simulation`. Requests have bounded pagination; evidence lookup requires an evidence ID. The baseline is set by the host, checked separately for access, and must precede the selected scan for the same organisation. Findings and simulation currently support the synthetic twin only.

Each response carries protocol version, scan and snapshot IDs, total count, offset and items. Tool contents are untrusted data. Tool output limits fail explicitly; callers must reduce the page size rather than silently omit results. A session defaults to 30 calls, 120 seconds and 64 KiB per response. Synchronous store reads are checked before and after execution; these checks are not a hard interrupt of blocked database I/O. Database timeouts and cancellation still need acceptance verification.

## Agent contract

`run_agent` takes an asynchronous adapter that receives the decision JSON schema and tool history. The adapter returns either a listed tool call or a finish decision. Only the harness executes tools. The loop checks authorization, limits steps and time, and uses the shared Control Room to revoke an in-flight adapter call.

Finish citations must reference evidence actually inspected through the evidence tool. This proves citation membership, not semantic truth. Agent prose remains explicitly unvalidated analyst suggestions. Provider transport, approved-data projection and semantic report validation are still required before external model use.

Codex/Claude Code and OpenRouter/Groq adapters must implement this same contract. A provider endpoint alone does not replace agent orchestration. Existing gateway configuration already supports both providers; retain its canary checks, approved signal boundary, audit and halt behavior. Do not send this raw tool history directly to an external model.

## Reports and artifacts

`baseline_reports` collects fully paginated inventory, relationships, findings, optional drift and controlled simulation. It refuses to call dependency reachability observed incident spread. Its causal assessment states that real incident cause and onset remain unestablished and includes the simulation assumptions, outage and recovery outcomes.

`export_run` writes reports, transcript, optional agent result and run metadata into a new directory; it refuses to overwrite a previous run. The metadata distinguishes baseline completion, agent completion and failure. Keep raw artifacts local unless an explicit data policy permits sharing.

## Acceptance still required

- Actual agent adapters, approved external-provider input projection and report validation.
- T1/T2 end-to-end run with bounded tool execution, stale/repeated-origin and unrelated controls.
- Unsupported claims, unavailable providers, prompt injection, missing prerequisites and persistent halt tests.
- Tool transcript, model/runner versions, timings and generated reports from a real Codex or Claude Code run.
- Three timed demo rehearsals and a backup recording under #27.

## Reuse assessment

[SpiderFoot](https://github.com/smicallef/spiderfoot) supplies OSINT modules and configurable correlation rules. [IntelOwl](https://github.com/intelowlproject/IntelOwl) supplies threat-intelligence analysis orchestration and integrations. These are collection/enrichment adapter candidates, not proof of incident causality. No code from these projects has been imported. Check their current licenses, maintenance and data-source terms before integrating; preserve this project's authorization and evidence contracts.
