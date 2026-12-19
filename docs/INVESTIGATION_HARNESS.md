# Controlled investigation harness

Implementation status: PR #122, tracked in #121. The executable synthetic acceptance command is below.

The harness reads completed, integrity-checked scan snapshots. In a live deployment, scan creation and network verification remain gated by the cryptographically signed target manifest and egress guard described in the technical proposal; the investigation harness itself never opens target connections. A host application supplies the scan ID, baseline scan ID and an authorization callback from trusted operator configuration. Agent text must never define that callback or its allowed scans. These tools provide no network collection, shell execution, signing, scanning or mutation capability.

## Tool contract

`ToolCall` accepts `inventory`, `relationships`, `findings`, `evidence`, `threat_activity`, `drift` and `simulation`. Requests have bounded pagination; evidence lookup requires an evidence ID. The baseline is set by the host, checked separately for access, and must precede the selected scan for the same organisation. Rule findings, synthetic threat review and controlled simulation currently support the synthetic twin only. The threat activity tool uses the existing offline demo notice fixture; it does not access threat feeds or the dark web.

Each response carries protocol version, scan and snapshot IDs, total count, offset and items. Tool contents are untrusted data. Tool output limits fail explicitly; callers must reduce the page size rather than silently omit results. A session defaults to 30 calls, 120 seconds and 64 KiB per response. Synchronous store reads are checked before and after execution; these checks are not a hard interrupt of blocked database I/O. Database timeouts and cancellation still need acceptance verification.

## Agent contract

`run_agent` takes an asynchronous adapter that receives the decision JSON schema and projected tool history. The adapter returns either a listed tool call or a finish decision. Only the harness executes tools. The loop checks authorization, limits steps and time, and uses the shared Control Room to revoke an in-flight adapter call.

Finish citations must reference evidence actually inspected through the evidence tool. This proves citation membership, not semantic truth. Agent prose remains explicitly unvalidated analyst suggestions.

`LocalAgentAdapter` supports Codex CLI and Claude Code with an empty temporary working directory. Codex uses a read-only sandbox and disables shell, browser, apps, dynamic tool search, plugins and multi-agent features; Claude starts with no tools, no customizations and no MCP servers. `ProviderAdapter` supports OpenRouter and Groq through the selected provider only, with no failover or retry. Both receive opaque node/evidence handles plus allow-listed structured metadata; raw payloads, host keys, URLs and scan IDs stay local. OpenRouter requests set data collection to deny. Canary checks, audit events, response limits and Control Room cancellation apply to both adapter types. External provider use still requires approval of the provider's data-processing arrangement; the acceptance runner is limited to synthetic data.

Run the synthetic check from `backend/` with a logged-in Codex or Claude Code CLI:

```sh
python -m scripts.run_investigation --snapshot t1 --agent codex --out ../artifacts/t1-codex
python -m scripts.run_investigation --snapshot t2 --agent claude --out ../artifacts/t2-claude
```

Use `--agent openrouter` or `--agent groq` to select one configured provider. Set its API key and model in `.env`; the CLI selects only that provider and does not retry or switch providers. Use `--agent none` to generate the deterministic T1/T2 reports without an LLM call. The runner accepts only the bundled synthetic snapshots. Each run must use a new output path and writes a transcript, full reports, optional agent decision, and SHA-256 digests for the artifacts. No live bank domain or outside source can be passed to this command.

## Reports and artifacts

`baseline_reports` collects fully paginated inventory, relationships, findings, synthetic threat leads, optional drift and controlled simulation. The correlation report traces bounded paths across dependency, script, authentication, applicability and API edges from findings to connected nodes. It attaches risk/criticality context and supporting evidence IDs. Paths are treated as undirected relationship connectivity, not attack flow; scope is marked potential and does not claim compromise or incident propagation. The causal assessment lists snapshot collection times and evidence observation ranges separately from incident time, separates evidence supporting an observed change from evidence supporting a cause, labels conflicting evidence as unassessed when telemetry is missing, and includes synthetic threat leads and outage/fallback comparison as non-causal inputs. Real incident cause and onset remain unestablished.

`export_run` writes reports, transcript, optional agent result and run metadata into a new directory; it refuses to overwrite a previous run. The metadata distinguishes baseline completion, agent completion and failure. If the agent fails after deterministic report generation, the runner still saves both reports with the failure code and transcript. Local CLI stderr/stdout is discarded by default; `--capture-cli-diagnostics` opts into saving up to 8 KiB in `cli-diagnostic.txt` for local troubleshooting. Review it before sharing because it may contain sensitive details. Keep raw artifacts local unless an explicit data policy permits sharing.

## Acceptance still required

- Current live CLI status: the first synthetic T1 attempt with Codex CLI 0.128.0 and one attempt with Claude Code 2.1.260 exited nonzero as `agent_failed`. After correcting Codex's disabled-feature list, a second T1 attempt also exited as `agent_failed`. The adapter retains no raw CLI diagnostics. No attempt was repeated after a failure, and T2 was not sent to either CLI.
- Claude authentication reports active. Codex authentication status succeeds when the invalid user-config `service_tier` value is overridden for that status command; the harness itself ignores user config. This does not identify the cause of the generic run failures. OpenRouter/Groq credentials are absent.
- OpenRouter/Groq response, refusal, invalid output, timeout, halt, throttle and no-failover paths are covered by mocked transport tests; run against a configured provider only after its account/data-processing approval.
- Recheck that each emitted dependency path points to present relationship evidence and that unrelated nodes joined only by ownership/resolution edges are excluded.
- Check precision/recall, false positives/negatives, freshness, scope coverage, reviewer usability and realistic effort against labelled fixtures before any production suitability claim.
- Keep real-world causality unconfirmed unless incident telemetry and independent validation are supplied.
- Three timed demo rehearsals and a backup recording under #27.

## Reuse assessment

The product roadmap's Phases 3–6 call for dependency correlation and business context, threat enrichment, risk prioritization, and controlled quality evaluation. Its guardrails require explicit authorization, passive-first collection, lawful approved threat sources, and source/time/confidence provenance. This harness addresses the report/orchestration slice with synthetic evidence; it does not implement live dark-web collection, production telemetry, or production evaluation.

Existing projects cover important adjacent components, but this review did not find a drop-in implementation of the complete signed-scope, evidence-linked correlation **and** causal-assessment workflow required here:

| Project | Existing capability and license | Relevance and boundary |
|---|---|---|
| [OWASP Amass Open Asset Model](https://github.com/owasp-amass/open-asset-model) | External asset taxonomy and relationship model; Apache-2.0. | Compare entity and relation coverage when evolving schemas. It is not an incident-causality engine; keep Amass collection separate behind the signed scope gate. |
| [SpiderFoot](https://github.com/smicallef/spiderfoot) | OSINT collection, a YAML correlation engine and many modules; MIT. Its documented modules include active scanning and data sources. | Useful reference for passive source modules and correlation-rule design. Do not enable modules that probe, scrape, access leak data, or exceed approved scope. |
| [GUAC](https://github.com/guacsec/guac) | OpenSSF incubating graph over software supply-chain metadata such as SBOMs, advisories and attestations; Apache-2.0. | Strong candidate for a later software-component/dependency connector. It does not provide bank internet-asset collection or prove incident propagation. |
| [OpenCTI](https://github.com/OpenCTI-Platform/opencti) | STIX-based threat-intelligence graph and connectors; Community Edition Apache-2.0, with separately licensed Enterprise features including its listed AI functions. | Potential Phase 4/5 connector or schema reference. Confirm connector source terms, deployment/data residency and edition licensing first. |
| [IntelOwl](https://github.com/intelowlproject/IntelOwl) | Threat-intelligence enrichment orchestration and analyzer integrations; AGPL-3.0. The current project README notes a management change after v6.8.0. | Possible enrichment API, but the license, analyzer-specific data terms and operating footprint require review before adoption. |

No code from these projects has been imported. Prioritize a format/API connector over embedding another full platform. Before integrating any source, review its current maintenance, license, source terms, data residency, rate limits and whether its modules make outbound requests. The causal section remains a disciplined evidence assessment: timestamps and graph links generate hypotheses, while causal confirmation requires incident telemetry and independent validation.
