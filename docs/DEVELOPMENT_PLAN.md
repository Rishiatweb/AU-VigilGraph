# AU-VigilGraph — Two-Person Development Plan

**Window:** Saturday 12 December – Sunday 20 December 2026 (9 working days)
**Team:** Dev A ("Data plane": governance, collectors, graph, drift) and Dev B ("Intelligence plane": AI/ML, risk, API surface for the UI, dashboard)
## Delivery update for Dec 15

This section takes precedence over the original estimates below. The Dec 14 checkpoint passed on the synthetic twin (#55). The team has a signed demo, replay, evidence store, graph ingestion, risk formula and rule baselines. A passing checkpoint is specific to those fixtures. The UI, model gateway, T2 data and graph response routes were still placeholders at the start of Dec 15. Track delivery in [#28](https://github.com/Rishiatweb/AU-VigilGraph/issues/28).

### What to demonstrate

| Committee phase | Smallest useful demonstration | Test or decision |
| --- | --- | --- |
| 1. Inventory | Replay the signed T1 inventory and show a CMDB omission. | Trace an observation to its evidence. Missing inventory data alone cannot establish ownership. |
| 2. Assessment | Show one synthetic advisory match, one nonmatch and one uncertain case. | Keep applicability unknown when prerequisites or patch evidence are missing (#15). |
| 3. Ecosystem | Follow the login to its identity provider. | Dev A and Dev B agree on graph relationships and response fixtures (#12, #17, #62). |
| 4. Threat intelligence | Group fictional vendor reports and show why a republished report adds no independent confirmation (#65). | Show the original references, timestamps, confidence and unmatched control. Real source approval and metadata handling remain open (#67). |
| 5. Prioritisation | Keep the baseline risk formula visible. Show review priority separately, then compare a synthetic provider outage and recovery (#66, #68). | An analyst can inspect the assumptions and decide whether to propose a fallback. No automatic score uplift or external action. |
| 6. Evaluation | Compare rule and ML outputs on held-out examples and time a review task (#20, #25, #26). | Publish counts, errors, abstentions, source age and limitations. Label unmeasured results explicitly. |

### Remaining schedule

| IST | Dev A | Dev B | Exit condition |
| --- | --- | --- | --- |
| Dec 15 | #12 and review feedback on #63 | #13 containment, #65 lead example, #56?60 regressions | Keep the model off if input controls are incomplete. |
| Dec 16 | #14 graph queries and T2 | #15 uncertainty, #16 fixture UI, #66 simulation, #61 coverage | #17 API examples, #62 edge semantics, #67 data approval boundary. |
| Dec 17 | #18 halt and schedules | #20 model comparison, #21 inventory, #68 review priority | #19 connects one graph response and a traceable finding end to end. |
| Dec 18 | #22 repeatable replay | #23 graph and evidence, #24 explanations | Show an observed relationship, an unverified lead and a simulated outcome separately. |
| Dec 19 | #25 labelled cases and CI | #26 measurements and UI freeze | Record dataset sizes, provenance and manual versus assisted time on comparable cases. |
| Dec 20 | #27 joint rehearsal | #27 joint rehearsal | Three timed offline runs and backup recording. |

If time is tight, keep one complete review journey. Defer live connectors, registry infrastructure and extra charts. Preserve the six phase checks and disclose every fixture substitution. Use approved offline examples for the demo. External assessment requires explicit competition scope. No exploitation, credential use, raw leak collection or autonomous actions. No committee approval for a specific source is implied here.

### Evidence and model boundaries

The existing Observation contract and ADR-006 remain the integration boundary. Keep lead disposition and simulated results outside EvidenceStatus. A dependency and a report support a correlation. A simulated outcome follows only under the stated intervention and assumptions. A T1/T2 difference alone cannot establish causality. Keep the original snapshots and scores unchanged.

Run the following from `backend/` after the corresponding PRs land. Each command reads only local demo data.

| PR | Command | Expected observation |
| --- | --- | --- |
| #69 | `python -m app.layer3_ai.lead_review` | Two notices share one origin. A separate vendor has no direct match. |
| #70 | `python -m app.layer3_risk.dependency_simulation` | Two modeled services become unavailable. Independent fallback restores both. |

Both examples are deterministic. Only present a model contribution after comparing it with the same frozen baseline and disjoint test data. Keep source records, validated observations and derived outputs logically separate using the existing stores.

### Open-source reuse

| Component | Use | Boundary |
| --- | --- | --- |
| [NetworkX](https://github.com/networkx/networkx) | #70 uses directed reachability for the small availability model. | The team defines the intervention and control. The library does not infer real-world causes. |
| [React](https://github.com/facebook/react) and [Vite](https://github.com/vitejs/vite) | #16 typed dashboard and local build | Use a versioned lockfile and validate demo data against the backend contract. |
| [Cytoscape.js](https://github.com/cytoscape/cytoscape.js) | Candidate for #23 graph navigation | Start with the existing CyElements format. Keep a table fallback for the demo. |
| [scikit-learn](https://github.com/scikit-learn/scikit-learn) | Candidate for #20 baseline comparisons and metrics | Report class support, precision, recall, macro-F1 and abstentions. Reserve unseen examples before training. |

Record package versions, upstream licenses and attribution before redistribution. Keep required notices with distributed artifacts. Review data rights separately from library licensing. Prefer maintained libraries over copying applications. Identify the team contribution in the demo through evidence lineage, uncertainty handling, scenario assumptions and measured comparisons.

---

## 1. Guiding decisions

1. **Demo twin first, live OSINT second.** The Synthetic Banking Twin (`demo_twin/`) is the backbone. It lets Dev B build scoring, AI and UI on Day 2 without waiting for real collectors. Real passive collectors run against an authorised seed for Part 1 of the demo.
2. **One observation format for everything.** Collectors and twin snapshots both emit the same `Observation` JSON. The graph ingester does not know or care which one produced it. This is the single most important contract in the project.
3. **Contracts frozen on Day 1.** Pydantic schemas, graph node/edge names, and REST response shapes are agreed in the first half-day and changed only by mutual PR review.
4. **Score by weight.** Evaluation weights: discovery 15%, attribution 10%, API inventory 10%, tech detection 10%, CVE mapping 10%, third-party 10%, risk 10%, AI/ML 10%, environment 5%, monitoring 5%, dashboard 5%. Every feature below lists its weight. Dashboard is only 5% but it is where every other score is *seen*, so it gets real time from Day 5.
5. **Every finding carries evidence + confidence + `evidence_status`.** Build this into the base schema so it is never retrofitted.
6. **Deterministic first, ML second, LLM last.** Each AI feature ships first as a rule-based baseline (works on Day 3), then gets the ML/LLM layer on top. If the ML layer slips, the demo still works.

### Scope cuts and simplifications (agree before starting)

| Proposal item | Hackathon version |
|---|---|
| Redis Streams queue, Kubernetes workers | In-process async jobs (FastAPI background tasks or `arq` on Redis if time allows). |
| MLflow registry, CI/CD/CT pipeline | Git-versioned model files and prompts; a pytest golden suite run in GitHub Actions. |
| DeBERTa environment classifier | Rules + LightGBM over hostname n-grams, cert tier and header features. |
| S3 evidence store | PostgreSQL `evidence` table with SHA-256 hash and JSONB payload. |
| Egress firewall enforcement | `http_guard.py` in-process allowlist + optional `infra/egress-proxy/proxy.py`; show it blocking an out-of-scope redirect in a test. |
| Honeytokens | Canary strings in worker env and in a fake secret path; pre-inference check scans every LLM prompt and blocks on match. Small, but demo-visible. |
| Cryptographic manifest signing | Ed25519 signature over canonical JSON (PyNaCl or `cryptography`). Quick and real. |
| CycloneDX CBOM export | Stretch goal (Day 8) if TLS/PQC data exists. |
| Cytoscape **or** React Flow | Cytoscape.js only. |

---

## 2. Ownership split

| Area | Dev A (Data plane) | Dev B (Intelligence plane) |
|---|---|---|
| Layer 0 governance | `manifest.py`, `http_guard.py`, `control_room.py`, egress proxy | Kill-switch UI banner |
| Layer 1 OSINT | All collectors, `worker.py` | — |
| Layer 2 graph | `neo4j_client.py`, `entity_resolver.py`, `evidence_store.py`, `queries.py`, `constraints.cypher`, `init.sql` | Consumes `queries.py` |
| Layer 3 AI | Feature extraction helpers for attribution | `llm_gateway.py`, `honeytoken_guard.py`, `cve_applicability.py`, `attribution_ml.py`, `env_classifier.py`, `graph_grounding.py`, prompts |
| Layer 3 risk | `drift_engine.py` | `risk_scorer.py`, `blast_radius.py` |
| API | `scope`, `scans`, `drift`, `control_room` routers | `graph`, `findings` routers |
| Frontend | — | Everything under `frontend/` |
| Demo twin | `snapshot_t1`, `snapshot_t2`, `signed_manifest.json` | `cmdb_inventory.csv`, golden-suite labels |
| Infra | `docker-compose.yml`, Dockerfiles, Makefile | `frontend/Dockerfile` |

Reason for this split: Dev A owns everything that touches the network or the database, which keeps the safety boundary in one person's head. Dev B owns everything that reads the graph and reasons about it, which matches the "LLM never touches sockets" rule in the architecture itself.

---

## 3. Day 1 contracts (both devs, Saturday morning, pair session ~3–4 h)

Produce these files together before splitting up:

1. **`backend/app/schemas/` (new package)**
   - `common.py`: `EvidenceStatus` enum (`Observed`, `Inferred`, `Verified`), `Provenance` (`evidence_id`, `source`, `collected_at`, `confidence`, `evidence_status`), temporal fields (`first_seen`, `last_seen`, `valid_from`, `valid_to`, `content_hash`).
   - `observation.py`: the `Observation` envelope every collector emits:
     ```json
     {
       "observation_id": "uuid",
       "scan_id": "uuid",
       "source": "crt.sh | dns | rdap | http_fingerprint | tls | js_parse | twin",
       "kind": "node | edge",
       "label": "Subdomain",
       "key": "uat-api.finbank-demo.internal",
       "properties": { "...": "..." },
       "edge": { "type": "RESOLVES_TO", "from_key": "...", "to_key": "..." },
       "raw_evidence": { "type": "dns_record", "payload": "..." },
       "confidence": 0.95,
       "evidence_status": "Observed",
       "observed_at": "2026-12-12T10:00:00Z"
     }
     ```
   - `nodes.py` / `edges.py`: the 12 node labels and 10 edge types from proposal Section 2.2, with canonical-key rules.
   - `findings.py`: `Finding` (id, asset_key, type, title, cve_id?, risk_score, risk_inputs {E,C,V,K,B,Q}, applicability {verdict, rationale, confidence}, evidence_ids[], evidence_status).
   - `api.py`: response shapes for `/graph/subgraph` (Cytoscape `elements` JSON), `/drift/diff`, `/findings`, `/findings/{id}/evidence`.
2. **Graph schema**: `infra/neo4j/constraints.cypher` with uniqueness constraints on each canonical key.
3. **Evidence table**: `infra/postgres/init.sql` (`scans`, `evidence`, `findings`, `audit_log`).
4. **Demo twin storyboard** (written, not yet data): the bank `finbank-demo.internal`, ~25–40 assets at T1, and the T2 changes: exposed UAT API, dangling CNAME to an unclaimed SaaS host, vulnerable fourth-party JS on the login page, a new KEV-listed CVE, a cert near expiry, a shadow subdomain absent from CMDB.
5. **Repo hygiene**: `.env.example`, branch naming (`a/<feature>`, `b/<feature>`), PRs into `main`, other dev reviews within a few hours, `main` must always run `make up`.

**Exit criterion for Day 1 morning:** both devs can import the schemas and agree on the Observation JSON. Then split.

---

## 4. Day-by-day plan

Legend: weight tags in brackets show which evaluation line each item feeds.

### Day 1 — Sat 12 Dec · Foundation

| Dev A | Dev B |
|---|---|
| Contracts session (above). | Contracts session (above). |
| `docker-compose.yml` with Neo4j Community, PostgreSQL, (Redis optional), backend, frontend. `Makefile` targets: `up`, `down`, `seed`, `test`, `demo`. | `pyproject.toml` deps (fastapi, pydantic, neo4j, psycopg, httpx, lightgbm, scikit-learn, sentence-transformers, mmh3, dnspython, cryptography, pytest). |
| `main.py` FastAPI app + `config.py` (pydantic-settings). | Write `demo_twin/snapshot_t1_baseline.json` as a list of Observations (Dev A reviews format). |
| `neo4j_client.py` + Observation ingester: MERGE on canonical key, update `last_seen`, write evidence row. | `cmdb_inventory.csv` (known assets; deliberately omit 3–4 shadow assets). |
| **Done when:** `make up && make seed` loads T1 twin into Neo4j and Postgres. | **Done when:** T1 twin validates against schemas in a pytest. |

### Day 2 — Sun 13 Dec · Governance + first collectors · Risk math

| Dev A | Dev B |
|---|---|
| `manifest.py`: load, canonicalise, Ed25519 sign/verify `signed_manifest.json`; `POST /scope/manifest`. | `risk_scorer.py`: exact formula from proposal 3.5 incl. KEV floor 27 and max-per-asset aggregation. [Risk 10%] |
| `http_guard.py`: only GET/HEAD; host must be in signed manifest; revalidate every redirect; per-host rate limit. `test_scope_gate.py`. [governance, AI safety story] | `test_risk_math.py`: reproduce the worked example (R = 27) plus edge cases (no CVE, Q = 1, KEV + high Q). |
| `passive_ct_dns.py`: crt.sh JSON query → Subdomain + TLSCertificate Observations; dnspython A/AAAA/CNAME/MX/TXT/NS + SPF/DMARC parsing. [Discovery 15%] | `threat_feeds.py` support (pair with A on file ownership): download and cache **CISA KEV JSON**, **FIRST EPSS CSV**, and NVD CVE records for the demo CPEs into a local cache folder. Do not call NVD live during the demo. [CVE 10%] |
| | `blast_radius.py` first version: PageRank / degree centrality via Neo4j query or networkx over exported subgraph, normalised 0–1. |

### Day 3 — Mon 14 Dec · Infra & tech collectors · Baseline intelligence

| Dev A | Dev B |
|---|---|
| `whois_asn.py`: RDAP (rdap.org) for domain org; IP→ASN via Team Cymru DNS or RIPEstat; cloud-provider prefix lists (AWS/Azure/GCP published JSON); CDN/WAF detection from CNAME + headers. [Discovery 15%] | `env_classifier.py` **rule baseline**: hostname tokens (`uat`, `stg`, `dev`, `qa`, `test`, `sandbox`), cert tier, headers, robots.txt. Output env + confidence + matched rules as evidence. [Env 5%] |
| `http_fingerprint.py` via `http_guard`: headers, cookies, meta generator, script srcs, favicon mmh3; Wappalyzer-format signatures from the open `enthec/webappanalyzer` repo (vendor the JSON). Emit Technology nodes with product, version, evidence snippet, confidence. [Tech 10%] | CPE 2.3 normaliser: map (product, version) → CPE; CPE → CVE list from cache; attach CVSS, EPSS percentile, KEV flag. [CVE 10%] |
| `tls_pqc_auditor.py`: handshake to in-scope hosts, record protocol, cipher, key-exchange group (check for `X25519MLKEM768`), cert key type and expiry. Python's `ssl` will not expose the group; shell out to `openssl s_client -groups X25519MLKEM768:X25519` (OpenSSL 3.5+) or use a tiny Go helper. Timebox to 3 h; fall back to cert key type only. [Discovery, differentiator] | `attribution_ml.py` **rule baseline**: weighted signal score (WHOIS org match, SAN cluster overlap, favicon hash match, same ASN, brand-name string similarity). Shadow flag = attributed ≥ 0.75 and not in CMDB. [Attribution 10%] |

**Integration checkpoint (end of Day 3, 30 min):** A runs real collectors on the authorised seed; B runs scorer + classifiers over that graph. Fix schema mismatches the same evening.

### Day 4 — Tue 15 Dec · API inventory & third parties · LLM gateway

| Dev A | Dev B |
|---|---|
| `api_extractor.py`: fetch in-scope JS bundles (GET only), parse with `esprima`/regex for `fetch`/`axios`/URL literals matching `/api/`, `/v1/`, `/graphql`, `.asmx`, `?wsdl`; probe *known* doc paths (`/swagger.json`, `/openapi.json`, `/v3/api-docs`, `?wsdl`) via GET; parse CSP `connect-src`. Emit APIEndpoint nodes: type (REST/SOAP/GraphQL), version, documented?, auth hint. Undocumented = seen in JS but not in any spec. [API 10%] | `llm_gateway.py`: one JSON-in/JSON-out interface; providers = Anthropic API and a local Ollama model, chosen by config; strict JSON Schema validation of output; retries; per-call audit log. |
| Third-party extraction: CNAME targets, SPF `include:`, TXT verification tokens, CSP hosts, external `<script>`/`<iframe>` srcs, OAuth/SSO redirect hosts → ThirdPartyVendor nodes with category (CDN, payment, CRM, HR, analytics, auth, OSS lib) from a curated vendor-domain map (~150 entries). [Third-party 10%] | `honeytoken_guard.py`: canary set loaded from env; scan every prompt and every tool payload before inference; on hit, block call, write audit event, call Control Room halt. `test_honeytoken.py`. |
| `worker.py`: orchestrates a scan job: manifest check → collectors → ingest → returns scan_id. `POST /scans/trigger`. | Prompt `cve_filter_v1.txt`: inputs = CVE preconditions + asset evidence JSON; output = `{verdict: applies/not_applies/uncertain, rationale, preconditions_checked[], confidence}`. HTML/JS stripped to metadata first (prompt-injection defence). |

### Day 5 — Wed 16 Dec · Graph queries & drift · AI applicability + UI start

| Dev A | Dev B |
|---|---|
| `queries.py`: Cypher for subgraph by org / env / risk threshold / vendor hop depth; supply-chain paths (Vendor → Script → Subdomain → Portal → CVE, ≤ 4 hops); dangling-CNAME detection (CNAME to SaaS host with NXDOMAIN or known "unclaimed" fingerprint). [Third-party 10%] | `cve_applicability.py`: run LLM filter on each (asset, CVE) pair; cache by (CPE, CVE, evidence hash); verdict stays **Inferred**; KEV-listed suppression requires analyst sign-off flag; suppression only down-ranks. [CVE 10%, AI 10%] |
| `drift_engine.py`: diff two scan snapshots by canonical key and content_hash → new/removed/changed assets, tech version shifts, new APIs, new vendors, cert expiry window, new KEV CVEs. `GET /drift/diff?t1=&t2=`. [Monitoring 5%] | `graph_grounding.py`: every CVE ID, host, URL, vendor named in LLM output must exist in the graph; drop and log ungrounded claims. |
| Write `snapshot_t2_drift.json` from the Day 1 storyboard. | **Frontend scaffold**: Vite + React + TypeScript, `api/client.ts`, routing, layout. |

### Day 6 — Thu 17 Dec · Hardening data plane · ML upgrade + dashboard

| Dev A | Dev B |
|---|---|
| `GET /graph/subgraph` returns Cytoscape elements JSON (pair with B on shape). `GET /findings/{id}/evidence` returns raw artifact + hash. | `attribution_ml.py` ML layer: LightGBM over the baseline features + Sentence-Transformer (`all-MiniLM-L6-v2`) brand-similarity feature. Train on twin assets + real seed assets labelled by hand (~150–300 rows). Report precision/recall honestly. [Attribution 10%, AI 10%] |
| `control_room.py` + `POST /control-room/halt`: set global halt flag checked by `http_guard`, worker loop and `llm_gateway`; revoke in-flight jobs; audit event. | `env_classifier.py` ML layer: LightGBM over hostname char n-grams + cert tier + header features; rules override when a rule is high-confidence. [Env 5%] |
| Scheduled re-scan (APScheduler, e.g. every N minutes in demo mode) + CT-log poll for new certs. [Monitoring 5%] | `ExecutiveOverview.tsx`: aggregate score, Top-10 risks, PQC readiness gauge, 24 h drift feed. `InventoryTables.tsx`: Assets, APIs, Infrastructure, Vulnerabilities, Third Parties, Shadow Assets tabs with filters. [Dashboard 5%] |

### Day 7 — Fri 18 Dec · Supply-chain narratives · Graph UI

| Dev A | Dev B |
|---|---|
| End-to-end run of real collectors on the authorised seed; fix rate limits, add crt.sh retry/backoff and response caching. | `AttackSurfaceGraph.tsx`: Cytoscape.js with fcose layout, colour by node label, size by risk, click-to-expand neighbours, filter by env / risk / hop depth, highlight attack path. [Dashboard 5%] |
| `infra/egress-proxy/proxy.py`: small forward proxy that enforces the manifest; backend workers route through it in docker-compose. Shows the "network-level" control. | `EvidenceDrawer.tsx`: raw artifact, source, timestamp, confidence, evidence_status badge, AI rationale. `DriftTimeline.tsx`. `ControlRoomBanner.tsx` with halt button. |
| `demo` Makefile target: reset DB → load T1 → score → wait → load T2 → score. | `supply_chain_narrative_v1.txt` + endpoint: path subgraph → grounded plain-English impact + remediation + MITRE ATT&CK technique IDs. |

### Day 8 — Sat 19 Dec · Evaluation, polish, feature freeze

| Dev A | Dev B |
|---|---|
| Golden suite data: ~100–300 labelled items (assets with true owner/env, CPE→CVE pairs with true applicability, synthetic false-positive traps such as Windows-only CVE on Linux host, module-not-loaded, backported distro patch). | `tests/golden_suite` runner: attribution precision/recall, env macro-F1, CPE match accuracy, CVE false-positive reduction %, grounding rate. Produce `docs/BENCHMARK_REPORT.md` with *measured* numbers, labelled as measured on synthetic + seed data. [AI 10%] |
| Stretch: CycloneDX 1.6 CBOM export from TLS data. | UI polish: loading/empty states, consistent colours, screenshot-ready Executive view. |
| GitHub Actions: lint + pytest. **Feature freeze at end of day.** | **Feature freeze at end of day.** |

### Day 9 — Sun 20 Dec · Demo hardening & rehearsal

Both devs together:

- Full demo run three times from a clean `make up`. Time each segment.
- Record a backup screen video of the full demo in case of network or WAF trouble.
- Pre-load real-seed scan results into the DB so Part 1 works offline.
- Update README "Project status" and run instructions; remove claims the code does not back.
- Prepare Q&A answers: why passive-only, why deterministic score, how hallucinations are blocked, what is measured vs targeted.

---

## 5. Dependency map (what blocks what)

```
Day 1 schemas + twin T1 ──┬──> Dev B: risk, classifiers, AI, UI (no wait on collectors)
                          └──> Dev A: ingester, collectors
manifest + http_guard ─────> every active collector (fingerprint, TLS, API extractor)
threat_feeds cache ────────> CPE→CVE mapping ──> CVE applicability ──> findings
ingester + queries.py ─────> /graph/subgraph ──> AttackSurfaceGraph.tsx
twin T2 + drift_engine ────> DriftTimeline + "What changed" demo
llm_gateway + honeytoken ──> CVE filter, narratives
```

The two hard sync points are **end of Day 1** (schemas) and **end of Day 5** (subgraph/findings API shapes). Hold a 15-minute stand-up each morning and a 30-minute integration check each evening.

---

## 6. Demo script target (drives priorities)

1. **Part 1 — real passive intelligence (≈3 min):** load signed manifest → load approved recordings → show discovered subdomains, certs, ASN/cloud/CDN mapping, tech stack with evidence, third-party vendors, PQC readiness.
2. **Part 2 — synthetic twin drift (≈4 min):** baseline T1 → apply T2 → "What changed" feed lights up: exposed UAT API, dangling CNAME, vulnerable fourth-party JS on login page, new KEV CVE. Show risk re-rank, the KEV floor, an AI-suppressed false positive with its rationale, and the grounded supply-chain narrative on the graph.
3. **Part 3 — safety (≈1 min):** show the out-of-scope redirect being blocked, then press the Control Room halt and show workers and LLM calls stopping; show a honeytoken hit being blocked.

If something must be dropped, drop it from the bottom of each developer's day list, never from this script.

---

## 7. Risks specific to this plan

| Risk | Mitigation |
|---|---|
| **No written authorisation for a live seed.** | Get written permission from AU or the organisers, or use a domain the team owns, before Day 3. Without it, run Part 1 only on passive sources (crt.sh, DNS, RDAP) that never touch target hosts. |
| crt.sh slow or down. | Cache responses; fall back to `subfinder` or CertSpotter API; pre-load results before the demo. |
| NVD rate limits / missing enrichment. | Pre-cache CVE records for demo CPEs on Day 2; use CISA Vulnrichment for CVSS gaps. |
| LLM API unavailable at venue. | Gateway supports a local Ollama model; cache all demo verdicts; deterministic score never depends on the LLM. |
| PQC group detection harder than expected. | Timebox 3 h; fall back to cert key-type reporting and say so. |
| Too little labelled data for ML. | Rule baselines ship first; ML only adds features; report measured metrics honestly, not proposal targets. |
| Integration drift between devs. | Shared schemas package, daily evening integration run, PR review by the other dev. |
| One dev blocked or sick. | Each owns well-separated directories; the twin lets either side run alone. |
