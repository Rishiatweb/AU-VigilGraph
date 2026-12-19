# Scope reconciliation: technical proposal vs. bank product roadmap

> **Handling.** This file paraphrases a source marked CONFIDENTIAL on every page
> (`docs/AU BANK HACKATHON _ PRODUCT ROADMAP…pdf`). That PDF is untracked and
> gitignored and must stay that way. The repository is **public** by decision of
> the project owners (2026-12-19), so treat everything in this file as published.
> See [Handling and exposure](#8-handling-and-exposure).

**Date:** 2026-12-19
**Sources:** `docs/AU-VigilGraph_Technical_Proposal_v1.5.md` (PROP-AUVG-UC4-2026-V1.5,
2026-12-09) and the bank's product roadmap PDF (4 pages, untracked).
**Implementation surveyed:** `origin/main` at the time of writing, read-only via
`git grep`/`git cat-file`. No branch was checked out, merged or rebased, and no
implementation file was changed.

## 1. Governing rule

Where the two documents differ, **the stricter authorization or safety
requirement governs**, regardless of which document states it. Neither document
can relax a control the other imposes.

Two corollaries that decide most of the cases below:

- The roadmap describes *what the bank wants assessed*. It does not describe the
  controls under which assessment happens, except in its guardrails section.
  Its silence on a control is **not** permission to drop one.
- The proposal predates the roadmap and does not cover several roadmap
  workstreams. Its silence is **not** a reason to skip them — but anything new
  inherits the proposal's authorization controls in full.

## 2. Where the two agree

No action needed; recorded so nobody re-litigates these.

- Passive-first collection as the default posture.
- Evidence with every finding: source, timestamp, confidence, and a retrievable
  raw artifact.
- Explicit authorization before any assessment.
- Confidence must be exposed rather than hidden, and uncertainty stated rather
  than overstated.
- Deterministic/rule baselines as a measurable comparison point for ML. Already
  satisfied by the attribution rule baseline plus `docs/model-comparison.md`,
  `docs/benchmark-v1.json` and `docs/BENCHMARK_REPORT.md`.
- Third-party and supply-chain relationships are first-class, not an add-on.

## 3. Conflicts — stricter requirement preserved

| # | Topic | Proposal | Roadmap | Governs |
| --- | --- | --- | --- | --- |
| C1 | Authorization artifact | Cryptographically signed target manifest, enforced at the network egress firewall/proxy (§3.1, §5 Layer 1) | Authorization asserted, no artifact or enforcement point specified | **Proposal** |
| C2 | HTTP methods | TLS handshake plus `GET`/`HEAD` only; `POST`/`PUT`/`DELETE`, form submissions, exploit checks and authenticated actions prohibited (§3.1) | Active validation permitted if in scope and rate-limited; methods unspecified | **Proposal** |
| C3 | Redirects | Every hop revalidated against the manifest; out-of-scope redirects blocked (§3.1) | Silent | **Proposal** |
| C4 | Contacting third parties | Third parties are graph relationships only; **not probed** unless separately authorised *and* named in the signed manifest (§3.1) | A vendor workstream calls for continuous monitoring of vendor exposure, which reads as contact | **Proposal** — see [§4](#4-the-one-substantive-conflict-vendor-monitoring) |
| C5 | GraphQL | Schema hints from public code only; **no introspection**, because introspection requires `POST` (§3.2) | GraphQL discovery listed without method constraint | **Proposal** |
| C6 | AI containment | Four layers: signed-manifest egress isolation, zero raw tools for LLMs, pre-inference honeytokens, tiered control with kill switch (§5) | Silent | **Proposal** |
| C7 | Suppression of findings | AI suppression down-ranks only, never deletes; suppressing a KEV-listed CVE needs analyst sign-off (§7.2) | Threat matches are leads until corroborated | **Both** — they compose, neither is weaker |
| C8 | Load on live systems | Per-domain rate throttling, token-bucket backoff (§6.1, §7.2) | Explicit ceiling: work must stay light on production applications | **Roadmap** adds a stated ceiling the proposal only implies |
| C9 | Data residency / model processing | India-region or on-premises; gateway blocks external LLM processing unless the endpoint is bank-approved; DPDP and RBI directions (§5.1) | Silent | **Proposal** |
| C10 | Open-port data | Usable as evidence only, **never** as LLM scoring input (§3.1) | Silent | **Proposal** |
| C11 | Dark-web / leak-site sourcing | No such scope, therefore no guardrail | Lawful approved sources only; do not purchase stolen data, use leaked credentials, or access criminal systems | **Roadmap** — the only place these guardrails exist |

### Status of the C1–C5 controls in code

Verified on `origin/main`; these are already enforced and must not be loosened:

- `backend/app/layer0_governance/manifest.py` — Ed25519 signature over canonical
  JSON, trusted-key set, validity window, `allows_verification(host)` gate.
- `backend/app/layer0_governance/http_guard.py` — method restricted to `GET`/`HEAD`
  and to the manifest's `allowed_methods`; redirects never auto-followed, each
  `Location` resolved and re-checked, `OutOfScopeRedirectError` on failure,
  `MAX_REDIRECTS = 5`, Cookie header stripped and jar cleared.
- `backend/app/schemas/scope.py` — wildcards rejected in scope entries, CIDRs
  parsed with `strict=True` so a typo cannot widen scope, `allowed_methods`
  constrained to `GET`/`HEAD`.

## 4. The one substantive conflict: vendor monitoring

This is the only place where doing what the roadmap asks, read plainly, would
break a proposal control.

The roadmap's vendor workstream asks for continuous monitoring of vendor
vulnerabilities, misconfigurations and **exposed services**, with real-time
alerting. "Exposed services" and "misconfigurations" are ordinarily established
by contacting the vendor's infrastructure. The proposal forbids exactly that
unless the vendor is separately authorised and present in the signed manifest,
and the roadmap's own guardrails forbid exploitation of third-party
infrastructure.

**Resolution under the governing rule:** vendor security intelligence is built
from sources that require no contact with vendor infrastructure —

- published advisories and vendor CVE feeds;
- relationships already observable from the bank's own in-scope assets (CSP
  headers, CNAME delegation, script loads, OAuth/SSO redirect chains);
- licensed internet-scan datasets, treated as evidence only (C10).

Any vendor host the bank wants actively verified must first be added to the
signed manifest by name. There is no implicit vendor scope. This keeps the
roadmap's outcome — a maintained vendor inventory with applicability assessment
and prioritisation — without the contact the proposal prohibits.

## 5. Roadmap scope with no counterpart in the proposal

Not conflicts — gaps. Each inherits every control in §3. Verified absent from
`origin/main` (`git grep`; matches were in documentation only).

| Roadmap workstream | Status on `origin/main` | Inherited controls |
| --- | --- | --- |
| Threat intelligence and dark-web / leak-site monitoring | `layer1_osint/threat_feeds.py` is 0 bytes. The only threat work is synthetic and offline: `docs/contracts/threat-source-review.md`, `threat-review-priority.md` | C11 in full, plus C7. Findings carry source, timestamp, confidence and safe handling; no raw credentials or leaked data stored |
| Software dependency intelligence — transitive dependencies, malicious packages, license risk, SBOM | No implementation; CycloneDX appears only in the proposal's PQC/CBOM text | Passive sourcing only; a dependency graph is not a licence to fetch packages |
| Vendor security intelligence — inventory, advisories, remediation tracking | No implementation | §4 above |
| Misconfiguration and exposed-information checks | No implementation | C2 — detectable from `GET`/`HEAD` responses and passive data only |
| Remediation workflow, ownership, SIEM/SOAR/ITSM integration | No implementation | Outbound integrations are egress; they belong behind the same allowlist |
| Enterprise maturity — RBAC, data governance, operational SLAs | No RBAC implementation found | Named in the roadmap's safety-and-governance evaluation gate as "access controls" |

The existing synthetic threat-review work is **stricter** than the roadmap
requires: fixtures only, no network calls, no persistence, leads explicitly
non-causal, analyst disposition required. That posture should be the template
for anything in this section.

## 6. Numbering and evaluation collisions

Documentation hazards, not control conflicts. Both are easy to get wrong in a
commit message or issue title.

**Phase numbers do not mean the same thing.** The proposal's Phases 1–4 (§7.1)
are an eleven-day calendar, 2026-12-10 to 2026-12-20. The roadmap's Phases 0–6
are capability stages with no dates. "Phase 2" is ambiguous. Always qualify:
*proposal Phase 2* or *roadmap Phase 2*.

**The evaluation weights are not from the roadmap.** The proposal's §1.2 weight
table (Task 1 = 25%, and so on) does not appear in the roadmap, which instead
states six evaluation gates and seven success measures and explicitly declines
to prescribe a stack. Treat the weights as an input from the separate UC4 brief,
and the roadmap's gates and measures as an **additional** bar, not a restatement.

Measures the weight table does not cover, and which nothing currently reports:
duplicate rate; time from external change or new threat signal to detection;
proportion of findings with reproducible evidence; threat-intelligence match
quality; coverage of third-party dependencies.

The safety-and-governance gate asks for a demonstration of authorization
enforcement, passive-first collection, source provenance, access controls and
auditability. Four of those five are implemented (§3). **Access controls are
not.**

**Calendar.** The proposal's delivery window closes 2026-12-20. Today is
2026-12-19.

## 7. Invariants — do not change without a recorded decision

1. No request leaves the system without a valid signed manifest permitting that
   exact host.
2. `GET` and `HEAD` only. No `POST`, including GraphQL introspection.
3. Every redirect hop is revalidated; out-of-scope redirects are blocked, not
   followed.
4. Third-party hosts are never contacted unless named in the signed manifest.
5. LLMs receive structured JSON only — no sockets, shells, browsers or raw
   artifacts.
6. AI never deletes a finding; KEV suppression requires analyst sign-off.
7. Evidence status stays `Observed` / `Inferred` / `Verified`, and inference
   output stays `Inferred` until independently verified.
8. No credentials, leaked data or raw external reports enter the repository,
   fixtures or logs.

## 8. Handling and exposure

The roadmap PDF is marked CONFIDENTIAL on all four pages.

**Visibility history.** The repository was switched to private on 2026-12-19
while this reconciliation was written, then returned to **public** the same day:
the project owners confirmed public is acceptable. It had 0 forks and 0 stars
and no GitHub Pages site, so neither change detached or broke anything, and both
collaborators kept access throughout.

**Nothing confidential has ever been committed.** Verified across all branches:

- the roadmap PDF has never appeared in any commit, and `docs/*.pdf` is now in
  `.gitignore`;
- no `.env` has ever been committed;
- the only tracked key material is `demo_twin/manifest_signing_key.pub`, a
  public key, alongside synthetic demo certificates for the twin.

**Standing rules.**

- The PDF stays untracked. Repository visibility does not change this; the
  source document is the bank's, not ours to publish.
- This file is a paraphrase, and the repository is public, so write it as if the
  bank will read it: requirements and decisions, not transcription. Do not add
  verbatim quotes, and do not reproduce the roadmap's tables wholesale.
- Anything else derived from the roadmap inherits the same rule.

## 9. Decisions taken 2026-12-19

| # | Decision | Where it landed |
| --- | --- | --- |
| D1 | Vendor security intelligence is built **without contacting vendor infrastructure** — advisories, relationships already visible from in-scope assets, licensed scan data as evidence only. A vendor host is contacted only once named in the signed manifest. | Confirms [§4](#4-the-one-substantive-conflict-vendor-monitoring). No code this cycle |
| D2 | Dark-web and leak-site monitoring is **out of scope for this delivery**, explicitly rather than by omission. The guardrails that would apply are recorded in C11 and [§5](#5-roadmap-scope-with-no-counterpart-in-the-proposal) for whoever picks it up. The existing synthetic threat-review work already demonstrates the lead/corroboration discipline the evaluation gate asks about | `layer1_osint/threat_feeds.py` stays empty, deliberately |
| D3 | **Minimum viable RBAC implemented**, closing the fifth item of the safety-and-governance gate | `backend/app/layer0_governance/access.py`, `backend/tests/test_access_control.py` |

### D3 as built

Two roles, split by blast radius: `analyst` reads (findings, evidence, graph,
drift, overview, Control Room state); `operator` additionally changes what the
system does to the outside world (manifest upload, scan trigger, halt, resume).
Operator satisfies analyst; the reverse is 403. `/healthz` stays open so a probe
needs no credential.

Configured through `API_TOKENS` as `name:role:token` triples. The name becomes
the audit actor, so `store.audit(...)` on a manifest upload now records
`asha:operator` instead of the literal `"api"`.

When `API_TOKENS` is empty:

- `APP_ENV=prod` **refuses to start** — an unauthenticated production API is a
  different product, not a degraded mode. A 503 backstop covers the case where
  startup validation is bypassed.
- any other environment runs open, attributing every request to `anonymous` and
  logging a warning once at startup. This is what keeps the demo and the
  existing 711-test suite working without credentials, while the enforcement
  path itself stays compiled in and tested.

Be precise about what this does and does not claim: enforcement is real,
tested and mandatory in production, but it is **off by default in dev and
demo**. If the evaluation is run against a demo-mode deployment, set
`API_TOKENS` first or the gate sees open access.

Tokens are compared with `secrets.compare_digest` and held as a `SecretStr`.
There is no user store, no session, no token rotation and no per-object
authorisation — an analyst who can read one finding can read all of them.
Those are the obvious next steps, not claims being made now.

## 10. Still open

1. **Unreported measures** — the roadmap names five measures nothing currently
   reports: duplicate rate; time from external change or new threat signal to
   detection; proportion of findings with reproducible evidence;
   threat-intelligence match quality; coverage of third-party dependencies.
   Adopt them, or record which are out of scope and why.
2. **Access control hardening** — no token rotation, no per-object
   authorisation, no user store. Acceptable for the prototype; not for
   production.
3. **Repository visibility** — settled as public ([§8](#8-handling-and-exposure)).
   The constraint that remains is on content, not visibility: the PDF stays
   untracked, and anything derived from it is written as published material.
