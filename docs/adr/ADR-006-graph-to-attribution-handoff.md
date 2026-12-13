# ADR-006: Graph-to-attribution handoff

- **Status:** Proposed (Dev A) — needs Dev B's review to become Accepted
- **Date:** 13 December 2026
- **Issue:** #2
- **Related:** `docs/contracts/osint-ml-attribution-v1.md` (branch `b/observation-contract`), PR #1 schemas

## Context

Two contracts exist:

1. **Graph contract** (merged in #1, `backend/app/schemas/`): every producer emits `Observation` records; the ingester merges them into Neo4j by canonical key; evidence is content-addressed (`evidence_id` = SHA-256 of the raw artefact).
2. **Attribution contract** (Dev B, `au-vigilgraph.osint-attribution-request/1.0` → `ml-attribution-result/1.0`): one asset × one candidate organisation, flat typed observations in, a decision with a traceable evidence chain out.

Something must translate between them, and both sides need to agree on identifiers, confidence and the CMDB/scope semantics.

## Decision

### 1. Connector and ownership

| Piece | Owner | Location |
|---|---|---|
| Graph → request, result → graph observations | **Dev A** | `backend/app/layer2_graph/attribution_connector.py` |
| Selecting related observations for an asset (graph query) | **Dev A** | `backend/app/layer2_graph/queries.py` (#4 / #8) |
| `attribute_asset`, rule set, fixtures, attribution contract doc | **Dev B** | `backend/app/layer3_ai/attribution_ml.py`, `docs/contracts/` |

The connector is pure (no I/O, no clock), like `attribute_asset`, so the whole chain is replayable offline.

**Schema reconciliation:** `main`'s `backend/app/schemas/` (from #1) is authoritative. `b/observation-contract` carries an earlier draft of `schemas/` and a second copy of `DEVELOPMENT_PLAN.md`; rebase it on `main` and keep only `attribution_ml.py`, its fixtures, its tests and the contract doc. `attribution_ml.py` does not import `schemas`, so nothing else changes.

### 2. Identifier rules

| Attribution field | Value | Why |
|---|---|---|
| `asset.asset_id` | `node_id(label, key)` → `Subdomain:api.finbank-demo.example` | Same ID the graph API and frontend use (`schemas.api.node_id`). Replaces the draft's lower-case `subdomain:` prefix. |
| `asset.asset_type` / `value` | Node label / canonical key | |
| `candidate_organisation.org_id` | `Organisation:<canonical key>` | |
| `observations[].observation_id` | `<graph observation_id>/<observation_type>/<n>` | One graph observation can yield several signals (a certificate has many SANs). Deterministic, unique within a request. |
| `evidence_ref.evidence_id` | Graph `evidence_id` | **Preserved end to end.** |
| `evidence_ref.artifact_sha256` | Same value | Evidence is content-addressed, so ID and hash coincide. |
| `source` | `<collector>` or `<collector>:<upstream host>` (from `raw_evidence.source_url`) | Keeps independent upstreams distinct for future corroboration rules. |
| `collected_at` | `observed_at`, RFC 3339 UTC with `Z` | |
| `collection_run_id` | Graph `scan_id` | |

### 3. Signal mapping (rule set 1.1.x vocabulary)

| Graph observation | Attribution `observation_type` |
|---|---|
| `RootDomain.registrant_org` (RDAP/WHOIS) | `whois_org` |
| Each `TLSCertificate.sans[]` entry | `tls_san` |
| `TLSCertificate.subject_org`, only when `issuer_tier` is OV or EV | `tls_cert_subject_org` |
| `CNAME_DELEGATES` edge **from this asset** | `dns_cname_target` (`target` property, else the target key) |
| `IPAddress.asn` or `ANNOUNCED_BY` edge | `asn` |
| `Subdomain`/`RootDomain.favicon_mmh3` | `favicon_mmh3` (as a string) |
| Rule / ML / LLM outputs | **Never sent** — attribution must not consume its own conclusions |
| Manifest membership | **Never an observation**; sent as `scope_reference` |
| CMDB | **Never an observation**; sent as `cmdb_lookup` (see §5) |

Not mapped yet: `registrant_email` (registrant contacts are usually redacted and are personal data; skipped for v1) and `brand_token` (needs a page-content extractor; revisit after #8).

"Related observations" for an asset are: the asset's own node observations, its registrable `RootDomain`, certificates it is `PROTECTED_BY`, IPs it `RESOLVES_TO` plus their `ANNOUNCED_BY` edges, and its outgoing `CNAME_DELEGATES` edges. The connector also ignores CNAME edges that start at another asset, as a guard.

### 4. Confidence rules

- **`source_confidence` meaning (answers contract §8 Q3):** *probability that the extracted value is correct and current for this asset.* It is the graph `Observation.confidence`, unchanged. Per-collector defaults:

  | Collector | Default | Lower it when |
  |---|---|---|
  | `dns` | 0.95 | answer came from a resolver cache older than the TTL |
  | `crt_sh` | 0.90 | certificate expired |
  | `rdap` | 0.90 | registrar record partially redacted (fully redacted values are dropped by the rule set) |
  | `bgp_asn` | 0.90 | prefix is multi-origin |
  | `http_fingerprint` (favicon) | 0.90 | default/template favicon |
  | `twin` | as written in the fixture | — |

- **Results are replay-stable:** the caller passes `inferred_at` (when the inference ran), and each output observation's ID is a UUIDv5 of (scan, asset, result content hash, output label). Retrying or replaying the same result yields identical observations, so the store and graph treat it as a no-op.
- **Results written back:** `evidence_status` = `Inferred`; `source` = `rule` (baseline) or `ml` (when `score_model.model_version` is set); `derived_from` = every evidence ID in supporting and conflicting evidence; `confidence` = `support_score`.
- `support_score` is an **uncalibrated heuristic**. It is stored as `attribution_score` and as the observation confidence for traceability only. **The risk scorer must not use it as `Q`**, and the UI must not show it as a percentage.
- The ingester (#4) ranks Verified > Observed > Inferred, so an attribution result cannot overwrite collected facts.

### 5. CMDB and shadow assets (answers contract §8 Q4)

- CMDB travels **only** as `cmdb_lookup`. No `cmdb_entry` observations are sent. A shadow asset must be attributed from OSINT alone; letting the CMDB also vote on ownership would double-count it.
- `AssetProps.in_cmdb` maps as: `None` → `cmdb_lookup` **omitted** (unknown status preserved, result gives `shadow_asset_candidate: null`); `True`/`False` → `{"performed": true, "matched": <bool>}`.
- `shadow_asset_candidate: true` → the connector emits a `ShadowAsset` overlay observation (`underlying_label`, `attribution_score`, `attribution_chain` = reason messages, `in_cmdb: false`). `null` or `false` → no overlay and `in_cmdb` is not touched.
- Every decision (Owned, NotOwned, Insufficient, Disputed) is written to `AssetProps.attribution_decision`, so a "Disputed" asset is visible to analysts.

### 6. Other open questions from the contract

| # | Question | Decision for v1 |
|---|---|---|
| 1 | Same fact from two registrars counts twice? | No change: one contribution per type. `source` now carries the upstream host, so a later rule can count independent sources. |
| 2 | Who owns the organisation profile? | The graph. Built from the `Organisation` node plus `RootDomain`/`ASN` nodes it `OWNS` and known favicon hashes. Dev A provides the query. |
| 5 | Multi-candidate assets | One request per candidate; the caller compares results. |
| 6 | Vendor-operated endpoints | Keep the 0.30 conflict weight. The collector already records the vendor relation as a `DEPENDS_ON`/`PROTECTED_BY` edge to the `ThirdPartyVendor`, so the graph shows "owned by the bank, operated by the vendor". An `operated_by` signal can be added in rule set 1.2 if needed. |
| 7 | JSON Schema file | Not needed; connector tests pin the request shape. |

## Schema changes in this ADR's PR

- `AssetProps.attribution_decision` (`AttributionDecision` enum) and a clarified `attribution_score` description.
- `TLSCertificateProps.subject_org`.

## Consequences

- Dev B can run `attribute_asset` on twin data as soon as T1 is loaded, without knowing about Neo4j.
- `backend/tests/test_attribution_connector.py::test_rdap_record_traces_to_whois_org_result` traces a synthetic RDAP record to a `whois_org` result with the same evidence ID and checks that unknown CMDB status stays `null`. It skips until `attribution_ml.py` is merged into `main`, and passes against the version on `b/observation-contract`, verified locally on 13 December.
- If the attribution contract's major version changes, `result_to_observations` refuses the result rather than misreading it.
