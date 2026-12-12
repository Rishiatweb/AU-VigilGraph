# OSINT → ML asset-attribution contract, v1

**Status:** draft for review by the OSINT collection owner.
**Input contract:** `au-vigilgraph.osint-attribution-request/1.0`
**Result contract:** `au-vigilgraph.ml-attribution-result/1.0`
**Reference implementation:** `backend/app/layer3_ai/attribution_ml.py` (`attribute_asset`)
**Rule set:** `attribution-rules/1.0.0`
**Fixtures:** `backend/tests/golden_suite/attribution/`

This contract covers one question only: *is this one asset owned by this one
candidate organisation, and what evidence says so?* It is the interface between
Layer 1 collection (OSINT owner) and Layer 3 inference (ML owner), so each side
can build against the same fixtures without the other being finished.

It deliberately does **not** cover collection, scheduling, graph writes,
environment classification, CVE applicability or risk scoring.

## 1. Design rules this contract enforces

1. **Collectors report facts, the model decides.** An observation carries a raw
   observed value. It never carries a "this supports ownership" flag. Whether a
   value points at the candidate organisation is an inference, and inference
   lives on the ML side where it is versioned and testable.
2. **Collection scope is not ownership.** An asset in the signed target
   manifest is an asset the operator is *authorised to look at*. The manifest
   reference is echoed into the result for audit, and any observation of type
   `scope_manifest_entry` is discarded from scoring with an explicit reason.
3. **Insufficient evidence is not evidence against.** `Insufficient` ("we did
   not find enough") and `NotOwned` ("we found evidence pointing at somebody
   else") are separate decisions and must never be collapsed.
4. **Repetition is not corroboration.** Re-delivered artifacts and replayed
   upstream records must not raise confidence. See §5.
5. **Every conclusion is traceable.** Each supporting or conflicting item in
   the result carries the originating `observation_id`, `evidence_ref`,
   `source`, `source_confidence` and `collected_at`.
6. **The result is `Inferred`** (proposal §2.2). It is a rule conclusion, not a
   captured artifact, and stays `Inferred` until an analyst or an authorised
   check promotes it to `Verified`.

## 2. Input: `au-vigilgraph.osint-attribution-request/1.0`

One request = one asset × one candidate organisation. To test an asset against
three candidate organisations, send three requests.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `contract_version` | string | yes | `au-vigilgraph.osint-attribution-request/1.0`. Major version must be `1`. |
| `request_id` | string | no | Echoed into the result. Use it to correlate. |
| `collection_run_id` | string | no | Echoed. Ties the inference to a collection run. |
| `asset` | object | yes | The asset being attributed. |
| `candidate_organisation` | object | yes | The organisation whose ownership is being assessed, plus its identity profile. |
| `scope_reference` | object | no | Manifest the asset was collected under. Preserved, never scored. |
| `cmdb_lookup` | object | no | Whether the bank's CMDB was consulted. Drives shadow-asset tagging. |
| `observations` | array | yes | May be empty. Order is preserved in the result. |

### 2.1 `asset`

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `asset_id` | string | yes | Canonical graph key, e.g. `subdomain:api.aubank.example`. Proposal §2.2 deduplication keys apply. |
| `asset_type` | string | no | A node label from proposal §2.2: `Subdomain`, `RootDomain`, `IPAddress`, `CloudAsset`, `APIEndpoint`, … |
| `value` | string | no | Human-readable form of the asset. |

### 2.2 `candidate_organisation`

Everything the matcher compares against is supplied here. The baseline fetches
no reference data, which is what keeps it offline and reproducible.

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `org_id` | string | yes | Canonical `Organisation` node key. |
| `name` | string | yes | Legal name. |
| `aliases` | string[] | no | Trading names and short forms, e.g. `["AU Bank", "AU SFB"]`. |
| `root_domains` | string[] | no | Known root domains, used by domain and email matchers. |
| `asns` | string[] | no | `AS64500` or `64500`; both parse. |
| `favicon_mmh3` | string[] | no | Known MurmurHash3 favicon hashes (Shodan-compatible, proposal §3.1). |

### 2.3 `scope_reference` (optional, preserved, never scored)

| Field | Type | Notes |
| --- | --- | --- |
| `manifest_id` | string | Signed manifest the collection ran under. |
| `manifest_sha256` | string | Manifest digest. |
| `in_manifest` | bool | Whether this asset was in that manifest. |

The result echoes these fields and appends `ownership_implication: "none"` plus
a note. Additional keys are passed through untouched.

### 2.4 `cmdb_lookup` (optional)

| Field | Type | Notes |
| --- | --- | --- |
| `performed` | bool | Whether the CMDB was actually consulted. |
| `matched` | bool | Whether the asset was found in it. |
| `cmdb_snapshot_id` | string | Which snapshot was consulted. |

Omit the object when no lookup happened. The result then reports
`shadow_asset_candidate: null` rather than guessing — **absence of a CMDB
observation is not absence from the CMDB.**

### 2.5 `observations[]`

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `observation_id` | string | yes | Unique within the request. |
| `observation_type` | string | yes | From the vocabulary in §3. Unknown types are discarded, not fatal. |
| `value` | string | yes | The raw observed value, as collected. |
| `source` | string | yes | The collector or upstream feed, e.g. `rdap.example-registry`. |
| `source_confidence` | number | no | `[0, 1]`. Preserved in the result and used as a weight multiplier. Defaults to `1.0`. |
| `collected_at` | string | yes | RFC 3339 UTC. Preserved; **not** used by the v1 rules (see §7). |
| `evidence_ref` | object | yes | Must contain `evidence_id`. `artifact_sha256` and `artifact_uri` strongly recommended — they are what makes a finding reproducible (proposal §4.2). |
| `evidence_status` | string | yes | `Observed`, `Inferred` or `Verified` (proposal §2.2). |

A missing required field raises `AttributionContractError`. That is deliberate:
a silently dropped observation is worse than a failed request.

## 3. Observation-type vocabulary (rule set 1.0.0)

| `observation_type` | Tier | Weight | What the value holds | Can contradict? |
| --- | --- | --- | --- | --- |
| `cmdb_entry` | strong | 0.80 | Owning organisation named in the bank's own inventory | yes |
| `whois_org` | strong | 0.60 | Registrant organisation from WHOIS/RDAP | yes |
| `tls_cert_subject_org` | strong | 0.60 | Subject `O` of an OV/EV certificate | yes |
| `registrant_email` | moderate | 0.30 | Registrant contact address | no |
| `tls_san` | moderate | 0.30 | One SAN entry from a served certificate | no |
| `dns_cname_target` | weak | 0.15 | CNAME target hostname | no |
| `asn` | weak | 0.15 | Announcing ASN of the asset's IP | no |
| `favicon_mmh3` | weak | 0.15 | MurmurHash3 favicon hash | no |
| `brand_token` | weak | 0.10 | Brand string seen in a public artifact | no |
| `scope_manifest_entry` | none | 0.00 | Manifest membership — authorisation only | no |

**Why only some types can contradict.** A legible registrant or certificate
subject that names a different company is evidence against ownership. A
hostname, ASN or favicon that does not match is *not*: shared CDNs, SaaS
tenants, cloud ranges and template icons make non-matches routine. Those are
recorded as `no_match_to_candidate_organisation` and scored zero.

**Redacted values.** WHOIS/RDAP privacy strings (`REDACTED FOR PRIVACY`,
`Data Protected`, `contact privacy`, GDPR masking, …) are `uninformative`:
neither support nor conflict. Treating them as a mismatch would manufacture
conflict out of a privacy setting.

**Unknown types** are discarded with reason `unknown_observation_type`, so the
OSINT owner can ship a new signal before the ML side implements it.

## 4. Result: `au-vigilgraph.ml-attribution-result/1.0`

| Field | Type | Notes |
| --- | --- | --- |
| `contract_version` | string | `au-vigilgraph.ml-attribution-result/1.0`. |
| `request_id`, `collection_run_id` | string | Echoed from the request. |
| `asset`, `candidate_organisation` | object | Identify what was assessed. |
| `decision` | string | `Owned`, `NotOwned`, `Insufficient` or `Disputed`. |
| `evidence_status` | string | Always `Inferred`. |
| `score_model` | object | Versions, scores, thresholds, calibration statement. |
| `reasons` | object[] | `{code, message, observation_ids}`, ordered. |
| `supporting_evidence` | object[] | Observations pointing at the candidate. |
| `conflicting_evidence` | object[] | Observations pointing elsewhere. |
| `ignored_observations` | object[] | `{observation_id, observation_type, reason_code, detail}` and `duplicate_of` where applicable. |
| `shadow_asset_candidate` | bool \| null | `true` / `false` / `null` (CMDB not consulted). |
| `scope_reference` | object | Echo plus `ownership_implication: "none"`. Present only when supplied. |

Every input observation appears exactly once across `supporting_evidence`,
`conflicting_evidence` and `ignored_observations`. Nothing vanishes silently;
there is a test for it.

### 4.1 Decisions

| Decision | Condition | Meaning |
| --- | --- | --- |
| `Owned` | `support ≥ 0.75` and `conflict < 0.60` | Attributed. Proposal §3.1 uses the same 0.75 gate. |
| `NotOwned` | `conflict ≥ 0.60` and `support < 0.75` | Evidence names a different organisation. |
| `Disputed` | `support ≥ 0.75` **and** `conflict ≥ 0.60` | Both sides clear their thresholds. Analyst review — picking a winner silently would hide a collection fault. |
| `Insufficient` | everything else | Not enough evidence. **Not** the same as `NotOwned`. |

### 4.2 `score_model.support_score` / `conflict_score` — read this before using them

> **These are uncalibrated heuristics, not probabilities.**

Each score is the saturating sum, capped at 1.0, of hand-set weights over
**distinct signal types**, where each type contributes

```text
effective_weight = base_weight × source_confidence × status_multiplier
status_multiplier: Observed 1.0, Verified 1.0, Inferred 0.5
```

What the number measures: *how hard the accumulated evidence would be to
produce by accident.* It is useful for ranking candidates and for the 0.75
gate. It is **not** a probability that the asset is owned, it has never been
fitted to labelled data, and it must not be multiplied into the risk formula's
`Q` term or displayed to an analyst as a percentage likelihood.

`score_model` also carries `rule_set_version` and `model_version` (`null` in
the baseline). When a trained model (proposal §4.1: LightGBM over
WHOIS/SAN/favicon/brand features) replaces the scorer, `model_version` is
populated, the contracts do not change, and these fixtures become the
regression gate.

## 5. How repetition is prevented from inflating confidence

Two independent rules, both visible in the result:

1. **Identical observations collapse.** The dedup key is
   `(observation_type, value, source)`, compared case-insensitively and
   trimmed. A repeated `observation_id` also collapses. Copies land in
   `ignored_observations` with `reason_code: duplicate_observation` and
   `duplicate_of` naming the surviving observation.
2. **One contribution per signal type.** Among non-duplicate observations of
   the same type, only the highest effective weight counts. Fifty SAN entries
   are still one certificate-SAN signal. The others stay in
   `supporting_evidence` with `counted: false` and `weight_contributed: 0.0`,
   so the analyst still sees them.

Consequence worth knowing: two *different* registrars both reporting the same
registrant organisation currently scores the same as one. See §8, open
question 1.

## 6. Worked example for the OSINT owner

Copy `backend/tests/golden_suite/attribution/corroborated_ownership.input.json`
and shape collector output to match it. It is the canonical example: it
exercises a strong signal, a moderate signal, a weak signal, a redacted value
and a scope entry in one request.

```json
{
  "contract_version": "au-vigilgraph.osint-attribution-request/1.0",
  "request_id": "req-attr-0001",
  "collection_run_id": "run-2026-12-11T02:00:00Z-001",
  "asset": {
    "asset_id": "subdomain:api.aubank.example",
    "asset_type": "Subdomain",
    "value": "api.aubank.example"
  },
  "candidate_organisation": {
    "org_id": "org:au-small-finance-bank",
    "name": "AU Small Finance Bank Limited",
    "aliases": ["AU Bank", "AU SFB"],
    "root_domains": ["aubank.example", "aubankcards.example"],
    "asns": ["AS64500"],
    "favicon_mmh3": ["116323821"]
  },
  "scope_reference": {
    "manifest_id": "manifest-2026-12-10",
    "manifest_sha256": "6f4b2c1d…20fab",
    "in_manifest": true
  },
  "cmdb_lookup": { "performed": true, "matched": false, "cmdb_snapshot_id": "cmdb-2026-12-01" },
  "observations": [
    {
      "observation_id": "obs-0001",
      "observation_type": "whois_org",
      "value": "AU Small Finance Bank Limited",
      "source": "rdap.example-registry",
      "source_confidence": 0.95,
      "collected_at": "2026-12-11T02:03:14Z",
      "evidence_ref": {
        "evidence_id": "ev-rdap-7781",
        "artifact_sha256": "0b9a1f33…05e91",
        "artifact_uri": "s3://au-vigilgraph-evidence/rdap/ev-rdap-7781.json"
      },
      "evidence_status": "Observed"
    },
    {
      "observation_id": "obs-0002",
      "observation_type": "tls_san",
      "value": "api.aubank.example",
      "source": "ct.example-log",
      "source_confidence": 0.9,
      "collected_at": "2026-12-11T02:03:51Z",
      "evidence_ref": { "evidence_id": "ev-ct-4412", "artifact_sha256": "3d82e5b0…c7a6" },
      "evidence_status": "Observed"
    }
  ]
}
```

Scoring: `whois_org` 0.60 × 0.95 = 0.57, `tls_san` 0.30 × 0.90 = 0.27,
`asn` 0.15 × 0.80 = 0.12 → **0.96 → `Owned`**, and because the CMDB was
consulted and did not match, `shadow_asset_candidate: true`.

The other three fixture pairs show the cases that are easy to get wrong:

| Fixture | Decision | Point it makes |
| --- | --- | --- |
| `corroborated_ownership` | `Owned` (0.96) | Independent signal types stack; shadow asset flagged. |
| `insufficient_evidence` | `Insufficient` (0.26) | Weak signals plus manifest membership plus a redacted WHOIS is not ownership — and not a denial either. |
| `conflicting_evidence` | `NotOwned` (support 0.21, conflict 1.0) | A brand-lookalike domain registered to a marketing agency. Brand token and favicon match; registrant and certificate subject do not. |
| `duplicate_observations` | `Insufficient` (0.60) | Five copies and variants of one WHOIS fact still score exactly one WHOIS signal. |

## 7. Known limitations of the v1 baseline

- **Uncalibrated.** Weights and both thresholds are hand-set judgement, not
  fitted. Precision/recall against the proposal's §4.1 targets (≥ 0.92
  precision, ≥ 0.88 shadow recall) is unmeasured.
- **Recency is ignored.** `collected_at` is preserved and echoed but does not
  affect scoring. A three-year-old WHOIS record scores like today's.
- **No fuzzy name matching.** Organisation matching is normalise-and-compare
  (lowercase, strip punctuation and corporate suffixes, token containment for
  multi-token aliases). Transliterations, abbreviations and typos do not match.
  The proposal's sentence-transformer embeddings are the intended fix.
- **Saturation hides strength.** Anything above 1.0 reports as 1.0, so two very
  strongly attributed assets can be indistinguishable.
- **Single candidate per call.** No ranking across competing organisations; the
  caller must compare results itself.
- **Hostname matching is suffix-based**, with no public-suffix list. A root
  domain entry of `example` would over-match; supply real registrable domains.
- **No favicon near-duplicates.** Exact mmh3 match only; the perceptual hashes
  in proposal §3.1 are not implemented.

## 8. Open questions for the OSINT collection owner

1. **Should the same fact from two independent registrars count twice?**
   Today it does not (§5 rule 2). Independent corroboration of one fact is
   arguably worth more than a single source. If yes, collectors must make
   source independence explicit — two mirrors of one upstream feed are not two
   sources.
2. **Who resolves the organisation identity profile?** `root_domains`, `asns`
   and `favicon_mmh3` are currently supplied per request by the caller. Should
   collection own that profile, or should it be read from the `Organisation`
   node at call time?
3. **Does `source_confidence` have an agreed meaning per collector?** It is
   used as a direct multiplier. If one collector emits 0.9 for "parsed cleanly"
   and another emits 0.9 for "probably right", the arithmetic is meaningless.
   Proposal: document a per-collector scale, or drop the field to `null`.
4. **Should `cmdb_entry` arrive as an observation, as `cmdb_lookup`, or both?**
   Both paths exist right now, which is one too many.
5. **How are multi-candidate assets delivered?** Shared infrastructure may need
   attribution against several organisations. One request per candidate, or a
   batch envelope?
6. **Is a machine-readable JSON Schema wanted?** This document plus the module
   constants are currently the single source of truth, deliberately, to avoid a
   schema file drifting from the validator. Say the word and one gets generated
   from the module.
