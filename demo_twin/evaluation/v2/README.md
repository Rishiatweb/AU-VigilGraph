# Synthetic evaluation set v2

v2 extends [v1](../v1/README.md) for #25. It contains 270 labelled cases: 126 ownership and 144 environment. Every v1 row is kept unchanged with `case_type = v1`. Ten new fictional organisations are added: six for training (hazel, juniper, larch, oak, spruce, yew) and four for evaluation (linden, poplar, rowan, sorrel). An organisation never appears on both sides of the split.

## Provenance and rights

- **Origin:** `backend/scripts/make_evaluation_v2.py` generates the files from v1 and named scenario templates. Running it again produces byte-identical files, and a test checks the committed files against it.
- **Labels:** each template fixes its label when it is written. The label is who operates the host, or which environment it really is, as the scenario defines it. Labels are never computed from the rules or a model. Dev A authored the scenarios with AI assistance. No third party verified them.
- **Rights and content:** everything is invented. Domains use the reserved `.example` suffix. There are no real organisations, people, hosts, certificates, credentials or collected artefacts, so no raw sensitive content and no third-party rights. Nothing here is used as live evidence, and nothing enters T1, T2 or the stored observations.

## Scenarios (`case_type`)

Each template has separate training and evaluation variants. A held-out organisation therefore gets an instance of the scenario that training never saw, not a copy of a training row with another organisation name.

| Task | `case_type` | Label | What it tests |
| --- | --- | --- | --- |
| Ownership | `core_service` | Owned | The bank's own service with consistent signals |
| Ownership | `own_service_shared_hosting` | Owned | The bank's own service on shared hosting or a CDN (a false-negative trap) |
| Ownership | `redacted_registry` | Owned | Registry privacy hides the registrant |
| Ownership | `campaign_domain_outside_root` | Owned | A bank-run campaign site outside the root domain |
| Ownership | `partner_operated_under_customer_domain` | NotOwned | A partner runs a branded service under the bank's domain (a false-positive trap) |
| Ownership | `lookalike_domain` | NotOwned | A lookalike domain using the brand (a false-positive trap) |
| Ownership | `saas_status_or_docs` | NotOwned | A SaaS status page or knowledge base about the bank |
| Ownership | `brand_mention_only` | NotOwned | An unrelated site that only mentions the brand |
| Environment | `plain_production` | Production | Ordinary production pages |
| Environment | `production_with_test_word` | Production | A product page whose name or title says "test" or "demo" (a false-positive trap) |
| Environment | `production_docs_mention_sandbox` | Production | Production developer docs that mention the sandbox (a false-positive trap) |
| Environment | `uat_renamed_or_header` | UAT | A renamed portal, or a "prod"-named mirror whose header says UAT or staging |
| Environment | `uat_name` | UAT | Acceptance and staging names |
| Environment | `qa`, `development`, `testing`, `sandbox` | as named | One clear scenario per remaining class |

Ownership features are only the counted supporting and conflicting signal types. Different signal codes can therefore collapse into the same feature vector, and some held-out ownership cases still repeat a training vector. The report lists them. No environment vector repeats across the split.

Changing a label, split, template or feature definition requires a new version, as for v1.
