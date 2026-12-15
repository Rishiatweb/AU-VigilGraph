# AU-VigilGraph

**Passive-first external attack surface and third-party supply-chain intelligence for AU Small Finance Bank.**

The prototype uses a fictional bank, FinBank Demo, to connect an inventory snapshot to graph evidence, attribution rules, environment classification and deterministic risk scoring. The repository includes FastAPI, Neo4j, PostgreSQL and offline fixtures. The dashboard, model gateway and full end-to-end workflow are still in development.

## Run the offline checks

With Python 3.12+ in an activated virtual environment, run these commands from the repository root. Dependency installation needs a package source. The tests below use local fixtures without a database.

```sh
cd backend
python -m pip install -e ".[dev]"
python -m pytest -q tests/test_t1_inventory.py tests/test_attribution_connector.py tests/test_attribution_ml.py tests/test_env_classifier.py tests/test_risk_math.py
cd ..
```

## Local demo stack

With Docker Compose and Make installed, run these targets from the repository root. Review [.env.example](.env.example) before starting. Use a disposable local environment.

```sh
make up
make seed
make ps
make down
```

The seed target loads [T1](demo_twin/snapshot_t1_baseline.json) under the signed demo manifest. A valid manifest is required. Check service health at `http://localhost:8000/healthz` before shutdown. Volumes persist across `make down`. The [T1 replay check](https://github.com/Rishiatweb/AU-VigilGraph/pull/55) verified 71 observations and 29 environment labels on the synthetic fixture. See the [Dec 15 delivery update](docs/DEVELOPMENT_PLAN.md#delivery-update-for-dec-15) for the remaining phases and open-source component choices.

The [CMDB](demo_twin/cmdb_inventory.csv) deliberately omits three hosts. [Environment labels](demo_twin/labels_t1.json) are held out for evaluation. Keep them out of ingested evidence.

## Goals

The platform is designed to answer five operational questions:

1. What assets are exposed to the internet?
2. Which services and third parties do those assets depend on?
3. Which technologies and vulnerabilities are present, and do the CVEs apply?
4. What changed since the previous collection?
5. Which findings pose the greatest risk and should be addressed first?

The design maps to the six AUreka UC4 areas: asset discovery and attribution; environment and API inventory; technology and CVE applicability; third-party dependency paths; risk and drift; and dashboard visualization. AI/ML is intended to support attribution, environment classification, technology identification, CVE false-positive reduction, and grounded dependency explanations.

## Design principles

- **Passive-first collection:** Gather public data from sources such as certificate-transparency logs, passive DNS, WHOIS/RDAP, registries, and licensed scan data.
- **Explicit authorization:** A signed target manifest and network egress allowlist define permitted scope. Any active verification is limited to authorized targets and rate-limited TLS handshakes or HTTP `GET`/`HEAD` requests. No exploit checks or state-changing HTTP methods are part of the design.
- **Evidence with every finding:** Preserve evidence, source, confidence, and status (`Observed`, `Inferred`, or `Verified`) so findings can be reviewed and reproduced.
- **Reproducible risk:** Calculate scores with a documented formula rather than asking an LLM to assign them.
- **Contained AI:** Models receive structured graph evidence through a swappable gateway. They do not receive network, shell, or browser tools. AI explanations are checked against graph evidence before display.
- **Temporal history:** Keep evidence append-only and track asset, vulnerability, and dependency changes between collection runs.
- **Provider flexibility:** The proposal targets an open-source stack deployable in an approved cloud environment or on premises, subject to the eventual implementation and deployment configuration.

## Proposed architecture

| Layer | Responsibility | Proposed components / controls |
| --- | --- | --- |
| Governance | Scope and emergency controls | Signed target manifest, egress allowlist, kill switch |
| Collection | External asset and technology observations | Passive OSINT workers; authorized TLS and `GET`/`HEAD` verification |
| Storage | Evidence and relationships over time | Neo4j temporal graph; append-only PostgreSQL and S3-compatible evidence storage |
| Intelligence | Classification and explanations | ML models and read-only LLM gateway; graph-grounded output validation |
| Risk | Prioritization and change detection | Deterministic risk scorer, blast-radius analysis, drift engine |
| Interface | Review and investigation | Executive dashboard, interactive graph, inventory views, evidence drawer |

### Risk baseline

The proposal defines a composite score from 0 to 100:

```text
R = max(R_pre, 27 × K)
R_pre = 100 × Q × [0.25 × E + 0.25 × C + 0.30 × max(V, K) + 0.20 × B]
```

Here `Q` is evidence confidence; `E` is exposure; `C` is asset criticality; `V` combines CVSS severity and EPSS percentile; `K` represents CISA KEV status; and `B` represents graph blast radius. The KEV floor prevents confidence from discounting a known exploited vulnerability. The [scorer](backend/app/layer3_risk/risk_scorer.py) uses [normalized graph degree](backend/app/layer3_risk/blast_radius.py) for the blast-radius baseline. Benchmarking remains open.

## Repository layout

```text
backend/       FastAPI services, collectors, graph, risk, and AI modules
frontend/      Planned React dashboard and graph interface
infra/         PostgreSQL initialization and Neo4j constraints
demo_twin/     Synthetic inventory, held-out labels and offline recordings
docs/          Technical proposal and AUreka UC4 pitch deck
```

The synthetic demo is intended to illustrate changes such as an exposed non-production API, a dangling CNAME, and a vulnerable third-party script without probing a real bank environment.

## Documentation

- [Technical proposal and architecture specification](docs/AU-VigilGraph_Technical_Proposal_Round2_v1.5.docx)
- [AUreka UC4 pitch deck](docs/AU-VigilGraph%20%E2%80%94%20AUreka%20UC4%20Pitch.pptx)

The proposal includes the architecture decisions, UC4 task mapping, AI containment controls, evaluation targets, deployment assumptions, and phased delivery plan. Metrics in it are targets, not achieved results.

- [Development plan and ownership](docs/DEVELOPMENT_PLAN.md)
- [Graph-to-attribution contract](docs/adr/ADR-006-graph-to-attribution-handoff.md)
- [Delivery tracker](https://github.com/Rishiatweb/AU-VigilGraph/issues/28)

## Authorization and safety

Use this design only for assets for which the operator has explicit authorization. Do not configure collection against a live target until the scope manifest, network egress controls, rate limits, and emergency stop have been implemented and reviewed. The synthetic demo should remain separate from real target data.

## Contributors

The proposal names Aditya Mukhopadhyay and Chandradip Roy as the project team. See the proposal for the planned module ownership and delivery roadmap.
