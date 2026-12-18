# AU-VigilGraph

**Passive-first external attack surface and third-party supply-chain intelligence for AU Small Finance Bank.**

AU-VigilGraph traces a banking service to its dependencies and the evidence behind each relationship. The demo uses **FinBank Demo**, a fictional bank. Its first snapshot (T1) contains 71 observations represented by 36 graph nodes and 35 relationships. No live bank access or provider key is needed to explore it.

## Follow one dependency

Start in the repository root with Node.js 24 and npm. The [React dashboard](frontend/README.md) reads a [local fixture](frontend/public/t1.json) and runs independently of the backend.

```sh
cd frontend
npm ci
npm run dev
```

Open the local URL printed by Vite. Search for `login.finbank-demo.internal`, find the outgoing **AUTHENTICATES VIA** relationship and expand its **Evidence ID**. Copy that ID for the comparison below, then follow the relationship to `identity.example`. Stop Vite with Ctrl+C when finished.

## Compare a lead with a simulated outage

In a terminal at the repository root, activate a Python 3.12+ virtual environment. Package installation needs a package source. The examples and tests below use local fixtures without a database.

```sh
cd backend
python -m pip install -e ".[dev]"
python -m app.layer3_ai.lead_review
python -m app.layer3_risk.dependency_simulation
python -m pytest -q -rs -m "not integration"
cd ..
```

One optional TLS test requires OpenSSL 3.5 or newer on `PATH`. The `-rs` flag prints the reason for any skipped test.

| Example | What to look for |
| --- | --- |
| [Lead review](backend/app/layer3_ai/lead_review.py) | Two fictional reports about `identity.example` share one original source. Compare the login host's `asset_evidence` with the relationship's evidence ID in the dashboard. The match is a lead for an analyst to review. |
| [Dependency simulation](backend/app/layer3_risk/dependency_simulation.py) | The model removes the primary provider. Login and the simulated session become unavailable while the control page stays available. Recovery assumes an independent fallback and immediate failover. |

The simulation's `evidence_ids` should contain the same ID as the dashboard relationship. It supports the observed dependency. The outage and recovery are hypothetical. Neither example changes stored observations or the baseline score.

The [read-only gateway](docs/LLM_GATEWAY.md) can summarize structured signals for human review. External inference through OpenRouter or Groq and provider failover are disabled by default.

## Verify stored evidence with Docker

Use a disposable environment with Docker Compose. From the repository root, copy [.env.example](.env.example) to `.env` if the file is missing. Keep the demo public key in `MANIFEST_TRUSTED_KEYS` and leave `LLM_ENABLED=false`.

```sh
docker compose up -d --build --wait
docker compose exec -T backend python -m app.layer1_osint.worker seed demo_twin/snapshot_t1_baseline.json
docker compose ps
docker compose exec -T backend python -m scripts.check_t1_seed check
```

The seed loads [T1](demo_twin/snapshot_t1_baseline.json) under the [signed demo manifest](demo_twin/signed_manifest.json). The [seed check](backend/scripts/check_t1_seed.py) compares PostgreSQL evidence and the Neo4j graph with T1. Expect an empty `problems` list. Repeating the seed should report zero `new_observations` and zero `new_evidence`.

Check [FastAPI health](http://127.0.0.1:8000/healthz) before running `docker compose down`. Docker retains the data volumes. The [Makefile](Makefile) provides equivalent `make up`, `make seed`, `make ps` and `make down` shortcuts.

The [CMDB](demo_twin/cmdb_inventory.csv) deliberately omits three hosts. The 29 [environment labels](demo_twin/labels_t1.json) are held out for evaluation. Keep them out of ingested evidence.

## Exposure dashboard

The dashboard defaults to committed synthetic T1 data and provides six inventory views for assets, APIs, infrastructure, vulnerabilities, third parties and CMDB gaps. With the backend running and completed scans available, choose a stored scan to review its findings and source evidence or compare two scans. A CMDB gap is a candidate for ownership review. Unknown TLS readiness stays unknown when no endpoint measurement is available. The threat activity panel shows time-scoped synthetic leads beside the unchanged baseline score. See the [dashboard guide](frontend/README.md) and [threat review priority contract](docs/contracts/threat-review-priority.md).

The risk score uses the documented rules and evidence. The ML comparison is an offline evaluation, not an input to production scores. Keep lead correlation, analyst review and simulated outcomes distinct from observed evidence. The [delivery tracker](https://github.com/Rishiatweb/AU-VigilGraph/issues/28) tracks the remaining work.

## Goals

The project addresses five operational questions.

1. What assets are exposed to the internet?
2. Which services and third parties do those assets depend on?
3. Which technologies and vulnerabilities are present, and do the CVEs apply?
4. What changed since the previous collection?
5. Which findings pose the greatest risk and should be addressed first?

## How the prototype works

| Layer | Current behavior |
| --- | --- |
| Governance | The worker verifies a signed scope manifest. A shared Control Room can halt work. |
| Collection | Offline recordings supply API, technology and vendor observations. The [vendor catalog](backend/app/layer1_osint/vendor_catalog.py) maps known vendor domains to names and categories. |
| Storage | PostgreSQL preserves evidence and audit records. Neo4j stores assets and relationships. Follow evidence IDs back to their source payloads. |
| Intelligence | Rules infer ownership and environment. The optional gateway accepts predefined signals and checks returned citations against local aliases. A human must assess the claims. |
| Risk | The scorer combines explicit inputs. [Blast radius](backend/app/layer3_risk/blast_radius.py) measures distinct neighbors relative to the snapshot size. |
| Interface | React and TypeScript display the fixture through a typed client. The [exporter](backend/scripts/export_t1_ui.py) omits raw payloads and evaluation labels. |

### Risk baseline

The [scorer](backend/app/layer3_risk/risk_scorer.py) produces a score from 0 to 100. The [input contract](backend/app/schemas/findings.py) distinguishes the KEV indicator `I_KEV` (1 for a listed, applicable case, otherwise 0) from the vulnerability floor `K`.

```text
V = (CVSS / 10) × EPSS percentile
K = 0.9 × I_KEV
R_pre = 100 × Q × [0.25 × E + 0.25 × C + 0.30 × max(V, K) + 0.20 × B]
R = max(R_pre, 27 × I_KEV)
```

`Q` is evidence confidence, `E` is exposure, `C` is asset criticality and `B` is graph blast radius. These inputs and the EPSS percentile are fractions from 0 to 1.

In the [synthetic scoring test](backend/tests/test_advisory_snapshot.py), CVSS 4 and an EPSS percentile of 0.5 give `V = 0.2`. With confidence 0.5 and all other contributions zero, the unlisted case scores 3. The listed case uses 0.9 for vulnerability, scores 13.5 before the final floor and finishes at 27. The [public advisory examples](demo_twin/reference/README.md) demonstrate scoring independently of any asset finding.

## Repository layout

```text
backend/       FastAPI services, collectors, graph, risk, and AI modules
frontend/      React inventory, typed client and synthetic T1 fixture
infra/         PostgreSQL initialization and Neo4j constraints
demo_twin/     Synthetic inventory, held-out labels and offline recordings
docs/          Architecture decisions, contracts, delivery plan and UC4 proposal
```

## Documentation

- [Technical proposal and architecture specification](docs/AU-VigilGraph_Technical_Proposal_Round2_v1.5.docx)
- [AUreka UC4 pitch deck](docs/AU-VigilGraph%20%E2%80%94%20AUreka%20UC4%20Pitch.pptx)
- [Development plan and ownership](docs/DEVELOPMENT_PLAN.md)
- [Graph-to-attribution contract](docs/adr/ADR-006-graph-to-attribution-handoff.md)
- [LLM gateway configuration and safeguards](docs/LLM_GATEWAY.md)
- [Offline references and digest refresh](demo_twin/reference/README.md#refresh-the-snapshot-digest)

The proposal describes evaluation targets. A passing synthetic replay verifies only the supplied fixtures.

## Authorization and safety

Use the synthetic twin and approved offline recordings for the demo. The demo manifest grants no permission to assess a live bank. Any external assessment requires explicit authorization, a reviewed scope manifest, egress controls, rate limits and an emergency stop.

Exclude exploitation, credential testing and destructive actions. Keep live data and secrets out of public fixtures. Treat intelligence matches as leads until corroborated and retain source, time, confidence and evidence for review.

## Contributors

The proposal names Aditya Mukhopadhyay and Chandradip Roy as the project team. See the proposal for the planned module ownership and delivery roadmap.
