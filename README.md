# AU-VigilGraph

**Passive-first external attack surface and third-party supply-chain intelligence for AU Small Finance Bank.**

AU-VigilGraph is a proposed security platform for building an evidence-backed view of an organisation’s internet-facing assets, vulnerabilities, dependencies, and changes over time. Its design combines passive OSINT, a temporal graph, reproducible risk scoring, and AI that can read collected evidence but cannot access the network.

> **Project status:** This repository currently contains an architectural scaffold. The application, configuration, infrastructure, test, and demo files are mostly empty placeholders. The proposal describes intended capabilities and targets; they should not be read as implemented or measured results. There is not yet a runnable application or setup procedure.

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

### Proposed risk model

The proposal defines a composite score from 0 to 100:

```text
R = max(R_pre, 27 × K)
R_pre = 100 × Q × [0.25 × E + 0.25 × C + 0.30 × max(V, K) + 0.20 × B]
```

Here `Q` is evidence confidence; `E` is exposure; `C` is asset criticality; `V` combines CVSS severity and EPSS percentile; `K` represents CISA KEV status; and `B` represents graph blast radius. The KEV floor prevents confidence from discounting a known exploited vulnerability. The formula and inputs are design intent and have not yet been implemented or benchmarked in this repository.

## Repository layout

```text
backend/       Planned FastAPI services, collectors, graph, risk, and AI modules
frontend/      Planned React dashboard and graph interface
infra/         Planned PostgreSQL, Neo4j, and egress-proxy configuration
demo_twin/     Planned synthetic banking data for drift and kill-switch demos
docs/          Technical proposal and AUreka UC4 pitch deck
```

The synthetic demo is intended to illustrate changes such as an exposed non-production API, a dangling CNAME, and a vulnerable third-party script without probing a real bank environment.

## Documentation

- [Technical proposal and architecture specification](docs/AU-VigilGraph_Technical_Proposal_Round2_v1.5.docx)
- [AUreka UC4 pitch deck](docs/AU-VigilGraph%20%E2%80%94%20AUreka%20UC4%20Pitch.pptx)

The proposal includes the architecture decisions, UC4 task mapping, AI containment controls, evaluation targets, deployment assumptions, and phased delivery plan. Metrics in it are targets, not achieved results.

## Development

There are no installation, run, or test commands yet: the backend package metadata, frontend package manifest, container definitions, compose file, Makefile, infrastructure scripts, and tests are currently empty. Add those as the implementation is built, then document verified commands here.

## Authorization and safety

Use this design only for assets for which the operator has explicit authorization. Do not configure collection against a live target until the scope manifest, network egress controls, rate limits, and emergency stop have been implemented and reviewed. The synthetic demo should remain separate from real target data.

## Contributors

The proposal names Aditya Mukhopadhyay and Chandradip Roy as the project team. See the proposal for the planned module ownership and delivery roadmap.
