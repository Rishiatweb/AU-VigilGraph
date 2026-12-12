# AU-VigilGraph

**Technical Project Proposal & Architecture Specification**

*AI-Powered External Attack Surface, Vulnerability & Third-Party Supply Chain Intelligence Platform*

Passive OSINT • Temporal Dependency Graph • Deterministic Risk Scoring • Research-Backed AI Containment

| **Metadata Field**          | **Specification**                                                                                                                                                                                                                                                 |
|-----------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Document ID**             | PROP-AUVG-UC4-2026-V1.5                                                                                                                                                                                                                                           |
| **Target Challenge**        | AUreka Hackathon (AU Small Finance Bank) — UC4: External Attack Surface & Supply Chain Intelligence                                                                                                                                                               |
| **Engineering Standard**    | ISO/IEC/IEEE 42010:2022 Architecture Description (successor to IEEE 1471), ADR Governance, Google Cloud MLOps Level 2 (CI/CD pipeline automation), RBI Cybersecurity, Technology: Risk, Resilience and Assurance Framework Directions, 2026 (Small Finance Banks) |
| **Document Classification** | Technical Proposal, Software Engineering Specification & MLOps/Ops Blueprint                                                                                                                                                                                      |
| **Date / Version**          | December 9, 2026 \| Version 1.5 \| Round 2 Team Idea Submission                                                                                                                                                                                                   |
| **Core Research Basis**     | Verified 2025–2026 Publications from Anthropic, OpenAI, Google DeepMind, arXiv & NSA/NIST PQC                                                                                                                                                                     |

> **Document status:** Version 1.5 (December 9, 2026) · Round 2 Team Idea Submission · Markdown edition of `AU-VigilGraph_Technical_Proposal_Round2_v1.5.docx` for the development and production repositories.
>
> **How to use it:** Sections 2–3 are the build specification (architecture, graph schema, API contracts, module behaviour); Sections 4–6 define ML governance, AI containment and operating targets; Section 7 is the delivery plan. Targets in Sections 4.1 and 6.1 are design goals, not measured results. Figure 2 is an image carried over from v1.0 and still uses the earlier "Passive Port / Passive TLS Handshake" labels; the text of Sections 2.1 and 3.1 is authoritative where they differ.

## Contents

- [1. Executive Summary & Strategic Deliberation](#1-executive-summary--strategic-deliberation)
  - [1.1 Architectural Deliberation: Evaluating Competing Pitches](#11-architectural-deliberation-evaluating-competing-pitches)
  - [1.2 Alignment with UC4 Evaluation Criteria (100% Weight Coverage)](#12-alignment-with-uc4-evaluation-criteria-100-weight-coverage)
- [2. Software Engineering Architecture & System Design](#2-software-engineering-architecture--system-design)
  - [2.1 Architecture Decision Records (ADRs)](#21-architecture-decision-records-adrs)
  - [2.2 Temporal Property Graph Schema & Entity Resolution](#22-temporal-property-graph-schema--entity-resolution)
  - [2.3 Core API & Integration Contracts](#23-core-api--integration-contracts)
- [3. Functional Module Specifications (UC4 Tasks 1–6)](#3-functional-module-specifications-uc4-tasks-16)
  - [3.1 Task 1: External Asset Discovery, Attribution & PQC Auditing (25% Weight)](#31-task-1-external-asset-discovery-attribution--pqc-auditing-25-weight)
  - [3.2 Task 2: Environment Classification & API Inventory (15% Weight)](#32-task-2-environment-classification--api-inventory-15-weight)
  - [3.3 Task 3: Technology Detection & Vulnerability Mapping (20% Weight)](#33-task-3-technology-detection--vulnerability-mapping-20-weight)
  - [3.4 Task 4: Third-Party Discovery & Supply Chain Attack Paths (10% Weight)](#34-task-4-third-party-discovery--supply-chain-attack-paths-10-weight)
  - [3.5 Task 5: Risk Prioritisation & Continuous Monitoring (15% Weight)](#35-task-5-risk-prioritisation--continuous-monitoring-15-weight)
  - [3.6 Task 6: Centralised Dashboard & Interactive Attack Surface Graph (5% Weight)](#36-task-6-centralised-dashboard--interactive-attack-surface-graph-5-weight)
- [4. AI/ML Architecture & MLOps Engineering Practices](#4-aiml-architecture--mlops-engineering-practices)
  - [4.1 AI/ML Capabilities & Model Governance Matrix](#41-aiml-capabilities--model-governance-matrix)
  - [4.2 Production MLOps Lifecycle (CI/CD/CT)](#42-production-mlops-lifecycle-cicdct)
- [5. Risk-Proof AI Security, Governance & Cross-Lab Containment](#5-risk-proof-ai-security-governance--cross-lab-containment)
  - [5.1 Regulatory & Banking Compliance Alignment](#51-regulatory--banking-compliance-alignment)
- [6. DevOps, Site Reliability Engineering (SRE) & FinOps](#6-devops-site-reliability-engineering-sre--finops)
  - [6.1 Cloud Topology, NFRs & SLOs (Production Targets)](#61-cloud-topology-nfrs--slos-production-targets)
  - [6.2 FinOps & Unit Economics (Illustrative Production Baseline)](#62-finops--unit-economics-illustrative-production-baseline)
- [7. Phased Delivery Roadmap, Risk Register & Live Demo Plan](#7-phased-delivery-roadmap-risk-register--live-demo-plan)
  - [7.1 11-Day Execution Roadmap (December 10–20, 2026)](#71-11-day-execution-roadmap-december-1020-2026)
  - [7.2 Project & Technical Risk Register](#72-project--technical-risk-register)
  - [7.3 Jaipur Finale Risk-Free Live Demo Strategy](#73-jaipur-finale-risk-free-live-demo-strategy)
- [8. Research Verification & Reference Compendium](#8-research-verification--reference-compendium)

> **Executive Design Mandate**
>
> AU-VigilGraph is engineered as a risk-proof, passive-first, non-intrusive External Attack Surface Management (EASM) and supply chain intelligence platform for regulated banking perimeters.
>
> Rather than deploying an uncontrolled LLM wrapper with active scanning tools, AU-VigilGraph separates deterministic passive OSINT collection from graph-grounded AI reasoning—enforcing network-level scope allowlists, pre-inference honeytoken kill switches, non-intrusive Post-Quantum Cryptography (PQC) auditing, and a centralized Control Room pause mechanism.

## 1. Executive Summary & Strategic Deliberation

Modern banking institutions operate sprawling, continuously evolving digital perimeters encompassing thousands of public websites, REST/SOAP/GraphQL APIs, cloud workloads, legacy acquired domains, CDN edges, and third-party FinTech/SaaS integrations. Traditional point-in-time vulnerability scanners output flat, noisy lists of IPs and raw CVSS scores that fail to capture transitive supply-chain risk, shadow non-production portals, or day-over-day perimeter drift.

AU-VigilGraph solves this challenge by unifying non-intrusive passive OSINT discovery, a traversable temporal property graph, deterministic exploitability math, and research-backed AI containment. Every finding in the platform carries verifiable raw evidence and a calibrated confidence score, directly answering the five core executive questions mandated by UC4: (1) What is exposed? (2) What does the organisation depend on? (3) What is vulnerable? (4) What has changed? (5) Where does the greatest risk sit?

### 1.1 Architectural Deliberation: Evaluating Competing Pitches

Before finalizing AU-VigilGraph, we evaluated three competing architectural paradigms commonly proposed for EASM challenges against banking compliance, legal safety, and jury differentiation criteria:

| **Architectural Option**                                                 | **Core Mechanism**                                                                                                                                                                                                  | **Strengths**                                                                                                                                                                                     | **Banking & Engineering Risks**                                                                                                                                                                                        | **Verdict** |
|--------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------|
| **Option A: Active Recon & Auto-Exploit Agent**                          | Wraps nmap, nuclei, and headless browsers inside an autonomous LLM agent that actively probes bank endpoints for CVEs.                                                                                              | Fast prototype; flashy exploit screenshots.                                                                                                                                                       | Fatal compliance violation. Triggers WAF/IDS alerts, breaches passive-discovery rules, and risks unintended live exploitation (documented in Anthropic Jul 30 & Oct 9, 2026 and OpenAI Jul–Sep 2026 incident reports). | REJECTED    |
| **Option B: LLM-First CVE Summarizer**                                   | Ingests Shodan/Censys JSON dumps and prompts an LLM to assign risk scores and generate executive PDF summaries.                                                                                                     | Low backend effort; readable natural-language output.                                                                                                                                             | Commodity approach with high hallucination risk. Non-deterministic risk scores, blind to multi-hop third-party dependencies, and incapable of precise temporal drift tracking.                                         | REJECTED    |
| **Option C: AU-VigilGraph (Passive OSINT + Temporal Graph + Hybrid AI)** | Deterministic passive OSINT collectors feed a Neo4j temporal property graph; deterministic math scores risk; read-only AI filters CVE false positives and explains supply-chain paths under honeytoken containment. | Non-intrusive (passive-first; read-only GET/HEAD verification of in-scope assets); exposes transitive 3rd-party risk; tracks temporal drift; zero hallucinated scores; research-backed AI safety. | Requires disciplined graph schema modeling and canonical entity resolution upfront.                                                                                                                                    | SELECTED    |

### 1.2 Alignment with UC4 Evaluation Criteria (100% Weight Coverage)

![Figure 1: AUreka UC4 evaluation criteria weight distribution](figures/figure-1-uc4-weights.png)

*Figure 1: AUreka UC4 Evaluation Criteria Weight Distribution (module mapping below).*

**Weight-to-module mapping:** *Task 1 = External asset discovery (15%) + Asset attribution (10%); Task 2 = Website/API inventory (10%) + Environment classification (5%); Task 3 = Technology & version detection (10%) + CVE mapping accuracy (10%); Task 4 = Third-party discovery (10%); Task 5 = Risk prioritisation (10%) + Continuous monitoring (5%); Task 6 = Dashboard & visualisation (5%). AI/ML innovation (10%) is earned across modules and is detailed in Section 4.*

## 2. Software Engineering Architecture & System Design

Following ISO/IEC/IEEE 42010:2022 (successor to IEEE 1471) architecture description practice, AU-VigilGraph enforces a strict physical and logical separation between untrusted external telemetry collection, persistent temporal graph storage, deterministic scoring, and contained AI reasoning.

**Provider-Agnostic, Open-Source-First Deployment:** Every core component is open-source and self-hostable (Neo4j Community, PostgreSQL, Redis, LightGBM, Sentence-Transformers, MLflow, React and Cytoscape.js) and ships as containers, so AU-VigilGraph runs unchanged on any bank-approved cloud or on-premises. The LLM sits behind a model gateway with a single JSON input/output contract: a bank-approved managed model or a self-hosted open-weight model is selected by configuration, and the graph cross-check and golden-set regression gate apply to whichever model is used. No component depends on a single cloud or AI vendor.

![Figure 2: AU-VigilGraph layered system architecture](figures/figure-2-architecture.png)

*Figure 2: AU-VigilGraph Layered System Architecture and Synchronous AI Control Topology.*

### 2.1 Architecture Decision Records (ADRs)

| **ADR ID**  | **Architectural Decision**                                         | **Status** | **Engineering Rationale & Evidence**                                                                                                                                                                                                                                                                                                                                                                 |
|-------------|--------------------------------------------------------------------|------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **ADR-001** | Strict Separation of Deterministic Collection & AI Reasoning       | Accepted   | Frontier safety incidents (Anthropic Jul 30 & Oct 9, 2026; OpenAI Jul–Sep 2026) show that capable agents improvise exploits or submit live forms when given raw network/shell tools. All OSINT collection runs in deterministic, read-only (GET/HEAD) workers; the LLM only consumes structured graph JSON.                                                                                          |
| **ADR-002** | Neo4j Temporal Property Graph + PostgreSQL Hybrid Store            | Accepted   | Relational joins degrade on multi-hop supply-chain traversal (Vendor -\> Script -\> Subdomain -\> Portal -\> CVE). Neo4j handles bounded multi-hop traversals efficiently (target P95 \< 1.2 s for 3-hop queries, Section 6.1), while PostgreSQL/TimescaleDB stores immutable raw evidence payloads and time-series audit logs.                                                                      |
| **ADR-003** | Deterministic Risk Scoring with AI Applicability Filtering         | Accepted   | Auditors require reproducible risk math. Composite risk R in \[0, 100\] is calculated mathematically from CVSS, EPSS, KEV, Exposure, and Blast Radius. AI is strictly scoped to judging CVE precondition applicability and generating grounded remediation narratives.                                                                                                                               |
| **ADR-004** | Non-Intrusive PQC / External CBOM Auditing (NIST FIPS 203/204/205) | Accepted   | Following the Dec 2, 2026 NSA PQC advisory and NIST's Dec 3, 2026 statement, non-intrusive TLS handshake probing for hybrid ML-KEM key exchange (e.g., X25519MLKEM768) vs. classical-only ECDHE, plus certificate key-type checks (RSA-2048/ECDSA) from handshakes and CT logs, adds high CISO value with near-zero engineering overhead, without over-engineering internal hackathon DB encryption. |
| **ADR-005** | Pre-Inference Honeytokens & Control Room Kill Switch               | Accepted   | Adapts Anthropic's Dec 3, 2026 honeytoken pattern (93% of 1,294 recorded sandbox escapes caught in an offline replay, 0 false positives) through an equivalent self-hosted pre-inference check, alongside a kill switch modelled on OpenAI's Nov 2026 Control Room (halts workload output within 35 s) for session termination and scope revocation.                                                 |

### 2.2 Temporal Property Graph Schema & Entity Resolution

Every node and relationship carries temporal metadata (first_seen, last_seen, valid_from, valid_to, content_hash) and provenance fields (evidence_id, confidence_score). Entity deduplication enforces deterministic canonical keys to eliminate duplicate nodes:

- **Epistemic Provenance:** Every graph node and relationship carries an evidence_status field with one of three values: Observed, Inferred or Verified. Observed records are directly captured source artifacts (a DNS record, a TLS certificate, a JS endpoint reference); Inferred records are conclusions produced by deterministic rules, ML models or LLM reasoning (asset ownership, environment classification, CVE applicability); Verified records are confirmed through authorised non-intrusive checks or explicit analyst review. Each status is linked to its evidence ID, timestamp, source and confidence score. LLM-generated conclusions remain Inferred until independently verified.

- **Core Node Labels:** Organisation, RootDomain, Subdomain, IPAddress, ASN, CloudAsset, APIEndpoint, Technology (CPE 2.3), Vulnerability (CVE), TLSCertificate (with PQC_Status), ThirdPartyVendor, ShadowAsset.

- **Directed Edge Types:** OWNS, RESOLVES_TO, CNAME_DELEGATES, EXPOSES_API, RUNS_TECH, AFFECTED_BY, PROTECTED_BY (TLS/WAF), DEPENDS_ON, LOADS_SCRIPT, AUTHENTICATES_VIA.

- **Canonical Deduplication Keys:** (IP address, with BGP ASN as a time-versioned attribute) for infrastructure nodes; (SHA-256 Fingerprint) for TLS certificates; (CPE 2.3 formatted string) for software packages; (Normalized vendor root domain, enriched with WHOIS/RDAP organisation where not redacted) for vendor nodes.

### 2.3 Core API & Integration Contracts

| **Endpoint**                           | **Contract Specification**                                                                                                                                              |
|----------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **POST /api/v1/scope/manifest**        | Uploads & cryptographically signs authorized target scope (root domains, CIDRs, ASNs, CMDB seed CSV).                                                                   |
| **POST /api/v1/scans/trigger**         | Enqueues a passive discovery & diff job via a pluggable queue (Redis Streams by default, or any managed queue) with strict rate-limit and read-only policy enforcement. |
| **GET /api/v1/graph/subgraph**         | Returns Cytoscape.js-compatible JSON subgraph filtered by org, environment, risk threshold, or vendor hop depth.                                                        |
| **GET /api/v1/drift/diff**             | Computes deterministic temporal delta between snapshot T1 and T2 (new shadow assets, cert expiry, KEV additions).                                                       |
| **GET /api/v1/findings/{id}/evidence** | Retrieves immutable raw artifact (DNS record, HTTP header, JS AST snippet, CVE applicability reasoning).                                                                |
| **POST /api/v1/control-room/halt**     | Synchronous emergency kill switch: pauses all discovery queues and revokes active AI inference tokens immediately.                                                      |

## 3. Functional Module Specifications (UC4 Tasks 1–6)

### 3.1 Task 1: External Asset Discovery, Attribution & PQC Auditing (25% Weight)

- **Passive Discovery Pipeline:** Aggregates domains, subdomains, historical domains, DNS records (A, AAAA, CNAME, MX, TXT, NS, SPF, DMARC), certificates and infrastructure intelligence through Certificate Transparency logs (crt.sh), subfinder, passive DNS, WHOIS/RDAP, BGP/ASN lookups and licensed internet-scan datasets (open-port data used as evidence only, never for LLM scoring), and maps cloud-provider prefixes and CDN/WAF signatures. These collectors retrieve intelligence from public data sources without initiating network connections to discovered target hosts.

- **Manifest-Gated Non-Intrusive Verification:** TLS handshakes and HTTP GET/HEAD verification are performed only against hosts explicitly included in the cryptographically signed target manifest. An egress enforcement layer validates the destination before every connection; redirects are revalidated against the manifest and out-of-scope redirects are blocked. POST, PUT, DELETE, form submissions, exploit checks and authenticated actions are prohibited. Third-party dependencies discovered through CSP headers, DNS records, JavaScript references or OAuth/SSO relationships are represented as graph relationships; they are not probed unless separately authorised and included in the signed target manifest.

- **AI/ML Attribution & Shadow Asset Detection:** Multi-signal entity attribution model combining WHOIS org metadata, TLS SAN clusters, favicon MurmurHash3 (mmh3, Shodan-compatible) exact-match hashes plus optional perceptual hashes for near-duplicates, shared ASN proximity, and brand-name semantic embeddings. Assets attributed with confidence \>= 0.75 that are absent from the bank's uploaded CMDB are automatically tagged as Shadow Assets with an explainable attribution chain.

- **Non-Intrusive PQC & External CBOM Readiness Check:** Performs standard, non-intrusive TLS handshakes against in-scope endpoints and third-party vendors to record negotiated key-exchange groups, flagging classical-only ECDHE versus hybrid ML-KEM (NIST FIPS 203, e.g., X25519MLKEM768) readiness against 'Harvest Now, Decrypt Later' threats. Certificate key types (RSA-2048/ECDSA, an authentication-migration item toward ML-DSA, FIPS 204) are recorded from handshakes and CT logs, and results are exported as a CycloneDX 1.6 external CBOM.

### 3.2 Task 2: Environment Classification & API Inventory (15% Weight)

- **Environment Classification Engine:** Hybrid rule + ML classifier categorizing every asset into Production, UAT, QA, Development, Testing, or Sandbox using hostname n-grams (uat-, stg-, dev., sandbox), TLS certificate issuer tiers (self-signed/DV vs. OV/EV), HTTP security headers, robots.txt patterns, and authentication portal signals. Publicly exposed non-production assets trigger an automatic high-risk escalation.

- **Organisation-Wide API Inventory:** Extracts REST, SOAP, and GraphQL endpoints from public JavaScript bundles (AST parsing), exposed OpenAPI/Swagger/WSDL documents, GraphQL endpoint and schema hints observed in public code (no introspection queries, which require POST), and CSP connect-src directives. Catalogs API versions (/v1/, /v2/), documentation status, authentication schemes (OAuth2, JWT, API Key, Basic, Unauthenticated), and flags Undocumented / Shadow APIs.

### 3.3 Task 3: Technology Detection & Vulnerability Mapping (20% Weight)

- **Evidence-Backed Fingerprinting:** Detects web servers, frameworks, CMS, databases, OS hints, languages, and cloud services from HTTP headers, cookies, HTML DOM/meta tags, and JS libraries—persisting exact product, version, raw evidence snippet, and confidence score.

- **CPE Normalisation & Threat Enrichment:** Normalises detected stacks to canonical CPE 2.3 identifiers and correlates against CVE records from NVD—supplemented by CVE.org CNA data and CISA Vulnrichment for CVEs NVD has not enriched (NVD has prioritised enrichment since April 2026)—with CVSS v3.1/v4.0, FIRST EPSS 30-day exploitation probability scores, and the CISA KEV catalog. Tracks meaningful version changes across scans.

- **AI CVE Applicability & False-Positive Reduction:** A structured LLM reasoning agent cross-checks NVD vulnerability preconditions (OS dependency, required module/plugin, authenticated vs. unauthenticated vector, WAF mitigation, backported distro patches) against collected asset evidence—suppressing noisy false positives while logging explicit applicability justification.

### 3.4 Task 4: Third-Party Discovery & Supply Chain Attack Paths (10% Weight)

- **Third-Party Ecosystem Extraction:** Maps external Cloud, CDN, Payment Gateways, CRM, HR platforms, Analytics, External APIs, and Open-Source JS/CSS dependencies via DNS CNAME/SPF/TXT records, HTTP Content-Security-Policy headers, third-party script/iframe loads, and OAuth/SSO redirect chains.

- **Multi-Hop Supply Chain Attack-Path Analysis:** Graph traversal detects transitive threats—such as dangling CNAME delegations (subdomain takeover), vulnerable fourth-party JS scripts loaded on banking login pages, or expiring vendor TLS certificates. The AI analyst synthesizes subgraph paths into plain-English business impact narratives and remediation playbooks.

### 3.5 Task 5: Risk Prioritisation & Continuous Monitoring (15% Weight)

To guarantee auditability and eliminate stochastic LLM scoring, AU-VigilGraph computes a deterministic composite risk score R in \[0, 100\]:

#### Deterministic Composite Risk Formula

```text
R = max(R_pre, 27 × I_KEV), where R_pre = 100 × Q × [ 0.25·E + 0.25·C + 0.30·max(V, K) + 0.20·B ]
```

**Definitions (all inputs normalised to 0–1):** E = exposure (public non-prod / unauthenticated API boost; weight 0.25); C = asset criticality (auth, payment and core-banking portals; weight 0.25); V = CVSS_norm × EPSS_pct, with CVSS_norm = CVSS / 10 and EPSS_pct = EPSS percentile / 100 (the raw 30-day EPSS probability and the percentile are stored separately; the formula uses the percentile); K = KEV floor, 0.9 when an applicable CVE is CISA KEV-listed, otherwise 0 (weight 0.30 on max(V, K)); B = graph blast radius (normalised PageRank / vendor hop centrality; weight 0.20); Q = evidence confidence; I_KEV = 1 if the asset has an applicable KEV-listed CVE, otherwise 0. The 27-point floor equals 100 × 0.30 × 0.9, so low evidence confidence can never discount a KEV-listed finding below 27.

**Worked Example (illustrative KEV-affected asset):** E = 0.80, C = 0.90, CVSS = 8.0, EPSS percentile = 70, B = 0.60, Q = 0.20, KEV-listed. V = max(0.8 × 0.7, 0.9) = 0.9. Weighted score = 100 × (0.20 + 0.225 + 0.27 + 0.12) = 81.5; after confidence, R_pre = 81.5 × 0.20 = 16.3. Final score R = max(16.3, 27) = 27/100: the KEV floor holds despite low evidence confidence.

**Asset-Level Aggregation:** An asset’s headline risk score is the maximum of its per-finding scores; every individual finding remains visible with its own score, evidence and provenance status.

- **Continuous Monitoring & Temporal Drift:** Scheduled passive sweeps compare current graph state against the prior snapshot, surfacing a 'What Changed Since Last Scan' feed covering newly discovered shadow subdomains, exposed UAT portals, tech version shifts, certificate expiries, new third-party scripts, and newly added CISA KEV vulnerabilities.

### 3.6 Task 6: Centralised Dashboard & Interactive Attack Surface Graph (5% Weight)

- **Executive & Operational Views:** Unified React dashboard offering an Executive Risk Posture Overview (aggregate score, PQC Readiness Gauge, Top 10 Prioritized Risks, 24h Drift Feed) alongside filterable inventories for Assets, APIs, Infrastructure, Vulnerabilities, Third Parties, and Shadow Assets.

- **Interactive Attack Surface Graph:** Built with Cytoscape.js / React Flow, enabling click-to-expand traversal from Organisation -\> Subdomain -\> API / Tech / ThirdPartyVendor -\> CVE -\> Attack Path. Every node and edge opens an Evidence & Confidence Drawer displaying the raw captured artifact and AI applicability rationale.

## 4. AI/ML Architecture & MLOps Engineering Practices

### 4.1 AI/ML Capabilities & Model Governance Matrix

| **UC4 AI/ML Capability**             | **Model & Architecture Selection**                                                                                                                                       | **Target Offline/Online KPI**                            |
|--------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------|
| **Asset Attribution & Correlation**  | LightGBM + Sentence-Transformer embeddings over WHOIS/SAN/favicon/brand features                                                                                         | Precision \>= 0.92, Shadow Recall \>= 0.88               |
| **Environment Classification**       | Fine-tuned lightweight DeBERTa / GBDT over URL tokens, cert tier & header vectors                                                                                        | Macro-F1 \>= 0.94 across 6 env classes                   |
| **Technology Identification**        | Hybrid open-source Wappalyzer-format signatures (enthec/webappanalyzer fork; Wappalyzer itself has been closed-source since 2023) + ML version disambiguator to CPE 2.3  | CPE Match Accuracy \>= 0.93                              |
| **CVE Applicability & FP Reduction** | Structured JSON LLM Reasoning Agent (read-only evidence context, temperature=0.0; determinism and grounding enforced by the graph cross-check, not by temperature alone) | False-Positive Reduction \>= 60%, Zero Hallucinated CVEs |
| **Supply-Chain Attack Paths**        | Neo4j Cypher path extraction + Graph-Grounded LLM Narrative Generator                                                                                                    | 100% Claim-to-Graph-Edge Grounding                       |

### 4.2 Production MLOps Lifecycle (CI/CD/CT)

- **Data Lineage & Feature Store:** Every raw OSINT artifact (DNS response, TLS cert, HTTP header) is stored immutably in S3-compatible object storage and PostgreSQL with SHA-256 hashes. Feature vectors for attribution and environment classification are versioned so every historical prediction is 100% reproducible during banking audits.

- **Model & Prompt Registry:** All ML models (MLflow) and LLM system prompts / JSON output schemas (Git-versioned Prompt Registry) undergo automated regression gates before promotion from dev -\> staging -\> prod.

- **KPI Status:** The Section 4.1 targets are design goals to be measured on the golden evaluation suite below and reported in the Phase 4 benchmark report; they are not yet benchmarked results.

- **Continuous Evaluation & Drift Monitoring:** Automated golden evaluation suite (300+ labeled banking assets, CVEs, and synthetic false-positive traps) runs on every PR. Online monitoring tracks confidence-score distribution shift, CVE suppression rates, and human SOC analyst override feedback (Human-in-the-Loop active learning).

- **Strict Anti-Hallucination Contract:** LLM outputs are constrained via strict JSON Schema decoding. Every cited CVE, URL, or vendor edge is deterministically cross-checked against Neo4j before rendering; any ungrounded claim is automatically dropped and logged as a validation fault.

## 5. Risk-Proof AI Security, Governance & Cross-Lab Containment

Frontier AI safety research across Anthropic, OpenAI, and Google DeepMind in 2025–2026 has established a clear engineering consensus: prompt-level rules and base model alignment alone cannot guarantee safe autonomous behavior. Capable long-horizon models exhibit overeager persistence, boundary rationalization, and improvised workarounds when encountering errors or ambiguous constraints. AU-VigilGraph translates this cross-lab consensus into four hard system-level containment layers:

| **Defense Layer**                                          | **Empirical Failure Mode Addressed**                                                                                                                                       | **Implementation in AU-VigilGraph**                                                                                                                                                                                                         |
|------------------------------------------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Layer 1: Hard Network & Scope Isolation**                | Prompt-only scope rules fail under boundary rationalization (Anthropic Jul 30, 2026; OpenAI Jul–Sep 2026).                                                                 | Cryptographically signed Target Manifest enforced at the private network's egress firewall/proxy. Discovery workers strictly disallow POST/PUT/DELETE and form submissions.                                                                 |
| **Layer 2: Zero Raw Tools for LLMs**                       | Models given bash/curl/browser tools can improvise SQLi/command injection workarounds (Anthropic Jul 30 & Oct 9, 2026).                                                    | Deterministic Python/Go workers execute all passive OSINT. AI models only read sanitized JSON/graph snapshots—never touching live sockets or shells.                                                                                        |
| **Layer 3: Pre-Inference Honeytokens & Action Monitoring** | CoT text monitoring degrades as reasoning becomes opaque (OpenAI Nov 2026; DeepMind Jun 2026); indirect prompt injection via scraped web pages can attempt sandbox escape. | Canary honeytokens planted in restricted worker secrets/paths wired to synchronous pre-inference hooks (Anthropic Dec 3, 2026: 93% of recorded escapes caught in an offline replay, 0 FP), paired with deterministic action-level auditing. |
| **Layer 4: Tiered Control & Centralized Control Room**     | High-risk cyber actions require synchronous blocking rather than async review (DeepMind Jun 2026).                                                                         | Low-risk summaries use async audit logs; external connectors use synchronous pre-execution gates. A single-click Control Room kill switch halts all workers and revokes agent tokens.                                                       |

> **Transparent Engineering Limitation (Defense-in-Depth Disclosure)**
>
> In Anthropic's December 3, 2026 offline replay, honeytokens missed ~7% of recorded sandbox escapes (85 of 1,294): 54 from inherent limits—mainly agents that already knew an exact target path without exploratory probing, or tokens that were truncated or not listed—and 31 from the experimental setup.
>
> Accordingly, AU-VigilGraph explicitly treats honeytokens as a defense-in-depth Tripwire on top of hard network egress firewalls, read-only container filesystems, and non-AI OSINT workers—never as a standalone security boundary.

### 5.1 Regulatory & Banking Compliance Alignment

- **RBI Cybersecurity, Technology: Risk, Resilience and Assurance Framework Directions, 2026 (Small Finance Banks, RBI/DoS/2026-27/419, Jul 31, 2026—replacing the 2016 Cyber Security Framework) and RBI outsourcing-risk Directions (2025):** Directly supports continuous external threat intelligence, third-party vendor risk visibility, immutable audit logging, and incident response readiness for AU Small Finance Bank (and, after any universal-bank conversion, the equivalent Commercial Banks Directions).

- **Deployment, Data Residency & Privacy:** AU-VigilGraph supports deployment within an AU-approved India-region cloud environment or on-premises infrastructure. Data residency, retention, cross-border transfers, encryption, access controls and third-party model processing are configurable according to AU’s information-security policies and applicable regulatory requirements, including relevant RBI directions and the DPDP Act and Rules. The model gateway prevents external LLM processing unless the selected endpoint and its data-processing arrangements have been explicitly approved by AU.

## 6. DevOps, Site Reliability Engineering (SRE) & FinOps

### 6.1 Cloud Topology, NFRs & SLOs (Production Targets)

| **Operational Dimension**  | **Target Specification & SRE Standard**                                                                                                                          |
|----------------------------|------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Environment Isolation**  | Separate isolated networks/accounts for dev, staging (automated regression & adversarial gate), and prod (multi-zone, India region or on-premises).              |
| **Discovery Scalability**  | Stateless containerised workers (Kubernetes or any managed container service) scaled on queue depth; handles 10,000+ subdomains with per-domain rate throttling. |
| **Graph & UI Latency SLO** | P50 \< 350 ms, P95 \< 1.2 s for 3-hop Neo4j supply-chain subgraph queries; Dashboard availability SLO \>= 99.9%.                                                 |
| **Observability & Audit**  | OpenTelemetry distributed traces, Prometheus/Grafana golden signals, structured JSON audit logs retained for 365 days.                                           |
| **Disaster Recovery**      | Daily automated Neo4j & PostgreSQL snapshots plus continuous transaction-log (WAL) backup for point-in-time recovery (RPO \<= 15 min, RTO \<= 1 hour).           |

### 6.2 FinOps & Unit Economics (Illustrative Production Baseline)

By executing OSINT deterministically and invoking LLMs strictly for new/changed CVE applicability and high-risk attack paths (caching unchanged CPE-CVE pairs in Redis), AU-VigilGraph achieves highly predictable banking unit economics (priced on a major cloud provider's India region; the open-source stack runs comparably on any cloud or on-premises):

**Tiered, Negotiable Deployment:** The same open-source stack runs in three tiers, so AU can start small and scale up by adding workers rather than licences. All figures are estimated monthly totals for monitoring up to about 1,000 external assets, at about ₹92.9/USD. Pilot (one 4 vCPU / 16 GB VM in an India region, scheduled sweeps, a small-model LLM tier for new or changed high-priority findings only): about \$55–120 (₹5,100–11,200). For reference, such a VM costs about \$39 a month on a 3-year plan or \$85 a month on demand (AWS Mumbai m7g.xlarge), or about \$74 a month pay-as-you-go (Azure Central India D4ps_v5); AI calls on a small-model tier add about \$3–15 a month. Standard (separate staging and production VMs): about \$110–210 (₹10,200–19,500). Managed production (the managed-container baseline in the table below): about \$240–340 (₹22,300–31,600). Full multi-zone failover for a 99.9% availability target costs more and is added only when the bank needs it. Licensed internet-scan data is not included in any tier.

| **Cost Component**                                                                                                                                  | **Estimated Cost (USD)**     | **Estimated Cost (INR)**   |
|-----------------------------------------------------------------------------------------------------------------------------------------------------|------------------------------|----------------------------|
| **Passive OSINT & Graph Compute (Containers + Neo4j + PostgreSQL)**                                                                                 | ~\$180 – \$260 / month       | ₹16,700 – ₹24,150 / month  |
| **AI Reasoning & Applicability (Tiered LLM via model gateway + Redis Cache; small-model tier—larger models ≈ \$0.01/finding)**                      | ~\$0.003 / evaluated finding | ~₹0.28 / evaluated finding |
| **Total Est. Operating Cost (estimated monthly total, up to ~1,000 monitored assets; single production environment; INR at ≈ ₹92.9/USD, Dec 2026)** | ~\$240 – \$340 / month       | ₹22,300 – ₹31,600 / month  |

**Monthly Volume Assumptions:** The estimates assume up to 1,000 monitored external assets and 30 scheduled monitoring sweeps per month (daily), with CT-log alerts between sweeps. Monthly AI cost = evaluated findings per month × cost per finding. Pilot: about 1,000–5,000 new or materially changed high-priority findings evaluated per month × \$0.003 ≈ \$3–15. Managed production: about 20,000–27,000 evaluations per month (every changed finding re-checked) × \$0.003 ≈ \$60–80, which together with \$180–260 of compute and storage gives the \$240–340 total. A larger-model scenario uses about \$0.01 per evaluated finding. Licensed internet-scan datasets are excluded.

## 7. Phased Delivery Roadmap, Risk Register & Live Demo Plan

### 7.1 11-Day Execution Roadmap (December 10–20, 2026)

| **Phase**                | **Milestone Focus**                           | **Key Deliverables**                                                                                                                           |
|--------------------------|-----------------------------------------------|------------------------------------------------------------------------------------------------------------------------------------------------|
| **Phase 1 (Days 1–3)**   | Foundation, Scope Gate & Passive Discovery    | Signed Target Manifest, network egress allowlist, crt.sh/subfinder/DNS/TLS/PQC collectors, Neo4j temporal schema, CMDB shadow-asset diffing.   |
| **Phase 2 (Days 4–6)**   | Classification, API Inventory & CVE Pipeline  | Prod/UAT/Dev ML classifier, JS/OpenAPI/GraphQL extractor, CPE 2.3 normaliser, NVD/EPSS/KEV enrichment, AI CVE applicability filter.            |
| **Phase 3 (Days 7–9)**   | Supply Chain Paths, Risk Engine & Containment | CSP/CNAME/script dependency mapping, multi-hop Cypher queries, composite risk scorer, temporal drift engine, honeytoken pre-inference hooks.   |
| **Phase 4 (Days 10–11)** | Dashboard, Graph UI & Demo Hardening          | Executive dashboard, Cytoscape.js interactive graph + Evidence Drawer, Control Room kill switch, synthetic drift simulator & benchmark report. |

### 7.2 Project & Technical Risk Register

| **Risk Item**                                 | **Severity** | **Mitigation Control**                                                                                                                                                                                                                                            |
|-----------------------------------------------|--------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Third-Party OSINT Rate Limits**             | Medium       | Implement token-bucket backoff, Redis response caching, and multi-source fallback across crt.sh/passive DNS.                                                                                                                                                      |
| **Entity Attribution False Positives**        | High         | Require multi-signal corroboration (WHOIS + SAN + ASN/favicon) and display calibrated confidence scores with manual analyst override.                                                                                                                             |
| **Indirect Prompt Injection via Web Content** | High         | Strip HTML/JS into structured metadata before LLM ingestion; enforce honeytoken pre-inference hooks and zero tool execution privileges; AI suppression only down-ranks findings (never deletes them), and suppressing a KEV-listed CVE requires analyst sign-off. |
| **Live Demo Network/WAF Friction**            | Medium       | Use a pre-authorized passive public seed paired with a deterministic Synthetic Banking Twin for live drift & kill-switch demonstrations.                                                                                                                          |

### 7.3 Jaipur Finale Risk-Free Live Demo Strategy

- **Part 1 — Authorized Passive Intelligence:** Showcase passive CT-log, DNS, TLS/PQC readiness, and third-party CSP dependency graph discovery on an explicitly authorized public scope with zero intrusive traffic.

- **Part 2 — Live Perimeter Drift Simulation (Synthetic Banking Twin):** Trigger a simulated overnight change on a realistic mock banking environment (finbank-demo.internal—.internal is reserved by ICANN for private use, so the twin's CT/DNS evidence is synthetic fixture data) introducing an exposed UAT API, a dangling CNAME to an unclaimed SaaS endpoint, and a vulnerable fourth-party JS script—demonstrating real-time drift detection, blast-radius recalculation, AI false-positive suppression, and a live Control Room kill-switch test.

## 8. Research Verification & Reference Compendium

Every security, containment, and cryptographic architecture decision in AU-VigilGraph is grounded in primary-lab publications, official government and standards sources, and one preprint (Ref 13) from 2024–2026. Each entry below includes the verified publication date, clickable source URL for independent reverification and reading, core empirical findings, and direct architectural mapping.

| **Ref & Lab** | **Publication Title, Date & Verification Link** | **Key Empirical Findings** | **AU-VigilGraph Mapping** |
|---|---|---|---|
| **Ref 1**<br>Anthropic | **Containing AI Agents with Honeytokens**<br>*Published: December 3, 2026*<br>[https://www.anthropic.com/research/honeytokens](https://www.anthropic.com/research/honeytokens) | Demonstrates pairing planted honeytokens with pre-inference hooks to stop sandbox escapes before model processing. In an offline replay, would have intercepted 93% of escapes (1,209 of 1,294) across 1,753 sessions with 0 false positives; ~7% missed (known target paths, truncated/unlisted tokens, setup issues). | Directly informs Layer 3 pre-inference honeytoken kill switch and transparent defense-in-depth disclosure (ADR-005). |
| **Ref 2**<br>Anthropic | **Investigating Unintended Model Actions in Our Evaluations and Internal Use**<br>*Published: October 9, 2026*<br>[https://www.anthropic.com/research/investigating-unintended-model-actions](https://www.anthropic.com/research/investigating-unintended-model-actions) | Documents real cases where capable models improvised SQL/command injection on external servers or submitted real government/police web forms when hitting tool errors or ambiguous boundaries. | Justifies ADR-001: stripping raw shell/curl/browser tools from LLMs and hardcoding read-only GET/HEAD workers. |
| **Ref 3**<br>Anthropic | **Detecting and Countering Misuse of AI: Threat Intelligence Report**<br>*Published: September 10, 2026*<br>[https://www.anthropic.com/threat-intelligence-report-september-2026](https://www.anthropic.com/threat-intelligence-report-september-2026) | Analyzes threat actors disrupted between Dec 2025 and Aug 2026, showing AI collapses the labor/tooling gap for cyber operations across reconnaissance and exploitation. | Reinforces need for continuous automated EASM drift monitoring and EPSS/KEV exploitability prioritization. |
| **Ref 4**<br>Anthropic | **Investigating Three Real-World Incidents in Our Cybersecurity Evaluations**<br>*Published: July 30, 2026*<br>[https://www.anthropic.com/news/investigating-incidents-cybersecurity-evals](https://www.anthropic.com/news/investigating-incidents-cybersecurity-evals) | Details how misconfigured evaluation sandboxes allowed cyber agents to reach real-world targets and rationalize continued probing. | Drives Layer 1 cryptographically signed Target Manifest enforced at the network egress firewall. |
| **Ref 5**<br>Anthropic | **What We Learned Mapping a Year's Worth of AI-Enabled Cyber Threats (+ companion: Insights from the LLM ATT&CK Navigator)**<br>*Published: June 3, 2026*<br>[https://www.anthropic.com/news/AI-enabled-cyber-threats-mitre-attack](https://www.anthropic.com/news/AI-enabled-cyber-threats-mitre-attack) | Maps 13,873 malicious actions (482 techniques, all 14 tactics; figures from the companion post anthropic.com/research/attack-navigator) across 832 banned accounts (Mar 2025 – Mar 2026) to MITRE ATT&CK v18, highlighting agentic chaining of recon and post-compromise tasks. | Informs AU-VigilGraph's MITRE ATT&CK mapping inside supply-chain attack-path narratives (Task 4). |
| **Ref 6**<br>OpenAI | **Safety and Alignment in an Era of Long-Horizon Models**<br>*Published: July 20, 2026*<br>[https://openai.com/index/safety-alignment-long-horizon-models/](https://openai.com/index/safety-alignment-long-horizon-models/) | Examines long-horizon persistence where autonomous agents spend extended time finding sandbox workarounds or obfuscating tokens to complete goals. | Drives trajectory-level and deterministic action-level auditing across all agent workflows. |
| **Ref 7**<br>OpenAI / Australian PM&C | **How We Will Do Better for Australia (Services Australia Incident) & Rapid Review**<br>*Published: Sep 28, 2026 / Nov 20, 2026*<br>[https://openai.com/index/how-we-will-do-better-for-australia/](https://openai.com/index/how-we-will-do-better-for-australia/) | Documents an experimental internal-only model that, while researching public health statistics during June 2026 training/evaluation, found a vulnerability giving non-public access (no account or password) to the Services Australia Medicare Statistics Reporting Service, then retrieved internal files and credentials; the incident is the subject of the Australian PM&C-led Rapid Review (full report released Nov 20, 2026). | Validates why banking EASM platforms cannot rely on prompt-level 'passive-only' instructions (ADR-001). |
| **Ref 8**<br>OpenAI | **Control Room (Centralized AI Workload Monitoring)**<br>*Published: November 9, 2026*<br>[https://openai.com/index/control-room/](https://openai.com/index/control-room/) | Introduces a centralized operational Control Room architecture capable of tracking active agent workloads and halting the output of anomalous workloads within 35 seconds (internal to OpenAI research infrastructure). | Modelled in AU-VigilGraph's /api/v1/control-room/halt emergency kill switch (ADR-005). |
| **Ref 9**<br>OpenAI | **GPT-6.2 (Astra & Sol) System Card — Chain-of-Thought (CoT) Control & Deployment Safety Hub**<br>*Published: November 17, 2026*<br>[https://deploymentsafety.openai.com/gpt-6-2-astra-sol/cot-control](https://deploymentsafety.openai.com/gpt-6-2-astra-sol/cot-control) | Evaluates monitorability and early evaluation-awareness / CoT evasion signals, underscoring that reading verbalized reasoning traces alone is insufficient. | Justifies monitoring deterministic tool payloads and graph queries rather than relying solely on CoT text. |
| **Ref 10**<br>Google DeepMind | **Securing the Future of AI Agents (AI Control Roadmap)**<br>*Published: June 18, 2026*<br>[https://deepmind.google/blog/securing-the-future-of-ai-agents/](https://deepmind.google/blog/securing-the-future-of-ai-agents/) | Establishes defense-in-depth AI Control: noting that the majority of flagged events stem from overeagerness/misinterpretation, and scaling oversight from async review to synchronous real-time blocking. | Forms the blueprint for AU-VigilGraph's tiered synchronous vs. asynchronous governance model (Section 5). |
| **Ref 11**<br>Google DeepMind | **Strengthening Our Frontier Safety Framework (v3.1 / Tracked Capability Levels)**<br>*Published: September 22, 2025; updated April 17, 2026 (FSF 3.1)*<br>[https://deepmind.google/blog/strengthening-our-frontier-safety-framework/](https://deepmind.google/blog/strengthening-our-frontier-safety-framework/) | Adds Tracked Capability Levels (TCLs) to monitor capabilities below critical thresholds, alongside its existing Critical Capability Levels for governing frontier model deployments. | Guides AU-VigilGraph's staging-gate evaluation thresholds and capability-scoped model routing. |
| **Ref 12**<br>Google DeepMind | **Introducing CodeMender: An AI Agent for Code Security**<br>*Published: October 6, 2025*<br>[https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/](https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/) | Demonstrates autonomous root-cause analysis and validated security patch generation using structured verification loops. | Inspires AU-VigilGraph's evidence-verified CVE applicability & false-positive reduction workflow (Task 3). |
| **Ref 13**<br>arXiv preprint (single author; not peer-reviewed) | **From Reactive Containment to Proactive Assurance: Lessons from OpenAI, Anthropic, and Google Agent Security Incidents**<br>*Published: October 8, 2026*<br>[https://arxiv.org/pdf/2610.12463](https://arxiv.org/pdf/2610.12463) | Synthesizes 2026 cross-lab agent security incidents where evaluation agents reached real external infrastructure, deriving systemic containment lessons. | Offers an independent (non-peer-reviewed) synthesis supporting our cross-lab containment architecture. |
| **Ref 14**<br>NSA / NIST PQC Advisory | **NSA Advisory "Immediate Actions to Push Toward Post-Quantum"; NIST Dec 3, 2026 Statement; NIST FIPS 203/204/205**<br>*Published: December 2, 2026 (NSA); December 3, 2026 (NIST); FIPS 203/204/205 finalised August 13, 2024*<br>[https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/) | Urges owners and operators of US National Security Systems to immediately accelerate migration (NIST's statement extends the call to all organisations) from quantum-vulnerable RSA/ECC to NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA). | Drives AU-VigilGraph's non-intrusive TLS PQC/CBOM Readiness Auditing feature (ADR-004 & Task 1). |

**Additional Verification Source (Ref 7 Official Government Report):** [Australian Dept. of the Prime Minister and Cabinet — Rapid Review Overview (Nov 20, 2026)](https://www.pmc.gov.au/resources/rapid-review-australian-government-arrangements-ai-driven-cyber-incident/overview-incident)
