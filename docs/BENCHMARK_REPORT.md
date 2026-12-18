# Benchmark report (v1)

**Every number below was measured on synthetic data**: the FinBank Demo twin (T1 and T2), the offline
active-verification recording, and evaluation set v2. No real organisation, live host or production
traffic was measured. The proposal's KPIs (section 4.1) are listed beside the results as **targets**
and are not claimed as met where the evidence cannot support it.

Reproduce from `backend/` without network, database or model provider:

```sh
python -m scripts.benchmark --output ../docs/benchmark-v1.json   # identical on every run
python -m pytest -q tests/test_benchmark.py                      # checks the saved file reproduces
```

[All measured values](benchmark-v1.json) · [Expected values and their sources](../demo_twin/evaluation/benchmark_truth.json) ·
[Model comparison detail](model-comparison.md)

## How to read this

There are two kinds of measurement here, and they mean different things.

1. **Held-out evaluation (attribution, environment).** Evaluation set v2 has 270 cases. Four of the
   evaluation organisations never appear in training, and their template variants are disjoint from
   training. These numbers estimate how the methods behave on unseen *synthetic* cases.
2. **Fixture conformance (technology, third parties, PQC, APIs, drift, grounding).** The expected
   values were written from what each fixture serves or plants: the pages, headers, TLS outcomes and
   API documents in `make_active_fixture.py`, and the changes planned in `make_twin_t2.py`. They were
   never copied from pipeline output, and a test checks them against the generator's own constants.
   The same team wrote the fixtures and the code, so a perfect score shows that the pipeline does
   what it was designed to do on these inputs. **It is not an accuracy estimate for real websites.**

## Results

| Capability | What was measured | n | Measured | Proposal target | Status |
| --- | --- | ---: | --- | --- | --- |
| Asset attribution, rules | Owned precision / recall on v2 held-out cases | 48 | **1.000 / 0.708**, 24 abstentions, 0 false "Owned" | Precision ≥ 0.92 | Precision met on synthetic data; recall limited by abstention |
| Asset attribution, assisted | Same cases, rules plus trained classifier | 48 | **0.955 / 0.875**, 1 false "Owned", 3 missed | Precision ≥ 0.92 | Met on synthetic data, with caveats below |
| Shadow candidates | Hosts missing from the CMDB, T1 and T2 | 3 + 3 | **6 / 6 found, 0 false** | Shadow recall ≥ 0.88 | Conformance only (designed omissions) |
| Environment, rules | Macro-F1 over 6 classes, held out | 54 | **0.734**, 13 wrong, 4 abstentions | Macro-F1 ≥ 0.94 | **Not met** |
| Environment, assisted | Same cases | 54 | **0.898**, 4 wrong, 4 abstentions | Macro-F1 ≥ 0.94 | **Not met** |
| Technology identification | (host, product, version) from the recording | 5 | **5 / 5**, 0 false | CPE match accuracy ≥ 0.93 | Conformance only; 5 items |
| Advisory version matching | DEMO-UI-001 on T1, and version 1.0 vs 1.1 | 1 + 2 | **matched; 2 / 2 correct** | — | Conformance only |
| Third parties (HTTP layer) | Script, CSP, server-header and sign-in vendors | 8 | **8 / 8**, 0 false | — | Conformance only |
| PQC classification | Hybrid / classical / unknown per host | 5 | **5 / 5** | — | Conformance only |
| API inventory | Endpoints found; documented flag; auth scheme | 11; 11; 6 | **11 / 11; 11 / 11; 6 / 6** | — | Conformance only |
| Drift (T1 → T2) | Planned changes detected; medium+ alerts explained by the plan | 8; 7 | **8 / 8; 7 / 7**, no unexplained alert | — | Conformance only |
| CVE false-positive reduction | Not-applicable candidates down-ranked | 1 | **1 / 1** (uncertain kept open, KEV never auto-suppressed) | ≥ 60% | **Not measurable at n = 1** |
| Hallucinated CVEs | CVE claims without evidence in the scan | 3 cases, 23 changes, 1 path | **0** | Zero | Met on these fixtures |
| Claim grounding | Drift changes and supply-chain paths citing evidence from the snapshot they describe | 23 + 1 | **23 / 23, 1 / 1**; all 3 applicability verdicts cite stored evidence | 100% | Met on these fixtures |
| Evidence age | Observation age at snapshot time; reference retrieval | — | **0 days** (fixture); reference retrieved 2026-12-13 for an as-of of 2026-12-12 | — | Fixture property, not freshness in operation |

### False positives and false negatives

- **Ownership.** The rules never claim a non-owner (0 false positives). They miss 7 of 24 owners by
  abstaining: two campaign-domain owners, two redacted-registry owners and three v1 owners. They also
  abstain on every lookalike domain and brand-only mention. Those are non-owners, so the abstentions
  cost decisions but not recall. The assisted classifier makes
  one false "Owned" claim (`media.maple.example`) and misses 3 owners. The rules therefore stay in
  the application: a false ownership claim sends an analyst after somebody else's asset.
- **Environment.** The rules default to Production when no marker matches. Nine of their 13 errors
  are acceptance-, quality-, build-, runner-, load- and playground-style hosts. The other four are
  production docs pages that mention the sandbox. The assisted variant cuts this to 4 errors, but it
  is still short of the 0.94 target.
- **Shadow alerts.** The drift feed raised one shadow alert in T2 (`beta`), the planted shadow login
  portal. `preview` and `sandbox-cards` are also missing from the CMDB, but they were already present
  in T1, so they are not new. They appear as shadow *candidates* in the overview, not as alerts. An
  alert also needs an Owned attribution decision, so a CMDB miss alone never raises one.
- **Fixture conformance** found no false positive or false negative in any category. The evidence
  for that is the per-item lists in `benchmark-v1.json`, which are empty.

## Limitations

- **Synthetic only.** Every case is invented, uses `.example` or `.internal` names, and was authored
  by the project team, with AI assistance for evaluation set v2. No third party verified the labels.
- **Small samples.** Held-out tests have 48 and 54 cases, where one case moves ownership recall by
  about 4 points. Fixture checks have between 1 and 11 items per category. No confidence intervals
  are reported because they would be very wide and could imply more precision than the data has.
- **Pattern reuse.** 26 of the 48 held-out ownership cases share a feature vector with training,
  because ownership features are only a handful of counted signal types. Treat the trained ownership
  numbers as an upper bound. No environment vector repeats.
- **Coverage.** The recording covers 5 verified hosts. Technology detection covers HTTP headers and
  script URLs only: no favicon database, no Wappalyzer signatures and no version disambiguation
  model. The reference advisories contain no affected-product data, so CVE matching runs only on the
  fictional DEMO-UI-001 product.
- **Not measured: manual versus assisted review time.** The handoff asked for matched timed tasks.
  None were run, because there were no independent reviewers and no time-tracking protocol, so this
  report makes no claim about time saved. A fair test would give two analysts matched task lists, one
  with the dashboard's evidence drawer and one with raw artifacts, and record time and accuracy.
- **Model provider.** All applicability results use the offline path (`LLM_ENABLED=false`). An enabled
  provider can only confirm the locally grounded verdict; this was tested with mocked responses only.

## UI freeze checks

These were checked in Chrome against the stored T1 and T2 scans, served from the test databases.
They are on the dashboard branch (#109).

| State | Result |
| --- | --- |
| Loading | Each tab and the drawer show a status line until their data arrives; the graph library loads on first use |
| Unknown or unavailable scan | A full-page error names the scan and offers Retry or the offline fixture. It never silently falls back to the fixture. |
| First scan (T1) on Changes | "This is the organisation's first completed scan; there is nothing earlier to compare." |
| Empty search in Inventory | "No matching items." |
| No CMDB for the organisation | The shadow tile shows "—" and says no CMDB covers the organisation (unit-tested) |
| Halt | A red banner shows the reason and who asked, and interrupted scans and revoked model calls when there are any. Resume restores the green banner. A refused resume shows the server's message. |
| Offline fixture | The stored-scan tabs are disabled and say they need a stored scan |

Two defects found during these checks were fixed on #109. Highlighted path nodes collapsed into thin
bars, and the graph did not redraw when the evidence drawer opened.

## Executive view

The dashboard's overview of the stored T2 scan, as served by `GET /api/v1/overview`:

![Executive overview of the synthetic T2 scan: aggregate risk 62.0, 2 open findings, 1 KEV, 3 shadow candidates, 2 APIs (1 undocumented), 4 third parties, PQC ready 0%, 23 changes since the previous scan](images/executive-overview-t2.jpg)

The aggregate risk is the highest open finding's inferred score, using the documented demo
assumptions. PQC ready is 0% because T2's certificates are unassessed or unknown in the twin; the
active recording, scored above, is where PQC detection is measured.
