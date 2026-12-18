# Reviewing a finding with its evidence

This is the proposed Dev A / Dev B handoff for [#17](https://github.com/Rishiatweb/AU-VigilGraph/issues/17).
Dev A owns the stored observations, graph queries, evidence integrity checks and drift engine.
Dev B owns the findings projection, HTTP response validation and dashboard client.
The existing graph routes from #89 remain the source of graph responses.

## Walkthrough

[The shared example](../../frontend/tests/fixtures/review.json) contains four small responses for the same synthetic review.
Run `python -m scripts.export_review_examples` and `python -m pytest tests/test_review_examples.py` in
`backend/`. In `frontend/`, run `npm test` with Node 24. The Python test compares the checked-in
responses to the original snapshots and hashes. The client test follows the same IDs.

| Step | Request under `/api/v1` | Check |
| --- | --- | --- |
| 1 | `GET /graph/subgraph?scan_id=<T1>` | Start at `login.finbank-demo.internal`. The example keeps its UI component edge and two endpoints. It is marked truncated. |
| 2 | `GET /findings?scan_id=<T1>&offset=0&limit=50` | Select `DEMO-UI-001` on that asset. Its inferred risk is separate from the original observations. |
| 3 | `GET /findings/{finding_id}/evidence?scan_id=<T1>` | Each cited ID resolves to an artifact from that scan, including the component and relationship. The server verifies the payload hash before serving it. |
| 4 | `GET /drift/diff?t1=<T1>&t2=<T2>&category=kev` | The separate T2 entry describes a change in the second snapshot. It does not establish causation or modify the T1 score. |

The client accepts the older fixture's single `properties.evidence_id` and the API's
`properties.evidence_ids` array. It preserves all distinct IDs. The full T1 fixture includes
the organisation and ownership link. The host-rooted subgraph has 35 nodes and 34 edges.
Use the explicit scan ID for historical results. Missing, incomplete and corrupt scans must be
distinguished from a successful empty response.

## Serving the responses

Both findings routes require a completed synthetic FinBank scan. They derive candidates from
the verified observations on each read. The list is sorted by descending score, then finding ID.
`limit` is 1–100 and `offset` starts at zero. The evidence endpoint checks membership in that
scan before returning the original artifacts. A missing scan or finding gives 404. Incomplete,
unverified or unsupported input gives 409. The cumulative graph cannot answer a risk threshold
without a source for its scores. Queries never write observations or analyst decisions.

The two fictional snapshot scenarios use the existing scorer. The public login exposure of
0.8, login criticality of 0.6 (other hosts 0.4), and zero assumed downstream impact are demo
inputs. CVSS and EPSS come from the matching fictional advisory. Risk is inferred, and a candidate
requires analyst review. A scan cannot silently acquire a later snapshot's score or evidence.

## Joint review

Please confirm the example, scan-scoped evidence lookup and pagination with Dev A before closing the handoff.
Source eligibility and retention require the separate #67 decision. Until then use the synthetic
metadata only. Grouped notices (#65) and modeled outcomes (#66) are derived review material.
Neither creates an observation, establishes a compromise, or changes the baseline risk score.
