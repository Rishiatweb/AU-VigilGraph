# Script origins and software in the synthetic twin

The [T2 generator](../../backend/scripts/make_twin_t2.py) and [graph queries](../../backend/app/layer2_graph/queries.py) already distinguish a script supplier from the software it serves. The [T1 advisory matcher](../../backend/app/layer3_risk/t1_advisory.py) follows the same convention for [#62](https://github.com/Rishiatweb/AU-VigilGraph/issues/62).

| Evidence in the twin | Relationship | What it supports |
| --- | --- | --- |
| The login page uses UI Components 1.0 | `Subdomain → RUNS_TECH → Technology` | A direct link to the identified product and version |
| The login page loads a script from a vendor | `Subdomain → LOADS_SCRIPT → ThirdPartyVendor` | Origin, script URL and integrity metadata when present |
| A script supplier loads another supplier's script | `ThirdPartyVendor → LOADS_SCRIPT → ThirdPartyVendor` | A dependency in the T2 chain |
| A supplier runs a component | `ThirdPartyVendor → RUNS_TECH → Technology` | Software associated with that supplier |
| The original T1 snapshot links the login page directly to the component | `Subdomain → LOADS_SCRIPT → Technology` | Read compatibility for the existing fixture |

For new data, record the software and origin separately when both are known. Avoid emitting a second technology link just to mirror the legacy form. A vendor origin alone cannot establish a product, version or affected deployment.

## T1 acceptance example

An observed `finbank_demo:ui_components:1.0` node plus a direct software link from `login.finbank-demo.internal` yields one candidate for the fictional `DEMO-UI-001`. If the legacy link and the new link both appear, retain the sorted union of their evidence IDs and the component evidence ID. Repeated artefacts contribute once. The candidate is independent of observation order.

Only positive-confidence, Observed twin evidence in the same batch is eligible. A different host, a vendor-only relationship, a different component version, an inferred edge or collector data cannot supply the missing link. Public scoring references never participate in this join. The separate T2 dependency query can follow a vendor chain without claiming the host runs the supplier's software.

Run `python -m pytest -q tests/test_t1_advisory.py tests/test_drift.py` from `backend/` with the project dependencies installed.
