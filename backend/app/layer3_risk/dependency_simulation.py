"""Model a synthetic interruption. Never mutate a scan or infer an outage from a lead."""

from typing import Literal

import networkx as nx

from app.schemas import ObservationBatch
from app.schemas.common import Contract

LOGIN = "login.finbank-demo.internal"
PRIMARY = "identity.example"
ALTERNATE = "fallback.example"
SESSION = "simulated-session"
CONTROL = "simulated-public-page"


class Outcome(Contract):
    scenario: Literal["baseline", "outage", "fallback"]
    available: list[str]
    unavailable: list[str]


class Comparison(Contract):
    kind: Literal["simulated"] = "simulated"
    snapshot_id: str
    model: Literal["login-availability/1"] = "login-availability/1"
    evidence_ids: list[str]
    assumptions: list[str]
    outcomes: list[Outcome]


def simulate(batch: ObservationBatch) -> Comparison:
    """Only the login-to-primary relationship is supplied by the T1 fixture."""
    dependencies = [
        obs for obs in batch.observations
        if obs.edge and obs.edge.type == "AUTHENTICATES_VIA"
        and obs.edge.from_label == "Subdomain" and obs.edge.from_key == LOGIN
        and obs.edge.to_label == "ThirdPartyVendor"
        and obs.source == "twin" and obs.evidence_status == "Observed" and obs.confidence > 0
    ]
    if {obs.edge.to_key for obs in dependencies} != {PRIMARY}:
        raise ValueError("Scenario requires the single T1 identity provider")

    # A service is available if any working route reaches the ready state.
    model = nx.DiGraph([(SESSION, LOGIN), (LOGIN, PRIMARY), (PRIMARY, "ready"), (CONTROL, "ready")])
    services = {SESSION, LOGIN, CONTROL}

    def evaluate(scenario, graph):
        reachable = nx.ancestors(graph, "ready")
        return Outcome(scenario=scenario, available=sorted(services & reachable),
                       unavailable=sorted(services - reachable))

    baseline = evaluate("baseline", model)
    model.remove_node(PRIMARY)
    outage = evaluate("outage", model)
    model.add_edges_from([(LOGIN, ALTERNATE), (ALTERNATE, "ready")])
    fallback = evaluate("fallback", model)
    return Comparison(
        snapshot_id=batch.snapshot_id,
        evidence_ids=sorted({obs.evidence_id for obs in dependencies}),
        assumptions=[
            f"{SESSION} requires {LOGIN}. The public control page is independent.",
            f"Only {PRIMARY} fails. All other services remain healthy.",
            f"The hypothetical {ALTERNATE} is independent and failover is immediate.",
        ],
        outcomes=[baseline, outage, fallback],
    )


if __name__ == "__main__":
    from pathlib import Path

    twin = Path(__file__).resolve().parents[3] / "demo_twin"
    batch = ObservationBatch.model_validate_json((twin / "snapshot_t1_baseline.json").read_bytes())
    print(simulate(batch).model_dump_json(indent=2))
