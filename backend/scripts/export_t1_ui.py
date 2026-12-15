"""Generate the offline dashboard fixture from the checked-in synthetic T1 only."""

from pathlib import Path

from app.schemas import ObservationBatch, SubgraphResponse, node_id

ROOT = Path(__file__).resolve().parents[2]
TWIN = ROOT / "demo_twin"


def export() -> SubgraphResponse:
    """T1 requires one observation per node. Merged snapshots need multi-evidence support."""
    seen = set()
    batch = ObservationBatch.model_validate_json((TWIN / "snapshot_t1_baseline.json").read_bytes())
    nodes, edges = [], []
    for obs in batch.observations:
        if obs.source != "twin":
            raise ValueError("Dashboard fixture must contain only synthetic observations")
        common = dict(confidence=obs.confidence, evidence_status=obs.evidence_status,
                      properties={"evidence_id": obs.evidence_id})
        if obs.edge:
            edge = obs.edge
            edges.append(dict(data=dict(common, id=obs.observation_id, type=edge.type,
                                        source=node_id(edge.from_label, edge.from_key),
                                        target=node_id(edge.to_label, edge.to_key))))
        else:
            identifier = node_id(obs.label, obs.key)
            if identifier in seen:
                raise ValueError(f"Multiple observations for T1 node {identifier}")
            seen.add(identifier)
            nodes.append(dict(data=dict(common, id=identifier, label=obs.label,
                                        key=obs.key, display=obs.key, first_seen=obs.observed_at,
                                        last_seen=obs.observed_at)))
    return SubgraphResponse(elements=dict(nodes=nodes, edges=edges), scan_id=batch.scan_id,
                            generated_at=batch.taken_at)


if __name__ == "__main__":
    target = ROOT / "frontend/public/t1.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(export().model_dump_json(exclude_defaults=True, indent=2) + "\n",
                      encoding="utf8", newline="\n")
