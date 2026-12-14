import csv
import json
from pathlib import Path

from app.schemas import Environment, ObservationBatch

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"


def test_t1_labels_are_separate():
    raw = (TWIN / "snapshot_t1_baseline.json").read_text(encoding="utf8")
    batch = ObservationBatch.model_validate_json(raw)
    labels = json.loads((TWIN / "labels_t1.json").read_text(encoding="utf8"))
    hosts = {o.key for o in batch.observations if o.label in {"RootDomain", "Subdomain"}}
    assert labels.keys() == hosts
    assert {Environment(v) for v in labels.values()} == set(Environment) - {Environment.UNKNOWN}
    assert '"environment"' not in raw
    assert '"registrant_org"' not in raw
    with (TWIN / "cmdb_inventory.csv").open(encoding="utf8") as stream:
        rows = csv.DictReader(stream)
        assert "environment" not in rows.fieldnames
        inventory = {row["key"] for row in rows}
    assert hosts - inventory == {
        f"{name}.finbank-demo.internal" for name in ("archive", "preview", "sandbox-cards")
    }
