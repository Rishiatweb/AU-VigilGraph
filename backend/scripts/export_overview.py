"""Render the offline T1 dashboard with the API's code and no raw evidence payloads."""

from pathlib import Path

from app.api.v1.drift import load_cmdb, organisation_key
from app.api.v1.overview import Dashboard, dashboard
from app.schemas import ObservationBatch

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / "frontend/public/overview-t1.json"


def offline() -> Dashboard:
    twin = ROOT / "demo_twin"
    batch = ObservationBatch.model_validate_json((twin / "snapshot_t1_baseline.json").read_bytes())
    cmdb = load_cmdb(twin / "cmdb_inventory.csv") or {}
    return dashboard(batch, cmdb[organisation_key(batch.organisation)])


if __name__ == "__main__":
    TARGET.write_text(offline().model_dump_json(indent=2) + "\n", encoding="utf-8", newline="\n")
