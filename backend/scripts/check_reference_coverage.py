"""Show what the pinned references can establish, without inspecting any deployment."""

import json
from pathlib import Path

from app.layer3_risk.demo_reference import load_scenario, public_example_bytes
from app.schemas.nodes import normalise_cpe

# Invented examples, deliberately independent of both the public rows and observed asset data.
EXAMPLE_KEYS = (
    "cpe:2.3:a:finbank_demo:ui_components:1.0:*:*:*:*:*:*:*",
    "cpe:2.3:a:finbank_demo:ui_components:1.1:*:*:*:*:*:*:*",
)


def coverage_report(directory: Path | None = None) -> dict:
    """Read the verified scoring snapshot and the separate, exact-product fictional example."""
    snapshot = json.loads(public_example_bytes(directory))
    sources = snapshot["sources"]
    public = []
    for record in snapshot["records"]:
        cve = record["cve_id"]
        metadata = any(record.get(key) for key in ("affected_products", "cpe_match", "configurations"))
        public.append({
            "cve_id": cve,
            "product_metadata": "present" if metadata else "missing",
            "product_match": "not_evaluated" if metadata else "unknown",
            "nvd_modified": record["nvd_modified"],
            "nvd_retrieved_at": sources[cve]["retrieved_at"],
            "epss_date": record["epss_date"],
        })

    scenario = load_scenario(directory)
    examples = [
        {"technology_key": key,
         "product_match": "match" if normalise_cpe(key) == scenario.technology_key else "no_match"}
        for key in EXAMPLE_KEYS
    ]
    return {
        "public_scoring_only": {
            "records": public,
            "first_retrieved_at": sources["first"]["retrieved_at"],
            "kev_catalog_version": sources["cisa"]["catalog_version"],
            "kev_published": sources["cisa"]["published"],
            "kev_retrieved_at": sources["cisa"]["retrieved_at"],
        },
        "fictional_product_example": {
            "synthetic": scenario.synthetic, "advisory_id": scenario.advisory_id,
            "as_of": scenario.as_of.isoformat(), "examples": examples,
        },
    }


if __name__ == "__main__":
    print(json.dumps(coverage_report(), indent=2))
