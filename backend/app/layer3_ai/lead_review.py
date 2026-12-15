"""Offline Phase 4 example. Only fictional notices and direct T1 dependencies."""

from collections import defaultdict
from typing import Literal

from pydantic import AwareDatetime, Field

from app.schemas import ObservationBatch
from app.schemas.common import Contract


class Notice(Contract):
    source: Literal["demo-bulletin", "demo-digest", "demo-review"]
    original_source: Literal["demo-bulletin", "demo-review"]
    evidence_id: str = Field(pattern=r"^demo-[a-z0-9-]+$")
    reported_at: AwareDatetime
    vendor: str = Field(pattern=r"^[a-z0-9-]+\.example$")
    event: str = Field(pattern=r"^scenario-[0-9]+$")
    confidence: float = Field(ge=0, le=1, strict=True)
    synthetic: Literal[True]


class Lead(Contract):
    vendor: str
    event: str
    asset_evidence: dict[str, list[str]]
    notices: list[Notice]
    distinct_origins: int
    disposition: Literal["review", "not_evaluated", "no_direct_match"]


def correlate(batch: ObservationBatch, notices: list[Notice]) -> list[Lead]:
    """Group exact event/vendor matches. Syndication never adds a new origin.

    Known vendors without eligible T1 links are not evaluated. This offline
    fixture applies no notice validity window or retention policy (see #67).
    """
    seen_vendors = set()
    edges = defaultdict(lambda: defaultdict(set))
    for obs in batch.observations:
        edge = obs.edge
        if obs.label == "ThirdPartyVendor":
            seen_vendors.add(obs.key)
        if edge:
            if edge.from_label == "ThirdPartyVendor":
                seen_vendors.add(edge.from_key)
            if edge.to_label == "ThirdPartyVendor":
                seen_vendors.add(edge.to_key)
        if (edge and obs.source == "twin" and obs.evidence_status == "Observed"
                and obs.confidence > 0 and edge.to_label == "ThirdPartyVendor"
                and edge.from_label in {"RootDomain", "Subdomain"}
                and edge.type in {"AUTHENTICATES_VIA", "DEPENDS_ON", "CNAME_DELEGATES"}):
            edges[edge.to_key][edge.from_key].add(obs.evidence_id)

    unique = {}
    for notice in notices:
        if unique.setdefault(notice.evidence_id, notice) != notice:
            raise ValueError("Conflicting reports share an evidence ID")
    grouped = defaultdict(list)
    for notice in unique.values():
        grouped[notice.vendor, notice.event].append(notice)

    leads = []
    for (vendor, event), reports in sorted(grouped.items()):
        links = {host: sorted(ids) for host, ids in sorted(edges[vendor].items())}
        unmatched = "not_evaluated" if vendor in seen_vendors else "no_direct_match"
        leads.append(Lead(
            vendor=vendor, event=event, asset_evidence=links,
            notices=sorted(reports, key=lambda r: (r.reported_at, r.evidence_id)),
            distinct_origins=len({r.original_source for r in reports}),
            disposition="review" if links else unmatched,
        ))
    return leads


if __name__ == "__main__":
    from pathlib import Path

    from pydantic import TypeAdapter

    twin = Path(__file__).resolve().parents[3] / "demo_twin"
    batch = ObservationBatch.model_validate_json((twin / "snapshot_t1_baseline.json").read_bytes())
    notices = TypeAdapter(list[Notice]).validate_json((twin / "demo_notices.json").read_bytes())
    print(TypeAdapter(list[Lead]).dump_json(correlate(batch, notices), indent=2).decode())
