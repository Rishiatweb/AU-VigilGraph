"""Replay the three fictional applicability cases locally, without an external model or database."""

import asyncio
import json

from app.config import Settings, get_settings
from app.layer3_ai.cve_applicability import ApplicabilityReview, review_order
from app.layer3_ai.llm_gateway import Gateway
from app.layer3_risk.risk_scorer import score_risk
from app.layer3_risk.t1_advisory import match_t1_script
from app.schemas import Finding, Observation, ObservationBatch, RiskInputs, content_hash

CASES = {
    "affected": ("os_matches", "backport_absent", "prerequisite_enabled"),
    "unaffected": ("os_matches", "backport_present", "prerequisite_enabled"),
    "uncertain": ("os_matches", "prerequisite_enabled"),
}


def example(signals: tuple[str, ...]) -> tuple[Finding, ObservationBatch]:
    """Make a separate in-memory scenario from T1. Never edit or ingest the saved snapshot."""
    source = get_settings().twin_dir / "snapshot_t1_baseline.json"
    batch = ObservationBatch.model_validate_json(source.read_bytes())
    match = match_t1_script(batch)
    if match is None:
        raise ValueError("Expected the fictional T1 component and its direct host link")
    advisory = match.advisory
    case_id = "demo-review-" + content_hash(sorted(set(signals)))[:16]
    batch.scan_id = batch.snapshot_id = case_id
    batch.observations = [o for o in batch.observations if o.evidence_id in match.evidence_ids]
    for obs in batch.observations:
        obs.scan_id = case_id
        obs.observation_id = content_hash([case_id, obs.observation_id])
    for signal in sorted(set(signals)):
        payload = dict(synthetic=True, kind="applicability", asset=match.asset, technology_key=advisory.technology_key,
                       advisory_id=advisory.advisory_id, signal=signal)
        batch.observations.append(Observation(
            observation_id=content_hash([case_id, payload]), scan_id=case_id, kind="node", source="twin",
            label="Subdomain", key=match.asset, observed_at=batch.taken_at, confidence=1, evidence_status="Observed",
            raw_evidence={"type": "twin_fixture", "payload": payload},
        ))
    inputs = RiskInputs(exposure=.8, criticality=.6, blast_radius=0, confidence=1,
                        cvss_score=advisory.cvss_score, epss_percentile=advisory.epss_percentile,
                        kev_listed=advisory.kev_listed, kev_floor=.9 if advisory.kev_listed else 0)
    score = score_risk(inputs, evidence_ids=match.evidence_ids)
    finding = Finding(
        finding_id=case_id + "-ui", scan_id=case_id, type="vulnerability", title="Fictional UI component review",
        asset={"label": "Subdomain", "key": match.asset}, cve_id=advisory.advisory_id,
        technology_cpe=advisory.technology_key, risk_score=score.risk_score, risk_inputs=score.inputs,
        evidence_ids=score.evidence_ids, confidence=1, evidence_status="Inferred",
        first_seen=batch.taken_at, last_seen=batch.taken_at,
    )
    return finding, batch


async def main() -> None:
    service = ApplicabilityReview(Gateway(Settings(_env_file=None, llm_enabled=False)))
    results = {}
    for name, signals in CASES.items():
        finding, batch = example(signals)
        results[name] = await service.review(finding, batch)
    print(json.dumps({
        "synthetic": True,
        "cases": {name: result.model_dump(mode="json") for name, result in results.items()},
        "review_order": [result.finding_id for result in review_order(results.values())],
    }, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
