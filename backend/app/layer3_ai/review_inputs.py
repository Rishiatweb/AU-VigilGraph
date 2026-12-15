"""Local adapters for #69 and #70. Only categorical summaries reach the gateway."""

from typing import Protocol, Sequence

from app.layer3_ai.llm_gateway import Fact, Request


class Notice(Protocol):
    @property
    def evidence_id(self) -> str: ...
    @property
    def original_source(self) -> str: ...


class Lead(Protocol):
    @property
    def disposition(self) -> str: ...
    @property
    def notices(self) -> Sequence[Notice]: ...
    @property
    def asset_evidence(self) -> dict[str, list[str]]: ...


class Outcome(Protocol):
    @property
    def scenario(self) -> str: ...
    @property
    def available(self) -> Sequence[str]: ...
    @property
    def unavailable(self) -> Sequence[str]: ...


class Comparison(Protocol):
    @property
    def snapshot_id(self) -> str: ...
    @property
    def outcomes(self) -> Sequence[Outcome]: ...


def lead_request(lead: "Lead") -> Request:
    facts = []
    seen = set()
    for notice in lead.notices:
        signal = "duplicate_origin" if notice.original_source in seen else "unverified_mention"
        facts.append(Fact(evidence_id=notice.evidence_id, signal=signal))
        seen.add(notice.original_source)
    for host in sorted(lead.asset_evidence):
        for ref in lead.asset_evidence[host]:
            facts.append(Fact(evidence_id=ref, signal="vendor_match"))
    if not lead.asset_evidence and lead.notices:
        signal = "not_evaluated" if lead.disposition == "not_evaluated" else "no_direct_match"
        facts.append(Fact(evidence_id=lead.notices[0].evidence_id, signal=signal))
    return Request(task="correlation", facts=facts)


def simulation_request(comparison: "Comparison") -> Request:
    outcomes = {item.scenario: item for item in comparison.outcomes}
    baseline, outage, fallback = (outcomes[key] for key in ("baseline", "outage", "fallback"))
    affected = set(baseline.available) & set(outage.unavailable)
    restored = affected & set(fallback.available)
    # The simulation itself is the evidence for an effect. A graph edge alone is not.
    ref = "simulation:" + comparison.snapshot_id
    facts = [Fact(evidence_id=ref, signal="independent_fallback_assumed")]
    if baseline.available:
        facts.append(Fact(evidence_id=ref, signal="baseline_available", count=len(baseline.available)))
    if affected:
        facts.append(Fact(evidence_id=ref, signal="simulated_interruption", count=len(affected)))
    if restored:
        facts.append(Fact(evidence_id=ref, signal="simulated_recovery", count=len(restored)))
    return Request(task="simulation", facts=facts)
