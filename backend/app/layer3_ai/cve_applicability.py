"""Evidence-bound, review-only decisions for the fictional FinBank UI advisory."""

from collections import OrderedDict
from collections.abc import Iterable

from app.layer3_ai.graph_grounding import SIGNALS, ground_conditions
from app.layer3_ai.llm_gateway import MAX_FACTS, Fact, Gateway, Request
from app.layer3_risk.t1_advisory import ScenarioMatch, match_t1_script
from app.schemas import (
    Applicability, ApplicabilityJudgement, ApplicabilityVerdict, EvidenceStatus, Finding, FindingStatus,
    FindingType, NodeLabel, ObservationBatch, content_hash,
)

RULE_VERSION = "demo-ui-conditions-v1"
MAX_CACHE_ENTRIES = 256


def _facts(batch: ObservationBatch, match: ScenarioMatch) -> list[Fact]:
    """Only observed twin records tied to this asset, product and advisory can prove a condition."""
    facts = {}
    for obs in batch.observations:
        payload = obs.raw_evidence.payload
        if (obs.label != NodeLabel.SUBDOMAIN or obs.key != match.asset or obs.source != "twin"
                or obs.raw_evidence.type != "twin_fixture" or obs.evidence_status != EvidenceStatus.OBSERVED
                or not obs.confidence or not isinstance(payload, dict) or payload.get("synthetic") is not True
                or payload.get("kind") != "applicability" or payload.get("asset") != match.asset
                or payload.get("technology_key") != match.advisory.technology_key
                or payload.get("advisory_id") != match.advisory.advisory_id):
            continue
        signal = payload.get("signal")
        if not isinstance(signal, str) or signal not in SIGNALS:
            raise ValueError("Unknown twin condition")
        facts[obs.evidence_id] = Fact(signal=signal, evidence_id=obs.evidence_id)
    return [facts[key] for key in sorted(facts)]


def _check_candidate(finding: Finding, batch: ObservationBatch) -> ScenarioMatch:
    match = match_t1_script(batch)
    if (match is None or finding.scan_id != batch.scan_id or finding.asset.label != NodeLabel.SUBDOMAIN
            or finding.asset.key != match.asset or finding.type != FindingType.VULNERABILITY
            or finding.technology_cpe != match.advisory.technology_key or finding.cve_id != match.advisory.advisory_id
            or not set(match.evidence_ids) <= set(finding.evidence_ids)):
        raise ValueError("Finding lacks matching twin deployment evidence")
    if finding.status != FindingStatus.OPEN or finding.signoff is not None:
        raise ValueError("Review an open candidate separately from any analyst action")
    return match


class ApplicabilityReview:
    """Reuse judgements, never findings, scores or human decisions. One instance per configured gateway."""

    def __init__(self, gateway: Gateway):
        self.gateway = gateway
        self._cache: OrderedDict[tuple[str, str, str], Applicability] = OrderedDict()

    async def review(self, finding: Finding, batch: ObservationBatch) -> Finding:
        self.gateway.room.check()
        # Revalidate nested IDs and payload hashes, including caller-mutated model instances.
        batch = ObservationBatch.model_validate(batch.model_dump(mode="json"))
        finding = Finding.model_validate(finding.model_dump(mode="json"))
        match = _check_candidate(finding, batch)
        facts = _facts(batch, match)
        ids = sorted(set(match.evidence_ids) | {fact.evidence_id for fact in facts})
        if not set(finding.evidence_ids) <= set(ids):
            raise ValueError("Finding cites evidence outside the twin review")
        cfg = self.gateway.settings
        route = (cfg.llm_provider, cfg.groq_reasoning_model, cfg.openrouter_reasoning_model,
                 cfg.llm_allow_failover) if cfg.llm_enabled else None
        digest = content_hash({"asset": match.asset, "evidence": ids, "conditions": [f.model_dump() for f in facts],
                               "advisory": match.advisory.model_dump(mode="json"), "rules": RULE_VERSION,
                               "route": route})
        key = match.advisory.technology_key, match.advisory.advisory_id, digest
        decision = self._cache.get(key)
        if decision is None:
            decision, cacheable = await self._decide(facts)
            if cacheable:
                self._cache[key] = decision.model_copy(deep=True)
                if len(self._cache) > MAX_CACHE_ENTRIES:
                    self._cache.popitem(last=False)
        else:
            self._cache.move_to_end(key)

        support = [o.confidence for o in batch.observations if o.evidence_id in ids and o.confidence]
        confidence = min(finding.confidence, decision.confidence, *support)
        downrank = (confidence > 0 and decision.verdict == ApplicabilityVerdict.NOT_APPLIES
                    and not finding.risk_inputs.kev_listed)
        result = Finding.model_validate({
            **finding.model_dump(), "applicability": {**decision.model_dump(), "confidence": confidence},
            "evidence_ids": ids,
            "evidence_status": EvidenceStatus.INFERRED,
            "status": FindingStatus.SUPPRESSED if downrank else FindingStatus.OPEN,
            "remediation": "For analyst review only. Confirm the fictional deployment and patch record.",
        })
        self.gateway.audit("applicability", "applicability.reviewed", finding.finding_id,
                           {"evidence_hash": digest, "verdict": decision.verdict.value, "status": result.status.value})
        return result

    async def _decide(self, facts: list[Fact]) -> tuple[Applicability, bool]:
        local = ground_conditions((f.signal, f.evidence_id) for f in facts)
        if local.verdict == ApplicabilityVerdict.UNCERTAIN or not self.gateway.settings.llm_enabled:
            return Applicability(**local.model_dump(), model=RULE_VERSION), True

        # Only complete, consistent categorical evidence can reach the optional gateway.
        if len(facts) > MAX_FACTS:
            return Applicability(verdict="uncertain", confidence=0, preconditions_checked=local.preconditions_checked,
                                 rationale="Review exceeds the model evidence limit. Keep the finding open."), False
        response = await self.gateway.review(Request(task="applicability", facts=facts))
        if response.provider == "offline" or not isinstance(response.answer, ApplicabilityJudgement):
            # Never treat a rejected model response or a transient outage as clearance.
            return Applicability(verdict="uncertain", confidence=0, preconditions_checked=local.preconditions_checked,
                                 rationale="Model review unavailable or unsupported. Keep the finding open.",
                                 prompt_version=response.prompt_version), False
        return Applicability(**response.answer.model_dump(), model=response.model,
                             prompt_version=response.prompt_version), True


def review_order(findings: Iterable[Finding]) -> list[Finding]:
    """Keep every candidate and its numeric risk, with down-ranked findings at the end."""
    return sorted(findings, key=lambda f: (f.status == FindingStatus.SUPPRESSED, -f.risk_score, f.finding_id))
