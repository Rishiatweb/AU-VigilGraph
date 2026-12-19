"""#15. All model exchanges, deployment evidence and analyst identities are fictional."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import Mock
from uuid import uuid4

import httpx
import pytest
from app.config import Settings
from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer2_graph.evidence_store import ApprovalAlreadyUsed
from app.layer3_ai.analyst_approval import AnalystApprovals, approval_payload
from app.layer3_ai.cve_applicability import ApplicabilityReview, review_order
from app.layer3_ai.llm_gateway import Gateway
from app.layer3_risk.risk_scorer import score_risk
from app.schemas import Applicability, EvidenceStatus, Finding, RawEvidence, Source
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import ValidationError
from scripts.check_applicability import CASES, example


def service(handler=None, provider="groq", audit=None):
    cfg = Settings(_env_file=None, llm_enabled=handler is not None, llm_provider=provider,
                   llm_allow_failover=False, groq_api_key="test", openrouter_api_key="test", llm_canaries="demo-canary")
    return ApplicabilityReview(Gateway(cfg, room=ControlRoom(), audit=audit or Mock(),
                                       transport=httpx.MockTransport(handler) if handler else None))


@pytest.mark.anyio
async def test_offline_decisions_keep_evidence_scores_and_review_order():
    results = []
    engine = service()
    for name, (verdict, status) in {
        "unaffected": ("not_applies", "suppressed"), "affected": ("applies", "open"), "uncertain": ("uncertain", "open"),
    }.items():
        candidate, batch = example(CASES[name])
        reviewed = await engine.review(candidate, batch)
        assert reviewed.status == status and reviewed.applicability.verdict == verdict
        assert reviewed.evidence_status == reviewed.applicability.evidence_status == "Inferred"
        assert reviewed.risk_score == candidate.risk_score and reviewed.risk_inputs == candidate.risk_inputs
        assert reviewed.evidence_ids == sorted({o.evidence_id for o in batch.observations})
        assert reviewed.remediation.startswith("For analyst review only")
        assert candidate.applicability is None and candidate.status == "open"
        results.append(reviewed)
    ordered = review_order(results)
    assert ordered[-1] == results[0] and len(ordered) == 3


@pytest.mark.anyio
@pytest.mark.parametrize("missing", ["os_matches", "backport_present", "prerequisite_enabled"])
async def test_any_missing_condition_overrides_negative_evidence(missing):
    query = Mock(side_effect=AssertionError("Incomplete evidence must stay local"))
    result = await service(query).review(*example(tuple(s for s in CASES["unaffected"] if s != missing)))
    assert result.status == "open" and result.applicability.verdict == "uncertain"
    unknown = [c for c in result.applicability.preconditions_checked if c.result == "unknown"]
    assert len(unknown) == 1 and not unknown[0].evidence_ids
    query.assert_not_called()


@pytest.mark.anyio
async def test_disputed_conditions_retain_both_citations():
    result = await service().review(*example((*CASES["unaffected"], "backport_absent")))
    assert result.applicability.verdict == "uncertain"
    patch = next(c for c in result.applicability.preconditions_checked if c.precondition == "backport")
    assert patch.result == "unknown" and len(patch.evidence_ids) == 2


@pytest.mark.anyio
@pytest.mark.parametrize("attribute", ["source", "host", "technology", "advisory", "inferred"])
async def test_unrelated_proof_is_excluded(attribute):
    candidate, batch = example(CASES["unaffected"])
    obs = next(o for o in batch.observations if o.raw_evidence.payload.get("signal") == "backport_present")
    if attribute == "source":
        obs.source = Source.HTTP_FINGERPRINT
    elif attribute == "host":
        obs.key = "other.finbank-demo.internal"
    elif attribute == "inferred":
        obs.evidence_status = EvidenceStatus.INFERRED
    else:
        key = "technology_key" if attribute == "technology" else "advisory_id"
        obs.raw_evidence = RawEvidence(type="twin_fixture", payload={**obs.raw_evidence.payload, key: "other"})
    result = await service().review(candidate, batch)
    assert result.applicability.verdict == "uncertain" and obs.evidence_id not in result.evidence_ids


@pytest.mark.anyio
async def test_mismatched_findings_and_mutated_evidence_rejected():
    candidate, batch = example(CASES["affected"])
    for change in [{"scan_id": "other"}, {"cve_id": "other"}, {"technology_cpe": "other"},
                   {"evidence_ids": ["unknown"]}]:
        with pytest.raises(ValueError, match="deployment evidence"):
            await service().review(candidate.model_copy(update=change), batch)
    with pytest.raises(ValueError, match="outside"):
        await service().review(candidate.model_copy(update={"evidence_ids": [*candidate.evidence_ids, "fake"]}), batch)
    batch.observations[-1].raw_evidence.payload["signal"] = "os_differs"
    with pytest.raises(ValidationError, match="content_hash"):
        await service().review(candidate, batch)


@pytest.mark.anyio
async def test_cached_decision_respects_current_confidence():
    candidate, batch = example(CASES["unaffected"])
    engine = service()
    assert (await engine.review(candidate, batch)).status == "suppressed"
    batch.observations[-1].confidence = .3
    assert (await engine.review(candidate, batch)).applicability.confidence == .3
    assert (await engine.review(candidate.model_copy(update={"confidence": 0}), batch)).status == "open"


@pytest.mark.anyio
async def test_provider_limit_does_not_truncate_evidence():
    candidate, batch = example(CASES["unaffected"])
    original = batch.observations[-1]
    for i in range(32):
        extra = original.model_copy(deep=True)
        extra.observation_id = f"extra-{i}"
        extra.raw_evidence = RawEvidence(type="twin_fixture", payload={**original.raw_evidence.payload, "copy": i})
        batch.observations.append(extra)
    handle = Mock()
    result = await service(handle).review(candidate, batch)
    assert result.status == "open" and result.applicability.verdict == "uncertain"
    assert len(result.evidence_ids) == len(batch.observations)
    handle.assert_not_called()


def answer(request, fault=None):
    body = json.loads(request.content)
    assert "finbank" not in request.content.decode().lower() and "tools" not in body
    facts = json.loads(body["messages"][1]["content"])["facts"]
    refs = {f["signal"]: f["evidence_id"] for f in facts}
    assert set(refs.values()) == {"E1", "E2", "E3"}
    checks = []
    for signal, alias in refs.items():
        condition = signal.split("_")[0]
        result = "not_met" if signal == "backport_present" else "met"
        checks.append(dict(precondition=condition, result=result, evidence_ids=[alias], note=None))
    verdict = "not_applies" if "backport_present" in refs else "applies"
    data = dict(verdict=verdict, confidence=.9, rationale=verdict, preconditions_checked=checks)
    if fault == "swapped":
        checks[0]["evidence_ids"], checks[1]["evidence_ids"] = checks[1]["evidence_ids"], checks[0]["evidence_ids"]
    elif fault == "invented":
        checks[0]["evidence_ids"] = ["E404"]
    elif fault == "missing":
        checks.pop()
    elif fault == "verdict":
        data.update(verdict="applies", rationale="applies")
    elif fault == "text":
        data["rationale"] = "invented.example was affected"
    elif fault == "signoff":
        data["analyst_signoff"] = "pretend"
    elif fault == "note":
        checks[0]["note"] = "invented.example"
    return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(data)}}]})


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["groq", "openrouter"])
async def test_cache_uses_evidence_not_order_and_never_reuses_a_finding(provider):
    handle = Mock(side_effect=answer)
    engine = service(handle, provider)
    candidate, batch = example(CASES["affected"])
    first = await engine.review(candidate, batch)
    assert first.applicability.verdict == "applies" and first.applicability.prompt_version == "cve_filter_v2"
    first.applicability.preconditions_checked.clear()
    batch.observations.reverse()
    again = await engine.review(candidate.model_copy(update={"finding_id": "other-id"}), batch)
    assert again.finding_id == "other-id" and len(again.applicability.preconditions_checked) == 3
    assert handle.call_count == 1
    assert all(set(c.evidence_ids) <= set(again.evidence_ids) for c in again.applicability.preconditions_checked)
    changed = await engine.review(*example(CASES["unaffected"]))
    assert handle.call_count == 2 and changed.status == "suppressed"
    engine.gateway.room.halt("test", "test")
    with pytest.raises(HaltedError):
        await engine.review(candidate, batch)


@pytest.mark.anyio
@pytest.mark.parametrize("fault", ["swapped", "invented", "missing", "verdict", "text", "signoff", "note"])
async def test_rejected_claim_is_audited_and_not_cached(fault):
    audit = Mock()
    handle = Mock(side_effect=lambda req: answer(req, fault))
    engine = service(handle, audit=audit)
    candidate, batch = example(CASES["unaffected"])
    result = await engine.review(candidate, batch)
    assert result.applicability.verdict == "uncertain" and result.status == "open"
    assert result.signoff is None and "invented.example" not in result.model_dump_json()
    assert any(call.args[1] == "llm.unsupported_claim" for call in audit.call_args_list)
    assert "invented.example" not in str(audit.call_args_list)
    handle.side_effect = answer
    assert (await engine.review(candidate, batch)).status == "suppressed"
    assert handle.call_count == 2


def listed(candidate):
    inputs = candidate.risk_inputs.model_copy(update={"kev_listed": True, "kev_floor": .9})
    score = score_risk(inputs, evidence_ids=candidate.evidence_ids)
    return Finding.model_validate({**candidate.model_dump(), "risk_inputs": score.inputs,
                                   "risk_score": score.risk_score, "severity": score.severity})


@pytest.mark.anyio
async def test_signed_approval_cannot_be_forged_replayed_on_changed_evidence_or_cached():
    candidate, batch = example(CASES["unaffected"])
    engine = service()
    assert (await engine.review(candidate, batch)).status == "suppressed"
    pending = await engine.review(listed(candidate), batch)
    assert pending.status == "open" and pending.signoff is None
    analyst = Ed25519PrivateKey.generate()
    store = Mock()
    approvals = AnalystApprovals({"analyst-a": analyst.public_key()}, store)
    reason = "Reviewed the fictional patch evidence"
    signature = analyst.sign(approval_payload(pending, "analyst-a", reason))
    kwargs = dict(analyst_id="analyst-a", reason=reason, signature=signature)
    with pytest.raises(PermissionError):
        approvals.suppress(pending, **(kwargs | {"analyst_id": "untrusted"}))
    for change in [{"finding_id": "different"}, {"evidence_ids": ["other"]}, {"scan_id": "other"}]:
        with pytest.raises(InvalidSignature):
            approvals.suppress(pending.model_copy(update=change), **kwargs)
    with pytest.raises(InvalidSignature):
        approvals.suppress(pending, **(kwargs | {"signature": b"invalid"}))
    incomplete = pending.model_copy(deep=True)
    incomplete.applicability.preconditions_checked.pop()
    incomplete_sig = analyst.sign(approval_payload(incomplete, "analyst-a", reason))
    with pytest.raises(ValueError, match="missing prerequisite"):
        approvals.suppress(incomplete, **(kwargs | {"signature": incomplete_sig}))
    store.audit.assert_not_called()
    store.audit.return_value = None
    with pytest.raises(RuntimeError, match="receipt"):
        approvals.suppress(pending, **kwargs)
    store.audit.return_value = 42
    result = approvals.suppress(pending, **kwargs)
    assert result.status == "suppressed" and result.signoff.audit_event_id == "42"
    assert result.signoff.finding_id == pending.finding_id and result.signoff.analyst_id == "analyst-a"
    assert result.evidence_ids == pending.evidence_ids and result.risk_score == pending.risk_score >= 27
    assert result.applicability.evidence_status == "Inferred"
    assert (await engine.review(listed(candidate), batch)).status == "open"
    with pytest.raises(ValueError):
        approvals.suppress(result, **kwargs)


def test_inference_cannot_claim_verified_status():
    with pytest.raises(ValidationError):
        Applicability(verdict="applies", confidence=1, evidence_status="Verified", rationale="Invented")


@pytest.mark.integration
@pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")
@pytest.mark.anyio
async def test_signed_suppression_receipt_points_to_append_only_audit(test_stack):
    _, store, _ = test_stack
    candidate, batch = example(CASES["unaffected"])
    pending = await service(audit=store.audit).review(listed(candidate), batch)
    key = Ed25519PrivateKey.generate()
    reason = "Verified the synthetic backport"
    signature = key.sign(approval_payload(pending, "analyst-b", reason))
    result = AnalystApprovals({"analyst-b": key.public_key()}, store).suppress(
        pending, analyst_id="analyst-b", reason=reason, signature=signature)
    with store._connect() as conn:
        row = conn.execute("SELECT actor, action, target, detail FROM audit_log WHERE audit_id=%s",
                           (int(result.signoff.audit_event_id),)).fetchone()
    assert row[:3] == ("analyst-b", "finding.suppress", result.finding_id)
    assert row[3]["signoff_id"] == result.signoff.signoff_id
    with pytest.raises(ApprovalAlreadyUsed):
        AnalystApprovals({"analyst-b": key.public_key()}, store).suppress(
            pending, analyst_id="analyst-b", reason=reason, signature=signature)


@pytest.mark.integration
@pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")
@pytest.mark.anyio
async def test_only_one_concurrent_receipt_and_reopening_needs_a_new_decision(test_stack):
    _, store, _ = test_stack
    candidate, batch = example(CASES["unaffected"])
    original = await service().review(listed(candidate), batch)
    key = Ed25519PrivateKey.generate()
    ids = {"analyst": key.public_key()}
    inputs = {"analyst_id": "analyst", "reason": "Confirmed fictional patch", "decision_id": uuid4()}
    signature = key.sign(approval_payload(original, **inputs))
    barrier = Barrier(2)

    def submit():
        barrier.wait(timeout=10)
        try:
            return AnalystApprovals(ids, store).suppress(original, **inputs, signature=signature)
        except ApprovalAlreadyUsed:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit) for _ in range(2)]
        winner, = [r for future in futures if (r := future.result()) is not None]
    with store._connect() as conn:
        assert conn.execute("SELECT count(*) FROM audit_log WHERE action='finding.suppress'").fetchone() == (1,)

    store.ensure_schema()
    reopened = AnalystApprovals(ids, store)
    with pytest.raises(ApprovalAlreadyUsed):
        reopened.suppress(original, **inputs, signature=signature)
    inputs["decision_id"] = uuid4()
    with pytest.raises(InvalidSignature):
        reopened.suppress(original, **inputs, signature=signature)
    fresh = key.sign(approval_payload(original, **inputs))
    second = reopened.suppress(original, **inputs, signature=fresh)
    assert second.signoff.signoff_id != winner.signoff.signoff_id


@pytest.mark.integration
@pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")
def test_upgrade_preserves_duplicate_legacy_receipts_and_keeps_them_consumed(test_stack):
    _, store, _ = test_stack
    with store._connect() as conn:
        for _ in range(2):
            conn.execute("""INSERT INTO audit_log (actor, action, detail)
                            VALUES ('analyst', 'finding.suppress', '{"signoff_id":"past"}')""")
    store.ensure_schema()
    store.ensure_schema()
    store.wipe(keep_audit=True)
    with pytest.raises(ApprovalAlreadyUsed):
        store.audit("analyst", "finding.suppress", detail={"signoff_id": "past"})
    with store._connect() as conn:
        assert conn.execute("SELECT count(*) FROM audit_log WHERE action='finding.suppress'").fetchone() == (2,)
        assert conn.execute("SELECT count(*) FROM consumed_signoffs").fetchone() == (1,)
