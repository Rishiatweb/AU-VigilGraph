"""#8 (part 1): passive CT + DNS collector, replayed offline from the committed recording."""

import datetime as dt
import os
from pathlib import Path

import httpx
import pytest

from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer0_governance.manifest import Scope
from app.layer1_osint.base import registrable_domain
from app.layer1_osint.passive_ct_dns import (
    CrtShSource,
    DnsSource,
    PassiveCtDnsCollector,
    ReplayMissError,
    build_collector,
    SourceMode,
    dmarc_policy,
    parse_certificate,
    spf_includes,
)
from app.schemas import EdgeType, NodeLabel, ScopeManifest

RECORDING = Path(__file__).resolve().parents[2] / "demo_twin" / "recordings" / "passive-finbank-demo"
ROOT = "finbank-demo.internal"
NOW = dt.datetime(2026, 12, 13, 6, 0, tzinfo=dt.timezone.utc)
SCOPE = Scope(ScopeManifest(
    manifest_id="m", organisation="FinBank Demo", root_domains=[ROOT], cidrs=["203.0.113.0/24"],
    authorised_by="test", issued_at=NOW - dt.timedelta(days=1), expires_at=NOW + dt.timedelta(days=30),
))


def no_network(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"replay must not touch the network: {request.url}")


def collector(room=None, folder=RECORDING):
    return PassiveCtDnsCollector(
        SCOPE,
        CrtShSource(SourceMode.REPLAY, folder, client=httpx.Client(transport=httpx.MockTransport(no_network))),
        DnsSource(SourceMode.REPLAY, folder),
        room=room or ControlRoom(),
        now=lambda: NOW,
    )


@pytest.fixture(scope="module")
def batch():
    return collector().collect("scan-test")


def nodes(batch, label):
    return {o.key: o for o in batch.observations if o.kind == "node" and o.label is label}


def edges(batch, edge_type):
    return [o for o in batch.observations if o.kind == "edge" and o.edge.type is edge_type]


def merged_props(batch, label, key):
    out = {}
    for o in batch.observations:
        if o.kind == "node" and o.label is label and o.key == key:
            out.update(o.properties)
    return out


# --- discovery ------------------------------------------------------------------


def test_in_scope_names_only(batch):
    subs = set(nodes(batch, NodeLabel.SUBDOMAIN))
    assert subs == {f"{h}.{ROOT}" for h in ("www", "netbanking", "uat-api", "legacy", "status", "mail")}
    keys = {o.key for o in batch.observations if o.kind == "node"}
    assert "finbank-demo.partner.example" not in keys  # out-of-scope SAN
    assert not any("@" in k for k in keys)  # e-mail SAN


def test_every_subdomain_owned_by_root(batch):
    owned = {e.edge.to_key for e in edges(batch, EdgeType.OWNS) if e.edge.from_key == ROOT}
    assert owned == set(nodes(batch, NodeLabel.SUBDOMAIN))


def test_ct_history_kept(batch):
    attrs = merged_props(batch, NodeLabel.SUBDOMAIN, f"legacy.{ROOT}")["attributes"]
    assert attrs["ct_first_seen"].startswith("2023-03-01")


# --- certificates ---------------------------------------------------------------------


def test_certificates_parsed_with_expiry_and_unknown_pqc(batch):
    certs = nodes(batch, NodeLabel.TLS_CERTIFICATE)
    assert len(certs) == 5
    assert all(len(k) == 64 for k in certs)
    ov = next(c for c in certs.values() if c.properties["issuer_tier"] == "OV")
    assert ov.properties["subject_org"] == "FinBank Demo Limited"
    assert ov.properties["key_type"] == "RSA" and ov.properties["key_size"] == 2048
    assert ov.properties["not_after"].startswith("2027-06-01")
    assert not any("pqc_status" in c.properties for c in certs.values())  # CT cannot know key exchange
    assert all(c.evidence_id and c.raw_evidence.source_url.startswith("https://crt.sh/?d=") for c in certs.values())


def test_ct_listing_links_names_to_certs_at_lower_confidence(batch):
    links = edges(batch, EdgeType.PROTECTED_BY)
    assert {(e.edge.from_label, e.edge.from_key) for e in links} >= {
        (NodeLabel.ROOT_DOMAIN, ROOT), (NodeLabel.SUBDOMAIN, f"netbanking.{ROOT}")}
    assert {e.confidence for e in links} == {0.6}


# --- DNS ----------------------------------------------------------------------------


def test_resolution_and_ip_edges(batch):
    assert merged_props(batch, NodeLabel.SUBDOMAIN, f"legacy.{ROOT}")["resolves"] is False
    assert merged_props(batch, NodeLabel.SUBDOMAIN, f"netbanking.{ROOT}")["resolves"] is True
    resolved = {(e.edge.from_key, e.edge.to_key, e.properties["record_type"]) for e in edges(batch, EdgeType.RESOLVES_TO)}
    assert (f"netbanking.{ROOT}", "2001:db8:10::10", "AAAA") in resolved
    assert (f"uat-api.{ROOT}", "203.0.113.20", "A") in resolved
    assert nodes(batch, NodeLabel.IP_ADDRESS)["203.0.113.20"].properties == {"version": 4}


def test_cnames_and_dangling_detection(batch):
    cnames = {e.edge.from_key: e for e in edges(batch, EdgeType.CNAME_DELEGATES)}
    status = cnames[f"status.{ROOT}"]
    assert status.edge.to_label is NodeLabel.THIRD_PARTY_VENDOR and status.edge.to_key == "statuspage.io"
    assert status.properties["dangling"] is True
    www = cnames[f"www.{ROOT}"]
    assert www.edge.to_key == "edgekey.net" and www.properties["dangling"] is False


def test_vendor_dependencies_from_dns(batch):
    deps = {(e.edge.to_key, e.properties["discovered_via"][0]) for e in edges(batch, EdgeType.DEPENDS_ON)}
    assert deps == {("cloudflare.com", "ns"), ("outlook.com", "mx"), ("outlook.com", "spf"),
                    ("salesforce.com", "spf"), ("google.com", "txt"), ("microsoft.com", "txt")}


def test_root_domain_mail_posture(batch):
    root = merged_props(batch, NodeLabel.ROOT_DOMAIN, ROOT)
    assert root["nameservers"] == ["ns1.cloudflare.com", "ns2.cloudflare.com"]
    assert root["attributes"] == {"dmarc_policy": "quarantine", "spf_present": True}


# --- replay, determinism, safety ------------------------------------------------------


def test_replay_is_deterministic():
    a = collector().collect("scan-x")
    b = collector().collect("scan-x")
    assert [o.observation_id for o in a.observations] == [o.observation_id for o in b.observations]
    assert len({o.observation_id for o in a.observations}) == len(a.observations)


def test_build_collector_replays_with_recorded_time():
    c = build_collector(SCOPE, SourceMode.REPLAY, RECORDING, room=ControlRoom())
    batch = c.collect("scan-a")
    assert batch.taken_at == NOW
    assert {o.observed_at for o in batch.observations} == {NOW}
    again = build_collector(SCOPE, SourceMode.REPLAY, RECORDING, room=ControlRoom()).collect("scan-a")
    assert batch.observations == again.observations


def test_replay_without_recording_time_fails(tmp_path):
    with pytest.raises(ReplayMissError, match="recording.json"):
        build_collector(SCOPE, SourceMode.REPLAY, tmp_path)


def test_ipv6_only_cname_target_keeps_aaaa_answer_in_evidence(tmp_path):
    import json

    def dns_file(name, rtype, data):
        path = tmp_path / "dns" / f"{name}_{rtype}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    (tmp_path / "crtsh").mkdir()
    (tmp_path / "crtsh" / f"search_{ROOT}.json").write_text(json.dumps([{
        "id": 1, "name_value": f"v6.{ROOT}", "not_before": "2026-12-01T00:00:00", "not_after": "2027-03-01T00:00:00",
    }]), encoding="utf-8")
    (tmp_path / "crtsh" / "cert_1.pem").write_text((RECORDING / "crtsh" / "cert_9100002.pem").read_text(), "utf-8")
    nodata = {"status": "nodata"}
    for rtype in ("NS", "MX", "TXT", "CNAME", "A", "AAAA"):
        dns_file(ROOT, rtype, nodata)
    dns_file(f"_dmarc.{ROOT}", "TXT", nodata)
    dns_file(f"v6.{ROOT}", "CNAME", {"status": "ok", "ttl": 60, "records": ["edge.cdn-v6.example."]})
    dns_file("edge.cdn-v6.example", "A", nodata)
    dns_file("edge.cdn-v6.example", "AAAA", {"status": "ok", "ttl": 60, "records": ["2001:db8::64"]})

    batch = collector(folder=tmp_path).collect("scan-v6")
    node = next(o for o in batch.observations if o.kind == "node" and o.key == f"v6.{ROOT}" and o.source == "dns")
    assert node.properties["resolves"] is True
    assert "IN AAAA 2001:db8::64" in node.raw_evidence.payload


def test_replay_of_missing_recording_fails_loudly(tmp_path):
    with pytest.raises(ReplayMissError):
        collector(folder=tmp_path).collect("scan-y")


def test_halt_stops_collection():
    room = ControlRoom()
    room.halt("test", "analyst")
    with pytest.raises(HaltedError):
        collector(room=room).collect("scan-z")


def test_crtsh_retries_with_backoff_then_succeeds():
    calls, slept = [], []

    def flaky(request):
        calls.append(1)
        return httpx.Response(503) if len(calls) < 3 else httpx.Response(200, text="[]")

    source = CrtShSource(client=httpx.Client(transport=httpx.MockTransport(flaky)), sleep=slept.append)
    assert source.search(ROOT) == []
    assert slept == [5.0, 10.0]


def test_crtsh_gives_up_after_retries():
    source = CrtShSource(client=httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(502))),
                         sleep=lambda s: None)
    with pytest.raises(RuntimeError, match="unavailable"):
        source.search(ROOT)


# --- parsers ----------------------------------------------------------------------------


def test_record_parsers():
    txt = ['"v=spf1 include:_spf.google.com " "include:Mail.Zoho.com -all"', '"other"']
    assert spf_includes(txt) == ["_spf.google.com", "mail.zoho.com"]
    assert dmarc_policy(['"v=DMARC1; p=reject"']) == "reject"
    assert dmarc_policy(['"v=spf1 -all"']) is None
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert registrable_domain("x.finbank-demo.internal") == "finbank-demo.internal"


def test_certificate_parser_handles_committed_pem():
    pem = (RECORDING / "crtsh" / "cert_9100002.pem").read_text(encoding="utf-8")
    parsed = parse_certificate(pem)
    assert parsed["properties"]["key_type"] == "ECDSA" and parsed["properties"]["issuer_tier"] == "DV"
    assert parsed["properties"]["sans"] == [f"uat-api.{ROOT}"]


# --- integration: replay into the running stack ------------------------------------------

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_replayed_scan_survives_ingestion_and_is_idempotent(test_stack):
    from app.layer1_osint.worker import run_passive_scan

    graph, store, manifest_id = test_stack
    scope = Scope(store.get_manifest(manifest_id).manifest)
    first, stats = run_passive_scan(scope, graph, store, scan_id="scan-replay-1",
                                    source_mode=SourceMode.REPLAY, folder=RECORDING)
    status_first = graph.node(NodeLabel.SUBDOMAIN, f"status.{ROOT}")
    second, _ = run_passive_scan(scope, graph, store, scan_id="scan-replay-1",
                                 source_mode=SourceMode.REPLAY, folder=RECORDING)
    status_second = graph.node(NodeLabel.SUBDOMAIN, f"status.{ROOT}")
    assert stats.ct_dns.certificates == 5 and not stats.ct_dns.skipped
    assert stats.enrichment.domains == 1 and not stats.enrichment.skipped
    assert second.new_observations == 0 and second.new_evidence == 0
    assert first.graph == second.graph
    assert status_second["resolves"] is False
    # Replay reuses the recording time, so Neo4j and PostgreSQL agree and last_seen does not move.
    assert status_first["last_seen"] == status_second["last_seen"]
    assert status_second["last_seen"].to_native() == NOW
