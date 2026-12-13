"""#8 (part 2): RDAP, ASN and cloud-range enrichment, replayed from the committed recording."""

import datetime as dt
import hashlib
import json
import os
from pathlib import Path

import httpx
import pytest

from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer0_governance.manifest import Scope
from app.layer1_osint.base import ReplayMissError, SourceMode, http_get_text
from app.layer1_osint.passive_ct_dns import build_collector
from app.layer1_osint.whois_asn import CloudRangeSource, build_enricher, parse_rdap_domain, _parse_ranges
from app.schemas import EdgeType, NodeLabel, ScopeManifest

RECORDING = Path(__file__).resolve().parents[2] / "demo_twin" / "recordings" / "passive-finbank-demo"
ROOT = "finbank-demo.internal"
NOW = dt.datetime(2026, 12, 13, 6, 0, tzinfo=dt.timezone.utc)
SCOPE = Scope(ScopeManifest(
    manifest_id="m", organisation="FinBank Demo", root_domains=[ROOT], cidrs=["203.0.113.0/24"],
    authorised_by="test", issued_at=NOW - dt.timedelta(days=1), expires_at=NOW + dt.timedelta(days=30),
))


@pytest.fixture(scope="module")
def batches():
    base = build_collector(SCOPE, SourceMode.REPLAY, RECORDING, room=ControlRoom()).collect("scan-w")
    enricher = build_enricher(SCOPE, SourceMode.REPLAY, RECORDING, room=ControlRoom())
    return base, enricher.enrich(base), enricher


def added(batches):
    base, enriched, _ = batches
    ids = {o.observation_id for o in base.observations}
    return [o for o in enriched.observations if o.observation_id not in ids]


def props(observations, label, key, source=None):
    out = {}
    for o in observations:
        if o.kind == "node" and o.label is label and o.key == key and (source is None or o.source == source):
            out.update(o.properties)
    return out


def test_enrichment_keeps_base_observations_and_adds_new(batches):
    base, enriched, enricher = batches
    assert {o.observation_id for o in base.observations} <= {o.observation_id for o in enriched.observations}
    assert len(added(batches)) == 16
    assert not enricher.stats.skipped
    assert {o.observed_at for o in added(batches)} == {NOW}  # recording time reused


def test_rdap_registration_facts(batches):
    root = props(added(batches), NodeLabel.ROOT_DOMAIN, ROOT, "rdap")
    assert root["registrant_org"] == "FinBank Demo Limited"
    assert root["registrar"] == "Example Registrar, Inc."
    assert root["registered_at"].startswith("2015-04-01") and root["expires_at"].startswith("2027-04-01")
    assert root["nameservers"] == ["ns1.cloudflare.com", "ns2.cloudflare.com"]
    assert root["attributes"]["registrant_redacted"] is False
    rdap_obs = next(o for o in added(batches) if o.source == "rdap")
    assert rdap_obs.raw_evidence.type == "rdap_record" and rdap_obs.raw_evidence.source_url.endswith(ROOT)


def test_rdap_redacted_registrant_flagged():
    data = {"entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["org", {}, "text", "REDACTED FOR PRIVACY"]]]}]}
    parsed = parse_rdap_domain(data)
    assert parsed["registrant_org"] == "REDACTED FOR PRIVACY"
    assert parsed["attributes"]["registrant_redacted"] is True
    assert parse_rdap_domain({}) == {}


def test_asn_nodes_and_announcements(batches):
    new = added(batches)
    asn = props(new, NodeLabel.ASN, "AS64500")
    assert asn["name"].startswith("FINBANK-DEMO-AS")
    announced = {(e.edge.from_key, e.edge.to_key, e.properties["attributes"]["prefix"])
                 for e in new if e.kind == "edge" and e.edge.type is EdgeType.ANNOUNCED_BY}
    assert ("203.0.113.20", "AS64500", "203.0.113.0/24") in announced
    assert ("2001:db8:10::10", "AS64500", "2001:db8:10::/48") in announced
    assert props(new, NodeLabel.IP_ADDRESS, "203.0.113.10", "bgp_asn")["asn"] == "AS64500"


def test_cloud_and_cdn_ranges(batches):
    new = added(batches)
    uat = props(new, NodeLabel.IP_ADDRESS, "203.0.113.20", "cloud_prefix")
    assert uat == {"cloud_provider": "aws", "cloud_region": "ap-south-1", "attributes": {"cloud_service": "EC2"}}
    mail = props(new, NodeLabel.IP_ADDRESS, "203.0.113.25", "cloud_prefix")
    assert mail == {"cdn_provider": "cloudflare"}
    cdn_edges = [e for e in new if e.kind == "edge" and e.edge.type is EdgeType.PROTECTED_BY]
    assert [(e.edge.from_key, e.edge.to_key) for e in cdn_edges] == [("203.0.113.25", "cloudflare.com")]
    assert props(new, NodeLabel.IP_ADDRESS, "203.0.113.10", "cloud_prefix") == {}


def test_cloud_evidence_is_reproducible(batches):
    uat = next(o for o in added(batches) if o.source == "cloud_prefix" and o.key == "203.0.113.20")
    payload = uat.raw_evidence.payload
    aws_text = (RECORDING / "cloud" / "aws.json").read_text(encoding="utf-8")
    assert payload["snapshot"]["sha256"] == hashlib.sha256(aws_text.encode("utf-8")).hexdigest()
    assert payload["snapshot"]["source"] == uat.raw_evidence.source_url
    assert payload["record"] in json.loads(aws_text)["prefixes"]  # the provider's entry, as published
    assert payload["matched_prefix"] == payload["record"]["ip_prefix"]


def test_longest_prefix_wins(tmp_path):
    folder = tmp_path / "cloud"
    folder.mkdir()
    (folder / "aws.json").write_text(json.dumps({"prefixes": [
        {"ip_prefix": "10.0.0.0/8", "region": "GLOBAL", "service": "AMAZON"},
        {"ip_prefix": "10.1.0.0/16", "region": "ap-south-1", "service": "EC2"}]}), encoding="utf-8")
    source = CloudRangeSource(SourceMode.REPLAY, tmp_path, providers=["aws"])
    assert source.match("10.1.2.3").region == "ap-south-1"
    assert source.match("10.9.9.9").region == "GLOBAL"
    assert source.match("192.0.2.1") is None


def test_missing_provider_list_is_skipped_not_fatal(tmp_path):
    source = CloudRangeSource(SourceMode.REPLAY, tmp_path, providers=["gcp"])
    assert source.match("192.0.2.1") is None
    assert source.skipped and "gcp" in source.skipped[0]


@pytest.mark.parametrize(
    ("provider", "data", "expected"),
    [
        ("gcp", {"prefixes": [{"ipv4Prefix": "34.0.0.0/15", "service": "Google Cloud", "scope": "asia-south1"}]},
         [("34.0.0.0/15", "Google Cloud", "asia-south1",
           {"ipv4Prefix": "34.0.0.0/15", "service": "Google Cloud", "scope": "asia-south1"})]),
        ("oracle", {"regions": [{"region": "ap-mumbai-1", "cidrs": [{"cidr": "129.0.0.0/16", "tags": ["OCI"]}]}]},
         [("129.0.0.0/16", "OCI", "ap-mumbai-1",
           {"region": "ap-mumbai-1", "cidr": {"cidr": "129.0.0.0/16", "tags": ["OCI"]}})]),
        ("fastly", {"addresses": ["151.101.0.0/16"], "ipv6_addresses": ["2a04:4e40::/32"]},
         [("151.101.0.0/16", "CDN", None, {"list": "addresses", "value": "151.101.0.0/16"}),
          ("2a04:4e40::/32", "CDN", None, {"list": "ipv6_addresses", "value": "2a04:4e40::/32"})]),
        ("azure", {"values": [{"name": "AzureCloud.centralindia", "properties": {
            "region": "centralindia", "systemService": "", "addressPrefixes": ["20.0.0.0/16"]}}]},
         [("20.0.0.0/16", "AzureCloud.centralindia", "centralindia",
           {"name": "AzureCloud.centralindia", "properties": {"region": "centralindia", "systemService": ""},
            "addressPrefix": "20.0.0.0/16"})]),
    ],
)
def test_provider_list_formats(provider, data, expected):
    assert _parse_ranges(provider, data) == expected


def test_halt_stops_enrichment(batches):
    room = ControlRoom()
    room.halt("test", "analyst")
    with pytest.raises(HaltedError):
        build_enricher(SCOPE, SourceMode.REPLAY, RECORDING, room=room).enrich(batches[0])


def test_unrecorded_lookups_are_reported_not_fatal(tmp_path, batches):
    (tmp_path / "recording.json").write_text(json.dumps({"collected_at": NOW.isoformat()}), encoding="utf-8")
    enricher = build_enricher(SCOPE, SourceMode.REPLAY, tmp_path, room=ControlRoom())
    enriched = enricher.enrich(batches[0])
    assert len(enriched.observations) == len(batches[0].observations)  # a failed lookup asserts nothing
    assert any("rdap" in s for s in enricher.stats.skipped) and any("ripestat" in s for s in enricher.stats.skipped)


def test_failed_routing_lookup_still_applies_cloud_ranges(tmp_path, batches):
    import shutil
    shutil.copytree(RECORDING, tmp_path / "rec")
    (tmp_path / "rec" / "ripestat" / "network_203.0.113.20.json").unlink()
    enricher = build_enricher(SCOPE, SourceMode.REPLAY, tmp_path / "rec", room=ControlRoom())
    new = [o for o in enricher.enrich(batches[0]).observations
           if o.observation_id not in {b.observation_id for b in batches[0].observations}]
    assert any("ripestat 203.0.113.20" in s for s in enricher.stats.skipped)
    assert props(new, NodeLabel.IP_ADDRESS, "203.0.113.20", "bgp_asn") == {}
    assert not [e for e in new if e.kind == "edge" and e.edge.from_key == "203.0.113.20"]
    assert props(new, NodeLabel.IP_ADDRESS, "203.0.113.20", "cloud_prefix")["cloud_provider"] == "aws"


def test_http_get_text_does_not_retry_plain_4xx():
    calls, slept = [], []

    def not_found(request):
        calls.append(1)
        return httpx.Response(404)

    with pytest.raises(RuntimeError, match="404"):
        http_get_text(httpx.Client(transport=httpx.MockTransport(not_found)), "https://rdap.org/domain/x",
                      sleep=slept.append)
    assert (len(calls), slept) == (1, [])


def test_http_get_text_retries_429_then_succeeds():
    calls, slept = [], []

    def limited(request):
        calls.append(1)
        return httpx.Response(429) if len(calls) == 1 else httpx.Response(200, text="ok")

    assert http_get_text(httpx.Client(transport=httpx.MockTransport(limited)), "https://x.test/",
                         sleep=slept.append) == "ok"
    assert slept == [5.0]


# --- integration -------------------------------------------------------------------------

integration = pytest.mark.skipif(os.environ.get("VIGIL_INTEGRATION") != "1", reason="set VIGIL_INTEGRATION=1")


@pytest.mark.integration
@integration
def test_enriched_scan_lands_in_graph(test_stack):
    from app.layer1_osint.worker import run_passive_scan

    graph, store, manifest_id = test_stack
    scope = Scope(store.get_manifest(manifest_id).manifest)
    first, stats = run_passive_scan(scope, graph, store, scan_id="scan-enriched", source_mode=SourceMode.REPLAY,
                                    folder=RECORDING)
    second, _ = run_passive_scan(scope, graph, store, scan_id="scan-enriched", source_mode=SourceMode.REPLAY,
                                 folder=RECORDING)
    assert second.new_observations == 0 and first.graph == second.graph
    uat_ip = graph.node(NodeLabel.IP_ADDRESS, "203.0.113.20")
    assert (uat_ip["asn"], uat_ip["cloud_provider"], uat_ip["cloud_region"]) == ("AS64500", "aws", "ap-south-1")
    root = graph.node(NodeLabel.ROOT_DOMAIN, ROOT)
    assert root["registrant_org"] == "FinBank Demo Limited"
    attributes = json.loads(root["attributes"])  # DNS and RDAP keys side by side
    assert {"spf_present", "dmarc_policy", "registrant_redacted", "rdap_status"} <= attributes.keys()
    assert graph.node(NodeLabel.ASN, "AS64500")["name"].startswith("FINBANK-DEMO-AS")
    assert "ReplayMissError" not in str(stats)
