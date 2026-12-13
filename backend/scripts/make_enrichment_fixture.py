"""Add synthetic RDAP, RIPEstat and cloud-range answers to the passive demo recording.

    python -m scripts.make_enrichment_fixture [--folder ../demo_twin/recordings/passive-finbank-demo]

Runs the real enricher in ``record`` mode against in-memory registries, on top of a
replay of the existing CT + DNS recording, so the CT/DNS files and their
certificates are left untouched. All data is synthetic (documentation IP ranges,
private-use ASNs); the provider lists contain only the few prefixes the scenario needs.

Scenario:
  * RDAP: FinBank Demo Limited as registrant, registrar, registration/expiry dates
  * 203.0.113.0/24 and 2001:db8:10::/48 announced by AS64500 (FinBank Demo)
  * 198.51.100.0/24 announced by AS64510 (an edge network); answered if a CNAME target's IPs are ever looked up
  * uat-api (203.0.113.20) sits in a synthetic AWS ap-south-1 EC2 range
  * mail (203.0.113.25) sits in a synthetic Cloudflare range (CDN)
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import httpx

from app.layer0_governance.manifest import Scope
from app.layer1_osint.base import SourceMode, read_recording_time
from app.layer1_osint.passive_ct_dns import build_collector
from app.layer1_osint.whois_asn import (
    RANGE_LISTS,
    RDAP_URL,
    RIPESTAT_AS,
    RIPESTAT_NETWORK,
    CloudRangeSource,
    RdapSource,
    RegistryRoutingCollector,
    RipeStatSource,
)
from app.schemas import ScopeManifest

ROOT = "finbank-demo.internal"
DEFAULT_FOLDER = Path(__file__).resolve().parents[2] / "demo_twin" / "recordings" / "passive-finbank-demo"


def vcard(**fields: str) -> list:
    return ["vcard", [["version", {}, "text", "4.0"]] + [[k, {}, "text", v] for k, v in fields.items()]]


RDAP = {
    "objectClassName": "domain",
    "ldhName": ROOT,
    "status": ["client transfer prohibited", "active"],
    "events": [
        {"eventAction": "registration", "eventDate": "2015-04-01T09:30:00Z"},
        {"eventAction": "expiration", "eventDate": "2027-04-01T09:30:00Z"},
        {"eventAction": "last changed", "eventDate": "2026-03-10T11:00:00Z"},
    ],
    "nameservers": [{"objectClassName": "nameserver", "ldhName": "NS1.CLOUDFLARE.COM"},
                    {"objectClassName": "nameserver", "ldhName": "NS2.CLOUDFLARE.COM"}],
    "entities": [
        {"objectClassName": "entity", "roles": ["registrar"], "vcardArray": vcard(fn="Example Registrar, Inc."),
         "entities": [{"objectClassName": "entity", "roles": ["abuse"], "vcardArray": vcard(fn="Abuse Desk")}]},
        {"objectClassName": "entity", "roles": ["registrant"],
         "vcardArray": vcard(fn="Domain Administrator", org="FinBank Demo Limited")},
    ],
}

NETWORK = {
    "203.0.113.5": (["64500"], "203.0.113.0/24"),
    "203.0.113.10": (["64500"], "203.0.113.0/24"),
    "203.0.113.20": (["64500"], "203.0.113.0/24"),
    "203.0.113.25": (["64500"], "203.0.113.0/24"),
    "2001:db8:10::10": (["64500"], "2001:db8:10::/48"),
    "198.51.100.80": (["64510"], "198.51.100.0/24"),
}
AS_HOLDERS = {"AS64500": "FINBANK-DEMO-AS - FinBank Demo Limited", "AS64510": "EDGE-DEMO-AS - Example Edge Networks"}

RANGES = {
    "aws": {"syncToken": "1765600000", "createDate": "2026-12-13-00-00-00",
            "prefixes": [{"ip_prefix": "203.0.113.16/28", "region": "ap-south-1", "service": "EC2",
                          "network_border_group": "ap-south-1"}],
            "ipv6_prefixes": []},
    "gcp": {"syncToken": "1765600000", "creationTime": "2026-12-13T00:00:00", "prefixes": []},
    "oracle": {"last_updated_timestamp": "2026-12-13T00:00:00", "regions": []},
    "cloudflare": {"success": True, "result": {"ipv4_cidrs": ["203.0.113.24/30"], "ipv6_cidrs": []}},
    "fastly": {"addresses": [], "ipv6_addresses": []},
}


def handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url.copy_with(query=None))
    params = dict(request.url.params)
    if url == RDAP_URL.format(domain=ROOT):
        return httpx.Response(200, json=RDAP)
    if url == RIPESTAT_NETWORK:
        asns, prefix = NETWORK.get(params["resource"], ([], None))
        return httpx.Response(200, json={"status": "ok", "data": {"asns": asns, "prefix": prefix}})
    if url == RIPESTAT_AS:
        return httpx.Response(200, json={"status": "ok", "data": {"holder": AS_HOLDERS.get(params["resource"]),
                                                                  "announced": True}})
    for provider, (list_url, _kind) in RANGE_LISTS.items():
        if url == list_url:
            return httpx.Response(200, json=RANGES[provider])
    return httpx.Response(404)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--folder", type=Path, default=DEFAULT_FOLDER)
    args = parser.parse_args(argv)
    collected_at = read_recording_time(args.folder)
    manifest = ScopeManifest(
        manifest_id="fixture", organisation="FinBank Demo", root_domains=[ROOT], cidrs=["203.0.113.0/24"],
        authorised_by="fixture", issued_at=collected_at.replace(year=collected_at.year - 1),
        expires_at=collected_at.replace(year=collected_at.year + 1),
    )
    scope = Scope(manifest)
    base = build_collector(scope, SourceMode.REPLAY, args.folder).collect("scan-enrichment-fixture")
    client = httpx.Client(transport=httpx.MockTransport(handler))
    enricher = RegistryRoutingCollector(
        scope,
        RdapSource(SourceMode.RECORD, args.folder, client=client),
        RipeStatSource(SourceMode.RECORD, args.folder, client=client),
        CloudRangeSource(SourceMode.RECORD, args.folder, client=client),
        now=lambda: collected_at,
    )
    batch = enricher.enrich(base)
    print(f"{len(batch.observations) - len(base.observations)} enrichment observations, stats {enricher.stats}")
    print(json.dumps(sorted(p.name for p in args.folder.glob("*/*.json") if p.parent.name != "dns"), indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
