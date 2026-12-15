"""#12: curated vendor catalog and how the collectors use it."""

from pathlib import Path

import pytest

from app.layer0_governance.control_room import ControlRoom
from app.layer0_governance.manifest import Scope
from app.layer1_osint.base import SourceMode, registrable_domain
from app.layer1_osint.http_fingerprint import _vendor_props
from app.layer1_osint.passive_ct_dns import _dns_vendor_props, build_collector
from app.layer1_osint.vendor_catalog import PATTERNS, VENDORS, lookup, vendor_props
from app.schemas import NodeLabel, SignedManifest
from app.schemas.nodes import VendorCategory

TWIN = Path(__file__).resolve().parents[2] / "demo_twin"
RECORDING = TWIN / "recordings" / "passive-finbank-demo"


def test_catalog_size_and_categories():
    assert len(VENDORS) >= 150
    assert all(isinstance(category, VendorCategory) for _, category in VENDORS.values())
    assert all(name and name.strip() == name for name, _ in VENDORS.values())
    # Every category the contract offers is represented.
    assert {c for _, c in VENDORS.values()} | {c for _, _, c in PATTERNS} == set(VendorCategory)


def test_keys_are_vendor_keys():
    """Keys must be what the collectors produce, or they would never match."""
    special = {"cdnjs.cloudflare.com"}  # HttpObservationBuilder keeps this public library CDN apart
    for key in VENDORS:
        assert key == key.lower().strip(".")
        if key not in special:
            assert registrable_domain(key) == key, key


@pytest.mark.parametrize(("host", "name", "category"), [
    ("finbank.mail.protection.outlook.com", "Microsoft 365 (Exchange Online)", VendorCategory.EMAIL),
    ("ns-1536.awsdns-00.co.uk", "Amazon Route 53", VendorCategory.DNS),
    ("ns2-02.azure-dns.net", "Azure DNS", VendorCategory.DNS),
    ("bucket.s3.amazonaws.com", "Amazon Web Services", VendorCategory.CLOUD),
    ("login.microsoftonline.com", "Microsoft Entra ID", VendorCategory.AUTH_SSO),
    ("checkout.razorpay.com", "Razorpay", VendorCategory.PAYMENT),
    ("x.myworkdayjobs.com", "Workday", VendorCategory.HR),
    ("static.zdassets.com", "Zendesk", VendorCategory.CRM),
    ("e1234.a.akamaiedge.net", "Akamai", VendorCategory.CDN),
])
def test_lookup_by_registrable_domain(host, name, category):
    assert lookup(registrable_domain(host)) == (name, category)


def test_unknown_vendor_is_not_guessed():
    assert lookup("chatassist-demo.example") is None
    assert lookup("awsdns-x.com") is None  # the pattern needs the numbered label
    assert vendor_props("chatassist-demo.example", "script", None) == {
        "discovered_via": ["script"], "name": "chatassist-demo.example"}
    assert _vendor_props("chatassist-demo.example", "csp") == {"discovered_via": ["csp"],
                                                              "name": "chatassist-demo.example"}
    # A real signal for an unknown vendor is kept.
    assert _vendor_props("chatassist-demo.example", "js_api", "external_api")["category"] == "external_api"


def test_dns_vendor_props():
    assert _dns_vendor_props("outlook.com", "mx", "email") == {
        "discovered_via": ["mx"], "name": "Microsoft 365 (Exchange Online)", "category": "email"}
    assert _dns_vendor_props("salesforce.com", "spf", "email")["category"] == "crm"  # the vendor, not the record
    assert _dns_vendor_props("mail-relay-demo.example", "mx", "email") == {"discovered_via": ["mx"],
                                                                          "category": "email"}
    assert _dns_vendor_props("unknown-demo.example", "cname", None) == {"discovered_via": ["cname"]}


def test_demo_replay_vendors_are_named_and_categorised():
    scope = Scope(SignedManifest.model_validate_json((TWIN / "signed_manifest.json").read_text()).manifest)
    batch = build_collector(scope, SourceMode.REPLAY, RECORDING, room=ControlRoom()).collect("scan-v")
    vendors = {o.key: o.properties for o in batch.observations
               if o.kind == "node" and o.label is NodeLabel.THIRD_PARTY_VENDOR}
    assert vendors["outlook.com"]["category"] == "email" and vendors["salesforce.com"]["category"] == "crm"
    assert vendors["edgekey.net"] == {"discovered_via": ["cname"], "name": "Akamai", "category": "cdn"}
    assert vendors["statuspage.io"]["category"] == "monitoring"
    assert all("category" in props for props in vendors.values())  # every demo vendor is in the catalog
