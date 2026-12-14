"""#8 (part 3): TLS handshake and post-quantum readiness audit."""

import base64
import datetime as dt
import os
import shutil
import socket
import subprocess
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.layer0_governance.control_room import ControlRoom, HaltedError
from app.layer0_governance.http_guard import AddressPolicy, HostRateLimiter, ManifestExpiredError, \
    UnresolvableHostError, UnsafeAddressError
from app.layer0_governance.manifest import Scope
from app.layer1_osint.base import ObservationFactory, SourceMode
from app.layer1_osint.passive_ct_dns import parse_certificate
from app.layer1_osint.tls_pqc_auditor import (
    OpenSslProbe,
    TlsAuditor,
    _parse_openssl_version,
    pqc_verdict,
    tls_observations,
)
from app.schemas import EdgeType, NodeLabel, ScopeManifest
from app.schemas.nodes import PqcStatus

NOW = dt.datetime(2026, 12, 14, 6, 0, tzinfo=dt.timezone.utc)
ROOT = "finbank-demo.internal"


def scope(**changes):
    base = dict(manifest_id="m", organisation="FinBank Demo", root_domains=[ROOT], cidrs=["203.0.113.0/24"],
                verification_domains=[ROOT], authorised_by="test",
                issued_at=NOW - dt.timedelta(days=1), expires_at=NOW + dt.timedelta(days=30))
    return Scope(ScopeManifest(**(base | changes)))


# --- verdict rules -----------------------------------------------------------------------

OK13 = {"ok": True, "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384"}
OK12 = {"ok": True, "tls_version": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256"}
ESTABLISHED = ("CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\n"
               "Negotiated TLS1.3 group: X25519MLKEM768\nDONE\n")
ALERT40 = "error:0A000410:SSL routines:ssl3_read_bytes:tls alert handshake failure:...:SSL alert number 40\n"


def probe(rc=0, stdout="", stderr="", **extra):
    return {"ran": True, "timed_out": False, "returncode": rc, "stdout": stdout, "stderr": stderr, **extra}


@pytest.mark.parametrize(("record", "status", "reason"), [
    ({"handshake": OK13, "probe": probe(0, ESTABLISHED)}, PqcStatus.HYBRID_PQC, "mlkem_group_negotiated"),
    ({"handshake": OK13, "probe": probe(1, stderr=ALERT40)}, PqcStatus.CLASSICAL_ONLY,
     "mlkem_offer_rejected_alert_40"),
    # ML-KEM needs TLS 1.3: a server whose best protocol is 1.2 is classical, probe or not.
    ({"handshake": OK12, "probe": {"ran": False, "reason": "not_needed_below_tls13"}}, PqcStatus.CLASSICAL_ONLY,
     "max_protocol_TLSv1.2"),
    ({"handshake": OK13, "probe": probe(1, stderr="Call to SSL_CONF_cmd(-groups, X25519MLKEM768) failed")},
     PqcStatus.UNKNOWN, "openssl_lacks_mlkem"),
    ({"handshake": OK13, "probe": {"ran": True, "timed_out": True}}, PqcStatus.UNKNOWN, "probe_timeout"),
    ({"handshake": OK13, "probe": {"ran": False, "reason": "openssl_not_available"}}, PqcStatus.UNKNOWN,
     "openssl_not_available"),
    ({"handshake": OK13, "probe": probe(1, stderr="read:errno=104 connection reset")}, PqcStatus.UNKNOWN,
     "probe_failed"),
    ({"handshake": OK13, "probe": probe(0, "CONNECTION ESTABLISHED\n")}, PqcStatus.UNKNOWN, "group_not_reported"),
    ({"handshake": {"ok": False, "stage": "connect", "error": "timeout"}}, PqcStatus.UNKNOWN, "no_tls_handshake"),
    # Verification failed but the unverified retry worked: the retry is the served handshake.
    ({"handshake": {"ok": False, "stage": "verify", "error": "self-signed certificate"},
      "handshake_unverified": OK13, "probe": probe(0, ESTABLISHED)}, PqcStatus.HYBRID_PQC, "mlkem_group_negotiated"),
])
def test_pqc_verdict_rules(record, status, reason):
    verdict = pqc_verdict(record)
    assert (verdict.status, verdict.reason) == (status, reason)


def test_openssl_version_parsing():
    assert _parse_openssl_version("OpenSSL 3.5.9 29 Sep 2026 (Library: ...)") == (3, 5)
    assert _parse_openssl_version("OpenSSL 4.1.0 23 Oct 2026") == (4, 1)
    assert _parse_openssl_version("LibreSSL 3.8.2") is None


def test_probe_reports_old_or_missing_openssl(monkeypatch):
    missing = OpenSslProbe(binary=None)
    missing.binary = None
    assert missing.unavailable_reason() == "openssl_not_available"
    old = OpenSslProbe(binary="openssl")
    monkeypatch.setattr(old, "version", lambda: "OpenSSL 3.0.15 3 Sep 2024")
    assert old.unavailable_reason() == "openssl_lacks_mlkem"


def test_probe_command_pins_the_checked_address():
    cmd = OpenSslProbe.command("openssl", "www.example.test", "2001:db8::1", 443)
    assert cmd[cmd.index("-connect") + 1] == "[2001:db8::1]:443"
    assert cmd[cmd.index("-servername") + 1] == "www.example.test"
    assert cmd[cmd.index("-groups") + 1] == "X25519MLKEM768" and "-tls1_3" in cmd


# --- address policy ------------------------------------------------------------------------


def resolver_for(mapping):
    async def resolve(host, port):
        if host not in mapping:
            raise socket.gaierror(f"no such host {host}")
        return mapping[host]
    return resolve


@pytest.mark.anyio
async def test_address_policy():
    policy = AddressPolicy(scope(), resolver_for({
        "pub.finbank-demo.internal": ["8.8.8.8", "2001:4860:4860::8888"],
        "own.finbank-demo.internal": ["203.0.113.20"],
        "mixed.finbank-demo.internal": ["10.0.0.5", "203.0.113.21"],
        "rebind.finbank-demo.internal": ["127.0.0.1"],
        "internal.finbank-demo.internal": ["10.1.2.3", "169.254.169.254"],
    }))
    assert await policy.resolve("pub.finbank-demo.internal") == ["8.8.8.8", "2001:4860:4860::8888"]
    assert await policy.resolve("own.finbank-demo.internal") == ["203.0.113.20"]  # documentation range, in cidrs
    assert await policy.resolve("mixed.finbank-demo.internal") == ["203.0.113.21"]  # private answer dropped
    for host in ("rebind.finbank-demo.internal", "internal.finbank-demo.internal"):
        with pytest.raises(UnsafeAddressError):
            await policy.resolve(host)
    with pytest.raises(UnresolvableHostError):
        await policy.resolve("gone.finbank-demo.internal")


# --- auditor with fake handshakes ------------------------------------------------------------


class Calls:
    def __init__(self, handshakes, probe_result=None):
        self.handshakes = list(handshakes)
        self.log = []
        self.probe_result = probe_result or probe(0, ESTABLISHED)

    def handshake(self, host, ip, port, *, verify):
        self.log.append(("handshake", host, ip, verify))
        return self.handshakes.pop(0)

    async def run(self, host, ip, port):
        self.log.append(("probe", host, ip))
        return self.probe_result


def auditor(calls, *, room=None, events=None, now=lambda: NOW, mapping=None, sc=None, mode=SourceMode.LIVE,
            folder=None):
    probe_ = OpenSslProbe(binary="openssl")
    probe_.run = calls.run
    sc = sc or scope()
    policy = AddressPolicy(sc, resolver_for(mapping or {"www.finbank-demo.internal": ["203.0.113.10"]}))
    return TlsAuditor(sc, room or ControlRoom(), HostRateLimiter(30), policy, mode, folder, probe=probe_,
                      handshake=calls.handshake, on_event=(events.append if events is not None else None), now=now)


@pytest.mark.anyio
async def test_audit_flow_retries_unverified_and_probes_on_tls13():
    calls, events = Calls([{"ok": False, "stage": "verify", "error": "certificate has expired"}, OK13]), []
    record = await auditor(calls, events=events).audit("www.finbank-demo.internal")
    assert [c[0] for c in calls.log] == ["handshake", "handshake", "probe"]
    assert {c[2] for c in calls.log} == {"203.0.113.10"}  # every connection to the checked address
    assert [c[3] for c in calls.log if c[0] == "handshake"] == [True, False]
    assert record["handshake"]["error"] == "certificate has expired" and record["handshake_unverified"]["ok"]
    assert [e.action for e in events] == ["allowed"] * 3 and all(e.method == "TLS" for e in events)


@pytest.mark.anyio
async def test_unreachable_host_gets_one_attempt_and_no_probe():
    calls = Calls([{"ok": False, "stage": "connect", "error": "timeout"}])
    a = auditor(calls)
    await a.audit("www.finbank-demo.internal")
    assert [c[0] for c in calls.log] == ["handshake"]
    assert a.stats.handshakes == 0 and "no handshake" in a.stats.skipped[0]


@pytest.mark.anyio
async def test_tls12_server_is_not_probed():
    calls = Calls([OK12])
    a = auditor(calls)
    record = await a.audit("www.finbank-demo.internal")
    assert [c[0] for c in calls.log] == ["handshake"] and record["probe"]["reason"] == "not_needed_below_tls13"
    assert a.stats.pqc == {"classical_only": 1}


@pytest.mark.anyio
async def test_unsafe_address_is_never_contacted():
    calls, events = Calls([]), []
    a = auditor(calls, events=events, mapping={"www.finbank-demo.internal": ["127.0.0.1"]})
    record = await a.audit("www.finbank-demo.internal")
    assert calls.log == [] and record["error"]["type"] == "UnsafeAddressError"
    assert events[-1].action == "refused"


@pytest.mark.anyio
async def test_out_of_scope_host_is_not_audited():
    calls = Calls([])
    assert await auditor(calls).audit("www.other.example") is None
    assert calls.log == []


@pytest.mark.anyio
async def test_halt_and_expiry_stop_the_audit():
    room = ControlRoom()
    room.halt("test", "analyst")
    with pytest.raises(HaltedError):
        await auditor(Calls([OK13]), room=room).audit("www.finbank-demo.internal")
    with pytest.raises(ManifestExpiredError):
        await auditor(Calls([OK13]), now=lambda: NOW + dt.timedelta(days=60)).audit("www.finbank-demo.internal")


@pytest.mark.anyio
async def test_record_then_replay_without_network(tmp_path):
    calls = Calls([OK13])
    recorded = await auditor(calls, mode=SourceMode.RECORD, folder=tmp_path).audit("www.finbank-demo.internal")
    replay_calls = Calls([])
    replayed = await auditor(replay_calls, mode=SourceMode.REPLAY, folder=tmp_path,
                             mapping={}).audit("www.finbank-demo.internal")
    assert replayed == recorded and replay_calls.log == []


# --- observations --------------------------------------------------------------------------


def make_cert(cn):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(NOW - dt.timedelta(days=1)).not_valid_after(NOW + dt.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def served(der, version="TLSv1.3"):
    return {"ok": True, "tls_version": version, "cipher": "TLS_AES_256_GCM_SHA384",
            "cert_der_b64": base64.b64encode(der).decode()}


def label(host):
    return NodeLabel.ROOT_DOMAIN if host == ROOT else NodeLabel.SUBDOMAIN


def test_observations_keep_endpoint_facts_on_edges_and_weakest_status_on_cert():
    _, cert = make_cert(f"*.{ROOT}")
    der = cert.public_bytes(serialization.Encoding.DER)
    records = {
        f"a.{ROOT}": {"ip": "203.0.113.1", "port": 443, "handshake": served(der), "probe": probe(0, ESTABLISHED)},
        f"b.{ROOT}": {"ip": "203.0.113.2", "port": 443, "handshake": served(der), "probe": probe(1, stderr=ALERT40)},
        f"c.{ROOT}": {"ip": "203.0.113.3", "port": 443, "handshake": {"ok": False, "stage": "verify",
                                                                      "error": "Hostname mismatch"},
                      "handshake_unverified": served(der), "probe": {"ran": True, "timed_out": True}},
    }
    obs = tls_observations(ObservationFactory("s", NOW), records, label, parse_certificate)
    edges = {o.edge.from_key: o.properties["attributes"] for o in obs if o.kind == "edge"}
    assert edges[f"a.{ROOT}"]["pqc_status"] == "hybrid_pqc" and edges[f"a.{ROOT}"]["negotiated_group"] == "X25519MLKEM768"
    assert edges[f"b.{ROOT}"]["pqc_status"] == "classical_only"
    assert "pqc_status" not in edges[f"c.{ROOT}"]  # unknown is never asserted
    assert edges[f"c.{ROOT}"]["cert_valid_for_host"] is False and edges[f"c.{ROOT}"]["verify_error"] == "Hostname mismatch"
    assert all(o.edge.type is EdgeType.PROTECTED_BY for o in obs if o.kind == "edge")
    (cert_node,) = [o for o in obs if o.kind == "node"]
    assert cert_node.properties["pqc_status"] == "classical_only"  # weakest link
    assert "negotiated_group" not in cert_node.properties
    assert cert_node.properties["tls_version"] == "TLSv1.3"
    assert set(cert_node.raw_evidence.payload["served_by"]) == {f"a.{ROOT}", f"b.{ROOT}", f"c.{ROOT}"}


def test_all_unknown_does_not_touch_cert_status():
    _, cert = make_cert(f"x.{ROOT}")
    der = cert.public_bytes(serialization.Encoding.DER)
    records = {f"x.{ROOT}": {"ip": "203.0.113.9", "port": 443, "handshake": served(der),
                             "probe": {"ran": False, "reason": "openssl_not_available"}}}
    (edge, node) = tls_observations(ObservationFactory("s", NOW), records, label, parse_certificate)
    assert "pqc_status" not in node.properties and "pqc_status" not in edge.properties["attributes"]
    assert edge.properties["attributes"]["pqc_reason"] == "openssl_not_available"


# --- real handshakes against local OpenSSL servers ------------------------------------------

OPENSSL = shutil.which("openssl")


def _modern_openssl():
    if not OPENSSL:
        return False
    probe_ = OpenSslProbe(OPENSSL)
    return probe_.unavailable_reason() is None


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def lab(tmp_path):
    key, cert = make_cert("lab.finbank-demo.internal")
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    env = {k: v for k, v in os.environ.items() if k.upper() != "OPENSSL_CONF"}
    servers, ports = [], {}
    for name, extra in {"pqc": [], "classical": ["-groups", "X25519:P-256"], "tls12": ["-tls1_2"]}.items():
        port = _free_port()
        servers.append(subprocess.Popen([OPENSSL, "s_server", "-accept", f"127.0.0.1:{port}", "-cert",
                                         str(tmp_path / "c.pem"), "-key", str(tmp_path / "k.pem"), "-www", *extra],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env))
        ports[name] = port
    for port in ports.values():
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
    yield ports
    for s in servers:
        s.terminate()
        s.wait(timeout=5)


@pytest.mark.anyio
@pytest.mark.skipif(not _modern_openssl(), reason="needs OpenSSL >= 3.5 on PATH")
async def test_real_handshakes_against_local_servers(lab, monkeypatch):
    monkeypatch.setenv("OPENSSL_CONF", r"Z:\does\not\exist.cnf")  # a stale config must not change the probe
    sc = scope(cidrs=["127.0.0.0/8"], verification_cidrs=["127.0.0.0/8"])
    results = {}
    for name, port in lab.items():
        policy = AddressPolicy(sc, resolver_for({"lab.finbank-demo.internal": ["127.0.0.1"]}))
        a = TlsAuditor(sc, ControlRoom(), HostRateLimiter(30), policy, probe=OpenSslProbe(OPENSSL), port=port,
                       now=lambda: NOW)
        record = await a.audit("lab.finbank-demo.internal")
        results[name] = (pqc_verdict(record), record)
    assert results["pqc"][0].status is PqcStatus.HYBRID_PQC and results["pqc"][0].group == "X25519MLKEM768"
    assert results["classical"][0].status is PqcStatus.CLASSICAL_ONLY
    assert results["classical"][0].reason.startswith("mlkem_offer_rejected_alert_")
    assert (results["tls12"][0].status, results["tls12"][0].reason) == (PqcStatus.CLASSICAL_ONLY, "max_protocol_TLSv1.2")
    pqc_record = results["pqc"][1]
    assert pqc_record["handshake"]["ok"] is False and pqc_record["handshake"]["stage"] == "verify"  # self-signed
    assert pqc_record["handshake_unverified"]["cert_der_b64"]
