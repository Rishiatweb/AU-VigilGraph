"""Generate synthetic evaluation set v2 (#25) from v1 plus named scenario templates.

    python -m scripts.make_evaluation_v2          # writes demo_twin/evaluation/v2/*.csv

v2 keeps every v1 row unchanged (``case_type = v1``) and adds ten fictional organisations, six
for training and four for evaluation, so organisations never cross the split. Each new row comes
from a named scenario with a fixed label. The label describes who actually operates the host, or
what the environment actually is, as the scenario defines it. It is never computed from the rules
or a model, so the comparison measures them instead of echoing them.

Most templates are deliberate false-positive bait:
* ownership: a partner operating a branded service under the customer's domain, lookalike
  domains, SaaS status and docs pages, brand mentions on unrelated sites, shared-hosting
  neighbours; and the reverse traps, a bank's own service on shared hosting or on a campaign
  domain outside its root;
* environment: product pages that say "test" or "demo", production docs that mention a sandbox,
  a "prod"-named mirror whose header says UAT, renamed portals and contradictory headers.

Every value is invented. Domains use the reserved ``.example`` suffix. Running this twice gives
byte-identical files.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "demo_twin" / "evaluation"
V1, V2 = ROOT / "v1", ROOT / "v2"

TRAIN_GROUPS = ("hazel", "juniper", "larch", "oak", "spruce", "yew")
TEST_GROUPS = ("linden", "poplar", "rowan", "sorrel")

# Each template has separate training and evaluation variants. Held-out organisations get variants
# the training organisations never saw, so a test case is a new instance of the scenario rather
# than a copy of a training row with another organisation name.
#
# (case_type, truth, train variants, test variants); ownership variant:
# (host, registry, tls, domain, network, brand)
OWNERSHIP = [
    ("core_service", "Owned",
     [("netbank", "self", "self", "in", "self", "full"), ("payments", "self", "self", "in", "self", "short")],
     [("ebanking", "self", "-", "in", "self", "full"), ("treasury", "-", "self", "in", "self", "short")]),
    ("own_service_shared_hosting", "Owned",
     [("cards", "self", "self", "in", "shared", "full"), ("loans", "private", "self", "in", "shared", "short")],
     [("mortgage", "self", "-", "in", "shared", "-"), ("savings", "private", "self", "in", "shared", "full")]),
    ("redacted_registry", "Owned",
     [("secure", "private", "self", "in", "self", "-"), ("vault", "private", "-", "in", "self", "full")],
     [("identity", "private", "self", "in", "self", "short"), ("keys", "private", "-", "in", "shared", "-")]),
    ("campaign_domain_outside_root", "Owned",
     [("offers", "self", "self", "out", "shared", "full"), ("rewards", "self", "-", "out", "self", "short")],
     [("promo", "self", "self", "out", "self", "-"), ("events", "-", "self", "out", "shared", "full")]),
    ("partner_operated_under_customer_domain", "NotOwned",
     [("insure", "other", "other", "in", "shared", "full"), ("wealth", "other", "-", "in", "shared", "short")],
     [("pension", "other", "other", "in", "self", "short"), ("travel", "-", "other", "in", "shared", "full")]),
    ("lookalike_domain", "NotOwned",
     [("login-verify", "private", "other", "out", "shared", "full"),
      ("secure-update", "-", "-", "out", "shared", "full")],
     [("account-check", "private", "-", "out", "shared", "short"),
      ("verify-id", "-", "other", "out", "self", "full")]),
    ("saas_status_or_docs", "NotOwned",
     [("status", "other", "other", "out", "shared", "short"), ("docs", "other", "other", "out", "shared", "-")],
     [("uptime", "other", "-", "out", "shared", "short"), ("kb", "private", "other", "out", "shared", "-")]),
    ("brand_mention_only", "NotOwned",
     [("forum", "-", "-", "out", "shared", "short"), ("reviews", "other", "-", "out", "shared", "full")],
     [("blog", "private", "-", "out", "shared", "full"), ("compare", "-", "-", "out", "self", "short")]),
]

# environment variant: (host, title, header)
ENVIRONMENT = [
    ("plain_production", "Production",
     [("banking", "Online banking", ""), ("login", "Secure sign in", "production")],
     [("statements", "Your statements", ""), ("signin", "Customer access", "prod")]),
    ("production_with_test_word", "Production",
     [("test-drive", "Test drive our new card", ""), ("demo", "Book a demo with our team", "")],
     [("testimonials", "What customers say", ""), ("demo-day", "Join our demo day", "")]),
    ("production_docs_mention_sandbox", "Production",
     [("developers", "Developer docs: try the sandbox", ""), ("api-docs", "API reference and sandbox keys", "")],
     [("devhub", "Get sandbox credentials", ""), ("reference", "Sandbox and live endpoints", "")]),
    ("uat_renamed_or_header", "UAT",
     [("portal-new", "Customer portal", "uat"), ("prod-mirror", "Online banking", "uat")],
     [("next", "Online services", "uat"), ("prod-copy", "Account overview", "staging")]),
    ("uat_name", "UAT",
     [("uat-online", "Online services", ""), ("staging-pay", "Payments", "")],
     [("acceptance-cards", "Card services", ""), ("stg-loans", "Loan applications", "")]),
    ("qa", "QA",
     [("qa-mobile", "Mobile API", ""), ("app-review", "Release review", "qa")],
     [("qa-web", "Web regression", ""), ("verify", "Quality checks", "qa")]),
    ("development", "Development",
     [("dev-portal", "Workspace", ""), ("build-7", "Development build", "")],
     [("dev-cards", "Feature branch", ""), ("nightly", "Nightly build", "dev")]),
    ("testing", "Testing",
     [("perf", "Load test harness", ""), ("e2e", "Automated runner", "testing")],
     [("load", "Performance harness", ""), ("smoke", "Smoke tests", "testing")]),
    ("sandbox", "Sandbox",
     [("sandbox-api", "Partner playground", ""), ("api-play", "API playground", "sandbox")],
     [("sandbox-pay", "Try payments", ""), ("try-api", "Developer trial", "sandbox")]),
]

OWNERSHIP_FIELDS = ["split", "group", "host", "registry", "tls", "domain", "network", "brand", "truth", "case_type"]
ENVIRONMENT_FIELDS = ["split", "group", "host", "title", "header", "truth", "case_type"]


def _read(name: str) -> list[dict[str, str]]:
    with (V1 / name).open(encoding="utf-8", newline="") as stream:
        return [dict(row, case_type="v1") for row in csv.DictReader(stream)]


def _groups():
    for split, groups in (("train", TRAIN_GROUPS), ("test", TEST_GROUPS)):
        for i, group in enumerate(groups):
            yield split, group, i


def ownership_rows() -> list[dict[str, str]]:
    rows = _read("ownership.csv")
    for split, group, i in _groups():
        for j, (case_type, truth, train, test) in enumerate(OWNERSHIP):
            variants = train if split == "train" else test
            host, registry, tls, domain, network, brand = variants[(i + j) % len(variants)]
            rows.append({"split": split, "group": group, "host": host, "registry": registry, "tls": tls,
                         "domain": domain, "network": network, "brand": brand, "truth": truth,
                         "case_type": case_type})
    return rows


def environment_rows() -> list[dict[str, str]]:
    rows = _read("environment.csv")
    for split, group, i in _groups():
        for j, (case_type, truth, train, test) in enumerate(ENVIRONMENT):
            variants = train if split == "train" else test
            host, title, header = variants[(i + j) % len(variants)]
            rows.append({"split": split, "group": group, "host": host, "title": title, "header": header,
                         "truth": truth, "case_type": case_type})
    return rows


def render(fields: list[str], rows: list[dict[str, str]]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def files() -> dict[str, str]:
    return {"ownership.csv": render(OWNERSHIP_FIELDS, ownership_rows()),
            "environment.csv": render(ENVIRONMENT_FIELDS, environment_rows())}


if __name__ == "__main__":
    V2.mkdir(parents=True, exist_ok=True)
    for name, text in files().items():
        (V2 / name).write_text(text, encoding="utf-8", newline="\n")
        print(f"{name}: {text.count(chr(10)) - 1} rows")
