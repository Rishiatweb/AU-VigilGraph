# Public references for the offline demo

Checked 13 December 2026. The [AU Small Finance Bank overview](https://www.au.bank.in/about-us) provides business context for the fictional bank. The page was readable through a web reader. Direct CLI retrieval returned HTTP 403. The ownership and inventory examples in T1 belong to the fictional FinBank Demo.

## Advisory examples

[advisories.json](advisories.json) contains two independent examples for the scoring component. Neither record establishes a software deployment or a finding at AU. Keep these examples separate from asset evidence.

| NVD record | CVSS v3.1 | EPSS percentile (fraction) | CISA KEV membership |
| --- | ---: | ---: | --- |
| [CVE-2021-44228](https://nvd.nist.gov/vuln/detail/CVE-2021-44228) | 10.0 | 1.0 | Listed |
| [CVE-2021-45105](https://nvd.nist.gov/vuln/detail/CVE-2021-45105) | 5.9 | 0.99959 | Absent from this snapshot |

Use the CVE ID to look up the NVD source in `sources`. The score comes from the NVD assessor's CVSS v3.1 base score. [FIRST](https://api.first.org/data/v1/epss?cve=CVE-2021-44228,CVE-2021-45105&date=2026-12-12) supplies both the probability and percentile for December 12. The risk formula uses the percentile, already scaled to 0–1. The [CISA catalog](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) supplies membership and date added for catalog version 2026.12.11.

Each source records its URL, UTC retrieval time and SHA-256 of the downloaded response. The file retains selected fields only. Live responses may change. The SHA-256 of the saved JSON with LF line endings is `502c253b3e99a0d75bdd212bd8896ec065dc3c30564de2f86b01506dc5fa5a33`.

## Offline handoff

Dev B maintains the checked-in examples and offline checks. Dev A can review the source dates and coordinate any refresh separately. Keep source response hashes distinct from the local file digest. The tests verify the local bytes and metadata without fetching upstream responses.

[t1_scenario.json](t1_scenario.json) supplies a fictional advisory and invented scores for the synthetic UI component. Its identifier is local to the demo. No public CVE is assigned to the component. Keep KEV false at T1 so later snapshots can exercise drift.

From `backend/`, run `python -m pytest -q tests/test_advisory_snapshot.py`.
