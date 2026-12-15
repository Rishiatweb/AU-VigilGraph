Synthetic recording for finbank-demo.internal. No real hosts or certificates.
Collected at 2026-12-13T06:00:00+00:00.

* `crtsh/`, `dns/`: CT + DNS discovery, made by `backend/scripts/make_passive_fixture.py`.
* `rdap/`, `ripestat/`, `cloud/`: registration, routing and cloud-range enrichment,
  made by `backend/scripts/make_enrichment_fixture.py`.
* `tls/`, `http/`: active verification (TLS / PQC audit and HTTP fingerprint) of the hosts
  the manifest authorises, made by `backend/scripts/make_active_fixture.py`. The servers
  present the certificates from `crtsh/`. Cookie values are redacted at capture time.
* `api/`: the API extractor's requests from the same run (the NetBanking JavaScript bundle,
  API document probes, a WSDL), one file per URL. The bundle contains a fake hard-coded
  third-party API key on purpose: it stays in the raw recording and must never appear in
  observations or evidence.

Replay offline:

    python -m app.layer1_osint.worker scan --replay demo_twin/recordings/passive-finbank-demo
    python -m app.layer1_osint.worker scan --replay demo_twin/recordings/passive-finbank-demo --verify
