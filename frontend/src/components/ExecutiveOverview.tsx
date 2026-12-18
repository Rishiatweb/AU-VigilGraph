import type { Overview } from "../api/client"
import { SEVERITIES } from "../lib/graph"

function Tile({ label, value, note, tone }: { label: string, value: string | number, note?: string, tone?: string }) {
  return <div className={"tile " + (tone ?? "")}><small>{label}</small><b>{value}</b>{note && <span>{note}</span>}</div>
}

function severityList(counts: Record<string, number>) {
  return SEVERITIES.filter(s => counts[s]).map(s => `${counts[s]} ${s}`).join(" · ") || "none"
}

export function ExecutiveOverview({ overview, onChanges, onFinding }: {
  overview: Overview, onChanges: () => void, onFinding: () => void,
}) {
  const open = Object.values(overview.open_findings_by_severity).reduce((a, b) => a + b, 0)
  const certs = Object.values(overview.pqc_status_counts).reduce((a, b) => a + b, 0)
  const hosts = (overview.asset_counts.RootDomain ?? 0) + (overview.asset_counts.Subdomain ?? 0)
  return <div className="overview">
    <div className="tiles">
      <Tile label="Aggregate risk" value={overview.aggregate_risk_score.toFixed(1)}
        note="Highest open finding (inferred)" tone={overview.aggregate_risk_score >= 70 ? "bad"
          : overview.aggregate_risk_score >= 40 ? "warn" : ""} />
      <Tile label="Open findings" value={open} note={severityList(overview.open_findings_by_severity)} />
      <Tile label="Actively exploited (KEV)" value={overview.kev_finding_count} tone={overview.kev_finding_count ? "bad" : ""} />
      <Tile label="Shadow candidates" value={overview.cmdb_checked ? overview.shadow_asset_count : "—"}
        note={overview.cmdb_checked ? `of ${hosts} hosts not in the CMDB` : "No CMDB for this organisation"}
        tone={overview.shadow_asset_count ? "warn" : ""} />
      <Tile label="APIs" value={overview.api_count} note={`${overview.undocumented_api_count} undocumented`}
        tone={overview.undocumented_api_count ? "warn" : ""} />
      <Tile label="Third parties" value={overview.third_party_count} />
      <Tile label="PQC ready" value={certs ? `${Math.round(overview.pqc_ready_ratio * 100)}%` : "—"}
        note={certs ? Object.entries(overview.pqc_status_counts).map(([k, v]) => `${v} ${k.replaceAll("_", " ")}`).join(" · ")
          : "No TLS certificates observed"} />
      <Tile label="Changes since previous scan" value={overview.changes_since_previous ?? "—"}
        note={overview.previous_scan_id ? severityList(overview.changes_by_severity) : "First scan of this organisation"} />
    </div>
    <div className="panels">
      <div className="panel">
        <h3>Top findings</h3>
        <p className="hint">Inferred review candidates scored with the documented demo assumptions. Applicability needs analyst review.</p>
        {overview.top_findings.length ? <ol className="top">
          {overview.top_findings.map(f => <li key={f.finding_id}>
            <button onClick={onFinding}><b>{f.risk_score.toFixed(1)}</b> <i className={"sev " + f.severity}>{f.severity}</i>
              {f.title} · {f.cve_id} · <code className="inline">{f.asset.key}</code></button>
          </li>)}
        </ol> : <p>No scored findings for this scan.</p>}
      </div>
      <div className="panel">
        <h3>Shadow candidates</h3>
        <p className="hint">Hosts the CMDB does not list. A drift alert also needs an Owned attribution decision.</p>
        {!overview.cmdb_checked ? <p>No CMDB covers this organisation.</p>
          : overview.shadow_hosts.length ? <ul>{overview.shadow_hosts.map(h => <li key={h}><code className="inline">{h}</code></li>)}</ul>
            : <p>Every host is listed in the CMDB.</p>}
        {overview.previous_scan_id && <button className="more" onClick={onChanges}>See what changed since the previous scan →</button>}
      </div>
    </div>
  </div>
}
