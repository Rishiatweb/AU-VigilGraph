import type { Overview } from "../api/client"
import { SEVERITIES } from "../lib/graph"

function Figure({ value, label, alert }: { value: string | number, label: string, alert?: boolean }) {
  return <div className={alert ? "figure alert" : "figure"}><b>{value}</b><span>{label}</span></div>
}

const STATUS_VAR: Record<string, string> = {
  critical: "var(--critical)", high: "var(--serious)", medium: "var(--warning)", low: "var(--low)", info: "var(--info)",
}

/** Change counts by severity as one bar per row; the label and number carry the meaning, not the colour. */
function SeverityBars({ counts }: { counts: Record<string, number> }) {
  const max = Math.max(1, ...SEVERITIES.map(s => counts[s] ?? 0))
  return <div className="sevbars" role="table" aria-label="Changes by severity">
    {SEVERITIES.map(s => <div className="sevbar" role="row" key={s}>
      <span className={"sev " + s} role="rowheader">{s}</span>
      <div className="track" role="cell" aria-hidden="true">
        {(counts[s] ?? 0) > 0 && <div className="fill" style={{ width: `${((counts[s] ?? 0) / max) * 100}%`, background: STATUS_VAR[s] }} />}
      </div>
      <b role="cell">{counts[s] ?? 0}</b>
    </div>)}
  </div>
}

export function ExecutiveOverview({ overview, onChanges, onFinding }: {
  overview: Overview, onChanges: () => void, onFinding: () => void,
}) {
  const open = Object.values(overview.open_findings_by_severity).reduce((a, b) => a + b, 0)
  const certs = Object.values(overview.pqc_status_counts).reduce((a, b) => a + b, 0)
  const hosts = (overview.asset_counts.RootDomain ?? 0) + (overview.asset_counts.Subdomain ?? 0)
  const risk = overview.aggregate_risk_score
  return <div className="overview">
    <div className="lede">
      <div className={risk >= 50 ? "hero alert" : "hero"}>
        <b>{risk.toFixed(0)}</b>
        <span>risk out of 100: the highest open finding, inferred from the evidence</span>
      </div>
      <div className="figures">
        <Figure value={open} label="open findings" />
        <Figure value={overview.kev_finding_count} label="actively exploited (KEV)" alert={overview.kev_finding_count > 0} />
        <Figure value={overview.cmdb_checked ? overview.shadow_asset_count : "—"}
          label={overview.cmdb_checked ? `of ${hosts} hosts not in the CMDB` : "no CMDB for this organisation"} />
        <Figure value={overview.undocumented_api_count} label={`of ${overview.api_count} APIs undocumented`}
          alert={overview.undocumented_api_count > 0} />
        <Figure value={overview.third_party_count} label="third parties relied on" />
        <Figure value={certs ? `${Math.round(overview.pqc_ready_ratio * 100)}%` : "—"}
          label={certs ? "certificates quantum-ready" : "no certificates observed"} />
      </div>
    </div>
    <div className="columns">
      <section>
        <h3>{overview.previous_scan_id ? `${overview.changes_since_previous} changes since the previous scan` : "First scan"}</h3>
        <p className="hint">{overview.previous_scan_id ? "Counted by urgency. Each change cites its evidence."
          : "There is no earlier scan of this organisation to compare with."}</p>
        {overview.previous_scan_id && <>
          <SeverityBars counts={overview.changes_by_severity} />
          <button className="more" onClick={onChanges}>Read the changes →</button>
        </>}
      </section>
      <section>
        <h3>Fix first</h3>
        <p className="hint">Inferred review items, highest risk first. Applicability still needs an analyst.</p>
        {overview.top_findings.length ? <ol className="ranked">
          {overview.top_findings.map(f => <li key={f.finding_id}><button onClick={onFinding}>
            <span className="score">{f.risk_score.toFixed(0)}</span>
            <span className="what">{f.title} <span className={"sev " + f.severity}>{f.severity}</span></span>
            <span className="where">{f.cve_id} · {f.asset.key}</span>
          </button></li>)}
        </ol> : <p className="empty">No scored findings for this scan.</p>}
      </section>
      <section>
        <h3>Not in the inventory</h3>
        <p className="hint">Hosts the CMDB does not list. A shadow alert also needs an Owned attribution decision.</p>
        {!overview.cmdb_checked ? <p className="empty">No CMDB covers this organisation.</p>
          : overview.shadow_hosts.length ? <ul className="plain">
            {overview.shadow_hosts.map(h => <li key={h}><code className="inline">{h}</code></li>)}</ul>
            : <p className="empty">Every host is listed in the CMDB.</p>}
      </section>
    </div>
  </div>
}
