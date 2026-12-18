import type { DashboardData } from "../api/client"
import { Icon } from "./Icon"

export function snapshotDate(iso: string) {
  return new Date(iso).toLocaleDateString("en-GB", {
    timeZone: "UTC", day: "numeric", month: "short", year: "numeric",
  })
}

function Gauge({ score }: { score: number | null }) {
  const color = score === null ? "none" : score >= 60 ? "#d85c49" : score >= 40 ? "#e99a34" : "#0b9b81"
  return <svg viewBox="0 0 80 48" className="gauge" aria-hidden="true">
    <path d="M7 40a33 33 0 0 1 66 0" fill="none" stroke="#e5ebee" strokeWidth="7" strokeLinecap="round"/>
    <path d="M7 40a33 33 0 0 1 66 0" pathLength="100" strokeDasharray={`${score ?? 0} 100`}
      fill="none" stroke={color} strokeWidth="7" strokeLinecap="round"/>
    <path d="M40 40 17 40" stroke="#24364b" strokeWidth="2.5" strokeLinecap="round"
      transform={`rotate(${(score ?? 0) * 1.8} 40 40)`}/>
    <circle cx="40" cy="40" r="4" fill="#24364b"/>
  </svg>
}

export function ExecutiveOverview({ data, onRisk, onMissing }: {
  data: DashboardData, onRisk: (id: string) => void, onMissing: () => void,
}) {
  const { overview: m, top_findings: top, drift } = data
  const hosts = (m.asset_counts.RootDomain ?? 0) + (m.asset_counts.Subdomain ?? 0)
  const risk = m.aggregate_risk_score
  const ratio = m.pqc_ready_ratio
  const count = Object.values(m.open_findings_by_severity).reduce((a,b) => a + b, 0)
  return <>
    <div className="metrics">
      <div className="card metric">
        <div className="metric-label">Aggregate risk</div>
        <div className="number">{risk === null ? "—" : Number(risk.toFixed(1))}<small> / 100</small></div>
        <Gauge score={risk} />
        <p>Mean of each scored asset’s top risk</p>
      </div>
      <div className="card metric">
        <div className="metric-label">Hosts</div>
        <div className="number">{hosts}</div><span className="metric-icon"><Icon name="layers" size={22}/></span>
        <p>{m.exposed_non_production_count} non-production · {m.api_count} {m.api_count === 1 ? "API" : "APIs"}</p>
      </div>
      <button className="card metric missing" onClick={onMissing}>
        <div className="metric-label">Shadow candidates <Icon name="chevron" size={14}/></div>
        <div className="number">{m.shadow_asset_count ?? "—"}</div>
        <span className="metric-icon"><Icon name="eye" size={22}/></span>
        <p>{m.shadow_asset_count === null ? "No matching CMDB" : "Hosts missing from the CMDB"}</p>
      </button>
      <div className="card metric pqc">
        <div className="metric-label">PQC readiness</div>
        <div className={ratio === null ? "number unknown" : "number"}>
          {ratio === null ? "Unknown" : Math.round(100 * ratio) + "%"}
        </div>
        <span className="metric-icon"><Icon name="shield" size={22}/></span>
        <p>{data.measured_hosts} of {data.tls_hosts} TLS hosts measured</p>
      </div>
    </div>
    <div className="summary-pair">
      <section className="card summaries">
        <div className="section-title"><h2>Top risks</h2><span className="badge">{count} open</span></div>
        {top.length === 0 && <p>No scored findings in this scan.</p>}
        {top.map(item => <button key={item.finding_id} className="risk-row" onClick={() => onRisk(item.finding_id)}>
          <span className={"score " + item.severity}>{Number(item.risk_score.toFixed(1))}</span>
          <span className="summary-text"><b>{item.title}</b><small>{item.asset.key} · {item.cve_id}</small></span>
          <span className={"pill " + item.severity}>{item.severity}</span><Icon name="chevron"/>
        </button>)}
      </section>
      <section className="card summaries">
        <div className="section-title"><h2>Recent changes</h2>
          <span className="aside">{drift ? m.changes_last_24h === null ? "Snapshot comparison" : "Within 24 hours" : "Baseline"}</span>
        </div>
        {drift ? <>
          <p>{snapshotDate(drift.t1_taken_at)} – {snapshotDate(drift.t2_taken_at)} · {drift.changes.length} changes</p>
          <ol className="changes">{drift.changes.slice(0, 10).map((change, i) =>
            <li key={i}><span className={"pill " + change.severity}>{change.category}</span>{change.title}</li>
          )}</ol>
        </> : <div className="baseline">
          <span className="metric-icon"><Icon name="clock" size={20}/></span>
          <div className="summary-text"><b>Baseline captured</b><small>Select two stored scans to compare changes.</small></div>
        </div>}
      </section>
    </div>
  </>
}
