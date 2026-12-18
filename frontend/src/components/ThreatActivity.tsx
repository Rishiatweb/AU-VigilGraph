import type { ThreatLead } from "../api/client"

export function ThreatActivity({ data, onReview }: {
  data: { scan_id: string, as_of: string, expired_notice_count: number, leads: ThreatLead[] },
  onReview: (lead: ThreatLead) => void,
}) {
  const labels: Record<ThreatLead["review_status"], string> = {
    review: "Needs review", corroborated: "Multiple demo origins", stale: "Stale",
    not_evaluated: "Not evaluated", no_direct_match: "No direct match",
  }
  const priorities: Record<ThreatLead["review_priority"], string> = {
    analyst_review: "Analyst review", monitor: "Monitor", no_direct_link: "No direct link",
  }
  return <section className="card threat-activity">
    <div className="section-title">
      <div><h2>Threat activity</h2><p>Synthetic notices · separate from baseline risk</p></div>
      <span className="aside">As of {new Date(data.as_of).toLocaleDateString("en-GB", {timeZone:"UTC", day:"numeric", month:"short"})}</span>
    </div>
    {!data.leads.length && <p className="empty" role="status">
      No eligible threat leads were present at this scan time. Existing baseline findings remain unchanged.
      {data.expired_notice_count > 0 && <small>{data.expired_notice_count} expired notice records omitted.</small>}
    </p>}
    <div className="threat-list">
      {data.leads.map(lead => <article className="threat-lead" key={lead.vendor + ":" + lead.event}>
        <div className="threat-heading">
          <div><b>{lead.vendor}</b><small>{lead.event} · {labels[lead.review_status]}</small></div>
          <span className={"threat-priority " + lead.review_priority}>{priorities[lead.review_priority]}</span>
        </div>
        <p>{lead.recommendation}</p>
        <div className="threat-facts">
          <span>Newest report {lead.newest_report_age_hours === null ? "unknown" :
            Math.floor(lead.newest_report_age_hours / 24) + "d " + lead.newest_report_age_hours % 24 + "h"}</span>
          <span>{lead.current_origins} current origin{lead.current_origins === 1 ? "" : "s"}</span>
          {lead.stale_origins > 0 && <span>{lead.stale_origins} stale origin{lead.stale_origins === 1 ? "" : "s"}</span>}
          {lead.same_origin_notice_count > 0 && <span>{lead.same_origin_notice_count} repeated-origin notice{lead.same_origin_notice_count === 1 ? "" : "s"}</span>}
          <span>Analyst decision {lead.analyst_disposition}</span>
        </div>
        {lead.baseline_findings.map(finding => <div className="threat-baseline" key={finding.finding_id}>
          <span>Baseline risk for {finding.asset_key}</span>
          <b>{finding.risk_score} / 100 · {finding.severity}</b>
        </div>)}
        <details className="threat-evidence">
          <summary>Evidence references</summary>
          <dl>
            <dt>Notice IDs</dt><dd>{lead.notice_evidence_ids.map(ref => <code key={ref}>{ref}</code>)}</dd>
            <dt>Observed asset relationship</dt>
            <dd>{lead.asset_evidence_ids.length ? lead.asset_evidence_ids.map(ref => <code key={ref}>{ref}</code>) : "None"}</dd>
            <dt>Baseline finding</dt>
            <dd>{lead.baseline_findings.flatMap(f => f.evidence_ids).map(ref => <code key={ref}>{ref}</code>)}</dd>
          </dl>
        </details>
        {lead.linked_assets.length > 0 && <button className="threat-review-button" onClick={() => onReview(lead)}>
          Open linked evidence
        </button>}
      </article>)}
    </div>
    {data.expired_notice_count > 0 && data.leads.length > 0 &&
      <p className="threat-expired">{data.expired_notice_count} expired notice records omitted.</p>}
  </section>
}
