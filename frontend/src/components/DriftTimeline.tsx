import { useEffect, useMemo, useState } from "react"
import { loadDrift, type Drift, type ScanItem } from "../api/client"
import { SEVERITIES } from "../lib/graph"

/** Completed scans of one organisation along a timeline, and the factual changes between two of them. */
export function DriftTimeline({ scans, scanId }: { scans: ScanItem[], scanId: string }) {
  const current = scans.find(s => s.scan_id === scanId)
  const series = useMemo(() => scans
    .filter(s => s.status === "completed" && s.taken_at && s.organisation === current?.organisation)
    .sort((a, b) => a.taken_at!.localeCompare(b.taken_at!)), [scans, current])
  const index = series.findIndex(s => s.scan_id === scanId)
  const [base, setBase] = useState<string | null>(index > 0 ? series[index - 1].scan_id : null)
  const [diff, setDiff] = useState<Drift>()
  const [error, setError] = useState<string>()
  const [minimum, setMinimum] = useState("medium")
  const [category, setCategory] = useState("")

  useEffect(() => setBase(index > 0 ? series[index - 1].scan_id : null), [scanId, series.length])
  useEffect(() => {
    if (!base) return
    const request = new AbortController()
    setDiff(undefined)
    setError(undefined)
    loadDrift(base, scanId, request.signal).then(setDiff).catch(e => { if (!request.signal.aborted) setError(e.message) })
    return () => request.abort()
  }, [base, scanId])

  if (!current) return <p>Scan not found in the scan list.</p>
  const floor = SEVERITIES.indexOf(minimum as typeof SEVERITIES[number])
  const changes = (diff?.changes ?? []).filter(c => SEVERITIES.indexOf(c.severity as typeof SEVERITIES[number]) <= floor
    && (!category || c.category === category))
  return <div className="drift">
    <ol className="timeline" aria-label="Scan timeline">
      {series.map(s => <li key={s.scan_id} className={s.scan_id === scanId ? "current" : s.scan_id === base ? "base" : ""}>
        <button disabled={s.scan_id === scanId || s.taken_at! > current.taken_at!} onClick={() => setBase(s.scan_id)}
          title={s.scan_id}>
          <b>{new Date(s.taken_at!).toLocaleDateString("en-GB", { timeZone: "UTC" })}</b>
          <span>{s.scan_id === scanId ? "this scan" : s.taken_at! > current.taken_at! ? "later scan"
            : s.scan_id === base ? "compared with" : "compare"}</span>
        </button>
      </li>)}
    </ol>
    {!base ? <p>This is the organisation's first completed scan; there is nothing earlier to compare.</p> : <>
      <div className="tools">
        <select aria-label="Minimum severity" value={minimum} onChange={e => setMinimum(e.target.value)}>
          {SEVERITIES.map(s => <option key={s} value={s}>{s} and above</option>)}
        </select>
        <select aria-label="Category" value={category} onChange={e => setCategory(e.target.value)}>
          <option value="">All categories</option>
          {Object.keys(diff?.summary ?? {}).map(c => <option key={c} value={c}>{c.replaceAll("_", " ")} ({diff!.summary[c]})</option>)}
        </select>
        {diff && <span className="hint">{diff.changes.length} changes in total</span>}
      </div>
      {error && <p role="alert">Could not compare the scans: {error}</p>}
      {!diff && !error && <p role="status">Comparing scans…</p>}
      {diff && <ul className="changes">
        {changes.map((c, i) => <li key={i}>
          <i className={"sev " + c.severity}>{c.severity}</i>
          <span className="badge">{c.change_type}</span>
          <span>{c.title}</span>
          <small>{c.category.replaceAll("_", " ")} · {c.evidence_ids.length} evidence</small>
        </li>)}
        {!changes.length && <li className="empty">No changes at this severity.</li>}
      </ul>}
      <p className="hint">Changes state what differs between two snapshots, not why it changed.</p>
    </>}
  </div>
}
