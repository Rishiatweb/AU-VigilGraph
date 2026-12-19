import { useEffect, useState } from "react"
import { loadEvidence, loadFindings, type Evidence, type Finding } from "../api/client"

function Artifacts({ item }: { item: Finding }) {
  const [rows, setRows] = useState<Evidence[]>()
  const [failed, fail] = useState(false)
  useEffect(() => {
    const request = new AbortController()
    loadEvidence(item, request.signal).then(setRows).catch(() => {
      if (!request.signal.aborted) fail(true)
    })
    return () => request.abort()
  }, [item])
  if (failed) return <p role="alert">Evidence unavailable for this finding.</p>
  if (!rows) return <p role="status">Loading evidence…</p>
  return <div className="artifacts">
    {item.remediation && <p>{item.remediation}</p>}
    {rows.map((row, i) => <details key={row.evidence_id + i}>
      <summary>{row.raw_evidence.type} · {row.evidence_status} · {row.source}</summary>
      <p>{row.collected_at} · {Math.round(row.confidence * 100)}% confidence</p>
      <code>SHA-256 {row.raw_evidence.content_hash}</code>
      <pre>{JSON.stringify(row.raw_evidence.payload, null, 2)}</pre>
    </details>)}
  </div>
}

/** A real scan: VigilGraph records what it saw but has no vulnerability data to rank it with. */
function Unscored() {
  return <div className="unscored">
    <p><strong>This scan has no scored findings.</strong> A finding links an asset to a known weakness
      (a published vulnerability) and gives it a risk score. VigilGraph scores findings only for the
      recorded demo, which ships its own example vulnerability data. It has no vulnerability feed for
      real domains yet, so it does not guess.</p>
    <p>What the scan saw is still here: the Overview, the post-quantum readiness of each certificate,
      the inventory and the graph. Each item opens the evidence it came from.</p>
  </div>
}

function Page({ scanId, offset, go }: { scanId: string, offset: number, go: (offset: number) => void }) {
  const [page, setPage] = useState<Awaited<ReturnType<typeof loadFindings>>>()
  const [selected, select] = useState<Finding>()
  const [failed, fail] = useState(false)
  useEffect(() => {
    const controller = new AbortController()
    loadFindings(scanId, controller.signal, offset).then(setPage).catch(() => {
      if (!controller.signal.aborted) fail(true)
    })
    return () => controller.abort()
  }, [scanId, offset])
  if (failed) return <p role="alert">Could not load findings from this scan.</p>
  if (page === undefined) return <p role="status">Loading findings…</p>
  if (page === null) return <Unscored />
  if (!page.items.length) return <p>No scored candidates in this scan.</p>
  return <>
    {page.items.map(item => <div key={item.finding_id}>
      <button type="button" aria-expanded={selected === item}
        onClick={() => select(selected === item ? undefined : item)}>
        {item.risk_score.toFixed(1)} · {item.title} · {item.cve_id} · {item.asset.key}
      </button>
      {selected === item && <Artifacts item={item} />}
    </div>)}
    {page.total > page.limit && <div>
      <button disabled={!offset} onClick={() => go(offset - page.limit)}>Previous</button>
      <button disabled={offset + page.limit >= page.total} onClick={() => go(offset + page.limit)}>Next</button>
    </div>}
  </>
}

export function Findings({ scanId }: { scanId: string }) {
  const [offset, go] = useState(0)
  return <div className="findings">
    <h2>Findings and evidence</h2>
    <Page key={scanId + offset} scanId={scanId} offset={offset} go={go} />
  </div>
}
