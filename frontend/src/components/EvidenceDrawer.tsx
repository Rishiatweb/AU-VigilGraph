import { Fragment, useEffect, useState } from "react"
import { loadArtifact, type Artifact } from "../api/client"
import type { GraphEdge, GraphNode } from "../lib/graph"

/** Fields that explain why an element exists or what was concluded about it. */
const RATIONALE = ["discovered_via", "attribution_decision", "attribution_score", "applicability_verdict",
  "matched_cpe", "dangling", "dangling_reason", "sri_present", "protocol", "record_type"]

function ArtifactRows({ evidenceId, scanId }: { evidenceId: string, scanId: string }) {
  const [rows, setRows] = useState<Artifact[]>()
  const [error, setError] = useState<string>()
  useEffect(() => {
    const request = new AbortController()
    setRows(undefined)
    setError(undefined)
    loadArtifact(evidenceId, scanId, request.signal).then(setRows)
      .catch(e => { if (!request.signal.aborted) setError(e.message) })
    return () => request.abort()
  }, [evidenceId, scanId])
  if (error) return <p role="alert">Artifact unavailable: {error}</p>
  if (!rows) return <p role="status">Loading artifact…</p>
  const row = rows[0]
  return <div className="artifact">
    <dl>
      <dt>Source</dt><dd>{row.source}</dd>
      <dt>Status</dt><dd><i className={"status " + row.evidence_status}>{row.evidence_status}</i> · {Math.round(row.confidence * 100)}%</dd>
      <dt>Collected</dt><dd>{row.collected_at}</dd>
      <dt>Type</dt><dd>{row.raw_evidence.type}</dd>
      {row.raw_evidence.source_url && <><dt>Source URL</dt><dd>{row.raw_evidence.source_url}</dd></>}
      <dt>SHA-256</dt><dd><code className="inline">{row.raw_evidence.content_hash}</code> <span className="ok">matches ID</span></dd>
    </dl>
    <pre>{typeof row.raw_evidence.payload === "string" ? row.raw_evidence.payload
      : JSON.stringify(row.raw_evidence.payload, null, 2)}</pre>
  </div>
}

export function EvidenceDrawer({ element, scanId, onClose }: {
  element: GraphNode | GraphEdge, scanId: string | null, onClose: () => void,
}) {
  const ids = element.properties.evidence_ids
  const [open, setOpen] = useState<string | undefined>(ids[0])
  useEffect(() => setOpen(ids[0]), [element.id])
  const isEdge = "source" in element
  const rationale = RATIONALE.filter(k => element.properties[k] !== undefined)
  const inferred = element.evidence_status === "Inferred"
  return <aside className="drawer" aria-label="Evidence">
    <div className="drawer-head">
      <div><span className="label">{isEdge ? (element as GraphEdge).type.replaceAll("_", " ").toLowerCase() : (element as GraphNode).label}</span>
        <h3>{isEdge ? `${(element as GraphEdge).source} → ${(element as GraphEdge).target}` : (element as GraphNode).display}</h3></div>
      <button aria-label="Close evidence" onClick={onClose}>✕</button>
    </div>
    <p><i className={"status " + element.evidence_status}>{element.evidence_status}</i> · {Math.round(element.confidence * 100)}% confidence
      {inferred && <span className="lead"> · derived by a rule or model, not directly observed</span>}</p>
    <p className="hint">Observed means collected directly; inferred means derived; verified means confirmed by a check.</p>
    {rationale.length > 0 && <>
      <h4>Rationale</h4>
      <dl>{rationale.map(k => <Fragment key={k}><dt>{k.replaceAll("_", " ")}</dt>
        <dd>{JSON.stringify(element.properties[k])}</dd></Fragment>)}</dl>
    </>}
    <h4>Evidence ({ids.length})</h4>
    {!ids.length && <p>No evidence ID recorded.</p>}
    {ids.map(id => <div key={id} className="evidence-id">
      <button onClick={() => setOpen(open === id ? undefined : id)} aria-expanded={open === id}>
        <code className="inline">{id.slice(0, 16)}…</code></button>
      {open === id && (scanId ? <ArtifactRows evidenceId={id} scanId={scanId} />
        : <p className="hint">The offline fixture carries evidence IDs only. Open a stored scan to see the artifact.</p>)}
    </div>)}
  </aside>
}
