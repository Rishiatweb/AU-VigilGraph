import { useEffect, useState } from "react"
import { createRoot } from "react-dom/client"
import { loadGraph, type Subgraph } from "./api/client"
import { Findings } from "./components/Findings"
import "./style.css"

const scanId = new URLSearchParams(location.search).get("scan_id")

function Inventory({ graph }: { graph: Subgraph }) {
  const [query, search] = useState("")
  const [kind, filter] = useState("")
  const [selected, select] = useState("Subdomain:login.finbank-demo.internal")
  const nodes = graph.elements.nodes.map(n => n.data)
  const edges = graph.elements.edges.map(e => e.data)
  const visible = nodes.filter(n => (!kind || n.label === kind)
    && n.key.toLowerCase().includes(query.toLowerCase().trim()))
  const current = visible.find(n => n.id === selected) ?? visible[0]
  const links = current ? edges.filter(e => [e.source, e.target].includes(current.id)) : []
  function navigate(id: string) {
    filter("")
    search("")
    select(id)
  }
  return <>
    <header><strong>VigilGraph</strong><span>FinBank Demo</span>
      <small>{scanId === null ? "Synthetic · T1" : "Stored scan · API"}</small></header>
    <main>
      <div className="title"><div><small>Inventory</small><h1>Asset relationships</h1></div>
        <p>{nodes.length} nodes &nbsp; / &nbsp; {edges.length} relationships<br/>
        <time>{new Date(graph.generated_at).toLocaleString("en-GB", {timeZone:"UTC"})} UTC</time></p>
      </div>
      {graph.truncated && <p>Partial graph. Some relationships may be missing.</p>}
      <section>
        <div className="list">
          <div className="tools">
            <input type="search" placeholder="Search inventory" aria-label="Search inventory" value={query}
              onChange={e => search(e.target.value)} />
            <select aria-label="Filter by type" value={kind} onChange={e => filter(e.target.value)}>
              <option value="">All types</option>
              {[...new Set(nodes.map(n => n.label))].sort().map(label => <option key={label}>{label}</option>)}
            </select>
          </div>
          <nav aria-label="Inventory">
            {visible.map(n => <button key={n.id} aria-current={current.id === n.id} onClick={() => select(n.id)}>
              <b>{n.display}</b><span>{n.label}</span></button>)}
            {!visible.length && <p>{nodes.length ? "No matching items" : "Empty inventory"}</p>}
          </nav>
        </div>
        {current ? <article>
          <small>{current.label}</small><h2>{current.display}</h2>
          <p>{current.evidence_status} · {Math.round(current.confidence * 100)}% source confidence</p>
          <details><summary>Evidence IDs</summary><code>{current.properties.evidence_ids.join(" · ") || "Unavailable"}</code></details>
          <h3>Relationships ({links.length})</h3>
          {links.map(e => {
            const outgoing = e.source === current.id
            const target = outgoing ? e.target : e.source
            const other = nodes.find(n => n.id === target)
            return <div className="link" key={e.id}>
              <small>{outgoing ? "Outgoing" : "Incoming"} · {e.type.replaceAll("_"," ")}</small>
              <button disabled={!other} onClick={() => navigate(target)}>{other?.display ?? target} →</button>
              <details><summary>{e.evidence_status} · Evidence IDs</summary>
                <code>{e.properties.evidence_ids.join(" · ") || "Unavailable"}</code></details>
            </div>
          })}
        </article> : <article>Choose a different filter or clear the search.</article>}
      </section>
      {scanId !== null && <Findings scanId={scanId} />}
      <footer>Scan {graph.scan_id} · {scanId === null ? "Offline fixture" : "Stored scan"}</footer>
    </main>
  </>
}

function App() {
  const [attempt, retry] = useState(0)
  const [graph, setGraph] = useState<Subgraph>()
  const [failed, fail] = useState(false)
  useEffect(() => {
    const request = new AbortController()
    loadGraph(request.signal, scanId).then(setGraph).catch(() => { if (!request.signal.aborted) fail(true) })
    return () => request.abort()
  }, [attempt])
  if (failed) return <main role="alert">Could not load {scanId === null ? "the T1 snapshot" : "the requested API scan"}.
    <button onClick={() => { fail(false); retry(attempt + 1) }}>Retry</button></main>
  return graph ? <Inventory graph={graph}/> : <main role="status">Loading inventory…</main>
}

createRoot(document.getElementById("root")!).render(<App/>)
