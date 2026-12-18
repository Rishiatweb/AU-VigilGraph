import { useState } from "react"
import type { DashboardData, Subgraph } from "../api/client"
import { Icon } from "./Icon"

export function Relationships({ graph, data, initial }: {
  graph: Subgraph, data: DashboardData, initial: string,
}) {
  const [query, search] = useState("")
  const [kind, filter] = useState("")
  const [selected, select] = useState(initial)
  const nodes = graph.elements.nodes.map(n => n.data)
  const edges = graph.elements.edges.map(e => e.data)
  const visible = nodes.filter(n => (!kind || n.label === kind)
    && n.key.toLowerCase().includes(query.toLowerCase().trim()))
  const current = visible.find(n => n.id === selected) ?? visible[0]
  const links = current ? edges.filter(e => [e.source, e.target].includes(current.id)) : []
  const ids = new Set([...(current?.properties.evidence_ids ?? []),
    ...(data.inventory.find(row => row.id === current?.id)?.evidence_ids ?? [])])
  function navigate(id: string) {
    filter("")
    search("")
    select(id)
  }
  return <section className="card relationships">
    <div className="section-title">
      <h2>{nodes.length} nodes · {edges.length} relationships</h2>
      <div className="tools">
        <label className="search"><Icon name="search" size={16}/>
          <input type="search" placeholder="Search relationships" aria-label="Search relationships"
            value={query} onChange={e => search(e.target.value)} />
        </label>
        <label className="select">
          <select aria-label="Filter by type" value={kind} onChange={e => filter(e.target.value)}>
            <option value="">All types</option>
            {[...new Set(nodes.map(n => n.label))].sort().map(label => <option key={label}>{label}</option>)}
          </select><Icon name="down" size={14}/>
        </label>
      </div>
    </div>
    <div className="split">
      <div className="node-list">
        {visible.map(n => <button key={n.id} aria-current={current.id === n.id} onClick={() => select(n.id)}>
          <b>{n.display}</b><small>{n.label}</small></button>)}
        {!visible.length && <p className="empty">No matching nodes.</p>}
      </div>
      {current ? <article>
        <small>{current.label}</small><h2>{current.display}</h2>
        <p>{current.evidence_status} · {Math.round(current.confidence * 100)}% source confidence</p>
        <details><summary>Evidence IDs</summary><code>{[...ids].join("\n") || "Unavailable"}</code></details>
        <h3>Relationships ({links.length})</h3>
        {links.map(e => {
          const outgoing = e.source === current.id
          const target = outgoing ? e.target : e.source
          const other = nodes.find(n => n.id === target)
          return <div className="link" key={e.id}>
            <small>{outgoing ? "Outgoing" : "Incoming"} · {e.type.replaceAll("_"," ")}</small>
            <button disabled={!other} onClick={() => navigate(target)}>{other?.display ?? target} →</button>
            <details><summary>{e.evidence_status} · Evidence IDs</summary>
              <code>{e.properties.evidence_ids.join("\n") || "Unavailable"}</code></details>
          </div>
        })}
      </article> : <article>Choose a different filter or clear the search.</article>}
    </div>
  </section>
}
