import { useState } from "react"
import type { Subgraph } from "../api/client"
import { INVENTORY_TABS, inventoryRows } from "../lib/graph"

/** Six inventory tabs over the scan's graph. `shadowHosts` is null when no CMDB comparison exists. */
export function InventoryTables({ graph, shadowHosts, onSelect }: {
  graph: Subgraph, shadowHosts: string[] | null, onSelect: (id: string) => void,
}) {
  const [tabId, setTab] = useState(INVENTORY_TABS[0].id)
  const [query, search] = useState("")
  const tab = INVENTORY_TABS.find(t => t.id === tabId)!
  const rows = inventoryRows(graph, tab, shadowHosts, query)
  const count = (labels: string[]) => graph.elements.nodes.filter(n => labels.includes(n.data.label)).length
  return <div className="inventory">
    <div className="tabs subtabs" role="tablist">
      {INVENTORY_TABS.map(t => <button key={t.id} role="tab" aria-selected={t.id === tabId} onClick={() => setTab(t.id)}>
        {t.title} <span>{count(t.labels)}</span></button>)}
    </div>
    <div className="tools">
      <input type="search" placeholder={`Search ${tab.title.toLowerCase()}`} aria-label="Search inventory" value={query}
        onChange={e => search(e.target.value)} />
      {tab.id === "hosts" && shadowHosts !== null && <span className="hint">{shadowHosts.length} not in the CMDB</span>}
    </div>
    <div className="table">
      <table>
        <thead><tr>{tab.columns.map(c => <th key={c.key}>{c.title}</th>)}</tr></thead>
        <tbody>
          {rows.map(r => <tr key={r.id} className={r.shadow ? "shadow" : ""} onClick={() => onSelect(r.id)}
            tabIndex={0} onKeyDown={e => { if (e.key === "Enter") onSelect(r.id) }}>
            {r.cells.map((cell, i) => <td key={i}>{cell}</td>)}
          </tr>)}
        </tbody>
      </table>
      {!rows.length && <p className="empty">{query ? "No matching items." : `No ${tab.title.toLowerCase()} in this scan.`}</p>}
    </div>
  </div>
}
