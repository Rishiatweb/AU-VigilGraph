import { useState } from "react"
import type { DashboardData, InventoryRow } from "../api/client"
import { groups, inventoryRows, type Group } from "../api/inventory"
import { Icon, type SymbolName } from "./Icon"

const icons: Record<Group, SymbolName> = {
  "Assets": "globe", "APIs": "code", "Infrastructure": "server",
  "Vulnerabilities": "alert", "Third parties": "vendor", "Shadow assets": "eye",
}
const pageSize = 8

function InventoryEntry({ row, tab, visit }: {
  row: InventoryRow, tab: Group, visit: (id: string, risk: boolean) => void,
}) {
  const risk = row.label === "Vulnerability"
  const env = row.environment
  return <tr>
    <td><button className="record" onClick={() => visit(row.id, risk)}>
      <span className="record-icon"><Icon name={icons[tab]} size={17}/></span>
      <span><b>{row.display}</b><small>{row.display === row.key ? row.detail : row.key}</small></span>
    </button></td>
    <td>{env ? <span className={"env " + env}>{env}</span> : "—"}</td>
    <td>{row.missing_cmdb === null ? <span className="type">{row.detail}</span> :
      row.missing_cmdb ? <span className="gap">Review needed</span> : <span className="known">In CMDB</span>}</td>
    <td className="conf">{Math.round(row.confidence * 100)}%</td>
    <td>{row.risk_score === null ? <span className="muted">—</span> :
      <b className="tabular">{Number(row.risk_score.toFixed(1))}</b>}</td>
    <td><button aria-label={"Open " + row.display} onClick={() => visit(row.id, risk)}><Icon name="chevron" size={17}/></button></td>
  </tr>
}

export function InventoryTables({ data, initialTab, visit }: {
  data: DashboardData, initialTab: Group, visit: (id: string, risk: boolean) => void,
}) {
  const [tab, setTab] = useState<Group>(initialTab)
  const [query, search] = useState("")
  const [environment, filter] = useState("")
  const [page, go] = useState(0)
  const rows = inventoryRows(data.inventory, tab, query, environment)
  const options = [...new Set(inventoryRows(data.inventory, tab).flatMap(r => r.environment ? [r.environment] : []))].sort()
  const hosts = tab === "Assets" || tab === "Shadow assets"
  function change(name: Group) {
    setTab(name)
    search("")
    filter("")
    go(0)
  }
  const start = page * pageSize
  const unavailable = tab === "Shadow assets" && data.overview.shadow_asset_count === null
  return <section className="card inventory">
    <div className="section-title">
      <h2>Inventory</h2>
      <div className="tools">
        <label className="search"><Icon name="search" size={16}/>
          <input aria-label="Search inventory" type="search" placeholder="Search inventory"
            value={query} onChange={e => { search(e.target.value); go(0) }}/>
        </label>
        {!!options.length && <label className="select"><Icon name="filter" size={16}/>
          <select aria-label="Filter environment" value={environment} onChange={e => { filter(e.target.value); go(0) }}>
            <option value="">All environments</option>
            {options.map(v => <option key={v}>{v}</option>)}
          </select><Icon name="down" size={14}/>
        </label>}
      </div>
    </div>
    <div className="tabs" role="group" aria-label="Inventory types">
      {(Object.keys(groups) as Group[]).map(name =>
        <button key={name} aria-pressed={name === tab} onClick={() => change(name)}>
          {name}<span>{name === "Shadow assets" && data.overview.shadow_asset_count === null
            ? "—" : inventoryRows(data.inventory, name).length}</span>
        </button>)}
    </div>
    {tab === "Shadow assets" && <p className="notice">{unavailable ?
      "This organisation has no CMDB to compare." :
      "These hosts are missing from the CMDB. Confirm ownership before treating them as shadow IT."}</p>}
    <div className="table-wrap" role="region" aria-label={tab + " inventory"} tabIndex={0}>
      <table>
        <thead><tr><th>{hosts ? "Host" : "Name"}</th><th>Environment</th><th>{hosts ? "Inventory status" : "Detail"}</th>
          <th>Confidence</th><th>Risk</th><th aria-label="Details" /></tr></thead>
        <tbody>{rows.slice(start, start + pageSize).map(row =>
          <InventoryEntry key={row.id} row={row} tab={tab} visit={visit}/>)}</tbody>
      </table>
    </div>
    {!rows.length && !unavailable && <p role="status" className="empty">No matching records. <button onClick={() => change(tab)}>Clear filters</button></p>}
    {rows.length > 0 && <div className="paging">
      <span>{start + 1}–{Math.min(start + pageSize, rows.length)} of {rows.length} records</span>
      {rows.length > pageSize && <div>
        <button disabled={page === 0} onClick={() => go(page - 1)}>Previous</button>
        <button disabled={start + pageSize >= rows.length} onClick={() => go(page + 1)}>Next</button>
      </div>}
    </div>}
  </section>
}
