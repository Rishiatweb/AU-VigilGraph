import { useEffect, useState } from "react"
import { createRoot } from "react-dom/client"
import { loadDashboard, loadGraph, type DashboardData, type Subgraph } from "./api/client"
import type { Group } from "./api/inventory"
import { Brand, Icon } from "./components/Icon"
import { ExecutiveOverview, snapshotDate } from "./components/ExecutiveOverview"
import { InventoryTables } from "./components/InventoryTables"
import { Relationships } from "./components/Relationships"
import { Findings } from "./components/Findings"
import { ThreatActivity } from "./components/ThreatActivity"
import "./style.css"

const params = new URLSearchParams(location.search)
const scan = params.get("scan_id")
const previous = params.get("previous_scan_id")
const t1 = "4d4f97cb-8e94-52a9-aa89-c4bde417422d"
const t2 = "a91bbd21-db18-5f2e-9d2d-f4788d6380c1"
const choices = [
  ["", "Offline T1"], ["?scan_id=" + t1, "Stored T1"], ["?scan_id=" + t2, "Stored T2"],
  ["?scan_id=" + t2 + "&previous_scan_id=" + t1, "T1 vs T2"],
]
if (!choices.some(([value]) => value === location.search)) choices.push([location.search, "Selected scan"])

const pages = { Overview: "overview", Inventory: "table", Relationships: "graph", Findings: "flag" } as const
type Page = keyof typeof pages
const titles = {
  Overview: "Exposure overview", Inventory: "Inventory", Relationships: "Asset relationships",
  Findings: "Findings and evidence",
}
type Snapshot = { data: DashboardData, graph: Subgraph }

function App() {
  const [page, setPage] = useState<Page>("Overview")
  const [tab, setTab] = useState<Group>("Assets")
  const [focus, setFocus] = useState("Subdomain:login.finbank-demo.internal")
  const [attempt, retry] = useState(0)
  const [snapshot, setSnapshot] = useState<Snapshot>()
  const [failed, fail] = useState(false)
  useEffect(() => {
    const controller = new AbortController()
    const {signal} = controller
    Promise.all([loadDashboard(signal, scan, previous), loadGraph(signal, scan)]).then(([data, graph]) => {
      if (data.overview.scan_id !== graph.scan_id) throw new Error("Mismatched reports")
      if (!signal.aborted) setSnapshot({ data, graph })
    }).catch(() => { if (!signal.aborted) fail(true) })
    return () => controller.abort()
  }, [attempt])

  function navigate(next: Page, id = "", target: Group = "Assets") {
    setPage(next)
    setTab(target)
    setFocus(id || "Subdomain:login.finbank-demo.internal")
    window.scrollTo(0, 0)
  }
  const { graph, data } = snapshot ?? {}
  const captured = data?.overview.generated_at
  return <>
    <header><div className="bar">
      <Brand />
      <nav aria-label="Dashboard">
        {(Object.keys(pages) as Page[]).map(item =>
          <button key={item} aria-current={page === item ? "page" : undefined} onClick={() => navigate(item)}>
            <Icon name={pages[item]} size={16}/>{item}
          </button>)}
      </nav>
      <span className="mode"><i/>{scan === null ? "Offline fixture" : "Stored scan"}</span>
    </div></header>
    <main>
      <div className="page-heading">
        <div>
          <div className="kicker"><Icon name="vendor" size={15}/>FinBank Demo<span> / </span>Synthetic data</div>
          <h1>{titles[page]}</h1>
        </div>
        <div className="snapshot-tools">
          {captured && <span><Icon name="calendar" size={16}/>{snapshotDate(captured)} · {captured.slice(11,16)} UTC</span>}
          <label className="select source">
            <Icon name="layers" size={17} />
            <select aria-label="Data source" value={location.search}
              onChange={e => location.assign(location.pathname + e.target.value)}>
              {choices.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select><Icon name="down" size={16} />
          </label>
        </div>
      </div>
      {failed ? <section className="card error" role="alert">
        <h2>{scan === null ? "T1 fixture unavailable" : "Stored scan unavailable"}</h2>
        <p>{scan === null ? "Check the offline snapshot files." :
          "Check that the backend is running and the selected scans have completed. No fixture was substituted."}</p>
        <button onClick={() => { fail(false); retry(attempt + 1) }}>Retry</button>
      </section> : graph && data ? <>
        {graph.truncated && <p className="notice">Partial graph. Some relationships may be missing.</p>}
        {page === "Overview" && <ExecutiveOverview data={data} onRisk={id => navigate("Findings", id)}
          onMissing={() => navigate("Inventory", "", "Shadow assets")} />}
        {page === "Overview" && <ThreatActivity data={data.threat_activity}
          onReview={lead => navigate(lead.baseline_findings.length ? "Findings" : "Relationships",
            lead.baseline_findings[0]?.finding_id ??
              (lead.linked_assets[0] ? "Subdomain:" + lead.linked_assets[0] : ""))} />}
        {(page === "Overview" || page === "Inventory") &&
          <InventoryTables key={page + tab} data={data} initialTab={tab}
            visit={(id, risk) => navigate(risk ? "Findings" : "Relationships", id)} />}
        {page === "Relationships" && <Relationships graph={graph} data={data} initial={focus} />}
        {page === "Findings" && <Findings scanId={scan} initial={focus} offline={data.top_findings} />}
        <footer><span>Scan {graph.scan_id}</span><span>Risk scores are inferred · Unscored values appear as —</span></footer>
      </> : <p role="status">Loading inventory…</p>}
    </main>
  </>
}

createRoot(document.getElementById("root")!).render(<App/>)
