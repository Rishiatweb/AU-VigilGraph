import { lazy, Suspense, useEffect, useState } from "react"
import { createRoot } from "react-dom/client"
import {
  loadGraph, loadOverview, loadScans, loadSupplyChain,
  loadThreatActivity, type Overview, type ScanItem, type Subgraph, type SupplyPath, type ThreatActivityData, type ThreatLead,
} from "./api/client"
import { ControlRoomBanner } from "./components/ControlRoomBanner"
import { DriftTimeline } from "./components/DriftTimeline"
import { EvidenceDrawer } from "./components/EvidenceDrawer"
import { ExecutiveOverview } from "./components/ExecutiveOverview"
import { Findings } from "./components/Findings"
import { InventoryTables } from "./components/InventoryTables"
import { ThreatActivity } from "./components/ThreatActivity"
import "./style.css"

// Cytoscape is the largest dependency: load it only when the graph tab opens.
const AttackSurfaceGraph = lazy(() => import("./components/AttackSurfaceGraph").then(m => ({ default: m.AttackSurfaceGraph })))

// No scan_id: the offline T1 fixture. A scan_id: the API, and never a silent fallback to the fixture.
const scanId = new URLSearchParams(location.search).get("scan_id")

type Tab = "overview" | "graph" | "inventory" | "relationships" | "changes" | "findings"
const TABS: { id: Tab, title: string, api: boolean }[] = [
  { id: "overview", title: "Overview", api: true }, { id: "graph", title: "Graph", api: false },
  { id: "inventory", title: "Inventory", api: false }, { id: "relationships", title: "Relationships", api: false },
  { id: "changes", title: "Changes", api: true }, { id: "findings", title: "Findings", api: true },
]

function openScan(id: string) {
  location.assign("?" + new URLSearchParams({ scan_id: id }))
}

/** The original list-and-detail view: every node with its relationships and evidence IDs. */
function Relationships({ graph, onSelect }: { graph: Subgraph, onSelect: (id: string) => void }) {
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
  return <section className="split">
    <div className="list">
      <div className="tools">
        <input type="search" placeholder="Search inventory" aria-label="Search relationships" value={query}
          onChange={e => search(e.target.value)} />
        <select aria-label="Filter by type" value={kind} onChange={e => filter(e.target.value)}>
          <option value="">All types</option>
          {[...new Set(nodes.map(n => n.label))].sort().map(label => <option key={label}>{label}</option>)}
        </select>
      </div>
      <nav aria-label="Inventory">
        {visible.map(n => <button key={n.id} aria-current={current?.id === n.id} onClick={() => select(n.id)}>
          <b>{n.display}</b><span>{n.label}</span></button>)}
        {!visible.length && <p>{nodes.length ? "No matching items" : "Empty inventory"}</p>}
      </nav>
    </div>
    {current ? <article>
      <small>{current.label}</small><h2>{current.display}</h2>
      <p>{current.evidence_status} · {Math.round(current.confidence * 100)}% source confidence</p>
      <button className="more" onClick={() => onSelect(current.id)}>Open evidence →</button>
      <h3>Relationships ({links.length})</h3>
      {links.map(e => {
        const outgoing = e.source === current.id
        const target = outgoing ? e.target : e.source
        const other = nodes.find(n => n.id === target)
        return <div className="link" key={e.id}>
          <small>{outgoing ? "Outgoing" : "Incoming"} · {e.type.replaceAll("_", " ")}</small>
          <button disabled={!other} onClick={() => navigate(target)}>{other?.display ?? target} →</button>
          <button className="evidence-link" onClick={() => onSelect(e.id)}>
            {e.evidence_status} · {e.properties.evidence_ids.length} evidence</button>
        </div>
      })}
    </article> : <article>Choose a different filter or clear the search.</article>}
  </section>
}

function Dashboard({ graph }: { graph: Subgraph }) {
  const [tab, setTab] = useState<Tab>(scanId === null ? "graph" : "overview")
  const [selected, select] = useState<string | null>(null)
  const [scans, setScans] = useState<ScanItem[]>([])
  const [overview, setOverview] = useState<Overview>()
  const [threatActivity, setThreatActivity] = useState<ThreatActivityData>()
  const [paths, setPaths] = useState<SupplyPath[]>([])
  const [apiError, setApiError] = useState<string>()
  const [modeError, setModeError] = useState<string>()

  useEffect(() => {
    if (scanId === null) return
    const request = new AbortController()
    Promise.all([
      loadScans(request.signal), loadOverview(scanId, request.signal),
      loadSupplyChain(scanId, request.signal), loadThreatActivity(scanId, request.signal),
    ]).then(([s, o, p, activity]) => {
      setScans(s); setOverview(o); setPaths(p); setThreatActivity(activity)
    })
      .catch(e => { if (!request.signal.aborted) setApiError(e.message) })
    return () => request.abort()
  }, [])

  const element = selected ? graph.elements.nodes.find(n => n.data.id === selected)?.data
    ?? graph.elements.edges.find(e => e.data.id === selected)?.data : undefined
  const shadowHosts = overview?.cmdb_checked ? overview.shadow_hosts : null

  function openThreatEvidence(lead: ThreatLead) {
    const edge = graph.elements.edges.find(item =>
      item.data.properties.evidence_ids.some(id => lead.asset_evidence_ids.includes(id)))
    const node = graph.elements.nodes.find(item => item.data.key === lead.linked_assets[0])
    setTab("graph")
    select(edge?.data.id ?? node?.data.id ?? null)
  }

  return <>
    <header>
      <strong>VigilGraph</strong><span>{overview?.organisation ?? "FinBank Demo"}</span>
      {scanId === null ? <>
        <small>Offline fixture · T1</small>
        <button className="mode" onClick={() => loadScans(new AbortController().signal).then(list => {
          const latest = list.find(s => s.status === "completed")
          if (latest) openScan(latest.scan_id); else setModeError("No completed scan is stored yet.")
        }).catch(() => setModeError("The API is not reachable. Start the backend (make up) and seed a scan."))}>
          Use stored scans</button>
      </> : <>
        <select className="scan" aria-label="Scan" value={scanId} onChange={e => openScan(e.target.value)}>
          {!scans.some(s => s.scan_id === scanId) && <option value={scanId}>{scanId}</option>}
          {scans.map(s => <option key={s.scan_id} value={s.scan_id} disabled={s.status !== "completed"}>
            {s.taken_at ? new Date(s.taken_at).toLocaleDateString("en-GB", { timeZone: "UTC" }) : "—"} · {s.mode}
            {s.status !== "completed" ? ` (${s.status})` : ""} · {s.scan_id.slice(0, 8)}</option>)}
        </select>
        <a className="mode" href="?">Offline fixture</a>
      </>}
    </header>
    {scanId !== null && <ControlRoomBanner />}
    <main>
      <div className="title"><div><small>{scanId === null ? "Synthetic snapshot" : "Stored scan"}</small>
        <h1>Attack surface</h1></div>
        <p>{graph.elements.nodes.length} nodes &nbsp; / &nbsp; {graph.elements.edges.length} relationships<br/>
          <time>{new Date(overview?.taken_at ?? graph.generated_at).toLocaleString("en-GB", { timeZone: "UTC" })} UTC</time></p>
      </div>
      {graph.truncated && <p className="warn-text">Partial graph. Some relationships may be missing.</p>}
      {apiError && <p role="alert" className="warn-text">Some scan details could not be loaded: {apiError}</p>}
      {modeError && <p role="alert" className="warn-text">{modeError}</p>}
      <div className="tabs main-tabs" role="tablist">
        {TABS.map(t => <button key={t.id} role="tab" aria-selected={tab === t.id} disabled={t.api && scanId === null}
          title={t.api && scanId === null ? "Needs a stored scan" : undefined} onClick={() => setTab(t.id)}>{t.title}</button>)}
      </div>
      <div className={element ? "workspace with-drawer" : "workspace"}>
        <div className="pane">
          {tab === "overview" && (overview
            ? <>
              <ExecutiveOverview overview={overview} onChanges={() => setTab("changes")} onFinding={() => setTab("findings")} />
              {threatActivity && <ThreatActivity data={threatActivity} onReview={openThreatEvidence} />}
            </>
            : !apiError && <p role="status">Loading overview…</p>)}
          {tab === "graph" && <Suspense fallback={<p role="status">Loading graph…</p>}>
            <AttackSurfaceGraph graph={graph} paths={paths} selected={selected} onSelect={select} /></Suspense>}
          {tab === "inventory" && <InventoryTables graph={graph} shadowHosts={shadowHosts} onSelect={select} />}
          {tab === "relationships" && <Relationships graph={graph} onSelect={select} />}
          {tab === "changes" && scanId !== null && (scans.length
            ? <DriftTimeline scans={scans} scanId={scanId} /> : !apiError && <p role="status">Loading scans…</p>)}
          {tab === "findings" && scanId !== null && <Findings scanId={scanId} />}
        </div>
        {element && <EvidenceDrawer element={element} scanId={scanId} onClose={() => select(null)} />}
      </div>
      <footer>Scan {graph.scan_id} · {scanId === null ? "Offline fixture: artifacts and changes need a stored scan" : "Stored scan"}</footer>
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
    <button onClick={() => { fail(false); retry(attempt + 1) }}>Retry</button>
    {scanId !== null && <a href="?"> Open the offline fixture instead</a>}</main>
  return graph ? <Dashboard graph={graph} /> : <main role="status">Loading…</main>
}

createRoot(document.getElementById("root")!).render(<App />)
