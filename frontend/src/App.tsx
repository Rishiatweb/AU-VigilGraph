import { lazy, Suspense, useEffect, useMemo, useRef, useState } from "react"
import { createRoot } from "react-dom/client"
import {
  loadGraph, loadOverview, loadScans, loadSupplyChain,
  loadThreatActivity, type Overview, type ScanItem, type Subgraph, type SupplyPath, type ThreatActivityData, type ThreatLead,
} from "./api/client"
import { ThreatActivity } from "./components/ThreatActivity"
import { ControlRoomBanner } from "./components/ControlRoomBanner"
import { DriftTimeline } from "./components/DriftTimeline"
import { EvidenceDrawer } from "./components/EvidenceDrawer"
import { ExecutiveOverview } from "./components/ExecutiveOverview"
import { Findings } from "./components/Findings"
import { Glossary, Intro, introDismissed, TabHelp, Tour } from "./components/Guide"
import { InventoryTables } from "./components/InventoryTables"
import { NewScan } from "./components/NewScan"
import { headline, TABS, tourSteps, type Tab } from "./lib/guide"
import { shouldShowControlRoom } from "./lib/seedScan"
import "@fontsource-variable/archivo/wdth.css"
import "./style.css"

// Cytoscape is the largest dependency: load it only when the graph tab opens.
const AttackSurfaceGraph = lazy(() => import("./components/AttackSurfaceGraph").then(m => ({ default: m.AttackSurfaceGraph })))
const AttackSurfaceGlobe = lazy(() => import("./components/AttackSurfaceGlobe").then(m => ({ default: m.AttackSurfaceGlobe })))
/** Above this many nodes the flat map turns into a hairball; the globe is the default there. */
const GLOBE_FROM = 150

// No scan_id: the offline T1 fixture. A scan_id: the API, and never a silent fallback to the fixture.
const scanId = new URLSearchParams(location.search).get("scan_id")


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
    <div>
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
        {!visible.length && <p className="empty">{nodes.length ? "No matching items." : "Empty inventory."}</p>}
      </nav>
    </div>
    {current ? <article>
      <span className="label">{current.label}</span><h2>{current.display}</h2>
      <p className="hint">{current.evidence_status} · {Math.round(current.confidence * 100)}% source confidence</p>
      <button className="more" onClick={() => onSelect(current.id)}>Open evidence →</button>
      <h3>Relationships ({links.length})</h3>
      {links.map(e => {
        const outgoing = e.source === current.id
        const target = outgoing ? e.target : e.source
        const other = nodes.find(n => n.id === target)
        return <div className="link" key={e.id}>
          <span className="label">{outgoing ? "Outgoing" : "Incoming"} · {e.type.replaceAll("_", " ").toLowerCase()}</span>
          <button disabled={!other} onClick={() => navigate(target)}>{other?.display ?? target} →</button>
          <button className="evidence-link" onClick={() => onSelect(e.id)}>
            {e.evidence_status} · {e.properties.evidence_ids.length} evidence</button>
        </div>
      })}
    </article> : <article>Choose a different filter or clear the search.</article>}
  </section>
}

function Dashboard({ graph, seedScanStatus, onSeedScanStatusChange }: {
  graph: Subgraph, seedScanStatus: string | null, onSeedScanStatusChange: (status: string | null) => void,
}) {
  const [tab, setTab] = useState<Tab>(scanId === null ? "graph" : "overview")
  const [selected, select] = useState<string | null>(null)
  const [pathIndex, setPath] = useState<number | null>(null)
  const [graphView, setGraphView] = useState<"map" | "globe" | null>(null)
  const [fullWindow, setFullWindow] = useState(false)
  const workspace = useRef<HTMLDivElement>(null)
  const [scans, setScans] = useState<ScanItem[]>([])
  const [overview, setOverview] = useState<Overview>()
  const [threatActivity, setThreatActivity] = useState<ThreatActivityData>()
  const [paths, setPaths] = useState<SupplyPath[]>([])
  const [apiError, setApiError] = useState<string>()
  const [modeError, setModeError] = useState<string>()
  const [intro, showIntro] = useState(!introDismissed())
  const [glossary, showGlossary] = useState(false)
  const [tourAt, setTourAt] = useState<number | null>(null)

  // Full window: the graph and its evidence drawer fill the screen. Browser fullscreen when it is
  // allowed, otherwise a fixed overlay. Leaving fullscreen (Esc) or the Graph tab ends it.
  const full = fullWindow && tab === "graph"
  useEffect(() => {
    if (!full) return
    const box = workspace.current
    if (box && !document.fullscreenElement) box.requestFullscreen?.().catch(() => { /* overlay only */ })
    const left = () => { if (!document.fullscreenElement) setFullWindow(false) }
    const key = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.fullscreenElement) setFullWindow(false) }
    let entered = false
    const change = () => { if (document.fullscreenElement) entered = true; else if (entered) left() }
    document.addEventListener("fullscreenchange", change)
    window.addEventListener("keydown", key)
    return () => {
      document.removeEventListener("fullscreenchange", change)
      window.removeEventListener("keydown", key)
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {})
    }
  }, [full])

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

  const steps = useMemo(() => tourSteps(scanId !== null, overview, paths), [overview, paths])
  // A tour step moves the dashboard: its tab, its highlighted path and its open evidence.
  useEffect(() => {
    if (tourAt === null || !steps[tourAt]) return
    const step = steps[tourAt]
    setTab(step.tab)
    if (step.path !== undefined) setPath(step.path)
    if (step.select !== undefined) select(step.select)
    const smooth = matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth"
    requestAnimationFrame(() => step.top ? scrollTo({ top: 0, behavior: smooth })
      : document.querySelector(".tabs")?.scrollIntoView({ block: "start", behavior: smooth }))
  }, [tourAt, steps])

  const element = selected ? graph.elements.nodes.find(n => n.data.id === selected)?.data
    ?? graph.elements.edges.find(e => e.data.id === selected)?.data : undefined
  const shadowHosts = overview?.cmdb_checked ? overview.shadow_hosts : null
  const taken = new Date(overview?.taken_at ?? graph.generated_at)
  const lead = overview ? headline(overview, paths) : null
  const orgName = overview?.organisation ?? (scanId === null ? "FinBank Demo" : null)
  useEffect(() => { document.title = orgName ? `${orgName} · VigilGraph` : "VigilGraph" }, [orgName])

  function openThreatEvidence(lead: ThreatLead) {
    const edge = graph.elements.edges.find(item =>
      item.data.properties.evidence_ids.some(id => lead.asset_evidence_ids.includes(id)))
    const node = graph.elements.nodes.find(item => item.data.key === lead.linked_assets[0])
    setTab("graph")
    select(edge?.data.id ?? node?.data.id ?? null)
  }

  return <>
    <header className="top band"><div className="shell">
      <span className="brand">VigilGraph</span>
      {orgName && <span className="org">{orgName}</span>}
      <div className="head-actions">
        {scanId === null ? <>
          <span className="mode-tag">Offline example (T1)</span>
          <button onClick={() => loadScans(new AbortController().signal).then(list => {
            const latest = list.find(s => s.status === "completed")
            if (latest) openScan(latest.scan_id); else setModeError("No completed scan is stored yet.")
          }).catch(() => setModeError("The API is not reachable. Start the backend (make up) and seed a scan."))}>
            Use stored scans</button>
        </> : <>
          <select className="scan" aria-label="Scan" value={scanId} onChange={e => openScan(e.target.value)}>
            {!scans.some(s => s.scan_id === scanId) && <option value={scanId}>{scanId}</option>}
            {scans.map(s => <option key={s.scan_id} value={s.scan_id} disabled={s.status !== "completed"}>
              {s.taken_at ? new Date(s.taken_at).toLocaleDateString("en-GB", { timeZone: "UTC", day: "numeric", month: "short" }) : "—"}
              {" "}· {s.mode}{s.status !== "completed" ? ` (${s.status})` : ""} · {s.scan_id.slice(0, 8)}</option>)}
          </select>
          <a href="?">Offline example</a>
        </>}
        <button onClick={() => { showIntro(false); setTourAt(0) }}>Tour</button>
        <button onClick={() => showGlossary(true)}>Glossary</button>
      </div>
    </div></header>
    {/* Shown for stored scans, active seed scans and the New scan tab, so a halt can always be lifted. */}
    {(tab === "scan" || shouldShowControlRoom(scanId, seedScanStatus)) && <ControlRoomBanner />}
    {intro && <Intro onTour={() => setTourAt(0)} onClose={() => showIntro(false)} />}
    <main className="band"><div className="shell">
      <div className="page-head">
        <div>
          <h1>{lead ? lead.title : scanId === null ? "FinBank Demo, the baseline snapshot" : "Attack surface"}</h1>
          {lead?.deck && <p className="deck">{lead.deck}</p>}
        </div>
        <p className="meta">Scan of {taken.toLocaleDateString("en-GB", { timeZone: "UTC", day: "numeric", month: "long", year: "numeric" })}
          <br />{graph.elements.nodes.length} assets · {graph.elements.edges.length} relationships</p>
      </div>
      {graph.truncated && <p className="note-text">This scan is large: these views show its first {graph.elements.nodes.length.toLocaleString("en-GB")} assets,
        the most VigilGraph draws at once.</p>}
      {apiError && <p role="alert" className="warn-text">Some scan details could not be loaded: {apiError}</p>}
      {modeError && <p role="alert" className="warn-text">{modeError}</p>}
      <div className="tabs" role="tablist">
        {TABS.map(t => <button key={t.id} role="tab" aria-selected={tab === t.id} disabled={t.api && scanId === null}
          title={t.api && scanId === null ? "Needs a stored scan" : undefined} onClick={() => setTab(t.id)}>{t.title}</button>)}
      </div>
      <TabHelp tab={tab} />
      <div ref={workspace} className={["workspace", element && "with-drawer", full && "full"].filter(Boolean).join(" ")}>
        <div className="pane">
          {tab === "overview" && (overview
            ? <>
              <ExecutiveOverview overview={overview} onChanges={() => setTab("changes")} onFinding={() => setTab("findings")} />
              {threatActivity && <ThreatActivity data={threatActivity} onReview={openThreatEvidence} />}
            </>
            : !apiError && <p role="status">Loading overview…</p>)}
          {tab === "graph" && (() => {
            const shown = graphView ?? (graph.elements.nodes.length > GLOBE_FROM ? "globe" : "map")
            const View = shown === "globe" ? AttackSurfaceGlobe : AttackSurfaceGraph
            return <>
              <div className="graph-bar">
                <div className="viewswitch" role="group" aria-label="Graph view">
                  {(["globe", "map"] as const).map(v => <button key={v} aria-pressed={shown === v}
                    onClick={() => setGraphView(v)}>{v === "globe" ? "Globe" : "Flat map"}</button>)}
                </div>
                <button className="secondary fullwindow" aria-pressed={full} onClick={() => setFullWindow(!full)}
                  title={full ? "Back to the page (Esc)" : "Fill the screen with the graph"}>
                  {full ? "Exit full window" : "Full window"}</button>
              </div>
              <Suspense fallback={<p role="status">Loading graph…</p>}>
                <View graph={graph} paths={paths} selected={selected} onSelect={select}
                  pathIndex={pathIndex} onPath={setPath} /></Suspense>
            </>
          })()}
          {tab === "inventory" && <InventoryTables graph={graph} shadowHosts={shadowHosts} onSelect={select} />}
          {tab === "relationships" && <Relationships graph={graph} onSelect={select} />}
          {tab === "changes" && scanId !== null && (scans.length
            ? <DriftTimeline scans={scans} scanId={scanId} /> : !apiError && <p role="status">Loading scans…</p>)}
          {tab === "findings" && scanId !== null && <Findings scanId={scanId} />}
          {tab === "scan" && <NewScan onOpen={openScan} onStatusChange={onSeedScanStatusChange} />}
        </div>
        {element && <EvidenceDrawer element={element} scanId={scanId} onClose={() => select(null)} />}
      </div>
    </div></main>
    <footer className="band"><div className="shell">Scan {graph.scan_id} · {scanId === null
      ? "Offline example: artifacts and changes need a stored scan" : "Stored scan"}
      {orgName === "FinBank Demo" && " · FinBank Demo is fictional; all its data is synthetic."}</div></footer>
    {glossary && <Glossary onClose={() => showGlossary(false)} />}
    {tourAt !== null && <Tour steps={steps} index={tourAt} onIndex={setTourAt} onClose={() => setTourAt(null)} />}
  </>
}

function App() {
  const [attempt, retry] = useState(0)
  const [seedScanStatus, setSeedScanStatus] = useState<string | null>(null)
  const [graph, setGraph] = useState<Subgraph>()
  const [failed, fail] = useState(false)
  useEffect(() => {
    const request = new AbortController()
    loadGraph(request.signal, scanId).then(setGraph).catch(() => { if (!request.signal.aborted) fail(true) })
    return () => request.abort()
  }, [attempt])
  if (failed) return <main role="alert" className="state">
    <h2>Could not load {scanId === null ? "the T1 snapshot" : "this scan"}</h2>
    <p>{scanId === null ? "The bundled fixture did not load." : <>Scan <code className="inline">{scanId}</code> is unknown,
      not completed, or the API is not reachable. Stored scans never fall back to the fixture.</>}</p>
    <div className="state-actions">
      <button onClick={() => { fail(false); retry(attempt + 1) }}>Retry</button>
      {scanId !== null && <a href="?">Open the offline fixture</a>}
    </div></main>
  return graph ? <Dashboard graph={graph} seedScanStatus={seedScanStatus} onSeedScanStatusChange={setSeedScanStatus} />
    : <main role="status" className="state"><p>Loading…</p></main>
}

createRoot(document.getElementById("root")!).render(<App />)
