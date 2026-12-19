import { useEffect, useRef, useState } from "react"
import {
  loadProgress, loadScans, parseSeeds, planSeedScan, startSeedScan,
  type ScanItem, type ScanPlan, type ScanProgress,
} from "../api/client"

const POLL_MS = 2000

type Started = { scanId: string, seeds: string[], source: string, verify: boolean, at: number }

const MARK: Record<string, string> = { done: "✓", running: "●", pending: "○", skipped: "–", stopped: "■" }

/** One row per phase: its state, how far through, and the item being worked on. */
function Phases({ progress }: { progress: ScanProgress }) {
  return <ol className="phases">
    {progress.phases.map(p => <li key={p.phase} className={p.status}>
      <span className="mark" aria-hidden="true">{MARK[p.status]}</span>
      <span className="name">{p.label}{p.status === "skipped" && " (off)"}{p.status === "stopped" && " (stopped)"}</span>
      <span className="count">{p.total ? `${p.done} / ${p.total}` : p.status === "running" || p.done ? p.done || "" : ""}</span>
      {p.status === "running" && p.total ? <span className="bar" aria-hidden="true">
        <span style={{ width: `${Math.min(100, (p.done / p.total) * 100)}%` }} /></span> : null}
      {p.status === "running" && p.detail && <span className="detail">{p.detail}</span>}
    </li>)}
  </ol>
}

/** The dry run: what would be queried and contacted, with upper bounds. */
function Plan({ plan }: { plan: ScanPlan }) {
  return <div className="plan">
    <h4>Passive collection</h4>
    <ul>{plan.passive.map(s => <li key={s.source}><b>{s.source}</b> · {s.requests}. <span className="hint">Contacts {s.contacts}.</span></li>)}</ul>
    {plan.verify ? <>
      <h4>Active checks</h4>
      <ul>{plan.active.map(s => <li key={s.source}><b>{s.source}</b> · {s.requests}.</li>)}</ul>
      <dl>
        <dt>Hosts</dt><dd>{plan.active_hosts_known ? `${plan.active_hosts!.length} (listed below)` : "known only after passive discovery"}</dd>
        <dt>Per host</dt><dd>at most {plan.max_requests_per_host} requests, ≥ {plan.min_minutes_per_host} min at {plan.rate_limit_per_host_per_minute}/min</dd>
        <dt>In total</dt><dd>at most {plan.max_active_requests} requests{plan.active_hosts_known ? "" : " (for the 100-host maximum)"}</dd>
      </dl>
      {plan.active_hosts_known && <ul className="hosts">{plan.active_hosts!.map(h => <li key={h}><code className="inline">{h}</code></li>)}</ul>}
    </> : null}
    <ul className="notes">{plan.notes.map(n => <li key={n}>{n}</li>)}</ul>
  </div>
}

/** Seed domains in, a scan out: the attestation is recorded, the scope signed, the scan followed. */
export function NewScan({ onOpen, onStatusChange }: {
  onOpen: (scanId: string) => void, onStatusChange: (status: string | null) => void,
}) {
  const [seeds, setSeeds] = useState("finbank-demo.internal")
  const [organisation, setOrganisation] = useState("FinBank Demo")
  const [name, setName] = useState("")
  const [reference, setReference] = useState("")
  const [source, setSource] = useState<"recorded" | "live">("recorded")
  const [verify, setVerify] = useState(false)
  const [attest, setAttest] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string>()
  const [started, setStarted] = useState<Started>()
  const [scan, setScan] = useState<ScanItem>()
  const [now, tick] = useState(Date.now())
  const [progress, setProgress] = useState<ScanProgress | null>(null)
  const [plan, setPlan] = useState<ScanPlan>()
  const [planning, setPlanning] = useState(false)
  const timer = useRef<number>(undefined)

  const list = parseSeeds(seeds)
  // Say what is missing instead of leaving a silently disabled button.
  const missing = [
    !list.length && "at least one seed domain",
    list.length > 10 && "at most 10 seed domains",
    organisation.trim().length < 2 && "the organisation (2+ characters)",
    name.trim().length < 2 && "your full name (2+ characters)",
    !attest && "the confirmation",
  ].filter((m): m is string => Boolean(m))
  const ready = missing.length === 0

  // Follow the scan in the scan list until it finishes.
  useEffect(() => {
    if (!started) return
    const request = new AbortController()
    const poll = () => Promise.all([loadScans(request.signal), loadProgress(started.scanId, request.signal)])
      .then(([rows, live]) => {
      const row = rows.find(r => r.scan_id === started.scanId)
      setScan(row)
      setProgress(live)
      onStatusChange(row?.status ?? "running")
      tick(Date.now())
      const over = row && row.status !== "running" && row.status !== "queued"
      if (!over || (live && !live.outcome)) timer.current = window.setTimeout(poll, POLL_MS)
    }).catch(e => { if (!request.signal.aborted) setError(e.message) })
    poll()
    return () => { request.abort(); window.clearTimeout(timer.current) }
  }, [started, onStatusChange])

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    if (!ready) return
    setBusy(true)
    setError(undefined)
    try {
      const res = await startSeedScan({ seeds: list, organisation: organisation.trim(), authorised_by: name.trim(),
        authorisation_reference: reference.trim() || undefined, attest, source, verify })
      setScan(undefined)
      setProgress(null)
      setPlan(undefined)
      setStarted({ scanId: res.scan_id, seeds: res.seeds, source: res.source, verify: res.verify, at: Date.now() })
      onStatusChange("running")
      // On a narrow screen the status sits below the form: bring it into view.
      requestAnimationFrame(() => document.querySelector(".scanstatus")?.scrollIntoView({ block: "nearest" }))
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setBusy(false)
    }
  }

  async function preview() {
    setPlanning(true)
    setError(undefined)
    try {
      // A dry run needs no attestation: it sends nothing to the targets and records nothing.
      setPlan(await planSeedScan({ seeds: list, organisation: organisation.trim() || "Preview",
        authorised_by: name.trim().length >= 2 ? name.trim() : "dry run", attest: false, source, verify }))
      setStarted(undefined)
      requestAnimationFrame(() => document.querySelector(".scanstatus")?.scrollIntoView({ block: "nearest" }))
    } catch (err) {
      setError((err as Error).message)
    } finally {
      setPlanning(false)
    }
  }

  const status = scan?.status ?? (started ? "running" : undefined)
  const seconds = started ? Math.max(0, Math.round((now - started.at) / 1000)) : 0

  return <div className="newscan">
    <form onSubmit={submit} className="scanform">
      <div className="field">
        <label htmlFor="seeds">Seed domains</label>
        <textarea id="seeds" rows={3} value={seeds} onChange={e => setSeeds(e.target.value)} spellCheck={false}
          placeholder="bank.example" aria-describedby="seeds-hint" />
        <span id="seeds-hint" className="hint">One per line, up to 10. Subdomains are discovered from these.
          {list.length > 0 && <> Will scan: {list.join(", ")}.</>}</span>
      </div>
      <div className="row2">
        <div className="field">
          <label htmlFor="org">Organisation</label>
          <input id="org" value={organisation} onChange={e => setOrganisation(e.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="who">Your name</label>
          <input id="who" value={name} onChange={e => setName(e.target.value)} autoComplete="name" />
        </div>
      </div>
      <div className="field">
        <label htmlFor="ref">Authorisation reference <span className="hint">(optional: letter, ticket or contract)</span></label>
        <input id="ref" value={reference} onChange={e => setReference(e.target.value)} />
      </div>
      <fieldset className="field">
        <legend>Where the data comes from</legend>
        <label className="choice"><input type="radio" name="source" checked={source === "recorded"} onChange={() => setSource("recorded")} />
          <span><b>Recorded demo data</b> · offline replay of saved answers; covers finbank-demo.internal only</span></label>
        <label className="choice"><input type="radio" name="source" checked={source === "live"} onChange={() => setSource("live")} />
          <span><b>Live public sources</b> · queries certificate-transparency logs and DNS over the internet</span></label>
      </fieldset>
      <label className="choice">
        <input type="checkbox" checked={verify} onChange={e => setVerify(e.target.checked)} />
        <span><b>Also run active checks</b> · contacts every discovered host under the seeds (up to 100, one at a time):
          up to 3 TLS handshakes, the home page and favicon, up to 10 linked scripts, and the standard API-document paths.
          GET/HEAD only, at most 30 requests per host per minute. Off by default: passive collection never connects to
          the hosts' web servers.</span>
      </label>
      <label className="choice attest">
        <input type="checkbox" checked={attest} onChange={e => setAttest(e.target.checked)} />
        <span>I confirm that <b>{organisation.trim() || "the organisation"}</b> has authorised me to assess
          {list.length ? <> <b>{list.join(", ")}</b></> : " these domains"}. My name and this confirmation are recorded
          in the audit log, and the scope expires after 24 hours.</span>
      </label>
      <div className="submit">
        <button type="submit" className="primary" disabled={!ready || busy}>{busy ? "Starting…" : "Authorise and scan"}</button>
        <button type="button" className="secondary" disabled={!list.length || list.length > 10 || planning}
          onClick={preview}>{planning ? "Planning…" : "Preview (dry run)"}</button>
        {missing.length > 0 && <span className="hint" role="status">Still needed: {missing.join(", ")}.</span>}
      </div>
      {error && <p role="alert" className="error">{error}</p>}
    </form>

    <aside className="scanstatus" aria-live="polite">
      <h3>{plan && !started ? "Dry run: nothing has been sent" : "Scan status"}</h3>
      {!started && plan && <Plan plan={plan} />}
      {!started && !plan ? <p className="hint">Nothing started yet. Preview the plan first, or submit to scan; the scan
        appears here and in the scan picker.</p> : null}
      {started && <>
        <p className="state-line"><span className={"pill " + status}>{status}</span>
          {status === "running" && progress?.stopping && <> {seconds}s · stopping: the Control Room halted
            scanning; the request in flight finishes first, then nothing more is sent…</>}
          {status === "running" && !progress?.stopping && <> {seconds}s · {progress?.current
            ? progress.phases.find(p => p.phase === progress.current)?.label.toLowerCase()
            : `collecting from ${started.source === "recorded" ? "the recording" : "public sources"}`}…</>}</p>
        {progress && <Phases progress={progress} />}
        <dl>
          <dt>Seeds</dt><dd>{started.seeds.join(", ")}</dd>
          <dt>Mode</dt><dd>passive{started.verify ? " + active checks" : " only"}</dd>
          <dt>Scan</dt><dd><code className="inline">{started.scanId}</code></dd>
          {scan && scan.observation_count > 0 && <><dt>Observations</dt><dd>{scan.observation_count}</dd></>}
        </dl>
        {status === "completed" && <button className="primary" onClick={() => onOpen(started.scanId)}>Open this scan →</button>}
        {status === "failed" && <p role="alert" className="error">The scan failed: {scan?.error ?? "no reason recorded"}</p>}
        {status === "halted" && <p role="alert" className="error">The Control Room halted this scan. Resume, then start it again.</p>}
      </>}
    </aside>
  </div>
}
