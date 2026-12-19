import { useEffect, useRef, useState } from "react"
import { loadScans, parseSeeds, startSeedScan, type ScanItem } from "../api/client"

const POLL_MS = 2000

type Started = { scanId: string, seeds: string[], source: string, verify: boolean, at: number }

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
    const poll = () => loadScans(request.signal).then(rows => {
      const row = rows.find(r => r.scan_id === started.scanId)
      setScan(row)
      onStatusChange(row?.status ?? "running")
      tick(Date.now())
      if (!row || row.status === "running" || row.status === "queued") timer.current = window.setTimeout(poll, POLL_MS)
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
        {missing.length > 0 && <span className="hint" role="status">Still needed: {missing.join(", ")}.</span>}
      </div>
      {error && <p role="alert" className="error">{error}</p>}
    </form>

    <aside className="scanstatus" aria-live="polite">
      <h3>Scan status</h3>
      {!started ? <p className="hint">Nothing started yet. The scan appears here and in the scan picker once you submit.</p> : <>
        <p className="state-line"><span className={"pill " + status}>{status}</span>
          {status === "running" && <> {seconds}s · collecting from {started.source === "recorded" ? "the recording" : "public sources"}…</>}</p>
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
