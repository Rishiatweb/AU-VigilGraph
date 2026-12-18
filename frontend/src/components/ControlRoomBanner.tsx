import { useEffect, useState } from "react"
import { haltAll, loadControlRoom, resumeAll, type ControlRoomState } from "../api/client"

const POLL_MS = 5000

/** The Control Room state, polled. A halt stops scans, scheduled runs and model calls server-side. */
export function ControlRoomBanner() {
  const [state, setState] = useState<ControlRoomState>()
  const [error, setError] = useState<string>()
  const [asking, ask] = useState(false)
  const [reason, setReason] = useState("")
  const [operator, setOperator] = useState("operator")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    let request = new AbortController()
    const poll = () => {
      request.abort()
      request = new AbortController()
      loadControlRoom(request.signal).then(s => { setState(s); setError(undefined) })
        .catch(e => { if (!request.signal.aborted) setError(e.message) })
    }
    poll()
    const timer = setInterval(poll, POLL_MS)
    return () => { clearInterval(timer); request.abort() }
  }, [])

  async function act(action: () => Promise<ControlRoomState>) {
    setBusy(true)
    try {
      setState(await action())
      setError(undefined)
      ask(false)
      setReason("")
    } catch (e) {
      // e.g. 503: halted locally but not recorded, or resume not recorded (still halted).
      setError((e as Error).message)
      loadControlRoom(new AbortController().signal).then(setState).catch(() => {})
    } finally {
      setBusy(false)
    }
  }

  if (!state) return error ? <div className="banner warn band" role="status"><div className="shell">
    Control Room state unavailable: {error}</div></div> : null
  if (state.halted) return <div className="banner halted band" role="alert"><div className="shell">
    <div><b>All scanning and model calls are halted</b> · {state.reason} <span>(by {state.requested_by ?? "unknown"})</span>
      {state.halted_scans.length > 0 && <span> · interrupted: {state.halted_scans.join(", ")}</span>}
      {state.revoked_inference_calls > 0 && <span> · model calls revoked: {state.revoked_inference_calls}</span>}
    </div>
    <button disabled={busy} onClick={() => act(() => resumeAll(operator || "operator"))}>Resume</button>
    {error && <span className="error">{error}</span>}
  </div></div>
  return <div className="banner ok band"><div className="shell">
    <span className="dot" aria-hidden="true" /><span>Scanning allowed</span>
    {!asking ? <button onClick={() => ask(true)}>Halt everything…</button> : <form onSubmit={e => {
      e.preventDefault()
      if (reason.trim().length >= 3) act(() => haltAll(reason.trim(), operator || "operator"))
    }}>
      <input aria-label="Halt reason" placeholder="Reason (min. 3 characters)" value={reason} autoFocus
        onChange={e => setReason(e.target.value)} />
      <input aria-label="Requested by" value={operator} onChange={e => setOperator(e.target.value)} size={10} />
      <button type="submit" disabled={busy || reason.trim().length < 3}>Halt</button>
      <button type="button" onClick={() => ask(false)}>Cancel</button>
    </form>}
    {error && <span className="error">{error}</span>}
  </div></div>
}
