import { useEffect, useRef } from "react"
import { GLOSSARY, INTRO, TAB_HELP, type Tab, type TourStep } from "../lib/guide"

const INTRO_KEY = "vigilgraph.intro.dismissed"

export function introDismissed(): boolean {
  try { return localStorage.getItem(INTRO_KEY) === "1" } catch { return false }
}

export function Intro({ onTour, onClose }: { onTour: () => void, onClose: () => void }) {
  const close = () => { try { localStorage.setItem(INTRO_KEY, "1") } catch { /* private mode */ } onClose() }
  return <section className="intro band" aria-label="About this dashboard">
    <div className="shell">
      <div><h2>{INTRO.title}</h2>{INTRO.lines.map(line => <p key={line}>{line}</p>)}</div>
      <div className="actions">
        <button className="primary" onClick={() => { close(); onTour() }}>Take the two-minute tour</button>
        <button onClick={close}>I know my way around</button>
      </div>
    </div>
  </section>
}

export function TabHelp({ tab }: { tab: Tab }) {
  const help = TAB_HELP[tab]
  return <div className="help">
    <p>{help.lead}</p>
    <details><summary>How to read this</summary><ul>{help.how.map(h => <li key={h}>{h}</li>)}</ul></details>
  </div>
}

export function Glossary({ onClose }: { onClose: () => void }) {
  const close = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    close.current?.focus()
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") onClose() }
    addEventListener("keydown", esc)
    return () => removeEventListener("keydown", esc)
  }, [])
  return <aside className="glossary" role="dialog" aria-modal="false" aria-label="Glossary">
    <div className="drawer-head"><h2>Terms used here</h2>
      <button ref={close} aria-label="Close glossary" onClick={onClose}>✕</button></div>
    <dl>{GLOSSARY.map(g => <div key={g.term}><dt>{g.term}</dt><dd>{g.means}</dd></div>)}</dl>
  </aside>
}

export function Tour({ steps, index, onIndex, onClose }: {
  steps: TourStep[], index: number, onIndex: (i: number) => void, onClose: () => void,
}) {
  const step = steps[index]
  if (!step) return null
  const last = index === steps.length - 1
  return <aside className="tour" role="dialog" aria-modal="false" aria-label="Guided tour" aria-live="polite">
    <span className="step">Step {index + 1} of {steps.length}</span>
    <h3>{step.title}</h3>
    <p>{step.body}</p>
    <div className="nav">
      {index > 0 && <button onClick={() => onIndex(index - 1)}>Back</button>}
      <button className="primary" onClick={() => last ? onClose() : onIndex(index + 1)}>{last ? "Finish" : "Next"}</button>
      <button className="close" onClick={onClose}>Exit tour</button>
    </div>
  </aside>
}
