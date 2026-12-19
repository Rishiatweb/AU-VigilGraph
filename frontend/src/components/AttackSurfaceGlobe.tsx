import { useEffect, useMemo, useRef, useState } from "react"
import type { Subgraph, SupplyPath } from "../api/client"
import { IDENTITY, type Mat, type Vec, apply, arc, axisAngle, drag, layoutSphere, multiply, towardFront } from "../lib/globe"
import { neighbourhood, pathElements } from "../lib/graph"
import { darkTheme, Glyph, type Kind, kind } from "./kinds"

const MIN_ZOOM = 0.6, MAX_ZOOM = 4
/** Kinds whose names are worth showing without hovering, when they face the viewer. */
const NAMED = new Set(["RootDomain", "ThirdPartyVendor", "Vulnerability", "Organisation"])
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches

function shape(ctx: CanvasRenderingContext2D, k: Kind, x: number, y: number, size: number) {
  const r = size / 2
  ctx.beginPath()
  switch (k.shape) {
    case "diamond": ctx.moveTo(x, y - r); ctx.lineTo(x + r, y); ctx.lineTo(x, y + r); ctx.lineTo(x - r, y); break
    case "triangle": ctx.moveTo(x, y - r); ctx.lineTo(x + r, y + r * 0.8); ctx.lineTo(x - r, y + r * 0.8); break
    case "round-rectangle": case "rectangle": ctx.rect(x - r * 0.8, y - r * 0.8, r * 1.6, r * 1.6); break
    case "hexagon":
      for (let i = 0; i < 6; i++) {
        const a = Math.PI / 3 * i
        if (i) ctx.lineTo(x + r * Math.cos(a), y + r * Math.sin(a)); else ctx.moveTo(x + r, y)
      }
      break
    case "star":
      for (let i = 0; i < 10; i++) {
        const a = -Math.PI / 2 + Math.PI / 5 * i, rr = i % 2 ? r * 0.45 : r
        if (i) ctx.lineTo(x + rr * Math.cos(a), y + rr * Math.sin(a)); else ctx.moveTo(x, y - r)
      }
      break
    default: ctx.arc(x, y, r, 0, Math.PI * 2)
  }
  ctx.closePath()
}

/** The scan's graph on a globe you can turn: drag to rotate, buttons or +/− to zoom, arrow keys to turn.
 *  Linked items sit close together; the far side is faded. Click a node to bring it to the front,
 *  fade everything but its neighbours and open its evidence (click again to widen by one hop). */
export function AttackSurfaceGlobe({ graph, paths, selected, onSelect, pathIndex, onPath }: {
  graph: Subgraph, paths: SupplyPath[], selected: string | null, onSelect: (id: string | null) => void,
  pathIndex: number | null, onPath: (index: number | null) => void,
}) {
  const canvas = useRef<HTMLCanvasElement>(null)
  const [dark, setDark] = useState(darkTheme)
  const [hidden, setHidden] = useState<Set<string>>(new Set())
  const [focus, setFocus] = useState<{ id: string, depth: number } | null>(null)
  const [spinning, setSpinning] = useState(() => !reducedMotion())
  const [hover, setHover] = useState<string | null>(null)
  // View state that changes every frame lives in a ref, so turning the globe never re-renders React.
  const view = useRef({ m: IDENTITY as Mat, zoom: 1, vx: 0, vy: 0, target: null as string | null, dirty: true })

  const nodes = graph.elements.nodes
  const positions = useMemo(() => layoutSphere(nodes.map(n => n.data.id),
    graph.elements.edges.map(e => [e.data.source, e.data.target] as [string, string])), [graph])
  const index = useMemo(() => new Map(nodes.map((n, i) => [n.data.id, i])), [graph])
  const kinds = useMemo(() => {
    const names = new Map<string, string>()
    for (const n of nodes) if (!names.has(kind(n.data.label).name)) names.set(kind(n.data.label).name, n.data.label)
    return [...names.entries()].sort(([a], [b]) => a.localeCompare(b))
  }, [graph])

  // What is emphasised: a highlighted path wins, then the focused neighbourhood; null means everything.
  const emphasis = useMemo(() => {
    if (pathIndex !== null && paths[pathIndex]) {
      const { nodes: n, edges } = pathElements(graph, paths[pathIndex])
      return { nodes: n, edges, path: true }
    }
    if (focus) return { nodes: neighbourhood(graph, [focus.id], focus.depth), edges: null, path: false }
    return null
  }, [graph, focus, pathIndex, paths])

  useEffect(() => {
    const query = matchMedia("(prefers-color-scheme: dark)")
    const update = () => setDark(darkTheme())
    query.addEventListener("change", update)
    const watch = new MutationObserver(update)
    watch.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] })
    return () => { query.removeEventListener("change", update); watch.disconnect() }
  }, [])

  // Turn to the selected node, or to the first node of a highlighted path.
  useEffect(() => {
    const id = pathIndex !== null && emphasis?.path ? [...emphasis.nodes][0] : selected
    view.current.target = id && index.has(id) ? id : null
    view.current.dirty = true
  }, [selected, pathIndex, emphasis, index])
  // Everything the drawing reads that React owns, kept in a ref so the drawing loop is not rebuilt
  // (and the canvas not cleared) on every hover.
  const live = useRef({ hidden, emphasis, selected, hover, spinning })
  live.current = { hidden, emphasis, selected, hover, spinning }
  useEffect(() => { view.current.dirty = true }, [hidden, emphasis, selected, hover, spinning])

  // Drawing loop: redraws only when something moved or changed.
  useEffect(() => {
    const el = canvas.current
    if (!el) return
    const ctx = el.getContext("2d")!
    let frame = 0
    const resize = () => {
      const ratio = window.devicePixelRatio || 1
      el.width = Math.round(el.clientWidth * ratio)
      el.height = Math.round(el.clientHeight * ratio)
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0)
      view.current.dirty = true
    }
    const observer = new ResizeObserver(resize)
    observer.observe(el)
    resize()

    const ink = dark ? "#ededed" : "#111111", sea = dark ? "#151515" : "#f6f6f6", grid = dark ? "#262626" : "#e4e4e4"
    const edgeInk = dark ? "155,155,155" : "110,110,110", red = dark ? "#ff3b55" : "#e4002b"
    const paper = dark ? "rgba(14,14,14,.88)" : "rgba(255,255,255,.9)"
    const point = (i: number) => [positions[i * 3], positions[i * 3 + 1], positions[i * 3 + 2]] as Vec
    const graticule: Vec[][] = []
    for (let lat = -60; lat <= 60; lat += 30) {
      const y = Math.sin(lat * Math.PI / 180), r = Math.cos(lat * Math.PI / 180)
      graticule.push(Array.from({ length: 49 }, (_, k) => [r * Math.cos(k / 48 * Math.PI * 2), y, r * Math.sin(k / 48 * Math.PI * 2)] as Vec))
    }
    for (let lon = 0; lon < 180; lon += 30) {
      const a = lon * Math.PI / 180
      graticule.push(Array.from({ length: 49 }, (_, k) => {
        const t = k / 48 * Math.PI * 2
        return [Math.cos(t) * Math.cos(a), Math.sin(t), Math.cos(t) * Math.sin(a)] as Vec
      }))
    }

    const draw = () => {
      frame = requestAnimationFrame(draw)
      const v = view.current
      const { hidden, emphasis, selected, hover, spinning } = live.current
      const idle = !v.target && Math.abs(v.vx) + Math.abs(v.vy) < 0.01
      if (v.target) {
        const i = index.get(v.target)!
        const step = towardFront(v.m, apply(v.m, ...point(i)), reducedMotion() ? 1 : 0.14)
        v.m = step.m
        if (step.left < 0.002) v.target = null
        v.dirty = true
      } else if (!idle) {
        v.m = drag(v.m, v.vx, v.vy, 300)
        v.vx *= 0.92; v.vy *= 0.92
        v.dirty = true
      } else if (spinning && !pointerInside.current && !selected && !emphasis) {
        // Spin only while nobody is pointing at or looking at something: a moving target is hard to click.
        v.m = multiply(axisAngle([0, 1, 0], 0.0018), v.m)
        v.dirty = true
      }
      if (!v.dirty) return
      v.dirty = false

      const w = el.clientWidth, h = el.clientHeight, cx = w / 2, cy = h / 2
      const R = Math.min(w, h) * 0.45 * v.zoom
      ctx.clearRect(0, 0, w, h)
      ctx.fillStyle = sea
      ctx.beginPath(); ctx.arc(cx, cy, R, 0, Math.PI * 2); ctx.fill()
      ctx.strokeStyle = grid; ctx.lineWidth = 1
      for (const line of graticule) {
        ctx.beginPath()
        let open = false
        for (const p of line) {
          const [x, y, z] = apply(v.m, ...p)
          if (z < 0) { open = false; continue }
          if (open) ctx.lineTo(cx + x * R, cy - y * R); else { ctx.moveTo(cx + x * R, cy - y * R); open = true }
        }
        ctx.stroke()
      }

      const rotated = nodes.map((_, i) => apply(v.m, ...point(i)))
      const visible = nodes.map(n => !hidden.has(kind(n.data.label).name))
      // Edges: great-circle arcs, strong in front, faint behind.
      for (const e of graph.elements.edges) {
        const a = index.get(e.data.source), b = index.get(e.data.target)
        if (a === undefined || b === undefined || !visible[a] || !visible[b]) continue
        const onPath = emphasis?.edges?.has(e.data.id) ?? false
        const lit = !emphasis || onPath || (!emphasis.path && emphasis.nodes.has(e.data.source) && emphasis.nodes.has(e.data.target))
        const points = arc(rotated[a], rotated[b], 12)
        ctx.lineWidth = onPath ? 2.5 : 1
        ctx.setLineDash(e.data.evidence_status === "Inferred" ? [4, 3] : [])
        for (let k = 1; k < points.length; k++) {
          const [x0, y0, z0] = points[k - 1], [x1, y1, z1] = points[k]
          const front = (z0 + z1) / 2 >= 0
          const alpha = !lit ? (front ? 0.06 : 0.02) : front ? (emphasis ? 0.75 : 0.3) : 0.07
          ctx.strokeStyle = onPath ? red : `rgba(${edgeInk},${alpha})`
          if (onPath && !front) ctx.globalAlpha = 0.3
          ctx.beginPath(); ctx.moveTo(cx + x0 * R, cy - y0 * R); ctx.lineTo(cx + x1 * R, cy - y1 * R); ctx.stroke()
          ctx.globalAlpha = 1
        }
      }
      ctx.setLineDash([])

      // Nodes, back to front.
      const order = [...nodes.keys()].filter(i => visible[i]).sort((a, b) => rotated[a][2] - rotated[b][2])
      const placed: [number, number, number, number][] = []
      const labels: [string, number, number, boolean][] = []
      for (const i of order) {
        const n = nodes[i], k = kind(n.data.label), [x, y, z] = rotated[i]
        const sx = cx + x * R, sy = cy - y * R, front = z >= 0
        const lit = !emphasis || emphasis.nodes.has(n.data.id)
        const size = k.size * (0.55 + 0.45 * Math.max(0, z)) * Math.min(1.6, Math.sqrt(v.zoom))
        ctx.globalAlpha = !lit ? 0.12 : front ? 1 : 0.18
        ctx.fillStyle = dark ? k.dark : k.light
        shape(ctx, k, sx, sy, size)
        ctx.fill()
        const isSelected = n.data.id === selected, isHover = n.data.id === hover
        if (isSelected || isHover || (emphasis?.path && lit)) {
          ctx.globalAlpha = 1
          ctx.lineWidth = isSelected ? 3 : 2
          ctx.strokeStyle = emphasis?.path && lit && !isSelected ? red : ink
          shape(ctx, k, sx, sy, size + 5)
          ctx.stroke()
        }
        ctx.globalAlpha = 1
        const named = isSelected || isHover || (emphasis ? lit : NAMED.has(n.data.label)) || (v.zoom > 1.8 && lit)
        if (front && z > 0.15 && named) labels.push([n.data.display, sx, sy + size / 2 + 3, isSelected || isHover])
      }

      // Labels last, skipping any that would overlap one already drawn (the hovered and selected go first).
      ctx.font = "11px 'Archivo Variable', Archivo, system-ui, sans-serif"
      ctx.textBaseline = "top"
      labels.sort((a, b) => Number(b[3]) - Number(a[3]))
      for (const [text, x, y, strong] of labels.slice(0, 80)) {
        const shown = text.length > 34 ? text.slice(0, 33) + "…" : text
        ctx.font = `${strong ? 700 : 400} 11px 'Archivo Variable', Archivo, system-ui, sans-serif`
        const tw = ctx.measureText(shown).width, bx = x - tw / 2 - 3, box: [number, number, number, number] = [bx, y, tw + 6, 15]
        if (!strong && placed.some(p => bx < p[0] + p[2] && p[0] < bx + box[2] && y < p[1] + p[3] && p[1] < y + 15)) continue
        placed.push(box)
        ctx.fillStyle = paper
        ctx.fillRect(...box)
        ctx.fillStyle = ink
        ctx.fillText(shown, x - tw / 2, y + 2)
      }
      projected.current = { rotated, cx, cy, R }
    }
    frame = requestAnimationFrame(draw)
    return () => { cancelAnimationFrame(frame); observer.disconnect() }
  }, [graph, positions, index, dark])

  // Pointer handling: drag turns the globe, a click without movement picks the nearest front node.
  const dragging = useRef<{ x: number, y: number, moved: number, last: number } | null>(null)
  const pointerInside = useRef(false)
  const projected = useRef<{ rotated: Vec[], cx: number, cy: number, R: number } | null>(null)

  function nodeAt(clientX: number, clientY: number): string | null {
    const el = canvas.current, p = projected.current
    if (!el || !p) return null
    const rect = el.getBoundingClientRect(), x = clientX - rect.left, y = clientY - rect.top
    let best: string | null = null, bestD = 12
    p.rotated.forEach(([rx, ry, rz], i) => {
      if (rz < 0 || hidden.has(kind(nodes[i].data.label).name)) return
      const d = Math.hypot(p.cx + rx * p.R - x, p.cy - ry * p.R - y)
      if (d < bestD) { bestD = d; best = nodes[i].data.id }
    })
    return best
  }

  function zoom(by: number) {
    view.current.zoom = Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, view.current.zoom * by))
    view.current.dirty = true
  }
  function reset() {
    Object.assign(view.current, { m: IDENTITY, zoom: 1, vx: 0, vy: 0, target: null, dirty: true })
    setFocus(null)
    onPath(null)
  }

  return <div className="graph globe">
    <div className="graph-tools">
      <div className="chips" aria-label="Show node types">
        {kinds.map(([name, label]) => <label key={name} className="chip">
          <input type="checkbox" checked={!hidden.has(name)} onChange={() => setHidden(h => {
            const next = new Set(h)
            if (next.has(name)) next.delete(name); else next.add(name)
            return next
          })} /><Glyph k={kind(label)} dark={dark} />{name}</label>)}
      </div>
      <div className="graph-actions">
        {paths.length > 0 && <select aria-label="Highlight a supply-chain path" value={pathIndex ?? ""}
          onChange={e => onPath(e.target.value === "" ? null : Number(e.target.value))}>
          <option value="">Highlight a supply-chain path…</option>
          {paths.map((p, i) => <option key={i} value={i}>
            {p.kev ? "KEV · " : ""}{p.host} → {p.vendors.join(" → ")} → {p.vulnerability}</option>)}
        </select>}
        {focus && <button onClick={() => setFocus(null)}>Show all</button>}
        <button aria-pressed={spinning} onClick={() => setSpinning(s => !s)}>{spinning ? "Pause" : "Spin"}</button>
        <button aria-label="Zoom in" onClick={() => zoom(1.3)}>+</button>
        <button aria-label="Zoom out" onClick={() => zoom(1 / 1.3)}>−</button>
        <button onClick={reset}>Reset</button>
      </div>
    </div>
    <canvas ref={canvas} className="canvas" tabIndex={0}
      role="img" aria-label="Attack surface globe. Drag or use the arrow keys to turn it, + and − to zoom. The Inventory tab lists the same items as tables."
      style={{ cursor: dragging.current ? "grabbing" : hover ? "pointer" : "grab", touchAction: "none" }}
      onPointerDown={e => {
        dragging.current = { x: e.clientX, y: e.clientY, moved: 0, last: performance.now() }
        view.current.vx = view.current.vy = 0
        view.current.target = null
        e.currentTarget.setPointerCapture(e.pointerId)
      }}
      onPointerMove={e => {
        const d = dragging.current
        if (!d) { const id = nodeAt(e.clientX, e.clientY); if (id !== hover) setHover(id); return }
        const dx = e.clientX - d.x, dy = e.clientY - d.y
        d.moved += Math.hypot(dx, dy)
        d.x = e.clientX; d.y = e.clientY; d.last = performance.now()
        const R = projected.current?.R ?? 300
        view.current.m = drag(view.current.m, dx, dy, R)
        view.current.vx = dx * (300 / R); view.current.vy = dy * (300 / R)
        view.current.dirty = true
      }}
      onPointerUp={e => {
        const d = dragging.current
        dragging.current = null
        if (!d) return
        if (performance.now() - d.last > 80) view.current.vx = view.current.vy = 0  // released after stopping
        if (d.moved < 4) {
          view.current.vx = view.current.vy = 0
          const id = nodeAt(e.clientX, e.clientY)
          onSelect(id)
          setFocus(f => !id ? null : f && f.id === id ? { id, depth: Math.min(f.depth + 1, 4) } : { id, depth: 1 })
        }
      }}
      onPointerEnter={() => { pointerInside.current = true }}
      onPointerLeave={() => { pointerInside.current = false; setHover(null) }}
      onKeyDown={e => {
        const turn: Record<string, [number, number]> = { ArrowLeft: [-24, 0], ArrowRight: [24, 0], ArrowUp: [0, -24], ArrowDown: [0, 24] }
        if (turn[e.key]) { view.current.m = drag(view.current.m, ...turn[e.key], 300); view.current.dirty = true; e.preventDefault() }
        else if (e.key === "+" || e.key === "=") zoom(1.3)
        else if (e.key === "-") zoom(1 / 1.3)
        else if (e.key === "Escape") { onSelect(null); setFocus(null) }
      }} />
    {hover && <p className="globe-hover" role="status">{nodes[index.get(hover)!]?.data.display}
      <span> · {kind(nodes[index.get(hover)!]?.data.label ?? "").name}</span></p>}
  </div>
}
