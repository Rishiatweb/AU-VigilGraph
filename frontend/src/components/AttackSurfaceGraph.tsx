import cytoscape, { type Core } from "cytoscape"
import { useEffect, useMemo, useRef, useState } from "react"
import type { Subgraph, SupplyPath } from "../api/client"
import { neighbourhood, pathElements } from "../lib/graph"

type Shape = "ellipse" | "diamond" | "round-rectangle" | "triangle" | "hexagon" | "star" | "rectangle"
type Kind = { name: string, shape: Shape, light: string, dark: string, size: number }

// Three validated categorical hues (all-pairs, light and dark: dataviz validator) for the three kinds
// that matter most; every other kind is a neutral ink, and every kind also has its own shape, so
// identity never rests on colour alone. Vulnerabilities use the reserved critical red.
const KINDS: Record<string, Kind> = {
  RootDomain: { name: "Host", shape: "ellipse", light: "#257de0", dark: "#338ced", size: 22 },
  Subdomain: { name: "Host", shape: "ellipse", light: "#257de0", dark: "#338ced", size: 16 },
  ThirdPartyVendor: { name: "Third party", shape: "diamond", light: "#f47230", dark: "#e76624", size: 20 },
  Technology: { name: "Technology", shape: "round-rectangle", light: "#00b894", dark: "#00a888", size: 17 },
  Vulnerability: { name: "Vulnerability", shape: "star", light: "#dc3c3d", dark: "#dc3c3d", size: 24 },
  APIEndpoint: { name: "API", shape: "triangle", light: "#5f5f5f", dark: "#a3a3a3", size: 16 },
  TLSCertificate: { name: "Certificate", shape: "hexagon", light: "#9a9a9a", dark: "#7a7a7a", size: 15 },
  IPAddress: { name: "IP address", shape: "ellipse", light: "#c4c4c4", dark: "#555555", size: 11 },
  Organisation: { name: "Organisation", shape: "rectangle", light: "#111111", dark: "#ededed", size: 22 },
}
const FALLBACK: Kind = { name: "Other", shape: "ellipse", light: "#9a9a9a", dark: "#7a7a7a", size: 14 }
const kind = (label: string) => KINDS[label] ?? FALLBACK

function darkTheme(): boolean {
  const set = document.documentElement.dataset.theme
  return set ? set === "dark" : matchMedia("(prefers-color-scheme: dark)").matches
}

function Glyph({ k, dark }: { k: Kind, dark: boolean }) {
  const fill = dark ? k.dark : k.light
  const s = 14, c = s / 2
  const shapes: Record<Shape, React.ReactNode> = {
    ellipse: <circle cx={c} cy={c} r={k.size < 14 ? 3.5 : 6} fill={fill} />,
    diamond: <polygon points={`${c},1 13,${c} ${c},13 1,${c}`} fill={fill} />,
    "round-rectangle": <rect x="2" y="2" width="10" height="10" rx="2.5" fill={fill} />,
    triangle: <polygon points={`${c},1 13,13 1,13`} fill={fill} />,
    hexagon: <polygon points="4,1.5 10,1.5 13,7 10,12.5 4,12.5 1,7" fill={fill} />,
    star: <polygon points="7,0.5 8.8,5 13.5,5.2 9.8,8.2 11,13 7,10.3 3,13 4.2,8.2 0.5,5.2 5.2,5" fill={fill} />,
    rectangle: <rect x="2" y="2" width="10" height="10" fill={fill} />,
  }
  return <svg width={s} height={s} viewBox={`0 0 ${s} ${s}`} aria-hidden="true">{shapes[k.shape]}</svg>
}

/** The scan's graph. Click a node to focus its neighbours (click again to expand one more hop);
 *  pick a supply-chain path to highlight it. Selection opens the evidence drawer. */
export function AttackSurfaceGraph({ graph, paths, selected, onSelect, pathIndex, onPath }: {
  graph: Subgraph, paths: SupplyPath[], selected: string | null, onSelect: (id: string | null) => void,
  pathIndex: number | null, onPath: (index: number | null) => void,
}) {
  const box = useRef<HTMLDivElement>(null)
  const cy = useRef<Core | undefined>(undefined)
  const [dark, setDark] = useState(darkTheme)
  const kinds = useMemo(() => {
    const names = new Map<string, string[]>()
    for (const n of graph.elements.nodes) {
      const k = kind(n.data.label).name
      names.set(k, [...new Set([...(names.get(k) ?? []), n.data.label])])
    }
    return [...names.entries()].sort(([a], [b]) => a.localeCompare(b))
  }, [graph])
  const [hidden, setHidden] = useState<Set<string>>(new Set())
  const [focus, setFocus] = useState<{ id: string, depth: number } | null>(null)

  useEffect(() => {
    const query = matchMedia("(prefers-color-scheme: dark)")
    const update = () => setDark(darkTheme())
    query.addEventListener("change", update)
    const watch = new MutationObserver(update)
    watch.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] })
    return () => { query.removeEventListener("change", update); watch.disconnect() }
  }, [])

  useEffect(() => {
    if (!box.current) return
    const ink = dark ? "#ededed" : "#111111", muted = dark ? "#3a3a3a" : "#d4d4d4", red = dark ? "#ff3b55" : "#e4002b"
    const instance = cytoscape({
      container: box.current,
      elements: [
        ...graph.elements.nodes.map(n => ({ data: { id: n.data.id, name: n.data.display, label: n.data.label } })),
        ...graph.elements.edges.map(e => ({ data: { id: e.data.id, source: e.data.source, target: e.data.target,
          inferred: e.data.evidence_status === "Inferred" ? 1 : 0 } })),
      ],
      style: [
        { selector: "node", style: {
          "background-color": (n: cytoscape.NodeSingular) => dark ? kind(n.data("label")).dark : kind(n.data("label")).light,
          shape: (n: cytoscape.NodeSingular) => kind(n.data("label")).shape,
          width: (n: cytoscape.NodeSingular) => kind(n.data("label")).size,
          height: (n: cytoscape.NodeSingular) => kind(n.data("label")).size,
          label: "data(name)", "font-family": "Archivo Variable, Archivo, system-ui, sans-serif", "font-size": 11, "min-zoomed-font-size": 7,
          color: ink, "text-valign": "bottom", "text-margin-y": 4, "text-max-width": "170px", "text-wrap": "ellipsis",
          "text-background-color": dark ? "#0e0e0e" : "#ffffff", "text-background-opacity": 0.85, "text-background-padding": "1px",
        } },
        { selector: "edge", style: { width: 1, "line-color": muted, "target-arrow-color": muted,
          "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.6 } },
        { selector: "edge[inferred = 1]", style: { "line-style": "dashed" } },
        { selector: ".faded", style: { opacity: 0.1 } },
        // Scoped to edges: on a node, `width` is its size, so a shared rule would shrink path nodes.
        { selector: "edge.path", style: { "line-color": red, "target-arrow-color": red, width: 3, "z-index": 9 } },
        { selector: "node.path", style: { "border-width": 3, "border-color": red, "z-index": 9, "font-weight": 700 } },
        { selector: ":selected", style: { "border-width": 4, "border-color": ink, "line-color": ink, "target-arrow-color": ink } },
      ],
      layout: { name: "cose", animate: false, randomize: false, nodeRepulsion: () => 12000, idealEdgeLength: () => 80 },
      // The mouse wheel scrolls the page, never traps it in the canvas; zoom with the buttons or a pinch.
      userZoomingEnabled: false,
    })
    instance.on("tap", "node, edge", evt => {
      const id = evt.target.id()
      onSelect(id)
      if (evt.target.isNode()) setFocus(f => f && f.id === id ? { id, depth: Math.min(f.depth + 1, 4) } : { id, depth: 1 })
    })
    instance.on("tap", evt => { if (evt.target === instance) { onSelect(null); setFocus(null) } })
    cy.current = instance
    // The drawer opening or the window resizing changes the box; Cytoscape must be told.
    const observer = new ResizeObserver(() => instance.resize())
    observer.observe(box.current)
    return () => { observer.disconnect(); instance.destroy() }
  }, [graph, dark])

  // Type filters, neighbour focus and the highlighted path, applied without re-running the layout.
  useEffect(() => {
    const instance = cy.current
    if (!instance) return
    instance.batch(() => {
      instance.elements().removeClass("faded path")
      instance.nodes().forEach(n => { n.style("display", hidden.has(kind(n.data("label")).name) ? "none" : "element") })
      if (focus) {
        const keep = neighbourhood(graph, [focus.id], focus.depth)
        instance.nodes().forEach(n => { if (!keep.has(n.id())) n.addClass("faded") })
        instance.edges().forEach(e => { if (!keep.has(e.data("source")) || !keep.has(e.data("target"))) e.addClass("faded") })
      }
      if (pathIndex !== null && paths[pathIndex]) {
        const { nodes, edges } = pathElements(graph, paths[pathIndex])
        instance.elements().forEach(el => {
          if (nodes.has(el.id()) || edges.has(el.id())) el.addClass("path").removeClass("faded")
          else if (!focus) el.addClass("faded")
        })
      }
    })
  }, [graph, hidden, focus, pathIndex, paths, dark])

  // Zoom to a newly highlighted path so its labels are readable; back to the whole graph without one.
  // Only on a path change, so focus clicks and filters never move the view.
  useEffect(() => {
    const instance = cy.current
    if (!instance) return
    const onPath = instance.elements(".path")
    instance.fit(onPath.length ? onPath : undefined, onPath.length ? 90 : 30)
  }, [pathIndex, graph, dark])

  useEffect(() => {
    const instance = cy.current
    if (!instance) return
    instance.elements().unselect()
    if (selected) instance.getElementById(selected).select()
  }, [selected, dark])

  function zoom(by: number) {
    const instance = cy.current
    if (!instance) return
    const box = instance.extent()
    instance.zoom({ level: instance.zoom() * by, position: { x: (box.x1 + box.x2) / 2, y: (box.y1 + box.y2) / 2 } })
  }

  return <div className="graph">
    <div className="graph-tools">
      <div className="chips" aria-label="Show node types">
        {kinds.map(([name, labels]) => <label key={name} className="chip">
          <input type="checkbox" checked={!hidden.has(name)} onChange={() => setHidden(h => {
            const next = new Set(h)
            if (next.has(name)) next.delete(name); else next.add(name)
            return next
          })} /><Glyph k={kind(labels[0])} dark={dark} />{name}</label>)}
      </div>
      <div className="graph-actions">
        {paths.length > 0 && <select aria-label="Highlight a supply-chain path" value={pathIndex ?? ""}
          onChange={e => onPath(e.target.value === "" ? null : Number(e.target.value))}>
          <option value="">Highlight a supply-chain path…</option>
          {paths.map((p, i) => <option key={i} value={i}>
            {p.kev ? "KEV · " : ""}{p.host} → {p.vendors.join(" → ")} → {p.vulnerability}</option>)}
        </select>}
        {focus && <button onClick={() => setFocus(null)}>Show all</button>}
        <button aria-label="Zoom in" onClick={() => zoom(1.3)}>+</button>
        <button aria-label="Zoom out" onClick={() => zoom(1 / 1.3)}>−</button>
        <button onClick={() => cy.current?.fit(undefined, 30)}>Fit</button>
      </div>
    </div>
    <div ref={box} className="canvas" role="img" aria-label="Attack surface graph. The Inventory tab lists the same items as tables." />
  </div>
}
