import cytoscape, { type Core } from "cytoscape"
import { useEffect, useMemo, useRef, useState } from "react"
import type { Subgraph, SupplyPath } from "../api/client"
import { neighbourhood, pathElements } from "../lib/graph"

const COLOURS: Record<string, string> = {
  Organisation: "#14253c", RootDomain: "#135e88", Subdomain: "#2b7bb9", IPAddress: "#7a8ca0",
  TLSCertificate: "#8a6fb0", Technology: "#c98a12", ThirdPartyVendor: "#128376", APIEndpoint: "#3a9a5b",
  Vulnerability: "#c2362f",
}

/** The scan's graph. Click a node to focus its neighbours (click again to expand one more hop);
 *  pick a supply-chain path to highlight it. Selection opens the evidence drawer. */
export function AttackSurfaceGraph({ graph, paths, selected, onSelect }: {
  graph: Subgraph, paths: SupplyPath[], selected: string | null, onSelect: (id: string | null) => void,
}) {
  const box = useRef<HTMLDivElement>(null)
  const cy = useRef<Core | undefined>(undefined)
  const labels = useMemo(() => [...new Set(graph.elements.nodes.map(n => n.data.label))].sort(), [graph])
  const [hidden, setHidden] = useState<Set<string>>(new Set())
  const [focus, setFocus] = useState<{ id: string, depth: number } | null>(null)
  const [pathIndex, setPath] = useState<number | null>(null)

  useEffect(() => {
    if (!box.current) return
    const instance = cytoscape({
      container: box.current,
      elements: [
        ...graph.elements.nodes.map(n => ({ data: { id: n.data.id, name: n.data.display, label: n.data.label } })),
        ...graph.elements.edges.map(e => ({ data: { id: e.data.id, source: e.data.source, target: e.data.target,
          type: e.data.type.replaceAll("_", " "), inferred: e.data.evidence_status === "Inferred" ? 1 : 0 } })),
      ],
      style: [
        { selector: "node", style: { "background-color": (n: cytoscape.NodeSingular) => COLOURS[n.data("label")] ?? "#53657a",
          label: "data(name)", "font-size": 9, color: "#14253c", "text-valign": "bottom", "text-margin-y": 3,
          width: 18, height: 18, "text-max-width": "120px", "text-wrap": "ellipsis" } },
        { selector: "edge", style: { width: 1.2, "line-color": "#bccbd6", "target-arrow-color": "#bccbd6",
          "target-arrow-shape": "triangle", "curve-style": "bezier", "arrow-scale": 0.7 } },
        { selector: "edge[inferred = 1]", style: { "line-style": "dashed" } },
        { selector: ".faded", style: { opacity: 0.12 } },
        // Scoped to edges: on a node, `width` is its size, so a shared rule would shrink path nodes.
        { selector: "edge.path", style: { "line-color": "#c2362f", "target-arrow-color": "#c2362f", width: 3, "z-index": 9 } },
        { selector: "node.path", style: { "border-width": 3, "border-color": "#c2362f", "z-index": 9 } },
        { selector: ":selected", style: { "border-width": 4, "border-color": "#83e5d4", "line-color": "#128376" } },
      ],
      layout: { name: "cose", animate: false, randomize: false, nodeRepulsion: () => 9000, idealEdgeLength: () => 70 },
      wheelSensitivity: 0.25,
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
  }, [graph])

  // Type filters, neighbour focus and the highlighted path, applied without re-running the layout.
  useEffect(() => {
    const instance = cy.current
    if (!instance) return
    instance.batch(() => {
      instance.elements().removeClass("faded path")
      instance.nodes().forEach(n => { n.style("display", hidden.has(n.data("label")) ? "none" : "element") })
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
  }, [graph, hidden, focus, pathIndex, paths])

  useEffect(() => {
    const instance = cy.current
    if (!instance) return
    instance.elements().unselect()
    if (selected) instance.getElementById(selected).select()
  }, [selected])

  return <div className="graph">
    <div className="graph-tools">
      <div className="chips" aria-label="Show node types">
        {labels.map(label => <label key={label} className="chip">
          <input type="checkbox" checked={!hidden.has(label)} onChange={() => setHidden(h => {
            const next = new Set(h)
            if (next.has(label)) next.delete(label); else next.add(label)
            return next
          })} /><i style={{ background: COLOURS[label] ?? "#53657a" }} />{label}</label>)}
      </div>
      <div className="graph-actions">
        {paths.length > 0 && <select aria-label="Highlight a supply-chain path" value={pathIndex ?? ""}
          onChange={e => setPath(e.target.value === "" ? null : Number(e.target.value))}>
          <option value="">Highlight a supply-chain path…</option>
          {paths.map((p, i) => <option key={i} value={i}>
            {p.kev ? "KEV · " : ""}{p.host} → {p.vendors.join(" → ")} → {p.vulnerability}</option>)}
        </select>}
        {focus && <button onClick={() => setFocus(null)}>Show all ({focus.depth}-hop focus)</button>}
        <button onClick={() => cy.current?.fit(undefined, 30)}>Fit</button>
      </div>
    </div>
    <div ref={box} className="canvas" role="img" aria-label="Attack surface graph" />
    <p className="hint">Click a node to focus its neighbours, click it again to expand a hop. Dashed lines are inferred relationships.</p>
  </div>
}
