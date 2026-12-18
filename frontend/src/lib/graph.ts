// Pure helpers over the subgraph response: no React, no DOM, so node tests cover them directly.
import type { Subgraph, SupplyPath } from "../api/client"

export type GraphNode = Subgraph["elements"]["nodes"][number]["data"]
export type GraphEdge = Subgraph["elements"]["edges"][number]["data"]

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const

/** Node IDs within `depth` hops of `start`, following edges in both directions. */
export function neighbourhood(graph: Subgraph, start: Iterable<string>, depth = 1): Set<string> {
  const adjacent = new Map<string, string[]>()
  for (const { data: e } of graph.elements.edges) {
    adjacent.set(e.source, [...(adjacent.get(e.source) ?? []), e.target])
    adjacent.set(e.target, [...(adjacent.get(e.target) ?? []), e.source])
  }
  const seen = new Set(start)
  let frontier = [...seen]
  for (let i = 0; i < depth; i++) {
    frontier = frontier.flatMap(id => adjacent.get(id) ?? []).filter(id => !seen.has(id))
    frontier.forEach(id => seen.add(id))
  }
  return seen
}

/** Node and edge IDs of a supply-chain path: host -> vendors -> technology -> vulnerability. */
export function pathElements(graph: Subgraph, path: SupplyPath): { nodes: Set<string>, edges: Set<string> } {
  const byKey = new Map(graph.elements.nodes.map(({ data: n }) => [`${n.label}|${n.key}`, n.id]))
  const host = byKey.get(`Subdomain|${path.host}`) ?? byKey.get(`RootDomain|${path.host}`)
  const chain = [host, ...path.vendors.map(v => byKey.get(`ThirdPartyVendor|${v}`)),
    byKey.get(`Technology|${path.technology}`), byKey.get(`Vulnerability|${path.vulnerability}`)]
  const nodes = new Set(chain.filter((id): id is string => Boolean(id)))
  const edges = new Set<string>()
  for (let i = 0; i + 1 < chain.length; i++) {
    for (const { data: e } of graph.elements.edges) {
      if (e.source === chain[i] && e.target === chain[i + 1]) edges.add(e.id)
    }
  }
  return { nodes, edges }
}

export type Column = { key: string, title: string }
export type InventoryTab = { id: string, title: string, labels: string[], columns: Column[] }

export const INVENTORY_TABS: InventoryTab[] = [
  { id: "hosts", title: "Hosts", labels: ["RootDomain", "Subdomain"], columns: [
    { key: "display", title: "Host" }, { key: "cmdb", title: "In CMDB" }, { key: "page_title", title: "Page title" },
    { key: "is_login_portal", title: "Login portal" }, { key: "environment", title: "Environment" },
    { key: "evidence_status", title: "Evidence" }] },
  { id: "ips", title: "IP addresses", labels: ["IPAddress"], columns: [
    { key: "display", title: "Address" }, { key: "version", title: "Version" }, { key: "evidence_status", title: "Evidence" }] },
  { id: "technology", title: "Technologies", labels: ["Technology"], columns: [
    { key: "product", title: "Product" }, { key: "version", title: "Version" }, { key: "vendor", title: "Vendor" },
    { key: "display", title: "CPE" }] },
  { id: "vendors", title: "Third parties", labels: ["ThirdPartyVendor"], columns: [
    { key: "display", title: "Vendor" }, { key: "category", title: "Category" },
    { key: "discovered_via", title: "Found through" }] },
  { id: "certificates", title: "Certificates", labels: ["TLSCertificate"], columns: [
    { key: "subject_cn", title: "Subject" }, { key: "not_after", title: "Expires" },
    { key: "pqc_status", title: "PQC status" }, { key: "issuer_tier", title: "Issuer tier" }] },
  { id: "apis", title: "APIs", labels: ["APIEndpoint"], columns: [
    { key: "display", title: "Endpoint" }, { key: "documented", title: "Documented" },
    { key: "auth_scheme", title: "Authentication" }, { key: "api_version", title: "Version" }] },
]

function show(value: unknown): string {
  if (value === undefined || value === null || value === "") return "—"
  if (typeof value === "boolean") return value ? "Yes" : "No"
  if (Array.isArray(value)) return value.map(show).join(", ")
  if (typeof value === "object") return JSON.stringify(value)
  return String(value)
}

/** Table rows for one tab. `shadowHosts` is the overview's list; `null` means no CMDB comparison. */
export function inventoryRows(graph: Subgraph, tab: InventoryTab, shadowHosts: string[] | null, query = "") {
  const shadow = new Set(shadowHosts ?? [])
  const needle = query.trim().toLowerCase()
  return graph.elements.nodes.map(n => n.data)
    .filter(n => tab.labels.includes(n.label) && (!needle || n.key.toLowerCase().includes(needle)))
    .sort((a, b) => a.key.localeCompare(b.key))
    .map(n => ({
      id: n.id,
      shadow: shadowHosts !== null && shadow.has(n.key),
      cells: tab.columns.map(c => c.key === "cmdb"
        ? (shadowHosts === null ? "Not compared" : shadow.has(n.key) ? "No" : "Yes")
        : c.key === "display" || c.key === "evidence_status" ? show(n[c.key])
          : show(n.properties[c.key] ?? (n.properties.attributes as Record<string, unknown> | undefined)?.[c.key])),
    }))
}
