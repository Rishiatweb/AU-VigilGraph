// Plain-language guidance: what each screen shows, the terms it uses, and a guided demo tour.
// Pure data and functions, so node tests check that every tab is explained and the tour is valid.
import type { Overview, SupplyPath } from "../api/client"

export type Tab = "overview" | "graph" | "inventory" | "relationships" | "changes" | "findings" | "scan"

export const TABS: { id: Tab, title: string, api: boolean }[] = [
  { id: "overview", title: "Overview", api: true }, { id: "graph", title: "Graph", api: false },
  { id: "inventory", title: "Inventory", api: false }, { id: "relationships", title: "Relationships", api: false },
  { id: "changes", title: "Changes", api: true }, { id: "findings", title: "Findings", api: true },
  { id: "scan", title: "New scan", api: false },
]

export const INTRO = {
  title: "What VigilGraph shows",
  lines: [
    "Everything a bank exposes on the internet: its sites, the software they run, the third parties they rely on, " +
      "and which known vulnerabilities apply. Every fact links back to the evidence it came from.",
    "This demo is a fictional bank, FinBank Demo, seen twice: a baseline on 12 December and a scan a week later " +
      "with problems planted in it. The point is to watch the tool find them.",
    "It only ever looks at domains a signed scope file authorises, and it collects passively first.",
  ],
}

export const TAB_HELP: Record<Tab, { lead: string, how: string[] }> = {
  overview: {
    lead: "The one-page answer: how much risk, what is new, and what to look at first.",
    how: ["The headline states the most serious thing this scan found.",
      "Risk is the highest score among open findings. Scores are inferred from evidence with stated assumptions.",
      "Shadow candidates are hosts the asset inventory (CMDB) does not list."],
  },
  graph: {
    lead: "The bank's hosts and everything they depend on, drawn as a map.",
    how: ["Click a node to dim everything except its neighbours; click it again to widen by one hop.",
      "Pick a supply-chain path to see how a vulnerability reaches one of the bank's hosts.",
      "Colour and shape mark the type. Dashed links were inferred by a rule or model, not observed."],
  },
  inventory: {
    lead: "The same facts as tables, one per kind of asset.",
    how: ["Hosts not in the CMDB are marked. They may be forgotten or unmanaged.",
      "Click a row to open its evidence."],
  },
  relationships: {
    lead: "A plain list of every item and what it connects to, for readers who prefer text to a map.",
    how: ["Follow a relationship to jump to the item at the other end."],
  },
  changes: {
    lead: "What is different from the previous scan, most urgent first.",
    how: ["Each line is a fact about the two snapshots. It says what changed, not why.",
      "Pick another earlier scan on the timeline to compare with it instead."],
  },
  scan: {
    lead: "Start a scan from seed domains that you are authorised to assess.",
    how: ["Submitting records your name and your confirmation in the audit log, signs a scope that expires in 24 hours, " +
      "and starts a passive scan: certificate logs and DNS, without contacting the hosts.",
      "Active checks run only if you tick them. They contact each discovered host under the seeds (up to 100, one at a " +
      "time): up to 3 TLS handshakes, the home page, favicon, linked scripts and the standard API-document paths, with " +
      "GET/HEAD only and at most 30 requests per host per minute. Redirects to other domains are recorded, not followed.",
      "No authorised domain? Use finbank-demo.internal with the recorded demo data. Nothing leaves your machine."],
  },
  findings: {
    lead: "The issues worth an analyst's time, ranked by risk, each with its original evidence.",
    how: ["Findings are inferred. A model may lower a finding's priority, but never hides one and never " +
      "suppresses an actively exploited (KEV) vulnerability without a signed analyst decision."],
  },
}

export const GLOSSARY: { term: string, means: string }[] = [
  { term: "Observed", means: "Collected directly from a source, such as a DNS answer, a certificate or a web page." },
  { term: "Inferred", means: "Derived by a rule or a model from observed evidence. Treat as a lead until confirmed." },
  { term: "Verified", means: "Confirmed by an authorised check or an analyst." },
  { term: "Evidence ID", means: "The SHA-256 hash of the original artifact. If the artifact changed, the hash would not match." },
  { term: "CVE", means: "A public identifier for a known vulnerability." },
  { term: "KEV", means: "CISA's list of vulnerabilities known to be exploited in the wild. A KEV match is urgent." },
  { term: "CVSS / EPSS", means: "Severity of a vulnerability (0–10) and the estimated chance it is exploited soon." },
  { term: "CMDB", means: "The bank's own inventory of the assets it knows it runs." },
  { term: "Shadow asset", means: "A host the bank appears to own that is missing from the CMDB." },
  { term: "Third / fourth party", means: "A supplier the bank uses directly, and a supplier of that supplier." },
  { term: "SRI", means: "Subresource Integrity: a hash on a script tag so a changed third-party script is refused." },
  { term: "Dangling CNAME", means: "A DNS alias pointing at a name that no longer exists, which someone else could claim." },
  { term: "PQC", means: "Post-quantum cryptography. \"Hybrid\" means the TLS handshake already uses a quantum-safe key exchange." },
  { term: "Scope manifest", means: "The signed file listing the domains the bank authorises VigilGraph to assess." },
  { term: "Halt", means: "Stops all scanning and model calls at once. Work in progress is cancelled and recorded." },
]

export type TourStep = {
  tab: Tab, title: string, body: string,
  select?: string | null,  // graph element to open in the evidence drawer
  path?: number | null,    // supply-chain path to highlight
  top?: boolean,           // scroll to the page top (the headline, the halt bar) instead of the tabs
}

/** A finding as a headline: a short stated fact (never a cause), with the specifics in the deck below. */
export function headline(overview: Overview, paths: SupplyPath[]): { title: string, deck: string } {
  const kev = paths.find(p => p.kev)
  if (kev) {
    const route = kev.vendors.length > 1 ? "through a supplier's supplier"
      : kev.vendors.length === 1 ? "through a third-party script" : "directly"
    return { title: `An actively exploited vulnerability reaches the bank ${route}`,
      deck: [kev.vulnerability, [kev.host, ...kev.vendors].join(" → ")].join(" · ") }
  }
  const top = overview.top_findings[0]
  if (top) return { title: `Highest risk: ${top.title.charAt(0).toLowerCase()}${top.title.slice(1)}`, deck: top.asset.key }
  return { title: "No scored findings in this scan", deck: "" }
}

/** The demo tour for what this scan contains. Steps that need data the scan lacks are left out. */
export function tourSteps(api: boolean, overview: Overview | undefined, paths: SupplyPath[]): TourStep[] {
  const kev = paths.findIndex(p => p.kev)
  const kevPath = kev >= 0 ? paths[kev] : undefined
  const steps: TourStep[] = []
  if (api && overview) steps.push({ tab: "overview", top: true, title: "Start with the answer",
    body: `Risk ${overview.aggregate_risk_score.toFixed(0)}, ${overview.kev_finding_count} actively exploited ` +
      `${overview.kev_finding_count === 1 ? "vulnerability" : "vulnerabilities"}, ${overview.shadow_asset_count} hosts ` +
      `missing from the inventory${overview.changes_since_previous != null
        ? `, and ${overview.changes_since_previous} changes since the previous scan` : ""}.` })
  if (api && overview?.previous_scan_id) steps.push({ tab: "changes", title: "What changed in a week",
    body: "The changes are sorted by urgency. Each one is a stated fact about the two snapshots, with the evidence behind it." })
  if (kevPath) steps.push({ tab: "graph", path: kev, select: null, title: "How the risk reaches the bank",
    body: `${kevPath.host} loads a script from ${kevPath.vendors[0] ?? "a supplier"}` +
      (kevPath.vendors.length > 1 ? `, which loads another from ${kevPath.vendors.slice(1).join(", ")}` : "") +
      `. That code is affected by ${kevPath.vulnerability}. Nobody at the bank chose that dependency directly.` })
  if (kevPath && api) steps.push({ tab: "graph", path: kev, select: `Vulnerability:${kevPath.vulnerability}`,
    title: "Every claim has evidence",
    body: "The drawer shows the original artifact. Its SHA-256 matches the evidence ID, so it has not been altered." })
  steps.push({ tab: "inventory", select: null, path: null, title: "Assets nobody listed",
    body: "Hosts the CMDB does not list are marked. Some may be forgotten test or staging systems." })
  if (api) steps.push({ tab: "findings", select: null, title: "What to fix first",
    body: "Findings are ranked by risk and keep their evidence. A model can lower a priority but never hides a finding." })
  if (api) steps.push({ tab: "overview", select: null, path: null, top: true, title: "The emergency stop",
    body: "The bar under the header halts every scan and model call at once. A halt is recorded and survives a restart." })
  return steps
}
