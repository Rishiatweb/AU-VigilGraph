import { z } from "zod"

const provenance = z.object({
  id: z.string(), confidence: z.number().min(0).max(1),
  evidence_status: z.enum(["Observed", "Inferred", "Verified"]),
  properties: z.object({
    evidence_id: z.string().min(1).optional(), evidence_ids: z.array(z.string().min(1)).optional(),
  }).default({}).transform(p => ({
    evidence_ids: [...new Set([...(p.evidence_ids ?? []), ...(p.evidence_id ? [p.evidence_id] : [])])],
  })),
})
const node = provenance.extend({ label: z.string(), key: z.string(), display: z.string() })
const edge = provenance.extend({ type: z.string(), source: z.string(), target: z.string() })
export const graphResponse = z.object({
  scan_id: z.string(), generated_at: z.string(), truncated: z.boolean().default(false),
  elements: z.object({
    nodes: z.array(z.object({ data: node })),
    edges: z.array(z.object({ data: edge })),
  }),
})

export type Subgraph = z.infer<typeof graphResponse>

const id = z.string().min(1)
const digest = z.string().regex(/^[a-f0-9]{64}$/)
const finding = z.object({
  finding_id: id, scan_id: id, title: id, type: id, status: id, severity: id,
  asset: z.object({ label: id, key: id }), risk_score: z.number().min(0).max(100),
  evidence_ids: z.array(digest).min(1), confidence: z.number().min(0).max(1), evidence_status: id,
  cve_id: id.nullish(), remediation: z.string().nullish(),
})
export type Finding = z.infer<typeof finding>
export const findingsPage = z.object({
  items: z.array(finding), offset: z.int().nonnegative(), limit: z.int().positive(), total: z.int().nonnegative(),
})
const evidenceResponse = z.object({
  finding_id: id,
  evidence: z.array(z.object({
    scan_id: id, evidence_id: digest, collected_at: id, source: id, evidence_status: id,
    confidence: z.number().min(0).max(1),
    raw_evidence: z.object({
      type: id, content_hash: digest, source_url: z.string().nullish(),
      payload: z.union([z.string(), z.record(z.string(), z.unknown()), z.array(z.unknown())]),
    }),
  })).min(1),
})
export type Evidence = z.infer<typeof evidenceResponse>["evidence"][number]

// The backend hashes the original payload. Never reconstruct that payload from rounded JS numbers.
export function traceEvidence(selected: Finding, input: unknown): Evidence[] {
  const { finding_id, evidence } = evidenceResponse.parse(input)
  const expected = new Set(selected.evidence_ids)
  if (finding_id !== selected.finding_id || evidence.some(row =>
    row.scan_id !== selected.scan_id || row.raw_evidence.content_hash !== row.evidence_id ||
    !expected.has(row.evidence_id)) || new Set(evidence.map(row => row.evidence_id)).size !== expected.size) {
    throw new Error("Evidence does not match this finding and scan")
  }
  return evidence
}

export const driftResponse = z.object({
  t1_scan_id: id, t2_scan_id: id, t1_taken_at: id, t2_taken_at: id,
  summary: z.record(z.string(), z.int().nonnegative()),
  changes: z.array(z.object({ change_type: id, category: id, title: id, severity: id, evidence_ids: z.array(id) })),
})

async function getJson(path: string, signal: AbortSignal) {
  const result = await fetch(path, { signal, cache: "no-store" })
  if (!result.ok) throw new Error(`Request failed (HTTP ${result.status})`)
  return result.json()
}

function scanQuery(scanId: string) {
  if (!scanId.trim()) throw new Error("Choose a completed scan")
  return new URLSearchParams({ scan_id: scanId })
}

export async function loadGraph(signal: AbortSignal, scanId: string | null = null) {
  const path = scanId === null ? "/t1.json" : "/api/v1/graph/subgraph?" + scanQuery(scanId)
  const graph = graphResponse.parse(await getJson(path, signal))
  if (scanId !== null && graph.scan_id !== scanId) throw new Error("Wrong graph scan")
  return graph
}

export async function loadFindings(scanId: string, signal: AbortSignal, offset = 0, limit = 10) {
  const query = scanQuery(scanId)
  query.set("offset", String(offset))
  query.set("limit", String(limit))
  const page = findingsPage.parse(await getJson("/api/v1/findings?" + query, signal))
  if (page.offset !== offset || page.limit !== limit || page.items.length > limit ||
      page.items.some(item => item.scan_id !== scanId)) throw new Error("Unexpected findings page")
  return page
}

export async function loadEvidence(item: Finding, signal: AbortSignal) {
  const url = `/api/v1/findings/${encodeURIComponent(item.finding_id)}/evidence?${scanQuery(item.scan_id)}`
  return traceEvidence(item, await getJson(url, signal))
}

const count = z.int().nonnegative()
const row = z.object({
  id, label: id, key: id, display: id, detail: z.string(), environment: z.string().nullable(),
  missing_cmdb: z.boolean().nullable(), risk_score: z.number().min(0).max(100).nullable(),
  confidence: z.number().min(0).max(1), evidence_ids: z.array(digest),
})
const baselineFindingRef = z.object({
  finding_id: id, asset_key: id, risk_score: z.number().min(0).max(100),
  severity: id, evidence_ids: z.array(digest),
})
const threatLead = z.object({
  vendor: id, event: id, linked_assets: z.array(id), baseline_findings: z.array(baselineFindingRef),
  newest_report_age_hours: count.nullable(), current_origins: count, stale_origins: count,
  notice_count: count, same_origin_notice_count: count,
  review_status: z.enum(["review", "corroborated", "stale", "not_evaluated", "no_direct_match"]),
  review_priority: z.enum(["analyst_review", "monitor", "no_direct_link"]),
  analyst_disposition: z.enum(["pending", "confirmed", "dismissed", "needs_more_evidence"]),
  notice_evidence_ids: z.array(id), asset_evidence_ids: z.array(digest), recommendation: id,
})
const threatActivity = z.object({
  scan_id: id, as_of: id, expired_notice_count: count, leads: z.array(threatLead),
})
export const dashboardResponse = z.object({
  overview: z.object({
    scan_id: id, generated_at: id, aggregate_risk_score: z.number().min(0).max(100).nullable(),
    asset_counts: z.record(id, count), shadow_asset_count: count.nullable(),
    exposed_non_production_count: count, api_count: count, undocumented_api_count: count,
    third_party_count: count, open_findings_by_severity: z.record(id, count), kev_finding_count: count,
    pqc_ready_ratio: z.number().min(0).max(1).nullable(), top_finding_ids: z.array(id).max(10),
    changes_last_24h: count.nullable(),
  }),
  inventory: z.array(row), top_findings: z.array(finding).max(10), threat_activity: threatActivity,
  tls_hosts: count, measured_hosts: count, drift: driftResponse.nullable(),
})
export type DashboardData = z.infer<typeof dashboardResponse>
export type InventoryRow = z.infer<typeof row>
export type ThreatLead = z.infer<typeof threatLead>

export async function loadDashboard(signal: AbortSignal, scanId: string | null, previous: string | null) {
  const params = scanId === null ? null : scanQuery(scanId)
  if (previous !== null) {
    if (!params || !previous.trim()) throw new Error("Select both API scans")
    params.set("previous_scan_id", previous)
  }
  const path = params ? "/api/v1/overview?" + params : "/overview-t1.json"
  const data = dashboardResponse.parse(await getJson(path, signal))
  const current = data.overview.scan_id
  if ((scanId !== null && scanId !== current) || data.threat_activity.scan_id !== current ||
      data.top_findings.some(f => f.scan_id !== current) ||
      (data.drift && data.drift.t2_scan_id !== current) || (data.drift?.t1_scan_id ?? null) !== previous) {
    throw new Error("Mixed scan data")
  }
  return data
}
