import { z } from "zod"

export type Properties = Record<string, unknown> & { evidence_ids: string[] }

const provenance = z.object({
  id: z.string(), confidence: z.number().min(0).max(1),
  evidence_status: z.enum(["Observed", "Inferred", "Verified"]),
  // Domain properties pass through (inventory tables, evidence drawer); evidence IDs are normalised.
  properties: z.looseObject({
    evidence_id: z.string().min(1).optional(), evidence_ids: z.array(z.string().min(1)).optional(),
  }).default({}).transform(({ evidence_id, evidence_ids, ...rest }): Properties => ({
    ...rest,
    evidence_ids: [...new Set([...(evidence_ids ?? []), ...(evidence_id ? [evidence_id] : [])])],
  })),
})
const node = provenance.extend({
  label: z.string(), key: z.string(), display: z.string(),
  risk_score: z.number().nullish(), severity: z.string().nullish(), environment: z.string().nullish(),
  is_shadow: z.boolean().default(false),
})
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

/** A non-2xx answer, with the API's `detail` text when it sent one. */
export class ApiError extends Error {
  readonly status: number
  readonly detail: string | null
  constructor(status: number, detail: string | null) {
    super(`Request failed (HTTP ${status})`)
    this.status = status
    this.detail = detail
  }
}

async function getJson(path: string, signal: AbortSignal) {
  const result = await fetch(path, { signal, cache: "no-store" })
  if (!result.ok) {
    const body: unknown = await result.json().catch(() => null)
    const detail = body && typeof body === "object" && "detail" in body && typeof body.detail === "string"
      ? body.detail : null
    throw new ApiError(result.status, detail)
  }
  return result.json()
}

/** The most nodes the API serves for one graph (backend MAX_NODES). */
export const GRAPH_MAX_NODES = 2000

function scanQuery(scanId: string) {
  if (!scanId.trim()) throw new Error("Choose a completed scan")
  return new URLSearchParams({ scan_id: scanId })
}

export async function loadGraph(signal: AbortSignal, scanId: string | null = null) {
  const query = scanId === null ? null : scanQuery(scanId)
  query?.set("limit", String(GRAPH_MAX_NODES))
  const path = query === null ? "/t1.json" : "/api/v1/graph/subgraph?" + query
  const graph = graphResponse.parse(await getJson(path, signal))
  if (scanId !== null && graph.scan_id !== scanId) throw new Error("Wrong graph scan")
  return graph
}

export async function loadFindings(scanId: string, signal: AbortSignal, offset = 0, limit = 10) {
  const query = scanQuery(scanId)
  query.set("offset", String(offset))
  query.set("limit", String(limit))
  let body: unknown
  try {
    body = await getJson("/api/v1/findings?" + query, signal)
  } catch (error) {
    // Findings are scored only for the recorded demo scenario: the API refuses other scans with 409.
    if (error instanceof ApiError && error.status === 409 && error.detail?.includes("scoring is unavailable")) return null
    throw error
  }
  const page = findingsPage.parse(body)
  if (page.offset !== offset || page.limit !== limit || page.items.length > limit ||
      page.items.some(item => item.scan_id !== scanId)) throw new Error("Unexpected findings page")
  return page
}

export async function loadEvidence(item: Finding, signal: AbortSignal) {
  const url = `/api/v1/findings/${encodeURIComponent(item.finding_id)}/evidence?${scanQuery(item.scan_id)}`
  return traceEvidence(item, await getJson(url, signal))
}

// --- Dashboard (#21, #23) ---------------------------------------------------------------------------

const scanItem = z.object({
  scan_id: id, status: id, mode: id, organisation: z.string().nullish(), taken_at: z.string().nullish(),
  started_at: z.string().nullish(), observation_count: z.int().nonnegative(), error: z.string().nullish(),
})
export type ScanItem = z.infer<typeof scanItem>

export async function loadScans(signal: AbortSignal) {
  return z.array(scanItem).parse(await getJson("/api/v1/scans/list", signal))
}

export const overviewResponse = z.object({
  scan_id: id, organisation: z.string().nullish(), taken_at: z.string().nullish(),
  aggregate_risk_score: z.number().min(0).max(100), asset_counts: z.record(z.string(), z.int().nonnegative()),
  shadow_asset_count: z.int().nonnegative(), shadow_hosts: z.array(id), cmdb_checked: z.boolean(),
  exposed_non_production_count: z.int().nonnegative(), api_count: z.int().nonnegative(),
  undocumented_api_count: z.int().nonnegative(), third_party_count: z.int().nonnegative(),
  open_findings_by_severity: z.record(z.string(), z.int().nonnegative()), kev_finding_count: z.int().nonnegative(),
  pqc_ready_ratio: z.number().min(0).max(1), pqc_endpoint_count: z.int().nonnegative().default(0),
  pqc_status_counts: z.record(z.string(), z.int().nonnegative()),
  top_findings: z.array(finding), previous_scan_id: z.string().nullish(),
  changes_since_previous: z.int().nonnegative().nullish(), changes_by_severity: z.record(z.string(), z.int()),
})
export type Overview = z.infer<typeof overviewResponse>

export async function loadOverview(scanId: string, signal: AbortSignal) {
  const overview = overviewResponse.parse(await getJson("/api/v1/overview?" + scanQuery(scanId), signal))
  if (overview.scan_id !== scanId) throw new Error("Wrong overview scan")
  return overview
}

const threatFinding = z.object({
  finding_id: id, asset_key: id, risk_score: z.number().min(0).max(100),
  severity: id, evidence_ids: z.array(digest),
})
const threatLead = z.object({
  vendor: id, event: id, linked_assets: z.array(id), baseline_findings: z.array(threatFinding),
  newest_report_age_hours: z.number().int().nonnegative().nullable(), current_origins: z.number().int().nonnegative(),
  stale_origins: z.number().int().nonnegative(), notice_count: z.number().int().nonnegative(),
  same_origin_notice_count: z.number().int().nonnegative(),
  review_status: z.enum(["review", "corroborated", "stale", "not_evaluated", "no_direct_match"]),
  review_priority: z.enum(["analyst_review", "monitor", "no_direct_link"]),
  analyst_disposition: z.enum(["pending", "confirmed", "dismissed", "needs_more_evidence"]),
  notice_evidence_ids: z.array(id), asset_evidence_ids: z.array(digest), recommendation: id,
})
const threatActivityResponse = z.object({
  scan_id: id, as_of: id, expired_notice_count: z.number().int().nonnegative(), leads: z.array(threatLead),
})
export type ThreatActivityData = z.infer<typeof threatActivityResponse>
export type ThreatLead = z.infer<typeof threatLead>

export async function loadThreatActivity(scanId: string, signal: AbortSignal) {
  const activity = threatActivityResponse.parse(
    await getJson("/api/v1/threat-activity?" + scanQuery(scanId), signal))
  if (activity.scan_id !== scanId) throw new Error("Wrong threat activity scan")
  return activity
}

export type Drift = z.infer<typeof driftResponse>

export async function loadDrift(t1: string, t2: string, signal: AbortSignal) {
  const diff = driftResponse.parse(await getJson("/api/v1/drift/diff?" + new URLSearchParams({ t1, t2 }), signal))
  if (diff.t1_scan_id !== t1 || diff.t2_scan_id !== t2) throw new Error("Wrong drift scans")
  return diff
}

const supplyPath = z.object({
  host: id, vendors: z.array(id), technology: id, vulnerability: id, kev: z.boolean(),
  cvss_score: z.number().nullish(), hops: z.int().positive(), evidence_ids: z.array(id),
})
export type SupplyPath = z.infer<typeof supplyPath>

export async function loadSupplyChain(scanId: string, signal: AbortSignal) {
  return z.array(supplyPath).parse(await getJson("/api/v1/graph/supply-chain?" + scanQuery(scanId), signal))
}

const artifact = z.object({
  evidence_id: digest, scan_id: id, source: id, collected_at: id, evidence_status: id,
  confidence: z.number().min(0).max(1),
  raw_evidence: z.object({
    type: id, content_hash: digest, source_url: z.string().nullish(),
    payload: z.union([z.string(), z.record(z.string(), z.unknown()), z.array(z.unknown())]),
  }),
})
export type Artifact = z.infer<typeof artifact>

/** The original artifact behind one evidence ID, as cited in this scan. The hash must match the ID. */
export async function loadArtifact(evidenceId: string, scanId: string, signal: AbortSignal) {
  const rows = z.array(artifact).min(1).parse(
    await getJson(`/api/v1/evidence/${encodeURIComponent(evidenceId)}?${scanQuery(scanId)}`, signal))
  if (rows.some(r => r.evidence_id !== evidenceId || r.raw_evidence.content_hash !== evidenceId
      || r.scan_id !== scanId)) throw new Error("Artifact does not match this evidence ID and scan")
  return rows
}

export const controlRoomState = z.object({
  halted: z.boolean(), reason: z.string().nullish(), requested_by: z.string().nullish(),
  changed_at: z.string().nullish(), halted_scans: z.array(z.string()).default([]),
  revoked_inference_calls: z.int().nonnegative().default(0),
})
export type ControlRoomState = z.infer<typeof controlRoomState>

export async function loadControlRoom(signal: AbortSignal) {
  return controlRoomState.parse(await getJson("/api/v1/control-room", signal))
}

async function postJson(path: string, body: unknown) {
  const result = await fetch(path, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), cache: "no-store",
  })
  const payload = await result.json().catch(() => ({}))
  if (!result.ok) throw new Error(typeof payload?.detail === "string" ? payload.detail : `HTTP ${result.status}`)
  return payload
}

export async function haltAll(reason: string, requestedBy: string) {
  return controlRoomState.parse(await postJson("/api/v1/control-room/halt", { reason, requested_by: requestedBy }))
}

export async function resumeAll(requestedBy: string) {
  return controlRoomState.parse(await postJson("/api/v1/control-room/resume", { requested_by: requestedBy }))
}

// --- Seed-domain scans ------------------------------------------------------------------------------

export type SeedScan = {
  seeds: string[], organisation: string, authorised_by: string, authorisation_reference?: string,
  attest: boolean, source: "recorded" | "live", verify: boolean,
}
const seedResponse = z.object({ scan_id: id, manifest_id: id, seeds: z.array(id), source: id, verify: z.boolean(),
  expires_at: id })

/** Authorise seed domains and start a passive scan; the server signs and audits the scope. */
export async function startSeedScan(request: SeedScan) {
  return seedResponse.parse(await postJson("/api/v1/scope/seed", request))
}

/** Split a pasted list of domains (lines, commas or spaces) into distinct lower-case entries. */
export function parseSeeds(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).map(s => s.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""))
    .filter(Boolean))]
}

const progressPhase = z.object({ phase: id, label: id, status: z.enum(["pending", "running", "done", "skipped", "stopped"]),
  done: z.int().nonnegative(), total: z.int().nonnegative().nullish(), detail: z.string().nullish() })
export const progressResponse = z.object({ scan_id: id, current: z.string().nullish(),
  outcome: z.enum(["completed", "halted", "failed"]).nullish(), stopping: z.boolean().default(false),
  started_at: id, updated_at: id, phases: z.array(progressPhase) })
export type ScanProgress = z.infer<typeof progressResponse>

/** Live progress of a scan this API process runs; null when it has none (404). */
export async function loadProgress(scanId: string, signal: AbortSignal): Promise<ScanProgress | null> {
  const result = await fetch(`/api/v1/scans/${encodeURIComponent(scanId)}/progress`, { signal, cache: "no-store" })
  if (result.status === 404) return null
  if (!result.ok) throw new Error(`Request failed (HTTP ${result.status})`)
  const progress = progressResponse.parse(await result.json())
  if (progress.scan_id !== scanId) throw new Error("Wrong scan progress")
  return progress
}

const planStep = z.object({ source: id, contacts: id, requests: id })
export const planResponse = z.object({
  seeds: z.array(id), organisation: id, source: id, verify: z.boolean(), passive: z.array(planStep),
  active: z.array(planStep), active_hosts: z.array(id).nullish(), active_hosts_known: z.boolean(),
  max_requests_per_host: z.int().nullish(), max_active_requests: z.int().nullish(),
  rate_limit_per_host_per_minute: z.int(), min_minutes_per_host: z.number().nullish(), notes: z.array(z.string()),
})
export type ScanPlan = z.infer<typeof planResponse>

/** Dry run: what a seed scan with these settings would query and contact. Sends nothing to the targets. */
export async function planSeedScan(request: SeedScan) {
  return planResponse.parse(await postJson("/api/v1/scope/seed/plan", request))
}
