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

export async function loadGraph(signal: AbortSignal, source: "fixture" | "api" = "fixture") {
  const result = await fetch(source === "fixture" ? "/t1.json" : "/api/v1/graph/subgraph", { signal })
  if (!result.ok) throw new Error("Graph request failed")
  return graphResponse.parse(await result.json())
}
