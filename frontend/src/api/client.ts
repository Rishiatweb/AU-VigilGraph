import { z } from "zod"

const provenance = z.object({
  id: z.string(), confidence: z.number().min(0).max(1),
  evidence_status: z.enum(["Observed", "Inferred", "Verified"]),
  properties: z.object({ evidence_id: z.string().optional() }).default({}),
})
const node = provenance.extend({ label: z.string(), key: z.string(), display: z.string() })
const edge = provenance.extend({ type: z.string(), source: z.string(), target: z.string() })
const response = z.object({
  scan_id: z.string(), generated_at: z.string(), truncated: z.boolean().default(false),
  elements: z.object({
    nodes: z.array(z.object({ data: node })),
    edges: z.array(z.object({ data: edge })),
  }),
})

export type Subgraph = z.infer<typeof response>

export async function loadGraph(signal: AbortSignal, source: "fixture" | "api" = "fixture") {
  const result = await fetch(source === "fixture" ? "/t1.json" : "/api/v1/graph/subgraph", { signal })
  if (!result.ok) throw new Error("Graph request failed")
  return response.parse(await result.json())
}
