import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { driftResponse, findingsPage, graphResponse, traceEvidence } from "../src/api/client.ts"

const read = path => JSON.parse(readFileSync(new URL(path, import.meta.url)))
const sample = read("./fixtures/review.json")
const selected = findingsPage.parse(sample.findings).items[0]

test("trace the login relationship through a finding to both original artifacts", () => {
  const graph = graphResponse.parse(sample.graph)
  const edge = graph.elements.edges[0].data
  assert.equal(graph.scan_id, selected.scan_id)
  assert.equal(edge.source, selected.asset.label + ":" + selected.asset.key)
  const records = traceEvidence(selected, sample.evidence)
  assert.equal(records.length, 2)
  assert.ok(edge.properties.evidence_ids.length > 0)
  for (const id of edge.properties.evidence_ids) assert.ok(records.some(row => row.evidence_id === id))
  const diff = driftResponse.parse(sample.drift)
  assert.equal(diff.t1_scan_id, graph.scan_id)
  assert.ok(diff.changes.length > 0)
})

test("accept the legacy single ID and preserve all graph API IDs", () => {
  const fixture = read("../public/t1.json")
  const legacy = fixture.elements.nodes[0].data.properties.evidence_id
  assert.deepEqual(graphResponse.parse(fixture).elements.nodes[0].data.properties.evidence_ids, [legacy])
  fixture.elements.nodes[0].data.properties.evidence_ids = [legacy, "second"]
  assert.deepEqual(graphResponse.parse(fixture).elements.nodes[0].data.properties.evidence_ids, [legacy, "second"])
})

test("refuse a different scan, finding, missing evidence or unrelated digest", () => {
  for (const change of [
    o => o.finding_id = "wrong",
    o => o.evidence[0].scan_id = "wrong",
    o => o.evidence.pop(),
    o => o.evidence[0].raw_evidence.content_hash = "0".repeat(64),
    o => o.evidence[1] = o.evidence[0],
  ]) {
    const copy = structuredClone(sample.evidence)
    change(copy)
    assert.throws(() => traceEvidence(selected, copy))
  }
})
