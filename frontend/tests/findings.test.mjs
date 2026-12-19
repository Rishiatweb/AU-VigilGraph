import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { loadGraph, loadFindings, loadEvidence } from "../src/api/client.ts"

const sample = JSON.parse(readFileSync(new URL("./fixtures/review.json", import.meta.url)))
const scanId = sample.graph.scan_id
const signal = new AbortController().signal

test("API mode keeps the selected scan across graph, pagination and evidence", async t => {
  const reply = [sample.graph, sample.findings, sample.evidence]
  const requests = []
  t.mock.method(globalThis, "fetch", async url => {
    requests.push(url)
    return Response.json(reply.shift())
  })
  const graph = await loadGraph(signal, scanId)
  const page = await loadFindings(graph.scan_id, signal, 0, 50)
  const item = page.items[0]
  const records = await loadEvidence(item, signal)
  assert.equal(records.length, 2)
  assert.deepEqual(requests, [
    "/api/v1/graph/subgraph?scan_id=" + scanId,
    "/api/v1/findings?scan_id=" + scanId + "&offset=0&limit=50",
    "/api/v1/findings/" + item.finding_id + "/evidence?scan_id=" + scanId,
  ])
})

test("failed, empty and mismatched API requests never silently switch to the fixture", async t => {
  const requests = []
  t.mock.method(globalThis, "fetch", async url => {
    requests.push(url)
    if (url.includes("wrong")) return Response.json(url.includes("graph") ? sample.graph : sample.findings)
    return new Response("", {status: 409})
  })
  await assert.rejects(loadGraph(signal, "failed"), /409/)
  await assert.rejects(loadGraph(signal, ""), /completed scan/)
  await assert.rejects(loadGraph(signal, "wrong"), /Wrong graph/)
  await assert.rejects(loadFindings("wrong", signal, 0, 50), /Unexpected/)
  assert.ok(requests.every(url => url.startsWith("/api/")))
})
