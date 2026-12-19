import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { graphResponse, haltAll, loadArtifact, loadOverview, resumeAll } from "../src/api/client.ts"
import { INVENTORY_TABS, inventoryRows, neighbourhood, pathElements } from "../src/lib/graph.ts"

const t1 = graphResponse.parse(JSON.parse(readFileSync(new URL("../public/t1.json", import.meta.url))))
const signal = new AbortController().signal
const LOGIN = "Subdomain:login.finbank-demo.internal"

test("neighbour focus grows one hop at a time in both directions", () => {
  const one = neighbourhood(t1, [LOGIN], 1)
  const direct = t1.elements.edges.map(e => e.data).filter(e => e.source === LOGIN || e.target === LOGIN)
  assert.deepEqual(one, new Set([LOGIN, ...direct.flatMap(e => [e.source, e.target])]))
  const two = neighbourhood(t1, [LOGIN], 2)
  assert.ok(two.size > one.size && [...one].every(id => two.has(id)))
})

test("a supply-chain path highlights its nodes and the edges between them", () => {
  const node = (label, key) => ({ data: { id: `${label}:${key}`, label, key, display: key, confidence: 1,
    evidence_status: "Observed", properties: {} } })
  const edge = (a, b, type) => ({ data: { id: `${type}:${a}->${b}`, source: a, target: b, type, confidence: 1,
    evidence_status: "Observed", properties: { evidence_ids: ["e"] } } })
  const ids = ["Subdomain:login.x", "ThirdPartyVendor:chat.example", "ThirdPartyVendor:cdn.example",
    "Technology:cpe:lib", "Vulnerability:CVE-2099-1"]
  const graph = graphResponse.parse({ scan_id: "s", generated_at: "2026-12-19T10:00:00Z", elements: {
    nodes: [node("Subdomain", "login.x"), node("ThirdPartyVendor", "chat.example"), node("ThirdPartyVendor", "cdn.example"),
      node("Technology", "cpe:lib"), node("Vulnerability", "CVE-2099-1"), node("Subdomain", "other.x")],
    edges: [edge(ids[0], ids[1], "LOADS_SCRIPT"), edge(ids[1], ids[2], "LOADS_SCRIPT"), edge(ids[2], ids[3], "RUNS_TECH"),
      edge(ids[3], ids[4], "AFFECTED_BY"), edge("Subdomain:other.x", ids[1], "LOADS_SCRIPT")] } })
  const { nodes, edges } = pathElements(graph, { host: "login.x", vendors: ["chat.example", "cdn.example"],
    technology: "cpe:lib", vulnerability: "CVE-2099-1", kev: true, hops: 4, evidence_ids: [] })
  assert.deepEqual(nodes, new Set(ids))
  assert.equal(edges.size, 4)
  assert.ok(![...edges].some(id => id.includes("other.x")))
})

test("inventory tabs: hosts carry the CMDB comparison, other tabs read properties", () => {
  const hosts = INVENTORY_TABS.find(t => t.id === "hosts")
  const shadow = ["archive.finbank-demo.internal", "preview.finbank-demo.internal", "sandbox-cards.finbank-demo.internal"]
  const rows = inventoryRows(t1, hosts, shadow)
  assert.equal(rows.length, 29)
  assert.equal(rows.filter(r => r.shadow).length, 3)  // the three hosts the CMDB omits (README)
  assert.ok(rows.every(r => r.cells[1] === (r.shadow ? "No" : "Yes")))
  assert.ok(inventoryRows(t1, hosts, null).every(r => !r.shadow && r.cells[1] === "Not compared"))
  assert.equal(inventoryRows(t1, hosts, shadow, "archive").length, 1)
  assert.equal(INVENTORY_TABS.length, 6)
})

test("graph nodes keep their domain properties alongside the evidence IDs", () => {
  const graph = graphResponse.parse({ scan_id: "s", generated_at: "2026-12-19T10:00:00Z", elements: { edges: [], nodes: [
    { data: { id: "TLSCertificate:a", label: "TLSCertificate", key: "a", display: "a", confidence: 1,
      evidence_status: "Observed", properties: { pqc_status: "unknown", evidence_id: "x", evidence_ids: ["x", "y"] } } }] } })
  assert.deepEqual(graph.elements.nodes[0].data.properties, { pqc_status: "unknown", evidence_ids: ["x", "y"] })
})

test("the overview and artifact loaders refuse answers for another scan or a mismatched hash", async t => {
  const overview = { scan_id: "s1", aggregate_risk_score: 41, asset_counts: { Subdomain: 28 }, shadow_asset_count: 3,
    shadow_hosts: ["a", "b", "c"], cmdb_checked: true, exposed_non_production_count: 0, api_count: 1,
    undocumented_api_count: 0, third_party_count: 2, open_findings_by_severity: { medium: 1 }, kev_finding_count: 0,
    pqc_ready_ratio: 0, pqc_status_counts: { unknown: 1 }, top_findings: [], changes_by_severity: {} }
  const digest = "a".repeat(64)
  const artifact = { evidence_id: digest, scan_id: "s1", source: "twin", collected_at: "2026-12-12T10:00:00Z",
    evidence_status: "Observed", confidence: 1, raw_evidence: { type: "twin_fixture", content_hash: digest, payload: {} } }
  const replies = [overview, { ...overview, scan_id: "s2" }, [artifact], [{ ...artifact, scan_id: "s2" }],
    [{ ...artifact, raw_evidence: { ...artifact.raw_evidence, content_hash: "b".repeat(64) } }]]
  const urls = []
  t.mock.method(globalThis, "fetch", async url => { urls.push(url); return Response.json(replies.shift()) })
  assert.equal((await loadOverview("s1", signal)).shadow_asset_count, 3)
  await assert.rejects(loadOverview("s1", signal), /Wrong overview scan/)
  assert.equal((await loadArtifact(digest, "s1", signal)).length, 1)
  await assert.rejects(loadArtifact(digest, "s1", signal), /does not match/)
  await assert.rejects(loadArtifact(digest, "s1", signal), /does not match/)
  assert.equal(urls[0], "/api/v1/overview?scan_id=s1")
  assert.equal(urls[2], `/api/v1/evidence/${digest}?scan_id=s1`)
})

test("halt and resume post to the Control Room and surface the server's refusal", async t => {
  const calls = []
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push([url, JSON.parse(init.body)])
    return url.endsWith("/halt") ? Response.json({ halted: true, reason: "Demo stop", requested_by: "op" })
      : Response.json({ detail: "still halted: resume not recorded (ConnectionError)" }, { status: 503 })
  })
  assert.equal((await haltAll("Demo stop", "op")).halted, true)
  await assert.rejects(resumeAll("op"), /still halted/)
  assert.deepEqual(calls, [["/api/v1/control-room/halt", { reason: "Demo stop", requested_by: "op" }],
    ["/api/v1/control-room/resume", { requested_by: "op" }]])
})

test("seed lists are cleaned, and the seed request carries the attestation", async t => {
  const { parseSeeds, startSeedScan } = await import("../src/api/client.ts")
  assert.deepEqual(parseSeeds(" Bank.example\nhttps://shop.bank.example/path, bank.example ;"), ["bank.example", "shop.bank.example"])
  assert.deepEqual(parseSeeds("  \n "), [])
  const calls = []
  t.mock.method(globalThis, "fetch", async (url, init) => {
    calls.push([url, JSON.parse(init.body)])
    return Response.json({ scan_id: "scan-seed-1", manifest_id: "seed-1", seeds: ["bank.example"], source: "recorded",
      verify: false, expires_at: "2026-12-19T10:00:00Z" }, { status: 202 })
  })
  const res = await startSeedScan({ seeds: ["bank.example"], organisation: "Bank", authorised_by: "Asha", attest: true,
    source: "recorded", verify: false })
  assert.equal(res.scan_id, "scan-seed-1")
  assert.deepEqual(calls[0], ["/api/v1/scope/seed", { seeds: ["bank.example"], organisation: "Bank", authorised_by: "Asha",
    attest: true, source: "recorded", verify: false }])
})
