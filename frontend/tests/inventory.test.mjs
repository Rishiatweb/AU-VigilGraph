import test from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { dashboardResponse, loadDashboard } from "../src/api/client.ts"
import { groups, inventoryRows } from "../src/api/inventory.ts"

const fixture = JSON.parse(readFileSync(new URL("../public/overview-t1.json", import.meta.url)))
const signal = new AbortController().signal

test("T1 overview exposes six stable inventory groups and preserves unknown measurements", () => {
  const data = dashboardResponse.parse(fixture)
  assert.deepEqual(Object.keys(groups), ["Assets", "APIs", "Infrastructure", "Vulnerabilities", "Third parties", "Shadow assets"])
  assert.equal((data.overview.asset_counts.RootDomain ?? 0) + data.overview.asset_counts.Subdomain, 29)
  assert.equal(data.overview.shadow_asset_count, 3)
  assert.equal(data.overview.pqc_ready_ratio, null)
  assert.equal(data.measured_hosts, 0)
  assert.equal(data.threat_activity.scan_id, data.overview.scan_id)
  assert.deepEqual(data.threat_activity.leads, [])
  assert.equal(inventoryRows(data.inventory, "Shadow assets").length, 3)
  assert.equal(inventoryRows(data.inventory, "Vulnerabilities").length, 1)
})

test("inventory filters by key, display text, environment and unverified CMDB gaps", () => {
  const data = dashboardResponse.parse(fixture)
  assert.equal(inventoryRows(data.inventory, "Assets", "login.finbank", "Production").length, 1)
  assert.equal(inventoryRows(data.inventory, "Assets", "impossible").length, 0)
  assert.ok(inventoryRows(data.inventory, "Assets").every(row => row.risk_score !== null || row.id))
  assert.deepEqual(inventoryRows(data.inventory, "Shadow assets").map(row => row.key.split(".")[0]).sort(),
    ["archive", "preview", "sandbox-cards"])
})

test("offline mode reads only the dashboard fixture and rejects mixed snapshot data", async t => {
  const requests = []
  t.mock.method(globalThis, "fetch", async path => {
    requests.push(path)
    return Response.json(fixture)
  })
  const data = await loadDashboard(signal, null, null)
  assert.equal(data.overview.scan_id, fixture.overview.scan_id)
  assert.deepEqual(requests, ["/overview-t1.json"])
  await assert.rejects(loadDashboard(signal, "unexpected-scan", null), /Mixed scan data/)
  assert.deepEqual(requests, ["/overview-t1.json", "/api/v1/overview?scan_id=unexpected-scan"])
})

test("stored dashboard rejects threat activity from another scan", async t => {
  const mismatched = structuredClone(fixture)
  mismatched.threat_activity.scan_id = "wrong-scan"
  t.mock.method(globalThis, "fetch", async () => Response.json(mismatched))
  await assert.rejects(loadDashboard(signal, fixture.overview.scan_id, null), /Mixed scan data/)
})
