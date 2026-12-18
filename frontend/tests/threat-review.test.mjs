import test from "node:test"
import assert from "node:assert/strict"
import { loadThreatActivity } from "../src/api/client.ts"

const digest = "a".repeat(64)
const scanId = "scan-t2"
const sample = {
  scan_id: scanId, as_of: "2026-12-19T10:00:00+00:00", expired_notice_count: 0,
  leads: [{
    vendor: "identity.example", event: "scenario-1", linked_assets: ["login.finbank-demo.internal"],
    baseline_findings: [{
      finding_id: "finding-1", asset_key: "login.finbank-demo.internal", risk_score: 62,
      severity: "high", evidence_ids: [digest],
    }],
    newest_report_age_hours: 152, current_origins: 1, stale_origins: 0,
    notice_count: 2, same_origin_notice_count: 1, review_status: "review",
    review_priority: "analyst_review", analyst_disposition: "pending",
    notice_evidence_ids: ["demo-notice-1", "demo-notice-2"],
    asset_evidence_ids: [digest], recommendation: "Review the source and linked host evidence.",
  }],
}
const signal = new AbortController().signal

test("threat review uses only the selected scan and validates evidence references", async t => {
  const requests = []
  t.mock.method(globalThis, "fetch", async path => {
    requests.push(path)
    return Response.json(sample)
  })
  const result = await loadThreatActivity(scanId, signal)
  assert.equal(result.leads[0].same_origin_notice_count, 1)
  assert.deepEqual(requests, ["/api/v1/threat-activity?scan_id=" + scanId])
  await assert.rejects(loadThreatActivity("other-scan", signal), /Wrong threat activity scan/)
})
