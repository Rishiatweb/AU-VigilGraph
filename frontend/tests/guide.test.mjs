import test from "node:test"
import assert from "node:assert/strict"
import { GLOSSARY, headline, TAB_HELP, TABS, tourSteps } from "../src/lib/guide.ts"

const overview = { aggregate_risk_score: 62, kev_finding_count: 1, shadow_asset_count: 3, changes_since_previous: 23,
  previous_scan_id: "t1", top_findings: [{ title: "Review the widgetlib dependency", asset: { key: "login.x" } }] }
const kevPath = { host: "login.x", vendors: ["chat.example", "cdn.example"], technology: "cpe:lib",
  vulnerability: "CVE-2099-41001", kev: true, hops: 4, evidence_ids: ["e"] }

test("every tab has a lead and reading notes, and the glossary covers the statuses", () => {
  for (const t of TABS) {
    assert.ok(TAB_HELP[t.id].lead.length > 20, t.id)
    assert.ok(TAB_HELP[t.id].how.length >= 1, t.id)
  }
  const terms = GLOSSARY.map(g => g.term)
  for (const t of ["Observed", "Inferred", "Verified", "KEV", "CMDB", "Shadow asset", "Evidence ID"]) assert.ok(terms.includes(t), t)
})

test("the headline states the most serious fact, never a cause", () => {
  assert.deepEqual(headline(overview, [kevPath]), {
    title: "An actively exploited vulnerability reaches the bank through a supplier's supplier",
    deck: "CVE-2099-41001 · login.x → chat.example → cdn.example" })
  assert.match(headline(overview, [{ ...kevPath, vendors: ["chat.example"] }]).title, /through a third-party script$/)
  assert.deepEqual(headline(overview, []), { title: "Highest risk: review the widgetlib dependency", deck: "login.x" })
  assert.equal(headline({ ...overview, top_findings: [] }, []).title, "No scored findings in this scan")
  assert.doesNotMatch(headline(overview, [kevPath]).title, /because|caused|due to/)
})

test("the full tour drives tabs, the KEV path and the CVE evidence", () => {
  const steps = tourSteps(true, overview, [kevPath])
  assert.deepEqual(steps.map(s => s.tab), ["overview", "changes", "graph", "graph", "inventory", "findings", "overview"])
  assert.equal(steps[2].path, 0)
  assert.equal(steps[3].select, "Vulnerability:CVE-2099-41001")
  assert.match(steps[0].body, /Risk 62, 1 actively exploited vulnerability, 3 hosts/)
  assert.match(steps[2].body, /loads a script from chat\.example, which loads another from cdn\.example/)
  const valid = new Set(TABS.map(t => t.id))
  assert.ok(steps.every(s => valid.has(s.tab)))
})

test("the tour leaves out what the scan or the mode cannot show", () => {
  assert.deepEqual(tourSteps(true, { ...overview, previous_scan_id: null }, []).map(s => s.tab),
    ["overview", "inventory", "findings", "overview"])
  // Offline example: no API tabs, only what the fixture has.
  assert.deepEqual(tourSteps(false, undefined, []).map(s => s.tab), ["inventory"])
})
