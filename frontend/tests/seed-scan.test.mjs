import test from "node:test"
import assert from "node:assert/strict"
import { shouldShowControlRoom } from "../src/lib/seedScan.ts"

test("the Control Room stays visible for active and halted seed scans", () => {
  assert.equal(shouldShowControlRoom(null, "queued"), true)
  assert.equal(shouldShowControlRoom(null, "running"), true)
  assert.equal(shouldShowControlRoom(null, "halted"), true)
  assert.equal(shouldShowControlRoom(null, "completed"), false)
  assert.equal(shouldShowControlRoom(null, "failed"), false)
  assert.equal(shouldShowControlRoom(null, null), false)
  assert.equal(shouldShowControlRoom("scan-stored", null), true)
})
