import test from "node:test"
import assert from "node:assert/strict"
import { IDENTITY, apply, arc, drag, layoutSphere, towardFront } from "../src/lib/globe.ts"

const at = (p, i) => [p[i * 3], p[i * 3 + 1], p[i * 3 + 2]]
const dist = (a, b) => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2])

test("layout puts every node on the unit sphere, deterministically", () => {
  const ids = Array.from({ length: 60 }, (_, i) => `n${i}`)
  const edges = ids.slice(1).map((id, i) => [ids[Math.floor(i / 5)], id])
  const a = layoutSphere(ids, edges), b = layoutSphere(ids, edges)
  assert.deepEqual([...a], [...b])
  for (let i = 0; i < ids.length; i++) assert.ok(Math.abs(Math.hypot(...at(a, i)) - 1) < 1e-9)
})

test("linked nodes sit closer together than unlinked ones", () => {
  // Two separate stars: each hub's leaves should cluster around their own hub.
  const ids = ["a", "b", ...Array.from({ length: 20 }, (_, i) => `a${i}`), ...Array.from({ length: 20 }, (_, i) => `b${i}`)]
  const edges = ids.filter(id => id.length > 1).map(id => [id[0], id])
  const p = layoutSphere(ids, edges)
  const pos = id => at(p, ids.indexOf(id))
  const own = ids.filter(id => id.startsWith("a") && id.length > 1).map(id => dist(pos(id), pos("a")))
  const other = ids.filter(id => id.startsWith("a") && id.length > 1).map(id => dist(pos(id), pos("b")))
  const mean = xs => xs.reduce((s, x) => s + x, 0) / xs.length
  assert.ok(mean(own) < mean(other) / 2, `${mean(own)} vs ${mean(other)}`)
})

test("layout copes with no nodes, one node, and edges to unknown nodes", () => {
  assert.equal(layoutSphere([], []).length, 0)
  assert.deepEqual([...layoutSphere(["x"], [["x", "ghost"]])].map(v => Math.round(v * 1e6) / 1e6), [1, 0, 0])
})

test("dragging right turns the front of the globe right, dragging down turns it down", () => {
  const right = apply(drag(IDENTITY, 50, 0, 300), 0, 0, 1)
  assert.ok(right[0] > 0.1 && Math.abs(right[1]) < 1e-9)
  const down = apply(drag(IDENTITY, 0, 50, 300), 0, 0, 1)
  assert.ok(down[1] < -0.1 && Math.abs(down[0]) < 1e-9)
})

test("towardFront brings a point to the front centre, from anywhere including the back", () => {
  for (const start of [[1, 0, 0], [0, -1, 0], [0, 0, -1], [0.3, 0.5, -0.8124]]) {
    let m = IDENTITY
    for (let k = 0; k < 200; k++) m = towardFront(m, apply(m, ...start), 0.2).m
    const front = apply(m, ...start)
    assert.ok(front[2] > 0.999, `${start} ended at ${front}`)
  }
})

test("arcs stay on the sphere and end where they start and finish", () => {
  const points = arc([1, 0, 0], [0, 1, 0], 8)
  assert.equal(points.length, 9)
  for (const p of points) assert.ok(Math.abs(Math.hypot(...p) - 1) < 1e-9)
  assert.ok(dist(points[0], [1, 0, 0]) < 1e-9 && dist(points[8], [0, 1, 0]) < 1e-9)
})
