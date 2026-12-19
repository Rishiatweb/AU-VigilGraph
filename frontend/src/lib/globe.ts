// Geometry for the globe view: a force layout on the unit sphere, and the rotation maths to turn it.
// Pure functions, no DOM, so they run under node:test.

export type Vec = [number, number, number]
/** A 3×3 rotation matrix, row-major. */
export type Mat = [number, number, number, number, number, number, number, number, number]

export const IDENTITY: Mat = [1, 0, 0, 0, 1, 0, 0, 0, 1]

/**
 * Place nodes on the unit sphere so that linked nodes sit close together and unrelated ones spread out.
 * Deterministic: nodes start on a Fibonacci spiral in breadth-first order from the best-connected node
 * (so neighbours start near each other), then a fixed number of force steps run. Returns x, y, z per node.
 */
export function layoutSphere(ids: string[], edges: [string, string][], iterations = 140): Float64Array {
  const n = ids.length
  const out = new Float64Array(n * 3)
  if (n === 0) return out
  const index = new Map(ids.map((id, i) => [id, i]))
  const links: [number, number][] = []
  const adjacent: number[][] = ids.map(() => [])
  for (const [a, b] of edges) {
    const i = index.get(a), j = index.get(b)
    if (i === undefined || j === undefined || i === j) continue
    links.push([i, j])
    adjacent[i].push(j)
    adjacent[j].push(i)
  }

  // Breadth-first order from the best-connected node of each component, biggest component first.
  const order: number[] = []
  const seen = new Uint8Array(n)
  const byDegree = [...ids.keys()].sort((a, b) => adjacent[b].length - adjacent[a].length || a - b)
  for (const start of byDegree) {
    if (seen[start]) continue
    seen[start] = 1
    const queue = [start]
    for (let q = 0; q < queue.length; q++) {
      const at = queue[q]
      order.push(at)
      for (const next of [...adjacent[at]].sort((a, b) => adjacent[b].length - adjacent[a].length || a - b)) {
        if (!seen[next]) { seen[next] = 1; queue.push(next) }
      }
    }
  }
  const golden = Math.PI * (3 - Math.sqrt(5))
  order.forEach((node, k) => {
    const y = n === 1 ? 0 : 1 - (2 * k + 1) / n
    const r = Math.sqrt(1 - y * y)
    out[node * 3] = Math.cos(golden * k) * r
    out[node * 3 + 1] = y
    out[node * 3 + 2] = Math.sin(golden * k) * r
  })
  if (n === 1) return out

  // Forces: every pair repels (inverse square of the chord), every link pulls. Steps cool linearly.
  const force = new Float64Array(n * 3)
  const repel = 1.6 / n
  const pull = 0.9
  for (let step = 0; step < iterations; step++) {
    force.fill(0)
    for (let i = 0; i < n; i++) {
      const xi = out[i * 3], yi = out[i * 3 + 1], zi = out[i * 3 + 2]
      for (let j = i + 1; j < n; j++) {
        const dx = xi - out[j * 3], dy = yi - out[j * 3 + 1], dz = zi - out[j * 3 + 2]
        const d2 = dx * dx + dy * dy + dz * dz + 1e-4
        const f = repel / (d2 * Math.sqrt(d2))
        force[i * 3] += dx * f; force[i * 3 + 1] += dy * f; force[i * 3 + 2] += dz * f
        force[j * 3] -= dx * f; force[j * 3 + 1] -= dy * f; force[j * 3 + 2] -= dz * f
      }
    }
    for (const [i, j] of links) {
      const dx = out[j * 3] - out[i * 3], dy = out[j * 3 + 1] - out[i * 3 + 1], dz = out[j * 3 + 2] - out[i * 3 + 2]
      force[i * 3] += dx * pull; force[i * 3 + 1] += dy * pull; force[i * 3 + 2] += dz * pull
      force[j * 3] -= dx * pull; force[j * 3 + 1] -= dy * pull; force[j * 3 + 2] -= dz * pull
    }
    const cap = 0.12 * (1 - step / iterations) + 0.005
    for (let i = 0; i < n; i++) {
      let fx = force[i * 3], fy = force[i * 3 + 1], fz = force[i * 3 + 2]
      const len = Math.hypot(fx, fy, fz)
      if (len > cap) { fx *= cap / len; fy *= cap / len; fz *= cap / len }
      const x = out[i * 3] + fx, y = out[i * 3 + 1] + fy, z = out[i * 3 + 2] + fz
      const norm = Math.hypot(x, y, z) || 1
      out[i * 3] = x / norm; out[i * 3 + 1] = y / norm; out[i * 3 + 2] = z / norm
    }
  }
  return out
}

export function multiply(a: Mat, b: Mat): Mat {
  const m = new Array(9).fill(0) as Mat
  for (let r = 0; r < 3; r++) for (let c = 0; c < 3; c++)
    m[r * 3 + c] = a[r * 3] * b[c] + a[r * 3 + 1] * b[3 + c] + a[r * 3 + 2] * b[6 + c]
  return m
}

/** Rotation by ``angle`` radians about the unit ``axis`` (Rodrigues). */
export function axisAngle(axis: Vec, angle: number): Mat {
  const [x, y, z] = axis, c = Math.cos(angle), s = Math.sin(angle), t = 1 - c
  return [t * x * x + c, t * x * y - s * z, t * x * z + s * y,
    t * x * y + s * z, t * y * y + c, t * y * z - s * x,
    t * x * z - s * y, t * y * z + s * x, t * z * z + c]
}

/** Turn the globe as if the pointer dragged its surface by (dx, dy) pixels on a globe of radius r. */
export function drag(m: Mat, dx: number, dy: number, r: number): Mat {
  const len = Math.hypot(dx, dy)
  if (len === 0 || r <= 0) return m
  // Screen y points down; the globe's y points up.
  return multiply(axisAngle([dy / len, dx / len, 0], len / r), m)
}

export function apply(m: Mat, x: number, y: number, z: number): Vec {
  return [m[0] * x + m[1] * y + m[2] * z, m[3] * x + m[4] * y + m[5] * z, m[6] * x + m[7] * y + m[8] * z]
}

/** A step of ``fraction`` of the way from where ``v`` (already rotated) is to the front centre (0, 0, 1). */
export function towardFront(m: Mat, v: Vec, fraction: number): { m: Mat, left: number } {
  const len = Math.hypot(...v) || 1
  const [x, y, z] = [v[0] / len, v[1] / len, v[2] / len]
  const angle = Math.acos(Math.max(-1, Math.min(1, z)))
  if (angle < 1e-3) return { m, left: 0 }
  // Axis = v × front; at the back pole any perpendicular axis works.
  let axis: Vec = [y, -x, 0]
  const a = Math.hypot(axis[0], axis[1])
  axis = a < 1e-9 ? [0, 1, 0] : [axis[0] / a, axis[1] / a, 0]
  const turn = angle * fraction
  return { m: multiply(axisAngle(axis, turn), m), left: angle - turn }
}

/** Points along the great circle from a to b (unit vectors), for drawing an edge as an arc. */
export function arc(a: Vec, b: Vec, segments: number): Vec[] {
  const dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]))
  const omega = Math.acos(dot)
  if (omega < 1e-6) return [a, b]
  const s = Math.sin(omega)
  const points: Vec[] = []
  for (let k = 0; k <= segments; k++) {
    const t = k / segments
    const wa = Math.sin((1 - t) * omega) / s, wb = Math.sin(t * omega) / s
    points.push([a[0] * wa + b[0] * wb, a[1] * wa + b[1] * wb, a[2] * wa + b[2] * wb])
  }
  return points
}
