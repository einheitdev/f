// Packet fields: point clouds of tiny squares (packets), drawn on a 2D
// canvas with a small perspective projection and rotating slowly. Most
// squares are ink; a few are red, dropped packets. Each shape is a
// function that builds the points and moves the ones that travel.

import type {Colors, Renderer} from './driver';

/** The shapes a field can take. */
export type ShapeName = 'hero' | 'wall' | 'layers' | 'cluster';

/** A seeded PRNG (mulberry32): the same field on every load. */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** A built shape: its points, and how the moving ones move. */
export interface Cloud {
  n: number;
  x: Float32Array;
  y: Float32Array;
  z: Float32Array;
  /** Opacity before fog, 0 hides the point. */
  a: Float32Array;
  /** 1 for a red (dropped) packet. */
  red: Uint8Array;
  /** Size relative to the field's glyph. */
  sz: Float32Array;
  /** Moves the travelling points to where they are at `t` seconds. */
  step(t: number): void;
  /** Half the extent to fit, horizontally and vertically. */
  fit: [number, number];
  /** Tilt towards the viewer about the x axis, in radians. */
  tilt: number;
  /** Seconds for one full turn. */
  period: number;
  /** The angle at t = 0. */
  spin: number;
}

class Builder {
  x: number[] = [];
  y: number[] = [];
  z: number[] = [];
  a: number[] = [];
  red: number[] = [];
  sz: number[] = [];

  add(x: number, y: number, z: number, a = 1, red = 0, sz = 1): number {
    this.x.push(x);
    this.y.push(y);
    this.z.push(z);
    this.a.push(a);
    this.red.push(red);
    this.sz.push(sz);
    return this.x.length - 1;
  }

  // Dots along a segment, `gap` apart, ends included.
  line(p: number[], q: number[], gap: number, a: number, sz: number): void {
    const len = Math.hypot(q[0] - p[0], q[1] - p[1], q[2] - p[2]);
    const k = Math.max(1, Math.round(len / gap));
    for (let i = 0; i <= k; i++) {
      const u = i / k;
      this.add(p[0] + (q[0] - p[0]) * u, p[1] + (q[1] - p[1]) * u,
               p[2] + (q[2] - p[2]) * u, a, 0, sz);
    }
  }

  build(step: (c: Cloud, t: number) => void, rest: Pick<Cloud,
        'fit' | 'tilt' | 'period' | 'spin'>): Cloud {
    const cloud: Cloud = {
      n: this.x.length,
      x: Float32Array.from(this.x),
      y: Float32Array.from(this.y),
      z: Float32Array.from(this.z),
      a: Float32Array.from(this.a),
      red: Uint8Array.from(this.red),
      sz: Float32Array.from(this.sz),
      step: () => undefined,
      ...rest,
    };
    cloud.step = (t: number) => step(cloud, t);
    return cloud;
  }
}

function frac(v: number): number {
  return v - Math.floor(v);
}

function clamp(v: number, lo: number, hi: number): number {
  return v < lo ? lo : v > hi ? hi : v;
}

// Grid coordinates from -h to h in k steps.
function grid(k: number, h: number): number[] {
  const out: number[] = [];
  for (let i = 0; i < k; i++) {
    out.push(k === 1 ? 0 : -h + (2 * h * i) / (k - 1));
  }
  return out;
}

interface Packet {
  i: number;
  phase: number;
  speed: number;
}

// The twelve edges of a box with half-extents hx, hy, hz.
function boxEdges(b: Builder, hx: number, hy: number, hz: number,
                  gap: number, a: number, sz: number): void {
  const s = [-1, 1];
  for (const u of s) {
    for (const v of s) {
      b.line([-hx, u * hy, v * hz], [hx, u * hy, v * hz], gap, a, sz);
      b.line([u * hx, -hy, v * hz], [u * hx, hy, v * hz], gap, a, sz);
      b.line([u * hx, v * hy, -hz], [u * hx, v * hy, hz], gap, a, sz);
    }
  }
}

/**
 * The home page's field: a dotted box with a faint lattice inside,
 * split by a dense gate plane; packets run along the lattice's lanes
 * and through the gate, and the red ones stop at it and fade.
 */
export function hero(q: number, seed = 7): Cloud {
  const r = rng(seed);
  const b = new Builder();
  const hx = 1.5;
  const hy = 0.8;
  const hz = 0.8;
  boxEdges(b, hx, hy, hz, 0.06 / Math.sqrt(q), 0.45, 0.75);
  // The lattice inside, breathing slightly.
  const lattice: number[] = [];
  const lx = grid(Math.round(17 * Math.cbrt(q)), 1.36);
  const ly = grid(Math.round(9 * Math.cbrt(q)), 0.64);
  for (const x of lx) {
    for (const y of ly) {
      for (const z of ly) {
        if (Math.abs(x) > 0.05) {
          lattice.push(b.add(x, y, z, 0.42, 0, 0.75));
        }
      }
    }
  }
  const baseY = lattice.map((i) => b.y[i]);
  // The gate: a dense plate at x = 0 with its frame.
  const g = Math.round(29 * Math.sqrt(q));
  for (const y of grid(g, 0.7)) {
    for (const z of grid(g, 0.7)) {
      b.add(0, y, z, 0.8, 0, 0.8);
    }
  }
  const ring = 0.8;
  for (const s of [-1, 1]) {
    b.line([0, -ring, s * ring], [0, ring, s * ring], 0.04, 0.9, 0.9);
    b.line([0, s * ring, -ring], [0, s * ring, ring], 0.04, 0.9, 0.9);
  }
  // Packets in lanes, a tenth of them red.
  const lanes = grid(7, 0.6);
  const packets: Packet[] = [];
  const count = Math.round(300 * q);
  for (let k = 0; k < count; k++) {
    const red = r() < 0.1 ? 1 : 0;
    const y = lanes[Math.floor(r() * lanes.length)];
    const z = lanes[Math.floor(r() * lanes.length)];
    const i = b.add(0, y, z, 1, red, red ? 1.5 : 1.3);
    packets.push({i, phase: r(), speed: 0.055 + r() * 0.03});
  }
  return b.build((c, t) => {
    for (let k = 0; k < lattice.length; k++) {
      const i = lattice[k];
      c.y[i] = baseY[k] + 0.018 * Math.sin(t * 0.5 + c.x[i] * 2.1 + c.z[i]);
    }
    for (const p of packets) {
      let x = -hx + 2 * hx * frac(p.phase + t * p.speed);
      let a = Math.min(1, (x + hx) / 0.35, (hx - x) / 0.35);
      if (c.red[p.i] && x > -0.06) {
        // Stopped at the gate: fade over the rest of the lap.
        a = clamp(1 - (x + 0.06) / 1.2, 0, 1);
        x = -0.06;
      }
      c.x[p.i] = x;
      c.a[p.i] = a;
    }
  }, {fit: [1.62, 1.02], tilt: 0.36, period: 84, spin: 0.62});
}

/**
 * The firewall: a slab, and a field of packets moving through it; the
 * red ones stop at its face and fade.
 */
export function wall(q: number, seed = 11): Cloud {
  const r = rng(seed);
  const b = new Builder();
  const h = 0.85;
  const t2 = 0.07;
  const g = Math.round(23 * Math.sqrt(q));
  for (const y of grid(g, h)) {
    for (const z of grid(g, h)) {
      b.add(-t2, y, z, 0.85, 0, 0.85);
      b.add(t2, y, z, 0.85, 0, 0.85);
    }
  }
  for (const s of [-1, 1]) {
    for (const u of [-1, 1]) {
      b.line([-t2, s * h, u * h], [t2, s * h, u * h], 0.035, 0.9, 0.9);
    }
  }
  const packets: Packet[] = [];
  const count = Math.round(260 * q);
  for (let k = 0; k < count; k++) {
    const red = r() < 0.14 ? 1 : 0;
    const i = b.add(0, (r() * 2 - 1) * 0.72, (r() * 2 - 1) * 0.72, 1, red,
                    red ? 1.5 : 1.2);
    packets.push({i, phase: r(), speed: 0.07 + r() * 0.04});
  }
  const hx = 1.5;
  return b.build((c, t) => {
    for (const p of packets) {
      let x = -hx + 2 * hx * frac(p.phase + t * p.speed);
      let a = Math.min(1, (x + hx) / 0.4, (hx - x) / 0.4);
      if (c.red[p.i] && x > -t2 - 0.05) {
        a = clamp(1 - (x + t2 + 0.05) / 1.1, 0, 1);
        x = -t2 - 0.05;
      }
      c.x[p.i] = x;
      c.a[p.i] = a;
    }
  }, {fit: [1.32, 1.12], tilt: 0.3, period: 72, spin: 0.9});
}

/**
 * A policy compiled to BPF: four thin plates stacked, with packets
 * falling through them; the red ones stop at one plate and fade.
 */
export function layers(q: number, seed = 23): Cloud {
  const r = rng(seed);
  const b = new Builder();
  const levels = [0.66, 0.22, -0.22, -0.66];
  const g = Math.round(17 * Math.sqrt(q));
  const plates: number[][] = [];
  for (const y of levels) {
    const ids: number[] = [];
    for (const x of grid(g, 0.8)) {
      for (const z of grid(g, 0.8)) {
        ids.push(b.add(x, y, z, 0.7, 0, 0.85));
      }
    }
    plates.push(ids);
  }
  const lane = grid(g, 0.8);
  const packets: (Packet & {stop: number})[] = [];
  const count = Math.round(90 * q);
  for (let k = 0; k < count; k++) {
    const red = r() < 0.18 ? 1 : 0;
    const x = lane[Math.floor(r() * lane.length)];
    const z = lane[Math.floor(r() * lane.length)];
    const i = b.add(x, 0, z, 1, red, red ? 1.6 : 1.3);
    packets.push({i, phase: r(), speed: 0.06 + r() * 0.03,
                  stop: levels[1 + Math.floor(r() * 3)] + 0.045});
  }
  return b.build((c, t) => {
    // The plates part and close, slowly.
    for (let p = 0; p < plates.length; p++) {
      const y = levels[p] * (1 + 0.06 * Math.sin(t * 0.4));
      for (const i of plates[p]) {
        c.y[i] = y;
      }
    }
    for (const p of packets) {
      let y = 1.1 - 2.2 * frac(p.phase + t * p.speed);
      let a = Math.min(1, (1.1 - y) / 0.3, (y + 1.1) / 0.3);
      if (c.red[p.i] && y < p.stop) {
        a = clamp(1 - (p.stop - y) / 1.0, 0, 1);
        y = p.stop;
      }
      c.y[p.i] = y;
      c.a[p.i] = a;
    }
  }, {fit: [1.2, 1.2], tilt: 0.3, period: 78, spin: 0.4});
}

/**
 * Kubernetes: four node cubes joined by sparse dotted links, with
 * packets travelling the links; a red one stops halfway and fades.
 */
export function cluster(q: number, seed = 5): Cloud {
  const r = rng(seed);
  const b = new Builder();
  const nodes = [
    [-0.82, 0.28, -0.5], [0.8, 0.36, -0.42],
    [0.62, -0.32, 0.72], [-0.6, -0.36, 0.62],
  ];
  const h = 0.22;
  const n = Math.max(5, Math.round(7 * Math.cbrt(q)));
  const k = grid(n, h);
  for (const c of nodes) {
    for (let i = 0; i < n; i++) {
      for (let j = 0; j < n; j++) {
        for (let m = 0; m < n; m++) {
          const shell = i === 0 || j === 0 || m === 0 || i === n - 1
            || j === n - 1 || m === n - 1;
          if (shell) {
            b.add(c[0] + k[i], c[1] + k[j], c[2] + k[m], 0.8, 0, 0.85);
          }
        }
      }
    }
  }
  const links = [[0, 1], [1, 2], [2, 3], [3, 0], [0, 2]];
  for (const [p, s] of links) {
    const a = nodes[p];
    const c = nodes[s];
    const len = Math.hypot(c[0] - a[0], c[1] - a[1], c[2] - a[2]);
    const steps = Math.round(len / 0.07);
    for (let i = 0; i <= steps; i++) {
      const u = i / steps;
      const x = a[0] + (c[0] - a[0]) * u;
      const y = a[1] + (c[1] - a[1]) * u;
      const z = a[2] + (c[2] - a[2]) * u;
      const inside = (v: number[]): boolean =>
        Math.abs(x - v[0]) < h && Math.abs(y - v[1]) < h
        && Math.abs(z - v[2]) < h;
      if (!inside(a) && !inside(c)) {
        b.add(x, y, z, 0.4, 0, 0.7);
      }
    }
  }
  const packets: (Packet & {from: number[]; to: number[]})[] = [];
  const count = Math.max(10, Math.round(30 * q));
  for (let i = 0; i < count; i++) {
    const [p, s] = links[i % links.length];
    const fwd = r() < 0.5;
    const red = r() < 0.15 ? 1 : 0;
    const id = b.add(0, 0, 0, 1, red, red ? 1.7 : 1.4);
    packets.push({i: id, phase: r(), speed: 0.12 + r() * 0.06,
                  from: nodes[fwd ? p : s], to: nodes[fwd ? s : p]});
  }
  return b.build((c, t) => {
    for (const p of packets) {
      let u = frac(p.phase + t * p.speed);
      let a = Math.min(1, u / 0.15, (1 - u) / 0.15);
      if (c.red[p.i] && u > 0.5) {
        a = clamp(1 - (u - 0.5) / 0.45, 0, 1);
        u = 0.5;
      }
      c.x[p.i] = p.from[0] + (p.to[0] - p.from[0]) * u;
      c.y[p.i] = p.from[1] + (p.to[1] - p.from[1]) * u;
      c.z[p.i] = p.from[2] + (p.to[2] - p.from[2]) * u;
      c.a[p.i] = a;
    }
  }, {fit: [1.4, 1.15], tilt: 0.42, period: 66, spin: 0.3});
}

const SHAPES: Record<ShapeName, (q: number, seed?: number) => Cloud> = {
  hero, wall, layers, cluster,
};

/** Builds a shape at point budget `q` (0.3 to 1) for time `t`. */
export function buildShape(name: ShapeName, q: number, seed?: number,
                           t = 0): Cloud {
  const cloud = SHAPES[name](q, seed);
  cloud.step(t);
  return cloud;
}

// Opacity is drawn in this many steps, so a frame sets the fill style
// a few dozen times rather than once a square.
const LEVELS = 12;

/**
 * A renderer for a field of the shape `name`: rotation, perspective,
 * size and fog by depth, squares snapped to device pixels.
 */
export function fieldRenderer(name: ShapeName, seed?: number): Renderer {
  let cloud: Cloud | null = null;
  let budget = 0;
  let width = 1;
  let height = 1;
  let dpr = 1;
  let glyph = 2;
  let sx = new Float32Array(0);
  let sy = new Float32Array(0);
  let ss = new Float32Array(0);
  let bucket = new Uint8Array(0);
  let order = new Uint32Array(0);
  const counts = new Uint32Array(LEVELS * 2);
  const starts = new Uint32Array(LEVELS * 2);

  return {
    resize(w: number, h: number, ratio: number): void {
      width = w;
      height = h;
      dpr = ratio;
      // Fewer points on a small canvas: a phone gets about a third.
      const q = clamp(Math.round((w * h) / (620 * 500) * 4) / 4, 0.35, 1);
      if (!cloud || q !== budget) {
        budget = q;
        cloud = buildShape(name, q, seed);
        sx = new Float32Array(cloud.n);
        sy = new Float32Array(cloud.n);
        ss = new Float32Array(cloud.n);
        bucket = new Uint8Array(cloud.n);
        order = new Uint32Array(cloud.n);
      }
      glyph = clamp(Math.min(w, h) / 150, 2, 3.6);
    },

    draw(ctx: CanvasRenderingContext2D, t: number, colors: Colors): void {
      const c = cloud;
      if (!c) {
        return;
      }
      c.step(t);
      const W = width * dpr;
      const H = height * dpr;
      const scale = Math.min(W / 2 / c.fit[0], H / 2 / c.fit[1]) * 0.94;
      const theta = c.spin + (t * 2 * Math.PI) / c.period;
      const ct = Math.cos(theta);
      const st = Math.sin(theta);
      const cp = Math.cos(c.tilt);
      const sp = Math.sin(c.tilt);
      const cam = 7;
      const depth = Math.max(c.fit[0], c.fit[1]) * 1.1;
      const g = glyph * dpr;
      counts.fill(0);
      for (let i = 0; i < c.n; i++) {
        const a0 = c.a[i];
        if (a0 <= 0.02) {
          bucket[i] = 255;
          continue;
        }
        const x1 = c.x[i] * ct + c.z[i] * st;
        const z1 = -c.x[i] * st + c.z[i] * ct;
        const y2 = c.y[i] * cp - z1 * sp;
        const z2 = c.y[i] * sp + z1 * cp;
        const p = cam / (cam + z2);
        sx[i] = W / 2 + x1 * p * scale;
        sy[i] = H / 2 - y2 * p * scale;
        ss[i] = Math.max(1, Math.round(g * c.sz[i] * p));
        // Fog: the far side fades to about a quarter.
        const far = clamp((z2 + depth) / (2 * depth), 0, 1);
        const a = a0 * (1 - 0.66 * far);
        const level = Math.min(LEVELS - 1, Math.floor(a * LEVELS));
        const k = c.red[i] * LEVELS + level;
        bucket[i] = k;
        counts[k]++;
      }
      let sum = 0;
      for (let k = 0; k < counts.length; k++) {
        starts[k] = sum;
        sum += counts[k];
      }
      for (let i = 0; i < c.n; i++) {
        const k = bucket[i];
        if (k !== 255) {
          order[starts[k]++] = i;
        }
      }
      // Ink first, faint to strong, then red on top.
      let at = 0;
      for (let k = 0; k < counts.length; k++) {
        const end = at + counts[k];
        if (end === at) {
          continue;
        }
        ctx.globalAlpha = ((k % LEVELS) + 1) / LEVELS;
        ctx.fillStyle = k < LEVELS ? colors.ink : colors.red;
        ctx.beginPath();
        for (let j = at; j < end; j++) {
          const i = order[j];
          const s = ss[i];
          ctx.rect(Math.round(sx[i] - s / 2), Math.round(sy[i] - s / 2),
                   s, s);
        }
        ctx.fill();
        at = end;
      }
      ctx.globalAlpha = 1;
    },
  };
}
