// Packet fields: small worlds of glyphs (packets and the things they
// meet), drawn on a 2D canvas from a view that sways slowly about the
// vertical. Structures (a gate, hosts, nodes, the plates of a policy)
// are see-through clouds of monospace glyphs on a lattice through
// their volume (glyph.ts), edges densest, faded towards the paper with
// depth; packets are single filled squares, ink, and a few red
// (dropped). Each shape is a function that builds the points and moves
// the ones that travel. Glyphs come from an atlas rendered once, so a
// frame is a few thousand drawImage calls.

import type {Colors, Renderer} from './driver';
import {
  GlyphAtlas, lattice, level, PACKET, SQUARE, twinkles, whenFonts,
} from './glyph';
import {css, mix, parseColor, type RGB} from './voxel';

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

/** A grid of dots on the ground, under everything. */
export interface Floor {
  y: number;
  /** Half extents in x and z, and the spacing of the dots. */
  hx: number;
  hz: number;
  step: number;
}

/** A built shape: its points, and how the moving ones move. */
export interface Cloud {
  n: number;
  x: Float32Array;
  y: Float32Array;
  z: Float32Array;
  /** Opacity, 0 hides the point: packets fade in, out and when dropped. */
  a: Float32Array;
  /** 1 for a red (dropped) packet. */
  red: Uint8Array;
  /** The lattice spacing (a packet's size) in world units. */
  sz: Float32Array;
  /** Where it sits in its solid (glyph.ts: INSIDE to EDGE), or PACKET. */
  kind: Uint8Array;
  /** A phase, 0 to 1, for twinkling. */
  seed: Float32Array;
  /** Moves the travelling points to where they are at `t` seconds. */
  step(t: number): void;
  /** The ground's dots, if it stands on any. */
  floor: Floor | null;
  /** Dashed lines (routes), each [x0, y0, z0, x1, y1, z1]. */
  links: number[][];
  /** Tilt towards the viewer about the x axis, in radians. */
  tilt: number;
  /** Seconds for one sway of the view, there and back. */
  period: number;
  /** The phase of the sway at t = 0, in radians. */
  spin: number;
}

/** The view faces the world's corner; it sways this far either side. */
export const SWAY = 0.26;

/** The view's angle about the vertical at `t` seconds. */
export function viewAngle(cloud: Pick<Cloud, 'period' | 'spin'>,
                          t: number): number {
  return Math.PI / 4
    + SWAY * Math.sin((t * 2 * Math.PI) / cloud.period + cloud.spin);
}

class Builder {
  x: number[] = [];
  y: number[] = [];
  z: number[] = [];
  a: number[] = [];
  red: number[] = [];
  sz: number[] = [];
  kind: number[] = [];
  seed: number[] = [];

  /** Adds a packet of size `sz`; returns its index. */
  add(x: number, y: number, z: number, sz: number, red = 0, a = 1):
      number {
    this.x.push(x);
    this.y.push(y);
    this.z.push(z);
    this.a.push(a);
    this.red.push(red);
    this.sz.push(sz);
    this.kind.push(PACKET);
    this.seed.push(0);
    return this.x.length - 1;
  }

  /**
   * Samples the box from (x0, y0, z0) to (x1, y1, z1) on a lattice
   * about `g` apart (glyph.ts lattice()): its shell, and one point in
   * three inside. Returns the points' indices.
   */
  block(x0: number, x1: number, y0: number, y1: number, z0: number,
        z1: number, g: number): number[] {
    const l = lattice(x1 - x0, y1 - y0, z1 - z0, g);
    const ids: number[] = [];
    for (let i = 0; i < l.n; i++) {
      this.x.push((x0 + x1) / 2 + l.x[i]);
      this.y.push((y0 + y1) / 2 + l.y[i]);
      this.z.push((z0 + z1) / 2 + l.z[i]);
      this.a.push(1);
      this.red.push(0);
      this.sz.push(g);
      this.kind.push(l.kind[i]);
      this.seed.push(l.seed[i]);
      ids.push(this.x.length - 1);
    }
    return ids;
  }

  build(step: (c: Cloud, t: number) => void,
        rest: Pick<Cloud, 'tilt' | 'period' | 'spin'>
          & Partial<Pick<Cloud, 'floor' | 'links'>>): Cloud {
    const cloud: Cloud = {
      n: this.x.length,
      x: Float32Array.from(this.x),
      y: Float32Array.from(this.y),
      z: Float32Array.from(this.z),
      a: Float32Array.from(this.a),
      red: Uint8Array.from(this.red),
      sz: Float32Array.from(this.sz),
      kind: Uint8Array.from(this.kind),
      seed: Float32Array.from(this.seed),
      step: () => undefined,
      floor: null,
      links: [],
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

// Lattice spacing (or packet size) for budget q: fewer points, further
// apart, on a small canvas.
function voxel(base: number, q: number): number {
  return base / Math.pow(clamp(q, 0.35, 1), 0.35);
}

interface Packet {
  i: number;
  phase: number;
  speed: number;
}

/**
 * The home page's field: three sources on the left, a gate in the
 * middle, three hosts on the right, on a dotted floor. Packets run from
 * the sources through the gate into the hosts; the red ones stop at the
 * gate and fade.
 */
export function hero(q: number, seed = 7): Cloud {
  const r = rng(seed);
  const b = new Builder();
  const floor = -0.45;
  const v = voxel(0.06, q);
  const lanes = [-0.55, 0, 0.55];
  for (const z of lanes) {
    b.block(-1.5, -1.2, floor, floor + 0.3, z - 0.15, z + 0.15, v);
  }
  b.block(-v, v, floor, floor + 0.9, -0.85, 0.85, v);
  const gv = 2 * v;
  for (const z of lanes) {
    b.block(1.2, 1.5, floor, floor + 0.3, z - 0.15, z + 0.15, v);
  }
  const packets: Packet[] = [];
  const count = Math.max(18, Math.round(48 * q));
  const ps = voxel(0.045, q);
  const heights = [floor + 0.1, floor + 0.2];
  const lz = [-0.07, 0.07];
  for (let k = 0; k < count; k++) {
    const red = r() < 0.12 ? 1 : 0;
    const z = lanes[k % 3] + lz[Math.floor(r() * 2)];
    const y = heights[Math.floor(r() * 2)];
    const i = b.add(0, y, z, red ? ps * 1.15 : ps, red);
    packets.push({i, phase: r(), speed: 0.05 + r() * 0.025});
  }
  const x0 = -1.2;
  const x1 = 1.2;
  const stop = -gv / 2 - ps;
  return b.build((c, t) => {
    for (const p of packets) {
      let x = x0 + (x1 - x0) * frac(p.phase + t * p.speed);
      let a = Math.min(1, (x - x0) / 0.15, (x1 - x) / 0.15);
      if (c.red[p.i] && x > stop) {
        // Stopped at the gate: fade over the rest of the lap.
        a = clamp(1 - (x - stop) / 0.9, 0, 1);
        x = stop;
      }
      c.x[p.i] = x;
      c.a[p.i] = a;
    }
  }, {tilt: 0.52, period: 70, spin: 0.6,
      floor: {y: floor, hx: 1.6, hz: 1.0, step: 0.2}});
}

/**
 * The firewall: a thick wall with a crenellated top, and packets moving
 * through it; the red ones stop at its face and fade.
 */
export function wall(q: number, seed = 11): Cloud {
  const r = rng(seed);
  const b = new Builder();
  const floor = -0.75;
  const v = voxel(0.065, q);
  const top = 0.55;
  const half = 0.13;
  b.block(-half, half, floor, top, -0.85, 0.85, v);
  // Merlons along the top, every other one of seven.
  const mw = 1.7 / 13;
  for (let k = 0; k < 13; k += 2) {
    const z = -0.85 + mw * (k + 0.5);
    b.block(-half, half, top, top + mw, z - mw / 2, z + mw / 2, v);
  }
  const packets: Packet[] = [];
  const count = Math.max(16, Math.round(44 * q));
  const ps = voxel(0.055, q);
  for (let k = 0; k < count; k++) {
    const red = r() < 0.14 ? 1 : 0;
    const i = b.add(0, floor + 0.15 + r() * (top - floor - 0.3),
                    (r() * 2 - 1) * 0.72, red ? ps * 1.15 : ps, red);
    packets.push({i, phase: r(), speed: 0.07 + r() * 0.035});
  }
  const hx = 1.3;
  const stop = -half - ps;
  return b.build((c, t) => {
    for (const p of packets) {
      let x = -hx + 2 * hx * frac(p.phase + t * p.speed);
      let a = Math.min(1, (x + hx) / 0.35, (hx - x) / 0.35);
      if (c.red[p.i] && x > stop) {
        a = clamp(1 - (x - stop) / 0.9, 0, 1);
        x = stop;
      }
      c.x[p.i] = x;
      c.a[p.i] = a;
    }
  }, {tilt: 0.5, period: 64, spin: 1.4,
      floor: {y: floor, hx: 1.3, hz: 1.0, step: 0.2}});
}

/**
 * A policy compiled to BPF: four thin plates stacked, each a tray of
 * tiles, with packets falling through them; the red ones stop on a
 * plate and fade.
 */
export function layers(q: number, seed = 23): Cloud {
  const r = rng(seed);
  const b = new Builder();
  const levels = [0.62, 0.2, -0.22, -0.64];
  const v = voxel(0.075, q);
  const th = 0.07;
  const plates: number[][] = [];
  for (const y of levels) {
    // Thinner than the lattice: one layer, a tray.
    plates.push(b.block(-0.8, 0.8, y - th / 2, y + th / 2, -0.8, 0.8,
                        Math.max(v, th * 1.01)));
  }
  const tile = 0.2;
  const cells = Math.round(1.6 / tile);
  const packets: (Packet & {stop: number})[] = [];
  const count = Math.max(10, Math.round(26 * q));
  const ps = voxel(0.07, q);
  for (let k = 0; k < count; k++) {
    const red = r() < 0.2 ? 1 : 0;
    const x = -0.8 + tile * (Math.floor(r() * cells) + 0.5);
    const z = -0.8 + tile * (Math.floor(r() * cells) + 0.5);
    const i = b.add(x, 0, z, red ? ps * 1.15 : ps, red);
    packets.push({i, phase: r(), speed: 0.055 + r() * 0.025,
                  stop: levels[1 + Math.floor(r() * 3)] + th / 2 + ps / 2});
  }
  return b.build((c, t) => {
    // The plates part and close, slowly.
    for (let p = 0; p < plates.length; p++) {
      const y = levels[p] * (1 + 0.05 * Math.sin(t * 0.4));
      for (const i of plates[p]) {
        c.y[i] = y;
      }
    }
    for (const p of packets) {
      let y = 1.0 - 2.0 * frac(p.phase + t * p.speed);
      let a = Math.min(1, (1.0 - y) / 0.25, (y + 1.0) / 0.25);
      if (c.red[p.i] && y < p.stop) {
        a = clamp(1 - (p.stop - y) / 0.8, 0, 1);
        y = p.stop;
      }
      c.y[p.i] = y;
      c.a[p.i] = a;
    }
  }, {tilt: 0.55, period: 76, spin: 2.2});
}

/**
 * Kubernetes: four node cubes on a floor, joined by dashed links, with
 * packets travelling the links; a red one stops halfway and fades.
 */
export function cluster(q: number, seed = 5): Cloud {
  const r = rng(seed);
  const b = new Builder();
  const nodes = [
    [-0.9, 0, -0.35], [0.55, 0, -0.75], [0.85, 0, 0.55], [-0.5, 0, 0.7],
  ];
  const h = 0.24;
  const v = voxel(0.06, q);
  for (const c of nodes) {
    b.block(c[0] - h, c[0] + h, c[1] - h, c[1] + h, c[2] - h, c[2] + h, v);
  }
  const links = [[0, 1], [1, 2], [2, 3], [3, 0], [0, 2]];
  const packets: (Packet & {from: number[]; to: number[]})[] = [];
  const count = Math.max(10, Math.round(26 * q));
  const ps = voxel(0.065, q);
  for (let i = 0; i < count; i++) {
    const [p, s] = links[i % links.length];
    const fwd = r() < 0.5;
    const red = r() < 0.15 ? 1 : 0;
    const id = b.add(0, 0, 0, red ? ps * 1.15 : ps, red);
    packets.push({i: id, phase: r(), speed: 0.11 + r() * 0.05,
                  from: nodes[fwd ? p : s], to: nodes[fwd ? s : p]});
  }
  return b.build((c, t) => {
    for (const p of packets) {
      let u = frac(p.phase + t * p.speed);
      let a = Math.min(1, u / 0.2, (1 - u) / 0.2);
      if (c.red[p.i] && u > 0.5) {
        a = clamp(1 - (u - 0.5) / 0.45, 0, 1);
        u = 0.5;
      }
      c.x[p.i] = p.from[0] + (p.to[0] - p.from[0]) * u;
      c.y[p.i] = p.from[1] + (p.to[1] - p.from[1]) * u;
      c.z[p.i] = p.from[2] + (p.to[2] - p.from[2]) * u;
      c.a[p.i] = a;
    }
  }, {tilt: 0.55, period: 66, spin: 0.3,
      floor: {y: -h, hx: 1.3, hz: 1.2, step: 0.2},
      links: links.map(([p, s]) => [...nodes[p], ...nodes[s]])});
}

const SHAPES: Record<ShapeName, (q: number, seed?: number) => Cloud> = {
  hero, wall, layers, cluster,
};

/** Builds a shape at voxel budget `q` (0.35 to 1) for time `t`. */
export function buildShape(name: ShapeName, q: number, seed?: number,
                           t = 0): Cloud {
  const cloud = SHAPES[name](q, seed);
  cloud.step(t);
  return cloud;
}

/** The screen box a view of `cloud` needs, in world units, centred. */
export interface Extent {
  cx: number;
  cy: number;
  w: number;
  h: number;
}

/**
 * How much room `cloud` takes on screen over its sway and its packets'
 * travels, sampled at a few times: the renderer fits this box.
 */
export function extent(cloud: Cloud): Extent {
  let x0 = Infinity;
  let x1 = -Infinity;
  let y0 = Infinity;
  let y1 = -Infinity;
  const cp = Math.cos(cloud.tilt);
  const sp = Math.sin(cloud.tilt);
  const see = (x: number, y: number, z: number, r: number,
               theta: number): void => {
    const sx = x * Math.cos(theta) + z * Math.sin(theta);
    const z1 = -x * Math.sin(theta) + z * Math.cos(theta);
    const sy = -(y * cp + z1 * sp);
    x0 = Math.min(x0, sx - r);
    x1 = Math.max(x1, sx + r);
    y0 = Math.min(y0, sy - r);
    y1 = Math.max(y1, sy + r);
  };
  const thetas = [Math.PI / 4 - SWAY, Math.PI / 4, Math.PI / 4 + SWAY];
  for (let s = 0; s < 8; s++) {
    cloud.step(s * 3.7);
    for (const theta of thetas) {
      for (let i = 0; i < cloud.n; i++) {
        if (cloud.a[i] > 0.02) {
          see(cloud.x[i], cloud.y[i], cloud.z[i], cloud.sz[i] * 1.1, theta);
        }
      }
    }
  }
  return {cx: (x0 + x1) / 2, cy: (y0 + y1) / 2, w: x1 - x0, h: y1 - y0};
}

// Fog: the far side of a field fades towards the paper in a few steps.
const FOG = 5;
const FOG_MAX = 0.62;
// A glyph's size, in CSS pixels, at most and at least.
const GLYPH_MAX = 11;
const GLYPH_MIN = 7.5;
// The smallest packet, across, in CSS pixels.
const MIN_PACKET = 6;

/**
 * A renderer for a field of the shape `name`: the sway, a mild
 * perspective, and glyphs denser and darker nearer the viewer.
 */
export function fieldRenderer(name: ShapeName, seed?: number): Renderer {
  let cloud: Cloud | null = null;
  let fit: Extent = {cx: 0, cy: 0, w: 1, h: 1};
  let budget = 0;
  let width = 1;
  let height = 1;
  let dpr = 1;
  const atlas = new GlyphAtlas(400);
  let palette = '';
  // Colours for ink (0 to FOG-1) and red (FOG to 2 FOG-1) by fog.
  let tints: string[] = [];
  let fontsAsked = false;

  const paint = (colors: Colors): void => {
    const key = `${colors.ink}|${colors.red}|${colors.paper}`;
    if (key === palette) {
      return;
    }
    palette = key;
    atlas.clear();
    const paper = parseColor(colors.paper, [246, 246, 243]);
    const bases: RGB[] = [parseColor(colors.ink, [17, 17, 17]),
                          parseColor(colors.red, [224, 49, 43])];
    tints = [];
    for (const base of bases) {
      for (let f = 0; f < FOG; f++) {
        tints.push(css(mix(base, paper, (f / (FOG - 1)) * FOG_MAX)));
      }
    }
  };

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
        fit = extent(cloud);
      }
    },

    draw(ctx: CanvasRenderingContext2D, t: number, colors: Colors): void {
      const c = cloud;
      if (!c) {
        return;
      }
      if (!fontsAsked) {
        fontsAsked = true;
        whenFonts(colors.mono, () => atlas.clear());
      }
      paint(colors);
      c.step(t);
      const W = width * dpr;
      const H = height * dpr;
      const scale = Math.min(W / fit.w, H / fit.h) * 0.86;
      const ox = W / 2 - fit.cx * scale;
      const oy = H / 2 - fit.cy * scale;
      const theta = viewAngle(c, t);
      const ct = Math.cos(theta);
      const st = Math.sin(theta);
      const cp = Math.cos(c.tilt);
      const sp = Math.sin(c.tilt);
      const cam = 12;
      const reach = Math.max(fit.w, fit.h) * 0.5;
      // World to screen, with a little perspective.
      const put = (x: number, y: number, z: number): [number, number,
                                                       number] => {
        const x1 = x * ct + z * st;
        const z1 = -x * st + z * ct;
        const y2 = y * cp + z1 * sp;
        const z2 = -y * sp + z1 * cp;
        const p = cam / (cam + z2);
        return [ox + x1 * p * scale, oy - y2 * p * scale, z2];
      };

      ctx.fillStyle = colors.ink;
      // The floor: a faint grid of dots.
      if (c.floor) {
        const f = c.floor;
        const d = Math.max(1, Math.round(1.5 * dpr));
        ctx.globalAlpha = 0.22;
        ctx.beginPath();
        for (let x = -f.hx; x <= f.hx + 1e-6; x += f.step) {
          for (let z = -f.hz; z <= f.hz + 1e-6; z += f.step) {
            const [px, py] = put(x, f.y, z);
            ctx.rect(Math.round(px - d / 2), Math.round(py - d / 2), d, d);
          }
        }
        ctx.fill();
      }
      // The links, dashed, behind the glyphs.
      if (c.links.length) {
        ctx.globalAlpha = 0.4;
        ctx.strokeStyle = colors.ink;
        ctx.lineWidth = 1.5 * dpr;
        ctx.setLineDash([4 * dpr, 4 * dpr]);
        ctx.beginPath();
        for (const l of c.links) {
          const [ax, ay] = put(l[0], l[1], l[2]);
          const [bx, by] = put(l[3], l[4], l[5]);
          ctx.moveTo(ax, ay);
          ctx.lineTo(bx, by);
        }
        ctx.stroke();
        ctx.setLineDash([]);
      }
      ctx.globalAlpha = 1;

      // One glyph size for the frame: about the lattice's spacing on
      // screen, within GLYPH_MIN and GLYPH_MAX.
      let g = 0;
      for (let i = 0; i < c.n && !g; i++) {
        if (c.kind[i] !== PACKET) {
          g = c.sz[i];
        }
      }
      const px = Math.round(clamp(g * scale * 1.05, GLYPH_MIN * dpr,
                                  GLYPH_MAX * dpr));
      // Structures first, then the packets over them.
      for (let pass = 0; pass < 2; pass++) {
        let alpha = 1;
        for (let i = 0; i < c.n; i++) {
          const packet = c.kind[i] === PACKET;
          if (packet !== (pass === 1) || c.a[i] <= 0.02) {
            continue;
          }
          const [sx, sy, z2] = put(c.x[i], c.y[i], c.z[i]);
          const far = clamp((z2 + reach) / (2 * reach), 0, 1);
          let sprite;
          if (packet) {
            const size = Math.max(MIN_PACKET * dpr, c.sz[i] * scale
                                  * cam / (cam + z2) * 1.05);
            sprite = atlas.get(SQUARE, tints[c.red[i] * FOG],
                               Math.round(size / 2) * 2, colors.mono);
          } else {
            const fog = Math.min(FOG - 1, Math.floor(far * FOG));
            sprite = atlas.get(
              level(c.kind[i], 1 - far, twinkles(c.seed[i], t)),
              tints[fog], px, colors.mono);
          }
          const a = c.a[i] >= 0.98 ? 1 : Math.round(c.a[i] * 16) / 16;
          if (a !== alpha) {
            alpha = a;
            ctx.globalAlpha = a;
          }
          ctx.drawImage(sprite.canvas, Math.round(sx - sprite.ox),
                        Math.round(sy - sprite.oy));
        }
        ctx.globalAlpha = 1;
      }
    },
  };
}
