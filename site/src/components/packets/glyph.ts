// Glyphs: what the packet fields and scenes are drawn with. A solid is
// a see-through cloud of small monospace glyphs on a lattice through
// its volume, the shell denser than the inside and its edges densest,
// so a cube still reads as a cube while its faces stay airy; a packet
// is one filled square. Each glyph is rendered once per colour and size
// to an offscreen canvas (an atlas) in the site's mono font, once that
// has loaded, and a frame is drawImage calls.

import type {Projection} from './voxel';

/** The density ramp, lightest to densest: all in IBM Plex Mono. */
export const RAMP = ['·', ':', '+', '×', '*', '#'];
/** The atlas's index for a packet: a filled square, not a character. */
export const SQUARE = -1;

/** Where a lattice point sits in its solid, which sets its glyph. */
export const INSIDE = 0;
export const SIDE = 1;
export const TOP = 2;
export const EDGE = 3;
export const PACKET = 4;

/** How dense each kind's glyph is (0 to 1) before depth is added. */
export const WEIGHT = [0.04, 0.3, 0.42, 0.98, 1];

/**
 * The ramp index for a point of `kind` at nearness `near` (0 far, 1
 * near), one step denser while it twinkles.
 */
export function level(kind: number, near: number, twinkle = false):
    number {
  const w = WEIGHT[kind] * 0.78 + near * 0.22;
  const i = Math.min(RAMP.length - 1,
                     Math.max(0, Math.floor(w * RAMP.length)));
  return twinkle ? Math.min(RAMP.length - 1, i + 1) : i;
}

/**
 * Whether the point with phase `seed` (0 to 1) twinkles at `t`: a few
 * at a time, each for a moment, slowly.
 */
export function twinkles(seed: number, t: number): boolean {
  return Math.sin(t * 0.45 + seed * 211) > 0.985;
}

/** Lattice points through a box: offsets from its centre and kinds. */
export interface Lattice {
  n: number;
  x: Float32Array;
  y: Float32Array;
  z: Float32Array;
  kind: Uint8Array;
  /** A phase per point, for twinkling. */
  seed: Float32Array;
}

/**
 * Samples a box sx by sy (height) by sz, centred on the origin, on a
 * lattice about `g` apart: every point of its shell (edges and corners
 * marked EDGE, the top TOP, other faces SIDE) and one in three inside,
 * so it is see-through. A side thinner than `g` is one layer.
 */
export function lattice(sx: number, sy: number, sz: number, g: number):
    Lattice {
  const steps = (s: number): number => s < g ? 0 : Math.max(1,
                                                            Math.round(s / g));
  const nx = steps(sx);
  const ny = steps(sy);
  const nz = steps(sz);
  const xs: number[] = [];
  const ys: number[] = [];
  const zs: number[] = [];
  const ks: number[] = [];
  const at = (k: number, n: number, s: number): number =>
    n === 0 ? 0 : -s / 2 + (s * k) / n;
  const edge = (k: number, n: number): number =>
    n === 0 || k === 0 || k === n ? 1 : 0;
  for (let i = 0; i <= nx; i++) {
    for (let j = 0; j <= ny; j++) {
      for (let k = 0; k <= nz; k++) {
        const ex = edge(i, nx);
        const ey = edge(j, ny);
        const ez = edge(k, nz);
        // A one-layer side is a face, not an edge, of its two neighbours.
        const on = (nx ? ex : 0) + (ny ? ey : 0) + (nz ? ez : 0)
          + (nx && ny && nz ? 0 : 1);
        let kind: number;
        if (on >= 2) {
          kind = EDGE;
        } else if (on === 1) {
          kind = ey && (ny === 0 || j === ny) ? TOP : SIDE;
        } else if ((i + j + k) % 3 === 0) {
          kind = INSIDE;
        } else {
          continue;
        }
        xs.push(at(i, nx, sx));
        ys.push(at(j, ny, sy));
        zs.push(at(k, nz, sz));
        ks.push(kind);
      }
    }
  }
  const n = xs.length;
  const seed = new Float32Array(n);
  for (let i = 0; i < n; i++) {
    // A fixed scatter of phases: the same twinkle on every load.
    const v = Math.sin((i + 1) * 12.9898 + nx * 78.233) * 43758.5453;
    seed[i] = v - Math.floor(v);
  }
  return {n, x: Float32Array.from(xs), y: Float32Array.from(ys),
          z: Float32Array.from(zs), kind: Uint8Array.from(ks), seed};
}

/** A rendered glyph: its canvas and where its centre is on it. */
export interface GlyphSprite {
  canvas: HTMLCanvasElement | OffscreenCanvas;
  ox: number;
  oy: number;
}

function makeCanvas(w: number, h: number):
    HTMLCanvasElement | OffscreenCanvas {
  if (typeof OffscreenCanvas !== 'undefined') {
    return new OffscreenCanvas(w, h);
  }
  const c = document.createElement('canvas');
  c.width = w;
  c.height = h;
  return c;
}

// Bumped when the page's fonts have loaded, so glyphs drawn in a
// fallback font before then are drawn again.
let fontGeneration = 0;
let fontWatch = false;

/**
 * Calls `then` once the mono font has loaded (at once if there is no
 * FontFaceSet), after which atlases render in it.
 */
export function whenFonts(mono: string, then: () => void): void {
  const fonts = typeof document !== 'undefined' ? document.fonts : null;
  if (!fonts) {
    then();
    return;
  }
  if (!fontWatch) {
    fontWatch = true;
    fonts.load(`10px ${mono}`).catch(() => undefined).then(() => {
      fontGeneration += 1;
    });
  }
  fonts.ready.then(() => then());
}

/**
 * Glyph sprites, each rendered once: a glyph of RAMP (or SQUARE) in a
 * colour at a size in device pixels. Cleared when it grows past `limit`
 * or the fonts finish loading.
 */
export class GlyphAtlas {
  private cache = new Map<string, GlyphSprite>();
  private generation = -1;

  constructor(private limit = 600) {}

  /** Forgets every sprite (a theme change). */
  clear(): void {
    this.cache.clear();
  }

  /** How many sprites are held. */
  get size(): number {
    return this.cache.size;
  }

  /** The sprite for glyph `g` in `color` at `px`, in `mono`. */
  get(g: number, color: string, px: number, mono: string): GlyphSprite {
    if (this.generation !== fontGeneration) {
      this.generation = fontGeneration;
      this.cache.clear();
    }
    const s = Math.max(4, Math.round(px));
    const id = `${g}|${color}|${s}`;
    let sprite = this.cache.get(id);
    if (sprite) {
      return sprite;
    }
    if (this.cache.size >= this.limit) {
      this.cache.clear();
    }
    const side = Math.ceil(s * 1.3) + 2;
    const canvas = makeCanvas(side, side);
    const ctx = canvas.getContext('2d') as CanvasRenderingContext2D | null;
    const c = side / 2;
    if (ctx) {
      ctx.fillStyle = color;
      if (g === SQUARE) {
        const w = Math.round(s * 0.72);
        ctx.fillRect(Math.round(c - w / 2), Math.round(c - w / 2), w, w);
      } else {
        ctx.font = `${g >= RAMP.length - 2 ? 600 : 500} ${s}px ${mono}`;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillText(RAMP[g], c, c);
      }
    }
    sprite = {canvas, ox: c, oy: c};
    this.cache.set(id, sprite);
    return sprite;
  }
}

/**
 * Draws a see-through box of glyphs centred at (cx, cy) under the
 * projection `p`, its lattice `l` in the projection's screen units,
 * `color(kind)` giving each point's colour, nearer points denser.
 */
export function drawGlyphBox(ctx: CanvasRenderingContext2D,
                             atlas: GlyphAtlas, p: Projection, l: Lattice,
                             cx: number, cy: number, px: number,
                             color: string, mono: string, t: number): void {
  // Nearness to the viewer: the visible faces are +x, -z and the top.
  let lo = Infinity;
  let hi = -Infinity;
  const depth = (i: number): number => l.x[i] - l.z[i] + l.y[i] * 0.5;
  for (let i = 0; i < l.n; i++) {
    const d = depth(i);
    lo = Math.min(lo, d);
    hi = Math.max(hi, d);
  }
  const span = hi - lo || 1;
  for (let i = 0; i < l.n; i++) {
    const near = (depth(i) - lo) / span;
    const g = level(l.kind[i], near, twinkles(l.seed[i], t));
    const sp = atlas.get(g, color, px, mono);
    const x = cx + l.x[i] * p.ex[0] + l.y[i] * p.ey[0] + l.z[i] * p.ez[0];
    const y = cy + l.x[i] * p.ex[1] + l.y[i] * p.ey[1] + l.z[i] * p.ez[1];
    ctx.drawImage(sp.canvas, Math.round(x - sp.ox), Math.round(y - sp.oy));
  }
}
