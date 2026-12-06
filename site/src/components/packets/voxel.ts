// Voxels: the glyph of the packet fields and scenes, a tiny cube with
// three shaded faces (top lightest, left mid, right darkest) and a fine
// edge. Boxes of any proportion (a host, a table's tray, the gate) are
// drawn the same way. A projection says where the three axes of the
// world point on screen; a sprite cache renders each voxel look (colour,
// size, fog, view) once to an offscreen canvas, so a frame is mostly
// drawImage calls.

/** A colour as red, green and blue, 0 to 255. */
export type RGB = [number, number, number];

/** Parses #rgb, #rrggbb or rgb()/rgba() as CSS writes it. */
export function parseColor(text: string, fallback: RGB): RGB {
  const s = text.trim();
  let m = s.match(/^#([0-9a-f]{3})$/i);
  if (m) {
    return [0, 1, 2].map((i) => parseInt(m![1][i] + m![1][i], 16)) as RGB;
  }
  m = s.match(/^#([0-9a-f]{6})$/i);
  if (m) {
    return [0, 2, 4].map((i) => parseInt(m![1].slice(i, i + 2), 16)) as RGB;
  }
  m = s.match(/^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/i);
  if (m) {
    return [Number(m[1]), Number(m[2]), Number(m[3])];
  }
  return fallback;
}

/** From `a` towards `b` by `u` (0 is a, 1 is b). */
export function mix(a: RGB, b: RGB, u: number): RGB {
  return [a[0] + (b[0] - a[0]) * u, a[1] + (b[1] - a[1]) * u,
          a[2] + (b[2] - a[2]) * u];
}

/** A colour as CSS. */
export function css(c: RGB): string {
  return `rgb(${Math.round(c[0])},${Math.round(c[1])},${Math.round(c[2])})`;
}

/** Relative luminance, 0 (black) to 1 (white), close enough to sort. */
export function luminance(c: RGB): number {
  return (0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]) / 255;
}

/** The colours of a solid's three faces and its edge. */
export interface Faces {
  top: string;
  left: string;
  right: string;
  edge: string;
}

/**
 * The faces of a solid of colour `base` standing on `paper`: lit from
 * above, so the top is lightest, the left face mid and the right face
 * darkest, in either theme. `fade` (0 to 1) takes it towards the paper,
 * for distance (fog) or for a place that is not in play.
 */
export function shades(base: RGB, paper: RGB, fade = 0): Faces {
  const dark = luminance(base) < luminance(paper);
  const black: RGB = [0, 0, 0];
  let top: RGB;
  let left: RGB;
  let right: RGB;
  let edge: RGB;
  if (dark) {
    // Ink on paper: the light falls on the top, which goes paler.
    top = mix(base, paper, 0.8);
    left = mix(base, paper, 0.52);
    right = mix(base, paper, 0.24);
    edge = mix(base, black, 0.1);
  } else {
    // Light on dark: the top is the colour itself, the sides recede.
    top = base;
    left = mix(base, paper, 0.32);
    right = mix(base, paper, 0.58);
    edge = mix(base, paper, 0.86);
  }
  const k = Math.min(0.9, Math.max(0, fade));
  return {
    top: css(mix(top, paper, k)),
    left: css(mix(left, paper, k)),
    right: css(mix(right, paper, k)),
    edge: css(mix(edge, paper, k)),
  };
}

/** A 2D vector on screen. */
export type Vec = [number, number];

/** Where a world unit along x, y (up) and z falls on screen. */
export interface Projection {
  ex: Vec;
  ey: Vec;
  ez: Vec;
}

/**
 * The projection of a view turned `theta` about the vertical and tilted
 * `tilt` to look down on it, as the fields draw it: screen y grows down.
 * With theta between 0 and a right angle the visible faces are the top
 * (+y), the left (-z) and the right (+x).
 */
export function projection(theta: number, tilt: number): Projection {
  const ct = Math.cos(theta);
  const st = Math.sin(theta);
  const cp = Math.cos(tilt);
  const sp = Math.sin(tilt);
  return {ex: [ct, st * sp], ey: [0, -cp], ez: [st, -ct * sp]};
}

/** The scenes' view: a classic isometric 2:1, from the front left. */
export const ISO = projection(Math.PI / 4, Math.PI / 6);

/** How wide on screen a unit cube is under `p`. */
export function cubeWidth(p: Projection): number {
  return Math.abs(p.ex[0]) + Math.abs(p.ez[0]);
}

/**
 * Draws a box centred at (cx, cy) with sides sx, sy (height) and sz in
 * screen units of `p`: its left, right and top faces, each filled and
 * edged with a line `line` wide (none when 0).
 */
export function drawBox(ctx: CanvasRenderingContext2D, p: Projection,
                        cx: number, cy: number, sx: number, sy: number,
                        sz: number, faces: Faces, line: number): void {
  const hx = sx / 2;
  const hy = sy / 2;
  const hz = sz / 2;
  const at = (x: number, y: number, z: number): Vec => [
    cx + x * p.ex[0] + y * p.ey[0] + z * p.ez[0],
    cy + x * p.ex[1] + y * p.ey[1] + z * p.ez[1],
  ];
  const quads: [string, Vec[]][] = [
    [faces.left, [at(-hx, -hy, -hz), at(hx, -hy, -hz), at(hx, hy, -hz),
                  at(-hx, hy, -hz)]],
    [faces.right, [at(hx, -hy, -hz), at(hx, -hy, hz), at(hx, hy, hz),
                   at(hx, hy, -hz)]],
    [faces.top, [at(-hx, hy, -hz), at(hx, hy, -hz), at(hx, hy, hz),
                 at(-hx, hy, hz)]],
  ];
  ctx.lineJoin = 'round';
  for (const [fill, q] of quads) {
    ctx.beginPath();
    ctx.moveTo(q[0][0], q[0][1]);
    for (let i = 1; i < 4; i++) {
      ctx.lineTo(q[i][0], q[i][1]);
    }
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
    if (line > 0) {
      ctx.lineWidth = line;
      ctx.strokeStyle = faces.edge;
      ctx.stroke();
    }
  }
}

/** A rendered voxel: its canvas and where its centre is on it. */
export interface Sprite {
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

/** The edge line for a voxel `size` device pixels across. */
export function edgeWidth(size: number): number {
  return size < 7 ? 0.75 : Math.min(2, Math.max(1, Math.round(size / 16)));
}

/**
 * Voxel sprites, each rendered once. A key names the look (colours and
 * view); the size is a whole number of device pixels across, and a box
 * may be flattened (height `flat` times its width). The cache is cleared
 * when it grows past `limit`, so a slowly turning view cannot fill
 * memory.
 */
export class SpriteCache {
  private cache = new Map<string, Sprite>();

  constructor(private limit = 2000) {}

  /** Forgets every sprite (a theme change). */
  clear(): void {
    this.cache.clear();
  }

  /** How many sprites are held. */
  get size(): number {
    return this.cache.size;
  }

  /** The sprite for `faces` at `size` px across under `p`. */
  get(key: string, p: Projection, faces: Faces, size: number,
      flat = 1): Sprite {
    const s = Math.max(2, Math.round(size));
    const id = `${key}|${s}|${flat}`;
    let sprite = this.cache.get(id);
    if (sprite) {
      return sprite;
    }
    if (this.cache.size >= this.limit) {
      this.cache.clear();
    }
    const edge = s / cubeWidth(p);
    const line = edgeWidth(s);
    const corners: Vec[] = [];
    for (const x of [-0.5, 0.5]) {
      for (const y of [-0.5 * flat, 0.5 * flat]) {
        for (const z of [-0.5, 0.5]) {
          corners.push([
            (x * p.ex[0] + y * p.ey[0] + z * p.ez[0]) * edge,
            (x * p.ex[1] + y * p.ey[1] + z * p.ez[1]) * edge,
          ]);
        }
      }
    }
    const pad = Math.ceil(line) + 1;
    const x0 = Math.floor(Math.min(...corners.map((c) => c[0]))) - pad;
    const x1 = Math.ceil(Math.max(...corners.map((c) => c[0]))) + pad;
    const y0 = Math.floor(Math.min(...corners.map((c) => c[1]))) - pad;
    const y1 = Math.ceil(Math.max(...corners.map((c) => c[1]))) + pad;
    const canvas = makeCanvas(x1 - x0, y1 - y0);
    const ctx = canvas.getContext('2d') as CanvasRenderingContext2D | null;
    if (ctx) {
      drawBox(ctx, p, -x0, -y0, edge, edge * flat, edge, faces, line);
    }
    sprite = {canvas, ox: -x0, oy: -y0};
    this.cache.set(id, sprite);
    return sprite;
  }
}
