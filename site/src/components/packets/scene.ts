// Explanatory scenes: a short FWL snippet acted out by packets. A scene
// is data (scenes.ts): its lines, which lines make up each rule, a few
// places (sources, destinations, tables) around one gate where the
// policy runs, and a timeline of packets, each with the rules that
// decide it at the gate and its verdict. sceneState() works out where
// everything is at a time; sceneRenderer() draws it and reports the
// rule deciding at the gate, so the page can light that line.

import type {Colors, Renderer} from './driver';
import {
  drawGlyphBox, GlyphAtlas, lattice, SQUARE, whenFonts, type Lattice,
} from './glyph';
import {css, ISO, mix, parseColor, type RGB} from './voxel';

/** A place in a scene, in a unit square (0, 0 top left). */
export interface SceneNode {
  id: string;
  x: number;
  y: number;
  label: string;
  /** A table is drawn as a tray of entries, a host as a cube. */
  kind?: 'host' | 'table';
  /** For a table: how many of its tray's cells hold an entry already. */
  entries?: number;
}

/** A mark a packet leaves on a place once it is decided. */
export interface SceneMark {
  node: string;
  red?: boolean;
}

/** One packet of a scene's timeline. */
export interface ScenePacket {
  /** Seconds into the loop at which it reaches the gate. */
  at: number;
  from: string;
  to: string;
  /** The rules (keys of Scene.rules) that act on it, in order. */
  rules: string[];
  verdict: 'pass' | 'drop';
  /** Seconds it waits at the gate for each rule (default HOLD). */
  hold?: number;
  /**
   * Seconds it waits in the queue in front of the gate: it leaves its
   * place that much earlier and stands GAP behind the packet ahead of it
   * on its route until the gate is free.
   */
  queued?: number;
  /** Text beside it on the way in, and on the way out if different. */
  tag?: string;
  tagAfter?: string;
  /** A place lit while it is at the gate (the table it is looked up in). */
  touch?: string;
  /** Places it marks when decided, until the loop starts again. */
  marks?: SceneMark[];
  /** One line on what happens, shown with the lit rule. */
  note?: string;
}

/** A scene: a snippet of FWL and the packets that act it out. */
export interface Scene {
  id: string;
  /** The tab's label. */
  title: string;
  /** One word under the tab's label: what the scene is about. */
  topic: string;
  /** The panel's title: the file the snippet is from. */
  file: string;
  /** The file in the repository the lines are copied from. */
  source: string;
  /** Where the snippet is explained, a site path. */
  doc: string;
  docLabel: string;
  /** One sentence on what happens, read by everyone. */
  caption: string;
  lang: 'fwl' | 'yaml';
  lines: string[];
  /** Each rule's line indices in `lines`. */
  rules: Record<string, number[]>;
  gate: {x: number; y: number; label: string};
  nodes: SceneNode[];
  packets: ScenePacket[];
  /** Seconds before the timeline repeats. */
  period: number;
  /** The time drawn when motion is reduced. */
  still: number;
}

/** The rule acting at the gate, for the page to light its lines. */
export interface Active {
  rule: string;
  lines: number[];
  /** 'next' for a rule that acts and falls through (a rewrite). */
  verdict: 'pass' | 'drop' | 'next';
  note?: string;
}

/** A packet's place and look at one time. */
export interface PacketState {
  x: number;
  y: number;
  alpha: number;
  red: boolean;
  tag?: string;
}

/** Everything a scene shows at one time. */
export interface SceneState {
  packets: PacketState[];
  /** Marked places: true when marked red. */
  marks: Map<string, boolean>;
  /** The place lit by the packet at the gate, if any. */
  touched: string | null;
  active: Active | null;
  /** Packets decided so far in this loop, by verdict. */
  allowed: number;
  dropped: number;
}

/** Distance a packet covers in a second, in the unit square. */
export const SPEED = 0.3;
/** Seconds a packet waits at the gate for each rule, by default. */
export const HOLD = 0.8;
/** Seconds a dropped packet takes to fade. */
export const FADE = 1.1;
/**
 * Distance between two packets in a queue, in the unit square: a packet
 * enters the gate only once the one before it on its route is this far
 * past it, so no two packets ever share the gate.
 */
export const GAP = 0.05;
/** How far a dropped packet falls from the gate while it fades. */
export const FALL = 0.12;

function place(scene: Scene, id: string): {x: number; y: number} {
  const node = scene.nodes.find((n) => n.id === id);
  if (!node) {
    throw new Error(`scene ${scene.id}: no place ${id}`);
  }
  return node;
}

// The scene's packets in the order they reach the gate.
const arrivals = new WeakMap<Scene, ScenePacket[]>();
function byArrival(scene: Scene): ScenePacket[] {
  let sorted = arrivals.get(scene);
  if (!sorted) {
    sorted = [...scene.packets].sort((a, b) => a.at - b.at);
    arrivals.set(scene, sorted);
  }
  return sorted;
}

function lerp(a: number, b: number, u: number): number {
  return a + (b - a) * u;
}

/** Where everything in `scene` is at `t` seconds. */
export function sceneState(scene: Scene, t: number): SceneState {
  const tau = ((t % scene.period) + scene.period) % scene.period;
  const g = scene.gate;
  const state: SceneState = {
    packets: [], marks: new Map(), touched: null, active: null,
    allowed: 0, dropped: 0,
  };
  let latest = -Infinity;
  // The packet ahead on each route, as its distance from the gate (0
  // while it is in the gate), while it is still on its way in.
  const ahead = new Map<string, number>();
  for (const p of byArrival(scene)) {
    const from = place(scene, p.from);
    const to = place(scene, p.to);
    const d1 = Math.hypot(g.x - from.x, g.y - from.y);
    const t1 = d1 / SPEED;
    const t2 = Math.hypot(to.x - g.x, to.y - g.y) / SPEED;
    const hold = p.hold ?? HOLD;
    const held = hold * p.rules.length;
    const queued = p.queued ?? 0;
    const s = tau - p.at;
    const drop = p.verdict === 'drop';
    const front = ahead.get(p.from);
    if (s >= 0 && s < held) {
      ahead.set(p.from, 0);
    } else if (s >= -t1 - queued && s < 0) {
      // Its distance from the gate: as fast as it can go, but never
      // nearer than GAP behind the packet ahead, and waiting GAP short
      // of the gate until its turn.
      const r = Math.min(d1, Math.max(
        SPEED * (-s - queued),
        Math.min(GAP, SPEED * -s),
        front === undefined ? 0 : front + GAP));
      ahead.set(p.from, r);
    } else if (front === undefined || s >= held) {
      ahead.delete(p.from);
    }
    if (s >= -t1 - queued && s < held + (drop ? FADE : t2)) {
      const out: PacketState = {x: g.x, y: g.y, alpha: 1, red: false,
                                tag: p.tag};
      if (s < 0) {
        const r = ahead.get(p.from) ?? 0;
        const u = 1 - r / d1;
        out.x = lerp(from.x, g.x, u);
        out.y = lerp(from.y, g.y, u);
        out.alpha = Math.min(1, u * 6);
        // In a queue only the packet at its head is tagged, so the
        // tags do not pile up.
        if (front !== undefined && r - front < 2 * GAP + 1e-9) {
          out.tag = undefined;
        }
      } else if (s < held) {
        const k = Math.min(p.rules.length - 1, Math.floor(s / hold));
        const last = k === p.rules.length - 1;
        out.red = drop && last;
        if (p.at > latest) {
          latest = p.at;
          state.touched = p.touch ?? null;
          state.active = {
            rule: p.rules[k],
            lines: scene.rules[p.rules[k]] ?? [],
            verdict: last ? p.verdict : 'next',
            note: p.note,
          };
        }
      } else if (drop) {
        // Dropped: red, falling clear of the gate (fast at first, so
        // the next packet in has the gate to itself), fading.
        const u = (s - held) / FADE;
        out.red = true;
        out.y = g.y + FALL * (1 - (1 - u) ** 3);
        out.alpha = 1 - u;
      } else {
        const u = (s - held) / t2;
        out.x = lerp(g.x, to.x, u);
        out.y = lerp(g.y, to.y, u);
        out.alpha = Math.min(1, (1 - u) * 6);
        out.tag = p.tagAfter ?? p.tag;
      }
      state.packets.push(out);
    }
    if (s >= held - hold) {
      if (drop) {
        state.dropped += 1;
      } else {
        state.allowed += 1;
      }
    }
    if (p.marks && s >= held - hold) {
      for (const m of p.marks) {
        state.marks.set(m.node, Boolean(m.red) || !!state.marks.get(m.node));
      }
    }
  }
  return state;
}


/** A packet's decision: when its last rule is lit, and the verdict. */
export interface Decision {
  /** Seconds into the loop, in the middle of the deciding rule's hold. */
  t: number;
  verdict: 'pass' | 'drop';
  /** Its index in Scene.packets. */
  packet: number;
}

/** Every packet's decision in `scene`, in time order. */
export function decisions(scene: Scene): Decision[] {
  return scene.packets.map((p, packet) => {
    const hold = p.hold ?? HOLD;
    return {t: p.at + hold * (p.rules.length - 1) + hold / 2,
            verdict: p.verdict, packet};
  }).sort((a, b) => a.t - b.t);
}

/**
 * The time of the first decision after `t` (seconds since the scene
 * started, any number of loops in), wrapping into the next loop.
 */
export function nextStop(scene: Scene, t: number): number {
  const all = decisions(scene);
  const tau = ((t % scene.period) + scene.period) % scene.period;
  const base = t - tau;
  for (const d of all) {
    if (d.t > tau + 1e-3) {
      return base + d.t;
    }
  }
  return base + scene.period + all[0].t;
}

/** What the page shows beside a scene: the lit rule and the tally. */
export interface SceneView {
  active: Active | null;
  allowed: number;
  dropped: number;
}

/** A stable key for an Active, to tell when it changes. */
export function activeKey(a: Active | null): string {
  return a ? `${a.rule}|${a.verdict}|${a.note ?? ''}` : '';
}

/** A stable key for a SceneView, to tell when it changes. */
export function viewKey(v: SceneView): string {
  return `${activeKey(v.active)}|${v.allowed}|${v.dropped}`;
}

// The screen extent of a box under ISO, from its centre.
function bounds(sx: number, sy: number, sz: number): {
  left: number; right: number; top: number; bottom: number;
} {
  let left = 0;
  let right = 0;
  let top = 0;
  let bottom = 0;
  for (const x of [-sx / 2, sx / 2]) {
    for (const y of [-sy / 2, sy / 2]) {
      for (const z of [-sz / 2, sz / 2]) {
        const u = x * ISO.ex[0] + y * ISO.ey[0] + z * ISO.ez[0];
        const v = x * ISO.ex[1] + y * ISO.ey[1] + z * ISO.ez[1];
        left = Math.min(left, u);
        right = Math.max(right, u);
        top = Math.min(top, v);
        bottom = Math.max(bottom, v);
      }
    }
  }
  return {left, right, top, bottom};
}

// A table's tray: cells in rows and columns.
const TRAY_COLS = 6;
const TRAY_ROWS = 2;

/**
 * A renderer for `scene`, in isometric view on a dotted floor: places
 * as see-through boxes of glyphs (a host a cube, a table a tray of
 * entries), the gate a tall slab, routes dashed, packets squares. `onView` is called with
 * the rule acting at the gate and the loop's tally whenever they change.
 */
export function sceneRenderer(
  scene: Scene,
  onView: (v: SceneView) => void,
): Renderer {
  let W = 1;
  let H = 1;
  let dpr = 1;
  // The unit of the stage: everything is sized in it.
  let U = 10;
  let padX = 10;
  let padTop = 10;
  let padBottom = 10;
  let key = '\u0000';
  let ground: HTMLCanvasElement | OffscreenCanvas | null = null;
  let groundKey = '';
  const atlas = new GlyphAtlas(300);
  let fontsAsked = false;
  let palette = '';
  let ink: RGB = [17, 17, 17];
  let red: RGB = [224, 49, 43];
  let paper: RGB = [246, 246, 243];
  const looks = new Map<string, string>();
  const lattices = new Map<string, Lattice>();
  // A glyph's size in device pixels, and the lattice's spacing.
  let gpx = 10;

  const px = (x: number): number => padX + x * (W - 2 * padX);
  const py = (y: number): number => padTop + y * (H - padTop - padBottom);

  // Ink or red, faded towards the paper by `fade`, as CSS.
  const look = (isRed: boolean, fade: number): string => {
    const k = `${isRed ? 'r' : 'i'}${fade.toFixed(2)}`;
    let f = looks.get(k);
    if (!f) {
      f = css(mix(isRed ? red : ink, paper, fade));
      looks.set(k, f);
    }
    return f;
  };

  // The lattice of a box sx by sy by sz (screen units), made once.
  const boxLattice = (sx: number, sy: number, sz: number): Lattice => {
    const k = `${sx.toFixed(1)}|${sy.toFixed(1)}|${sz.toFixed(1)}`;
    let l = lattices.get(k);
    if (!l) {
      l = lattice(sx, sy, sz, gpx * 1.15);
      lattices.set(k, l);
    }
    return l;
  };

  const paint = (colors: Colors): void => {
    const k = `${colors.ink}|${colors.red}|${colors.paper}`;
    if (k === palette) {
      return;
    }
    palette = k;
    ink = parseColor(colors.ink, ink);
    red = parseColor(colors.red, red);
    paper = parseColor(colors.paper, paper);
    looks.clear();
    atlas.clear();
    groundKey = '';
  };

  // The size of a place's box: sx (along x), sy (height), sz.
  const boxOf = (n: SceneNode): [number, number, number] =>
    n.kind === 'table' ? [TRAY_COLS * 0.62 * U, 0.32 * U,
                          TRAY_ROWS * 0.62 * U]
      : [1.2 * U, 1.2 * U, 1.2 * U];

  // The gate: a tall thin wall, long along x.
  const gateBox = (): [number, number, number] =>
    [2.3 * U, 3.6 * U, 0.42 * U];

  const routeIds = (): string[] => {
    const seen: string[] = [];
    for (const p of scene.packets) {
      for (const id of [p.from, p.to]) {
        if (!seen.includes(id)) {
          seen.push(id);
        }
      }
    }
    return seen;
  };

  // The floor's dots and the routes, which do not move: drawn once.
  const drawGround = (colors: Colors): void => {
    const k = `${W}x${H}|${palette}`;
    if (k === groundKey && ground) {
      return;
    }
    groundKey = k;
    ground = typeof OffscreenCanvas !== 'undefined'
      ? new OffscreenCanvas(W, H)
      : Object.assign(document.createElement('canvas'), {width: W,
                                                         height: H});
    const g = ground.getContext('2d') as CanvasRenderingContext2D | null;
    if (!g) {
      return;
    }
    // A faint isometric grid of dots for the floor.
    const step = U * 0.95;
    const d = Math.max(1, Math.round(1.5 * dpr));
    g.fillStyle = colors.ink;
    g.globalAlpha = 0.14;
    g.beginPath();
    for (let row = 0, y = step / 4; y < H; row++, y += step / 2) {
      for (let x = (row % 2) * step; x < W; x += 2 * step) {
        g.rect(Math.round(x - d / 2), Math.round(y - d / 2), d, d);
      }
    }
    g.fill();
    // Routes: dashed, from each place to the gate.
    g.globalAlpha = 0.38;
    g.strokeStyle = colors.ink;
    g.lineWidth = 2 * dpr;
    g.setLineDash([5 * dpr, 5 * dpr]);
    g.beginPath();
    const gx = px(scene.gate.x);
    const gy = py(scene.gate.y);
    for (const id of routeIds()) {
      const n = place(scene, id);
      g.moveTo(px(n.x), py(n.y));
      g.lineTo(gx, gy);
    }
    g.stroke();
    g.setLineDash([]);
    g.globalAlpha = 1;
  };

  // Text aligned at x, kept inside the stage on a narrow screen.
  const label = (ctx: CanvasRenderingContext2D, s: string, x: number,
                 y: number, align: CanvasTextAlign): void => {
    const w = ctx.measureText(s).width;
    const left = align === 'left' ? x : align === 'right' ? x - w
      : x - w / 2;
    const edge = 4 * dpr;
    const fixed = Math.max(edge, Math.min(W - edge - w, left));
    ctx.textAlign = 'left';
    ctx.fillText(s, fixed, y);
  };

  // A tag over a packet: text on a chip of the ground's colour. A tag
  // that would cover one already drawn this frame is left out, so the
  // packet furthest along keeps its tag.
  const tag = (ctx: CanvasRenderingContext2D, s: string, x: number,
               y: number, align: CanvasTextAlign, font: number,
               colors: Colors, drawn: number[][]): void => {
    const w = ctx.measureText(s).width;
    const padH = 0.35 * font;
    const edge = 4 * dpr + padH;
    const left = Math.max(edge, Math.min(W - edge - w,
                                         align === 'right' ? x - w : x));
    const box = [left - padH, y - 0.2 * font, left + w + padH,
                 y + 1.2 * font];
    if (drawn.some((b) => box[0] < b[2] && b[0] < box[2]
                   && box[1] < b[3] && b[1] < box[3])) {
      return;
    }
    drawn.push(box);
    ctx.fillStyle = colors.paper;
    ctx.fillRect(Math.round(left - padH), Math.round(y - 0.2 * font),
                 Math.round(w + 2 * padH), Math.round(font * 1.4));
    ctx.fillStyle = colors.ink2;
    label(ctx, s, left, y, 'left');
  };

  // A table: a thin slab of glyphs with a tray of entries on it, the
  // filled ones squares.
  const tray = (ctx: CanvasRenderingContext2D, n: SceneNode, x: number,
                y: number, fade: number, filled: number,
                redEntry: boolean, mono: string, t: number): void => {
    const [sx, sy, sz] = boxOf(n);
    drawGlyphBox(ctx, atlas, ISO, boxLattice(sx, sy, sz), x, y, gpx,
                 look(false, fade), mono, t);
    const cell = sx / TRAY_COLS;
    const across = Math.round(cell * 0.5);
    let k = 0;
    for (let r = TRAY_ROWS - 1; r >= 0; r--) {
      for (let c = 0; c < TRAY_COLS; c++) {
        const isRed = redEntry && k === filled - 1;
        const on = k < filled;
        k += 1;
        if (!on) {
          continue;
        }
        // Centre of the cell, on the slab's top face.
        const ux = -sx / 2 + cell * (c + 0.5);
        const uz = -sz / 2 + cell * (r + 0.5);
        const uy = sy / 2 + across / 2;
        const cx = x + ux * ISO.ex[0] + uy * ISO.ey[0] + uz * ISO.ez[0];
        const cy = y + ux * ISO.ex[1] + uy * ISO.ey[1] + uz * ISO.ez[1];
        const sp = atlas.get(SQUARE, look(isRed, isRed ? 0 : fade),
                             across, mono);
        ctx.drawImage(sp.canvas, Math.round(cx - sp.ox),
                      Math.round(cy - sp.oy));
      }
    }
  };

  return {
    resize(w: number, h: number, ratio: number): void {
      dpr = ratio;
      W = Math.round(w * ratio);
      H = Math.round(h * ratio);
      U = Math.min(W / 22, H / 12.5);
      padX = 1.6 * U;
      padTop = 1.3 * U;
      padBottom = 2.2 * U;
      gpx = Math.round(Math.max(7 * dpr, Math.min(10 * dpr, 0.3 * U)));
      lattices.clear();
      groundKey = '';
    },

    draw(ctx: CanvasRenderingContext2D, t: number, colors: Colors): void {
      const st = sceneState(scene, t);
      const view: SceneView = {active: st.active, allowed: st.allowed,
                               dropped: st.dropped};
      const k = viewKey(view);
      if (k !== key) {
        key = k;
        onView(view);
      }
      if (!fontsAsked) {
        fontsAsked = true;
        whenFonts(colors.mono, () => atlas.clear());
      }
      paint(colors);
      drawGround(colors);
      if (ground) {
        ctx.drawImage(ground, 0, 0);
      }
      const font = Math.round(12.5 * dpr);
      ctx.font = `${font}px ${colors.mono}`;
      ctx.textBaseline = 'top';
      const gx = px(scene.gate.x);
      const gy = py(scene.gate.y);
      const busy = st.active !== null;
      const dropping = st.active?.verdict === 'drop';

      // A lookup: the gate to the table it reads, while it reads it.
      for (const n of scene.nodes) {
        if (n.kind !== 'table') {
          continue;
        }
        const lit = st.touched === n.id;
        ctx.globalAlpha = lit ? 0.9 : 0.3;
        ctx.strokeStyle = lit && dropping ? colors.red : colors.ink;
        ctx.lineWidth = 2 * dpr;
        ctx.setLineDash(lit ? [] : [2 * dpr, 4 * dpr]);
        ctx.beginPath();
        ctx.moveTo(gx, gy + bounds(...gateBox()).top);
        ctx.lineTo(px(n.x), py(n.y));
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.globalAlpha = 1;
      }

      // The places, back (top of the stage) to front.
      const order = [...scene.nodes].sort((a, b) => a.y - b.y);
      const labels: [string, number, number, CanvasTextAlign][] = [];
      for (const n of order) {
        const x = px(n.x);
        const y = py(n.y);
        const mark = st.marks.get(n.id);
        const lit = st.touched === n.id;
        const [sx, sy, sz] = boxOf(n);
        const b = bounds(sx, sy, sz);
        const fade = mark !== undefined || lit ? 0 : 0.42;
        if (n.kind === 'table') {
          const filled = (n.entries ?? 0) + (mark !== undefined ? 1 : 0);
          tray(ctx, n, x, y, fade, filled, mark === true, colors.mono, t);
        } else {
          const isRed = mark === true;
          drawGlyphBox(ctx, atlas, ISO, boxLattice(sx, sy, sz), x, y, gpx,
                       look(isRed, fade), colors.mono, t);
        }
        const beside = x + b.right + 0.5 * U;
        if (n.kind === 'table'
            && beside + ctx.measureText(n.label).width < W - 4 * dpr) {
          labels.push([n.label, beside, y - font / 2, 'left']);
        } else if (n.kind === 'table') {
          // No room beside it: under the tray's left end.
          labels.push([n.label, x + b.left, y + b.bottom + 0.3 * U, 'left']);
        } else if (n.x < 0.25) {
          labels.push([n.label, x + b.left, y + b.bottom + 0.4 * U, 'left']);
        } else if (n.x > 0.75) {
          labels.push([n.label, x + b.right, y + b.bottom + 0.4 * U,
                       'right']);
        } else {
          labels.push([n.label, x, y + b.bottom + 0.4 * U, 'center']);
        }
      }
      // The places' names over every box, each on a chip of the ground,
      // so a box in front never covers the name of the one behind.
      for (const [text, lx, ly, align] of labels) {
        const w = ctx.measureText(text).width;
        const left = align === 'left' ? lx : align === 'right' ? lx - w
          : lx - w / 2;
        const fixed = Math.max(4 * dpr, Math.min(W - 4 * dpr - w, left));
        ctx.fillStyle = colors.paper;
        ctx.fillRect(Math.round(fixed - 0.3 * font),
                     Math.round(ly - 0.15 * font),
                     Math.round(w + 0.6 * font), Math.round(font * 1.3));
        ctx.fillStyle = colors.ink2;
        label(ctx, text, lx, ly, align);
      }

      // The gate, solid while a rule acts in it.
      const [gsx, gsy, gsz] = gateBox();
      const gb = bounds(gsx, gsy, gsz);
      drawGlyphBox(ctx, atlas, ISO, boxLattice(gsx, gsy, gsz), gx, gy, gpx,
                   look(false, busy ? 0 : 0.3), colors.mono, t);
      ctx.fillStyle = colors.ink2;
      label(ctx, scene.gate.label, gx, gy + gb.bottom + 0.4 * U, 'center');

      // The packets, with their tags.
      const across = Math.max(Math.round(9.5 * dpr), Math.round(0.4 * U));
      const drawn: number[][] = [];
      for (const p of st.packets) {
        if (p.alpha <= 0.01) {
          continue;
        }
        const x = px(p.x);
        const y = py(p.y);
        ctx.globalAlpha = p.alpha;
        const sp = atlas.get(SQUARE, look(p.red, 0), across * 1.2,
                             colors.mono);
        ctx.drawImage(sp.canvas, Math.round(x - sp.ox),
                      Math.round(y - sp.oy));
        // Tags only on packets well in view, so a fading one does not
        // cross a new one's tag.
        if (p.tag && p.alpha > 0.6) {
          const above = y - across - font * 1.3;
          // Near the edges the tag reads inwards; in the middle it sits
          // to the right, clear of the gate.
          const align = p.x > 0.7 ? 'right' : 'left';
          const off = p.x < 0.3 ? -across / 2
            : align === 'right' ? across / 2 : gb.right + 0.3 * U;
          tag(ctx, p.tag, x + off, above, align, font, colors, drawn);
        }
      }
      ctx.globalAlpha = 1;
    },
  };
}
