// Explanatory scenes: a short FWL snippet acted out by packets. A scene
// is data (scenes.ts): its lines, which lines make up each rule, a few
// places (sources, destinations, tables) around one gate where the
// policy runs, and a timeline of packets, each with the rules that
// decide it at the gate and its verdict. sceneState() works out where
// everything is at a time; sceneRenderer() draws it and reports the
// rule deciding at the gate, so the page can light that line.

import type {Colors, Renderer} from './driver';

/** A place in a scene, in a unit square (0, 0 top left). */
export interface SceneNode {
  id: string;
  x: number;
  y: number;
  label: string;
  /** A table is drawn as a row of cells, a host as a block. */
  kind?: 'host' | 'table';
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
}

/** Distance a packet covers in a second, in the unit square. */
export const SPEED = 0.3;
/** Seconds a packet waits at the gate for each rule, by default. */
export const HOLD = 0.8;
/** Seconds a dropped packet takes to fade. */
export const FADE = 1.1;

function place(scene: Scene, id: string): {x: number; y: number} {
  const node = scene.nodes.find((n) => n.id === id);
  if (!node) {
    throw new Error(`scene ${scene.id}: no place ${id}`);
  }
  return node;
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
  };
  let latest = -Infinity;
  for (const p of scene.packets) {
    const from = place(scene, p.from);
    const to = place(scene, p.to);
    const t1 = Math.hypot(g.x - from.x, g.y - from.y) / SPEED;
    const t2 = Math.hypot(to.x - g.x, to.y - g.y) / SPEED;
    const hold = p.hold ?? HOLD;
    const held = hold * p.rules.length;
    const s = tau - p.at;
    const drop = p.verdict === 'drop';
    if (s >= -t1 && s < held + (drop ? FADE : t2)) {
      const out: PacketState = {x: g.x, y: g.y, alpha: 1, red: false,
                                tag: p.tag};
      if (s < 0) {
        const u = 1 + s / t1;
        out.x = lerp(from.x, g.x, u);
        out.y = lerp(from.y, g.y, u);
        out.alpha = Math.min(1, u * 6);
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
        // Dropped: red, sinking a little, fading.
        const u = (s - held) / FADE;
        out.red = true;
        out.y = g.y + 0.06 * u;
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
    if (p.marks && s >= held - hold) {
      for (const m of p.marks) {
        state.marks.set(m.node, Boolean(m.red) || !!state.marks.get(m.node));
      }
    }
  }
  return state;
}

/** A stable key for an Active, to tell when it changes. */
export function activeKey(a: Active | null): string {
  return a ? `${a.rule}|${a.verdict}|${a.note ?? ''}` : '';
}

/**
 * A renderer for `scene`. `onActive` is called with the rule acting at
 * the gate whenever that changes (and with null when none is).
 */
export function sceneRenderer(
  scene: Scene,
  onActive: (a: Active | null) => void,
): Renderer {
  let W = 1;
  let H = 1;
  let dpr = 1;
  let g = 2;
  let pad = 10;
  let key = '\u0000';

  const px = (x: number): number => pad + x * (W - 2 * pad);
  const py = (y: number): number => pad + y * (H - 2 * pad);

  const square = (ctx: CanvasRenderingContext2D, x: number, y: number,
                  s: number): void => {
    ctx.rect(Math.round(x - s / 2), Math.round(y - s / 2), s, s);
  };

  // Dotted routes between the places and the gate.
  const routes = (ctx: CanvasRenderingContext2D, colors: Colors): void => {
    const seen = new Set<string>();
    ctx.globalAlpha = 0.22;
    ctx.fillStyle = colors.ink;
    ctx.beginPath();
    const s = Math.max(1, Math.round(g * 0.6));
    for (const p of scene.packets) {
      for (const id of [p.from, p.to]) {
        if (seen.has(id)) {
          continue;
        }
        seen.add(id);
        const n = place(scene, id);
        const x0 = px(n.x);
        const y0 = py(n.y);
        const x1 = px(scene.gate.x);
        const y1 = py(scene.gate.y);
        const k = Math.round(Math.hypot(x1 - x0, y1 - y0) / (g * 3.2));
        for (let i = 2; i < k - 1; i++) {
          square(ctx, lerp(x0, x1, i / k), lerp(y0, y1, i / k), s);
        }
      }
    }
    ctx.fill();
  };

  // A block of glyphs drawn in 2.5D: columns stepped back and up.
  const block = (ctx: CanvasRenderingContext2D, cx: number, cy: number,
                 cols: number, rows: number, deep: number): void => {
    const step = g * 2;
    const w = (cols - 1) * step;
    const h = (rows - 1) * step;
    ctx.beginPath();
    for (let d = deep - 1; d >= 0; d--) {
      for (let c = 0; c < cols; c++) {
        for (let r = 0; r < rows; r++) {
          const front = d === 0 || c === cols - 1 || r === 0;
          if (!front) {
            continue;
          }
          square(ctx, cx - w / 2 + c * step + d * step * 0.7,
                 cy - h / 2 + r * step - d * step * 0.5, g);
        }
      }
    }
    ctx.fill();
  };

  const text = (ctx: CanvasRenderingContext2D, s: string, x: number,
                y: number, align: CanvasTextAlign): void => {
    ctx.textAlign = align;
    ctx.fillText(s, x, y);
  };

  return {
    resize(w: number, h: number, ratio: number): void {
      dpr = ratio;
      W = w * ratio;
      H = h * ratio;
      g = Math.max(2, Math.round(Math.min(w, h) / 120 * ratio));
      pad = Math.round(Math.min(W, H) * 0.09);
    },

    draw(ctx: CanvasRenderingContext2D, t: number, colors: Colors): void {
      const st = sceneState(scene, t);
      const k = activeKey(st.active);
      if (k !== key) {
        key = k;
        onActive(st.active);
      }
      routes(ctx, colors);
      const font = Math.round(11 * dpr);
      ctx.font = `${font}px ${colors.mono}`;
      ctx.textBaseline = 'top';
      // The gate: a tall slab of glyphs.
      const gx = px(scene.gate.x);
      const gy = py(scene.gate.y);
      const rows = Math.max(6, Math.round((H * 0.5) / (g * 2)));
      ctx.globalAlpha = 0.6;
      ctx.fillStyle = colors.ink;
      block(ctx, gx, gy, 1, rows, 3);
      ctx.globalAlpha = 0.75;
      text(ctx, scene.gate.label, gx + g, gy + rows * g + g * 2,
           'center');
      // The places, marked or lit.
      for (const n of scene.nodes) {
        const x = px(n.x);
        const y = py(n.y);
        const mark = st.marks.get(n.id);
        const lit = st.touched === n.id;
        const red = mark === true
          || (lit && st.active?.verdict === 'drop');
        ctx.fillStyle = red ? colors.red : colors.ink;
        ctx.globalAlpha = mark !== undefined || lit ? 1 : 0.45;
        const table = n.kind === 'table';
        const cols = table ? 8 : 3;
        const rs = table ? 2 : 3;
        block(ctx, x, y, cols, rs, table ? 1 : 3);
        const half = ((cols - 1) * g * 2) / 2;
        const below = y + rs * g + g * 2.5;
        ctx.globalAlpha = 0.75;
        ctx.fillStyle = colors.ink;
        if (n.x < 0.25) {
          text(ctx, n.label, x - half, below, 'left');
        } else if (n.x > 0.75) {
          text(ctx, n.label, x + half + g * 2, below, 'right');
        } else {
          text(ctx, n.label, x + g, below, 'center');
        }
      }
      // The packets, with their tags.
      const ps = g * 2.4;
      for (const p of st.packets) {
        if (p.alpha <= 0.01) {
          continue;
        }
        const x = px(p.x);
        const y = py(p.y);
        ctx.globalAlpha = p.alpha;
        ctx.fillStyle = p.red ? colors.red : colors.ink;
        ctx.beginPath();
        square(ctx, x, y, Math.round(ps));
        ctx.fill();
        if (p.tag) {
          ctx.globalAlpha = p.alpha * 0.85;
          const above = y - ps - font * 1.2;
          // Near the edges the tag reads inwards; in the middle it sits
          // to the right, clear of the gate.
          const align = p.x > 0.7 ? 'right' : 'left';
          const off = p.x < 0.3 ? -ps / 2
            : align === 'right' ? ps / 2 : ps * 1.5;
          text(ctx, p.tag, x + off, above, align);
        }
      }
      ctx.globalAlpha = 1;
    },
  };
}
