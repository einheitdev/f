// Writes a standalone page showing every packet field and scene, light
// and dark, for review without building the site: one HTML file with
// the site's own animation code inlined, no fonts and no requests.
// Usage: node scripts/packets_demo.mjs <out.html>

import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {bundle} from './packets_bundle.mjs';

const out = process.argv[2];
if (!out) {
  console.error('usage: node scripts/packets_demo.mjs <out.html>');
  process.exit(2);
}

// The scene player's and the code colours' rules, from the site's own
// stylesheet, so the demo's panels are the site's.
const PAGES = fs.readFileSync(
  path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'css',
            'pages.css'), 'utf8');

function between(text, name) {
  const m = text.match(new RegExp(`/\\* ${name}:begin \\*/([\\s\\S]*?)`
                                  + `/\\* ${name}:end \\*/`));
  if (!m) {
    throw new Error(`pages.css has no ${name} block`);
  }
  return m[1];
}

const CSS = `
* { box-sizing: border-box; }
body { margin: 0; font: 16px/1.6 system-ui, -apple-system, "Segoe UI",
  sans-serif; background: #f6f6f3; color: #111; }
.intro { max-width: 68ch; margin: 0 auto; padding: 5rem 1.5rem 3rem; }
.intro h1 { font-weight: 500; letter-spacing: -0.03em; font-size: 2.4rem;
  line-height: 1.1; margin: 0 0 1rem; }
.intro p { color: #3c3c3a; }
.theme { --e-mono: ui-monospace, "SFMono-Regular", Menlo, monospace;
  --e-border: 1.5px; padding: 6rem 1.5rem; }
.light { --e-paper: #f6f6f3; --e-surface: #edede8; --e-ink: #111111;
  --e-ink-2: #3c3c3a; --e-muted: #5a5a57; --e-rule: #d4d4cf;
  --e-rule-2: #c4c4be; --e-red: #e0312b; --e-red-text: #c9302a;
  --e-panel: #111111; --e-panel-bar: #1a1a19; --e-panel-rule: #2c2c2a;
  --e-panel-text: #f2f1ec; --e-panel-muted: #8f8e88; }
.dark { --e-paper: #111111; --e-surface: #1a1a19; --e-ink: #f2f1ec;
  --e-ink-2: #b5b4ae; --e-muted: #8f8e88; --e-rule: #2c2c2a;
  --e-rule-2: #3a3a37; --e-red: #ff5a4e; --e-red-text: #ff5a4e;
  --e-panel: #1a1a19; --e-panel-bar: #111111; --e-panel-rule: #3a3a37;
  --e-panel-text: #f2f1ec; --e-panel-muted: #8f8e88; }
.theme { background: var(--e-paper); color: var(--e-ink); }
.wrap { max-width: 1280px; margin: 0 auto; }
.label { font-family: var(--e-mono); font-size: 0.75rem;
  letter-spacing: 0.1em; text-transform: uppercase; color: var(--e-muted);
  margin: 0 0 1rem; }
h2 { font-weight: 500; letter-spacing: -0.03em; font-size: 2rem;
  margin: 0 0 3rem; line-height: 1.15; }
.hero { height: 560px; }
.row { display: grid; grid-template-columns: repeat(3, 1fr); gap: 4rem;
  margin: 5rem 0 8rem; }
.row .field { height: 272px; }
.row p { font-size: 0.95rem; color: var(--e-ink-2); margin: 1rem 0 0;
  max-width: 34ch; }
.row strong { display: block; color: var(--e-ink); font-weight: 500; }
.field canvas { display: block; width: 100%; height: 100%; }
.field { position: relative; }
.ms { position: absolute; right: 0; bottom: -1.5rem;
  font: 11px var(--e-mono); color: var(--e-muted); }
.e-scenes, .stack .e-scene { margin-bottom: 6rem; }
${between(PAGES, 'tokens')}
${between(PAGES, 'scene')}
@media (max-width: 800px) { .row { grid-template-columns: 1fr; }
  .hero { height: 380px; } }
`;

const DRIVER = `
const api = {drive, fieldRenderer, sceneRenderer, decisions, nextStop,
             fwlTokens, yamlTokens, SCENE_ORDER};
const VERDICT = {pass: 'allow', drop: 'drop', next: 'then'};
const ICONS = {
  play: '<path d="M4 2.5v11l9-5.5z" fill="currentColor"/>',
  pause: '<path d="M4 3h3v10H4zM9 3h3v10H9z" fill="currentColor"/>',
  restart: '<path d="M3.5 8a4.5 4.5 0 1 0 1.4-3.3" fill="none" '
    + 'stroke="currentColor" stroke-width="1.6"/>'
    + '<path d="M3 2.5v3.5h3.5z" fill="currentColor"/>',
  step: '<path d="M3 3v10l7-5zM11 3h2v10h-2z" fill="currentColor"/>',
};
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const ROW = [
  ['wall', 'Firewall', 'Packets meet the policy; the dropped stop.'],
  ['layers', 'Policy', 'FWL compiled to BPF, a stage at a time.'],
  ['cluster', 'Cluster', 'Nodes, and what may pass between them.'],
];
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function field(parent, shape, cls) {
  const box = el('div', 'field ' + cls);
  const canvas = el('canvas');
  canvas.setAttribute('aria-hidden', 'true');
  const ms = el('span', 'ms');
  box.append(canvas, ms);
  parent.append(box);
  api.drive(canvas, api.fieldRenderer(shape), {stillTime: 18,
                                               startTime: 18});
  setInterval(() => {
    if (canvas.dataset.frameMs) {
      ms.textContent = shape + ' ' + canvas.dataset.frameMs + ' ms/frame';
    }
  }, 1000);
}
function button(label, icon, onClick) {
  const b = el('button', 'e-scene__button');
  b.type = 'button';
  b.setAttribute('aria-label', label);
  b.innerHTML = '<svg viewBox="0 0 16 16" width="14" height="14" '
    + 'aria-hidden="true">' + ICONS[icon] + '</svg>';
  b.addEventListener('click', onClick);
  return b;
}
// The same markup as PacketScene.tsx, built by hand.
// Attached to its parent before it starts, so it reads the theme's colours.
function scene(parent, s) {
  const fig = el('figure', 'e-scene');
  const player = el('div', 'e-scene__player');
  const head = el('div', 'e-scene__head');
  head.append(el('span', 'e-scene__file', s.file),
              el('span', 'e-scene__lang', 'FWL'));
  const controls = el('div', 'e-scene__controls');
  controls.setAttribute('role', 'group');
  const timeline = el('div', 'e-scene__timeline');
  timeline.setAttribute('aria-hidden', 'true');
  timeline.append(el('span', 'e-scene__track'));
  const ticks = api.decisions(s);
  for (const d of ticks) {
    const t = el('span', 'e-scene__tick' + (d.verdict === 'drop'
                                            ? ' is-drop' : ''));
    t.style.left = (d.t / s.period * 100) + '%';
    timeline.append(t);
  }
  timeline.append(el('span', 'e-scene__playhead'));
  head.append(timeline, controls);
  const body = el('div', 'e-scene__body');
  const pre = el('pre', 'e-scene__code');
  const tokens = s.lang === 'fwl' ? api.fwlTokens : api.yamlTokens;
  const lines = s.lines.map((l, i) => {
    const d = el('div', 'e-scene__line');
    d.append(el('span', 'e-scene__num', String(i + 1)));
    const text = el('span', 'e-scene__text');
    for (const [cls, t] of tokens(l)) {
      text.append(cls ? el('span', cls, t) : document.createTextNode(t));
    }
    if (l === '') text.append('\\n');
    d.append(text);
    pre.append(d);
    return {d, text};
  });
  const stage = el('div', 'e-scene__stage');
  const canvas = el('canvas', 'e-scene__canvas');
  canvas.setAttribute('aria-hidden', 'true');
  stage.append(canvas);
  const read = el('div', 'e-scene__read');
  body.append(read, stage);
  const status = el('div', 'e-scene__status');
  const verdict = el('span', 'e-scene__verdict', 'idle');
  const note = el('span', 'e-scene__note', 'waiting for the next packet');
  const tally = el('span', 'e-scene__tally');
  const allowed = el('b', '', '0');
  const dropped = el('b', '', '0');
  const as = el('span', '', 'allowed ');
  as.append(allowed);
  const ds = el('span', '', 'dropped ');
  ds.append(dropped);
  tally.append(as, ds);
  status.append(verdict, note, tally);
  read.append(pre, status);
  player.append(head, body);
  const cap = el('figcaption', 'e-scene__caption', s.caption + ' ');
  cap.append(el('em', '', 'from ' + s.source));
  fig.append(player, cap);
  parent.append(fig);
  let chip = null;
  const p = api.drive(canvas, api.sceneRenderer(s, (v) => {
    const a = v.active;
    const on = new Set(a ? a.lines : []);
    const last = a ? a.lines[a.lines.length - 1] : -1;
    if (chip) chip.remove();
    chip = null;
    lines.forEach(({d, text}, i) => {
      d.className = 'e-scene__line' + (on.has(i) ? ' is-lit is-' + a.verdict
                                                 : '');
      if (i === last) {
        chip = el('span', 'e-scene__chip is-' + a.verdict,
                  VERDICT[a.verdict]);
        text.append(chip);
      }
    });
    verdict.className = 'e-scene__verdict' + (a ? ' is-' + a.verdict : '');
    verdict.textContent = a ? VERDICT[a.verdict] : 'idle';
    note.textContent = a ? a.note || '' : 'waiting for the next packet';
    allowed.textContent = v.allowed;
    dropped.textContent = v.dropped;
    ds.className = v.dropped > 0 ? 'is-drop' : '';
  }), {stillTime: s.still, startTime: s.still, paperVar: '--e-paper',
       onFrame: (t) => {
         const tau = ((t % s.period) + s.period) % s.period;
         timeline.style.setProperty('--e-at', (tau / s.period).toFixed(4));
       }});
  const playBtn = button('Pause', 'pause', () => {
    if (p.playing()) p.pause(); else p.play();
    sync();
  });
  function sync() {
    const moving = p.playing() && !reduced;
    playBtn.setAttribute('aria-label', moving ? 'Pause' : 'Play');
    playBtn.querySelector('svg').innerHTML = ICONS[moving ? 'pause'
                                                         : 'play'];
  }
  playBtn.disabled = reduced;
  controls.append(
    button('Restart', 'restart', () => {
      if (reduced) { p.seek(ticks[0].t); return; }
      p.seek(0); p.play(); sync();
    }),
    playBtn,
    button('Step to the next packet', 'step', () => {
      p.pause(); sync(); p.seek(api.nextStop(s, p.time()));
    }));
  sync();
  return {stop: () => p.stop()};
}
function tabs(parent, scenes) {
  const box = el('div', 'e-scenes');
  const list = el('div', 'e-scenes__tabs');
  list.setAttribute('role', 'tablist');
  const panel = el('div');
  panel.setAttribute('role', 'tabpanel');
  box.append(list, panel);
  let current = null;
  const buttons = scenes.map((s, i) => {
    const b = el('button', 'e-scenes__tab');
    b.type = 'button';
    b.setAttribute('role', 'tab');
    b.append(el('span', 'e-scenes__title', s.title),
             el('span', 'e-scenes__topic', s.topic));
    b.addEventListener('click', () => show(i));
    list.append(b);
    return b;
  });
  function show(i, focus) {
    if (current) current.stop();
    buttons.forEach((b, j) => {
      b.classList.toggle('is-on', i === j);
      b.setAttribute('aria-selected', String(i === j));
      b.tabIndex = i === j ? 0 : -1;
    });
    if (focus) buttons[i].focus();
    panel.replaceChildren();
    current = scene(panel, scenes[i]);
  }
  list.addEventListener('keydown', (e) => {
    const at = buttons.indexOf(document.activeElement);
    const n = scenes.length;
    const to = {ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0,
                End: n - 1}[e.key];
    if (to !== undefined) {
      e.preventDefault();
      show((to + n) % n, true);
    }
  });
  parent.append(box);
  show(0);
}
for (const theme of document.querySelectorAll('.theme')) {
  const wrap = theme.querySelector('.wrap');
  field(wrap, 'hero', 'hero');
  const row = el('div', 'row');
  wrap.append(row);
  for (const [shape, title, text] of ROW) {
    const cell = el('div');
    row.append(cell);
    field(cell, shape, '');
    const p = el('p');
    p.append(el('strong', '', title), document.createTextNode(text));
    cell.append(p);
  }
  wrap.append(el('p', 'label', 'How it reads'));
  wrap.append(el('h2', '', 'A few lines of FWL, acted out.'));
  tabs(wrap, api.SCENE_ORDER);
  wrap.append(el('p', 'label', 'Every scene'));
  const stack = el('div', 'stack');
  wrap.append(stack);
  for (const s of api.SCENE_ORDER) {
    scene(stack, s);
  }
}

// With #bench, time each renderer drawing off screen, flushed, and
// print the means at the top of the page (for headless measurement).
function bench() {
  const colors = {ink: '#111111', ink2: '#3c3c3a', paper: '#f6f6f3',
                  red: '#e0312b', mono: 'monospace'};
  const cases = [
    ['field', 'hero', 720, 560, 2], ['field', 'hero', 720, 560, 1],
    ['field', 'hero', 1280, 560, 2], ['field', 'hero', 360, 300, 2],
    ['field', 'wall', 360, 272, 2], ['field', 'layers', 360, 272, 2],
    ['field', 'cluster', 360, 272, 2],
  ];
  for (const s of api.SCENE_ORDER) {
    cases.push(['scene', s, 660, 400, 2]);
  }
  const out = [];
  for (const [kind, what, w, h, dpr] of cases) {
    const c = document.createElement('canvas');
    c.width = w * dpr;
    c.height = h * dpr;
    const ctx = c.getContext('2d');
    const r = kind === 'field' ? api.fieldRenderer(what)
      : api.sceneRenderer(what, () => undefined);
    r.resize(w, h, dpr);
    const n = 200;
    for (let i = 0; i < 20; i++) {
      r.draw(ctx, i / 60, colors);
    }
    ctx.getImageData(0, 0, 1, 1);
    const t0 = performance.now();
    for (let i = 0; i < n; i++) {
      ctx.clearRect(0, 0, c.width, c.height);
      r.draw(ctx, 20 + i / 60, colors);
      ctx.getImageData(0, 0, 1, 1);
    }
    const ms = (performance.now() - t0) / n;
    const name = kind === 'field' ? what : 'scene ' + what.id;
    out.push(name + ' ' + w + 'x' + h + ' @' + dpr + 'x: ' + ms.toFixed(2)
             + ' ms/frame');
  }
  const pre = el('pre', '', out.join('\\n'));
  pre.id = 'bench';
  document.body.prepend(pre);
}
if (location.hash === '#bench') {
  bench();
}
`;

const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>einheit.dev: packet fields and scenes</title>
<style>${CSS}</style>
</head>
<body>
<div class="intro">
<h1>Packet fields and scenes</h1>
<p>The four glyph fields and the five FWL scenes from the einheit.dev
redesign, drawn by the site's own code (inlined, with the scene player's
rules from its stylesheet), light and dark. Each field shows its mean
frame cost under it after a second. With reduced motion on, every canvas
is a still and stepping shows the next one.</p>
</div>
<section class="theme light"><div class="wrap">
<p class="label">Light: paper and ink</p></div></section>
<section class="theme dark" data-theme="dark"><div class="wrap">
<p class="label">Dark: ink and paper</p></div></section>
<script>
${bundle()}
${DRIVER}
</script>
</body>
</html>
`;

fs.writeFileSync(out, html);
console.log(`wrote ${out} (${html.length} bytes)`);
