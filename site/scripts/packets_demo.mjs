// Writes a standalone page showing every packet field and scene, light
// and dark, for review without building the site: one HTML file with
// the site's own animation code inlined, no fonts and no requests.
// Usage: node scripts/packets_demo.mjs <out.html>

import fs from 'node:fs';
import {bundle} from './packets_bundle.mjs';

const out = process.argv[2];
if (!out) {
  console.error('usage: node scripts/packets_demo.mjs <out.html>');
  process.exit(2);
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
  padding: 6rem 1.5rem; }
.light { --e-paper: #f6f6f3; --e-ink: #111111; --e-ink-2: #3c3c3a;
  --e-muted: #5a5a57; --e-rule: #d4d4cf; --e-red: #e0312b;
  --e-red-text: #c9302a; --e-panel: #111111; }
.dark { --e-paper: #111111; --e-ink: #f2f1ec; --e-ink-2: #b5b4ae;
  --e-muted: #8f8e88; --e-rule: #2c2c2a; --e-red: #ff5a4e;
  --e-red-text: #ff5a4e; --e-panel: #1a1a19; }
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
.row .field { height: 300px; }
.row p { font-size: 0.95rem; color: var(--e-ink-2); margin: 1rem 0 0;
  max-width: 34ch; }
.row strong { display: block; color: var(--e-ink); font-weight: 500; }
canvas { display: block; width: 100%; height: 100%; }
.field { position: relative; }
.ms { position: absolute; right: 0; bottom: -1.5rem;
  font: 11px var(--e-mono); color: var(--e-muted); }
.scene { display: grid; grid-template-columns: minmax(0, 5fr)
  minmax(0, 6fr); gap: 3rem; margin: 0 0 7rem; align-items: start; }
.code { background: var(--e-panel); color: #f2f1ec; border-radius: 2px;
  font: 12.5px/1.65 var(--e-mono); }
.bar { display: flex; justify-content: space-between; padding: 0.55rem 1rem;
  border-bottom: 1px solid #2c2c2a; color: #8f8e88; font-size: 11.5px; }
.bar b { color: #ff6b60; font-weight: 400; }
pre { margin: 0; padding: 0.9rem 0; white-space: pre-wrap;
  font: inherit; }
.line { padding: 0 1rem 0 calc(1rem - 2px); border-left: 2px solid
  transparent; min-height: 1.65em; transition: background 160ms; }
.line.lit { background: rgba(242, 241, 236, 0.1);
  border-left-color: #f2f1ec; }
.line.lit.drop { border-left-color: #ff5a4e;
  background: rgba(255, 90, 78, 0.14); }
.status { border-top: 1px solid #2c2c2a; padding: 0.55rem 1rem;
  color: #b5b4ae; font-size: 11.5px; min-height: 2.4em; }
.status b { font-weight: 500; margin-right: 0.75rem; color: #f2f1ec; }
.status b.drop { color: #ff6b60; }
.stage { position: relative; aspect-ratio: 4 / 3; }
.caption { grid-column: 1 / -1; max-width: 68ch; color: var(--e-ink-2);
  font-size: 0.95rem; margin: -1rem 0 0; }
.caption em { font-style: normal; font-family: var(--e-mono);
  font-size: 0.8rem; color: var(--e-muted); }
@media (max-width: 800px) { .row, .scene { grid-template-columns: 1fr; }
  .hero { height: 380px; } }
`;

const DRIVER = `
const api = {drive, fieldRenderer, sceneRenderer, SCENE_ORDER};
const VERDICT = {pass: 'allow', drop: 'drop', next: 'then'};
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
function scene(parent, s) {
  const fig = el('figure', 'scene');
  fig.style.margin = '0 0 7rem';
  const code = el('div', 'code');
  const bar = el('div', 'bar');
  bar.append(el('span', '', s.file), el('b', '', 'FWL'));
  const pre = el('pre');
  const lines = s.lines.map((l) => {
    const d = el('div', 'line', l || ' ');
    pre.append(d);
    return d;
  });
  const status = el('div', 'status', ' ');
  code.append(bar, pre, status);
  const stage = el('div', 'stage');
  const canvas = el('canvas');
  canvas.setAttribute('aria-hidden', 'true');
  stage.append(canvas);
  const cap = el('figcaption', 'caption', s.caption + ' ');
  cap.append(el('em', '', 'from ' + s.source));
  fig.append(code, stage, cap);
  parent.append(fig);
  api.drive(canvas, api.sceneRenderer(s, (a) => {
    const on = new Set(a ? a.lines : []);
    lines.forEach((d, i) => {
      d.className = 'line' + (on.has(i) ? ' lit ' + a.verdict : '');
    });
    status.textContent = '';
    if (a) {
      const v = el('b', a.verdict, VERDICT[a.verdict]);
      status.append(v, document.createTextNode(a.note || ''));
    } else {
      status.textContent = ' ';
    }
  }), {stillTime: s.still, startTime: s.still});
}
for (const theme of document.querySelectorAll('.theme')) {
  const wrap = theme.querySelector('.wrap');
  field(wrap, 'hero', 'hero');
  const row = el('div', 'row');
  for (const [shape, title, text] of ROW) {
    const cell = el('div');
    field(cell, shape, '');
    const p = el('p');
    p.append(el('strong', '', title), document.createTextNode(text));
    cell.append(p);
    row.append(cell);
  }
  wrap.append(row);
  wrap.append(el('p', 'label', 'How it reads'));
  wrap.append(el('h2', '', 'A few lines of FWL, acted out.'));
  for (const s of api.SCENE_ORDER) {
    scene(wrap, s);
  }
}

// With #bench, time each renderer drawing off screen, flushed, and
// print the means at the top of the page (for headless measurement).
function bench() {
  const colors = {ink: '#111111', red: '#e0312b', mono: 'monospace'};
  const cases = [
    ['field', 'hero', 720, 560, 2], ['field', 'hero', 720, 560, 1],
    ['field', 'hero', 1280, 560, 2], ['field', 'hero', 360, 300, 2],
    ['field', 'wall', 360, 300, 2], ['field', 'layers', 360, 300, 2],
    ['field', 'cluster', 360, 300, 2],
  ];
  for (const s of api.SCENE_ORDER) {
    cases.push(['scene', s, 640, 480, 2]);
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
<p>The four point-cloud shapes and the five FWL scenes from the
einheit.dev redesign, drawn by the site's own code (inlined), light and
dark. Each field shows its mean frame cost under it after a second.
With reduced motion on, every canvas is a still.</p>
</div>
<section class="theme light"><div class="wrap">
<p class="label">Light: paper and ink</p></div></section>
<section class="theme dark"><div class="wrap">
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
