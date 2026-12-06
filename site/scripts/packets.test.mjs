// Tests for the packet fields and scenes (src/components/packets/):
// the fields are the same on every load, and every scene's FWL is
// copied from the file it names and acted out consistently.
// Run with `npm test`.

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {test} from 'node:test';
import {load} from './packets_bundle.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)),
                       '..', '..');
const api = load();
const SHAPES = ['hero', 'wall', 'layers', 'cluster'];

test('rng repeats for a seed and differs between seeds', () => {
  const a = api.rng(42);
  const b = api.rng(42);
  const c = api.rng(43);
  const xs = [a(), a(), a()];
  assert.deepEqual(xs, [b(), b(), b()]);
  assert.notDeepEqual(xs, [c(), c(), c()]);
  for (const x of xs) {
    assert.ok(x >= 0 && x < 1);
  }
});

for (const shape of SHAPES) {
  test(`${shape}: deterministic, finite, mostly ink`, () => {
    const one = api.buildShape(shape, 1, undefined, 12.5);
    const two = api.buildShape(shape, 1, undefined, 12.5);
    // A lattice of glyphs: a few thousand at most, not tens of
    // thousands, and not a handful.
    assert.ok(one.n > 400, `${one.n} points`);
    assert.ok(one.n < 6000, `${one.n} points`);
    assert.deepEqual(Array.from(one.x), Array.from(two.x));
    let red = 0;
    let packets = 0;
    for (let i = 0; i < one.n; i++) {
      assert.ok(Number.isFinite(one.x[i] + one.y[i] + one.z[i]));
      assert.ok(one.a[i] >= 0 && one.a[i] <= 1, `alpha ${one.a[i]}`);
      assert.ok(one.sz[i] > 0 && one.kind[i] <= api.PACKET);
      assert.ok(one.seed[i] >= 0 && one.seed[i] < 1);
      red += one.red[i];
      packets += one.kind[i] === api.PACKET ? 1 : 0;
    }
    assert.ok(red > 0, 'some red');
    assert.ok(red <= packets, 'only packets are red');
    assert.ok(red / one.n < 0.05, `red share ${red / one.n}`);
  });

  test(`${shape}: the fit holds every point, whatever the view`, () => {
    const c = api.buildShape(shape, 1);
    const e = api.extent(c);
    assert.ok(e.w > 0 && e.h > 0);
    c.step(30);
    const cp = Math.cos(c.tilt);
    const sp = Math.sin(c.tilt);
    for (const theta of [Math.PI / 4 - api.SWAY, Math.PI / 4 + api.SWAY]) {
      for (let i = 0; i < c.n; i++) {
        const sx = c.x[i] * Math.cos(theta) + c.z[i] * Math.sin(theta);
        const z1 = -c.x[i] * Math.sin(theta) + c.z[i] * Math.cos(theta);
        const sy = -(c.y[i] * cp + z1 * sp);
        assert.ok(Math.abs(sx - e.cx) <= e.w / 2 + 1e-6, `x ${sx}`);
        assert.ok(Math.abs(sy - e.cy) <= e.h / 2 + 1e-6, `y ${sy}`);
      }
    }
  });

  test(`${shape}: fewer points on a smaller budget`, () => {
    const full = api.buildShape(shape, 1);
    const small = api.buildShape(shape, 0.35);
    assert.ok(small.n < full.n * 0.75, `${small.n} of ${full.n}`);
  });
}

test('the view sways about the corner, never past a side', () => {
  for (let t = 0; t < 200; t += 0.7) {
    const a = api.viewAngle({period: 70, spin: 0.6}, t);
    assert.ok(a > 0.2 && a < Math.PI / 2 - 0.2, `${a}`);
  }
});

test('colours parse and shade lightest on top in both themes', () => {
  assert.deepEqual(api.parseColor('#f6f6f3', [0, 0, 0]), [246, 246, 243]);
  assert.deepEqual(api.parseColor('#fff', [0, 0, 0]), [255, 255, 255]);
  assert.deepEqual(api.parseColor('rgb(1, 2, 3)', [0, 0, 0]), [1, 2, 3]);
  assert.deepEqual(api.parseColor('nonsense', [9, 9, 9]), [9, 9, 9]);
  const lum = (css) => api.luminance(
    css.match(/\d+/g).map(Number));
  for (const [ink, paper] of [[[17, 17, 17], [246, 246, 243]],
                              [[242, 241, 236], [17, 17, 17]]]) {
    const f = api.shades(ink, paper);
    assert.ok(lum(f.top) > lum(f.left), 'top over left');
    assert.ok(lum(f.left) > lum(f.right), 'left over right');
    // Fog takes every face towards the paper.
    const far = api.shades(ink, paper, 0.5);
    const d = (c) => Math.abs(lum(c) - api.luminance(paper));
    assert.ok(d(far.right) < d(f.right));
  }
});

test('a lattice: a shell with edges marked, see-through inside', () => {
  const l = api.lattice(1, 1, 1, 0.25);
  const kinds = [0, 0, 0, 0];
  for (let i = 0; i < l.n; i++) {
    kinds[l.kind[i]] += 1;
    assert.ok(Math.abs(l.x[i]) <= 0.5 + 1e-9);
  }
  // 5 points a side: 8 corners and 12 edges of 3 inner points.
  assert.equal(kinds[api.EDGE], 8 + 12 * 3);
  // Faces: 9 inner points each, the top's marked TOP.
  assert.equal(kinds[api.TOP], 9);
  assert.equal(kinds[api.SIDE], 5 * 9);
  // A third of the 27 inside.
  assert.equal(kinds[api.INSIDE], 9);
  // A side thinner than the spacing is one layer.
  const thin = api.lattice(1, 0.05, 1, 0.25);
  assert.ok(Array.from(thin.y).every((y) => y === 0));
});

test('glyphs grow denser with weight and nearness', () => {
  assert.ok(api.level(api.EDGE, 0.5) > api.level(api.SIDE, 0.5));
  assert.ok(api.level(api.SIDE, 1) >= api.level(api.SIDE, 0));
  assert.ok(api.level(api.INSIDE, 0) < api.level(api.EDGE, 1));
  assert.equal(api.level(api.EDGE, 1), api.RAMP.length - 1);
  assert.equal(api.level(api.SIDE, 0.5, true),
               api.level(api.SIDE, 0.5) + 1);
  // A few twinkle at a time, not many.
  let on = 0;
  for (let i = 0; i < 1000; i++) {
    on += api.twinkles(i / 1000, 3.3) ? 1 : 0;
  }
  assert.ok(on > 0 && on < 60, `${on} of 1000`);
});

test('the projection shows top, left (-z) and right (+x) faces', () => {
  const p = api.projection(Math.PI / 4, Math.PI / 6);
  // +x runs right and down, -z left and down, +y up.
  assert.ok(p.ex[0] > 0 && p.ex[1] > 0);
  assert.ok(-p.ez[0] < 0 && -p.ez[1] > 0);
  assert.ok(p.ey[1] < 0);
  assert.ok(Math.abs(api.cubeWidth(p) - Math.SQRT2) < 1e-9);
});

test('FWL tokens: keywords, actions, fields, numbers, comments', () => {
  const kinds = (line) => Object.fromEntries(
    api.fwlTokens(line).filter(([c]) => c).map(([c, t]) => [t, c]));
  const a = kinds('drop if pkt.src_ip in corporate_blocklist # why');
  assert.equal(a.drop, 'e-tok-drop');
  assert.equal(a.if, 'e-tok-keyword');
  assert.equal(a['pkt.src_ip'], 'e-tok-field');
  assert.equal(a['# why'], 'e-tok-comment');
  assert.equal(a.corporate_blocklist, undefined);
  const b = kinds('remember pkt.src_ip in banned limited by '
                  + 'rate_limit(100, per=src_ip)');
  assert.equal(b.remember, 'e-tok-action');
  assert.equal(b.rate_limit, 'e-tok-func');
  assert.equal(b['100'], 'e-tok-number');
  assert.equal(b['='], 'e-tok-op');
  const c = kinds('@tc_egress(pods)');
  assert.equal(c['@tc_egress'], 'e-tok-hook');
  const d = kinds('allow if pkt.proto == tcp and pkt.dst_port == 22');
  assert.equal(d.allow, 'e-tok-allow');
  assert.equal(d.tcp, 'e-tok-const');
  assert.equal(d['=='], 'e-tok-op');
  // The tokens put the line back together.
  for (const s of api.SCENE_ORDER) {
    for (const line of s.lines) {
      assert.equal(api.fwlTokens(line).map(([, t]) => t).join(''), line);
    }
  }
});

// The lines of a scene's last rule say its verdict.
function decides(line, verdict) {
  const text = line.trim();
  if (verdict === 'drop') {
    return /^(default )?drop\b/.test(text);
  }
  return /^(default )?allow\b|^redirect\b/.test(text);
}

for (const scene of api.SCENE_ORDER) {
  test(`${scene.id}: every line is copied from ${scene.source}`, () => {
    const doc = fs.readFileSync(path.join(ROOT, scene.source), 'utf8')
      .split('\n');
    for (const line of scene.lines) {
      if (line !== '') {
        assert.ok(doc.includes(line), `not in ${scene.source}: ${line}`);
      }
    }
  });

  test(`${scene.id}: rules, places and verdicts agree`, () => {
    const ids = new Set(scene.nodes.map((n) => n.id));
    for (const [name, lines] of Object.entries(scene.rules)) {
      for (const i of lines) {
        assert.ok(scene.lines[i]?.trim(), `${name}: line ${i} is empty`);
      }
    }
    for (const p of scene.packets) {
      assert.ok(ids.has(p.from) && ids.has(p.to), `${p.from} ${p.to}`);
      for (const r of p.rules) {
        assert.ok(scene.rules[r], `no rule ${r}`);
      }
      const last = scene.rules[p.rules[p.rules.length - 1]];
      assert.ok(decides(scene.lines[last[0]], p.verdict),
                `${p.verdict} by: ${scene.lines[last[0]]}`);
    }
  });

  test(`${scene.id}: packets fit the loop and take turns at the gate`,
       () => {
    const g = scene.gate;
    const sorted = [...scene.packets].sort((a, b) => a.at - b.at);
    let free = -Infinity;
    let rule = '';
    for (const p of sorted) {
      const from = scene.nodes.find((n) => n.id === p.from);
      const to = scene.nodes.find((n) => n.id === p.to);
      const t1 = Math.hypot(g.x - from.x, g.y - from.y) / api.SPEED;
      const t2 = Math.hypot(to.x - g.x, to.y - g.y) / api.SPEED;
      const held = (p.hold ?? api.HOLD) * p.rules.length;
      assert.ok(p.at - (p.queued ?? 0) - t1 >= 0,
                `${p.at} leaves before the loop starts`);
      const end = p.at + held + (p.verdict === 'drop' ? api.FADE : t2);
      assert.ok(end <= scene.period, `${p.at} ends at ${end}`);
      // A burst may share the gate when the same rule decides.
      const same = p.rules.join() === rule;
      assert.ok(same || p.at >= free - 1e-9,
                `${p.at} reaches the gate while it is busy until ${free}`);
      free = p.at + held;
      rule = p.rules.join();
    }
  });

  test(`${scene.id}: no two packets in view overlap`, () => {
    // Distances in the unit square, x scaled to the stage's 22 by 12.5
    // units, against the gap a queue keeps.
    const min = api.GAP * 0.9;
    for (let t = 0; t < scene.period; t += 0.01) {
      const ps = api.sceneState(scene, t).packets
        .filter((p) => p.alpha > 0.3);
      for (let i = 0; i < ps.length; i++) {
        for (let j = i + 1; j < ps.length; j++) {
          const d = Math.hypot((ps[i].x - ps[j].x) * 22 / 12.5,
                               ps[i].y - ps[j].y);
          assert.ok(d >= min, `at ${t.toFixed(2)}: ${d.toFixed(3)} apart`);
        }
      }
    }
  });

  test(`${scene.id}: a queued packet is at the gate when it is decided`,
       () => {
    for (const p of scene.packets) {
      const st = api.sceneState(scene, p.at + 1e-3);
      assert.ok(st.packets.some((q) => Math.hypot(
        q.x - scene.gate.x, q.y - scene.gate.y) < 1e-2),
                `${p.at}: nobody at the gate`);
    }
  });

  test(`${scene.id}: a tick at each decision, the rule lit there`, () => {
    const ticks = api.decisions(scene);
    assert.equal(ticks.length, scene.packets.length);
    let last = -Infinity;
    for (const d of ticks) {
      assert.ok(d.t > 0 && d.t < scene.period, `${d.t}`);
      assert.ok(d.t >= last);
      last = d.t;
      const p = scene.packets[d.packet];
      const st = api.sceneState(scene, d.t);
      assert.equal(st.active.rule, p.rules[p.rules.length - 1]);
      assert.equal(st.active.verdict, p.verdict);
    }
  });

  test(`${scene.id}: stepping visits every decision, then wraps`, () => {
    const ticks = api.decisions(scene);
    let t = 0;
    const seen = [];
    for (let k = 0; k < ticks.length; k++) {
      t = api.nextStop(scene, t);
      seen.push(t);
    }
    // Bursts closer than a millisecond count as one stop.
    assert.deepEqual(seen.map((x) => x.toFixed(6)),
                     ticks.map((d) => d.t.toFixed(6)));
    const next = api.nextStop(scene, t);
    assert.ok(Math.abs(next - (scene.period + ticks[0].t)) < 1e-9);
    // Many loops in, it still lands on a tick of that loop.
    const far = api.nextStop(scene, 7 * scene.period + 0.01);
    assert.ok(Math.abs(far - (7 * scene.period + ticks[0].t)) < 1e-9);
  });

  test(`${scene.id}: the tally counts each packet once a loop`, () => {
    const end = api.sceneState(scene, scene.period - 1e-6);
    const drops = scene.packets.filter((p) => p.verdict === 'drop').length;
    assert.equal(end.dropped, drops);
    assert.equal(end.allowed, scene.packets.length - drops);
    const start = api.sceneState(scene, 0);
    assert.equal(start.allowed + start.dropped, 0);
  });

  test(`${scene.id}: the still shows a deciding line`, () => {
    const state = api.sceneState(scene, scene.still);
    assert.ok(state.active, 'a rule is acting at the still');
    assert.ok(state.active.lines.length > 0);
  });
}

test('a dropped packet turns red at its last rule', () => {
  const scene = api.SCENES.ban;
  const p = scene.packets.find((q) => q.rules.length === 2);
  const at = (k) => api.sceneState(scene, p.at + k);
  assert.equal(at(0.1).active.rule, 'remember');
  assert.equal(at(0.1).active.verdict, 'next');
  assert.equal(at(api.HOLD + 0.1).active.rule, 'drop');
  assert.equal(at(api.HOLD + 0.1).active.verdict, 'drop');
  assert.equal(at(api.HOLD + 0.1).marks.get('flood'), true);
  assert.equal(at(0.1).marks.get('flood'), undefined);
});
