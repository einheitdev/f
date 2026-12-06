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
    assert.ok(one.n > 500, `${one.n} points`);
    assert.ok(one.n < 5000, `${one.n} points`);
    assert.deepEqual(Array.from(one.x), Array.from(two.x));
    let red = 0;
    for (let i = 0; i < one.n; i++) {
      assert.ok(Number.isFinite(one.x[i] + one.y[i] + one.z[i]));
      assert.ok(one.a[i] >= 0 && one.a[i] <= 1, `alpha ${one.a[i]}`);
      red += one.red[i];
    }
    assert.ok(red > 0, 'some red');
    assert.ok(red / one.n < 0.05, `red share ${red / one.n}`);
  });

  test(`${shape}: fewer points on a smaller budget`, () => {
    const full = api.buildShape(shape, 1);
    const small = api.buildShape(shape, 0.35);
    assert.ok(small.n < full.n * 0.75, `${small.n} of ${full.n}`);
  });
}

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
      assert.ok(p.at - t1 >= 0, `${p.at} leaves before the loop starts`);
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
