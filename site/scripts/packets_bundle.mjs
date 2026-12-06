// The packet animations' modules (src/components/packets/) as one
// plain script, for the tests and the standalone demo: each module is
// transpiled with TypeScript and its imports and exports are dropped,
// so the code is the site's own, not a copy.

import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** The modules, in dependency order. */
export const MODULES = ['driver.ts', 'field.ts', 'scene.ts', 'scenes.ts'];

/** The names the bundle defines that callers use. */
export const NAMES = [
  'drive', 'rng', 'buildShape', 'fieldRenderer', 'hero', 'wall',
  'layers', 'cluster', 'sceneState', 'sceneRenderer', 'activeKey',
  'SCENES', 'SCENE_ORDER', 'SPEED', 'HOLD', 'FADE',
];

/** Returns the modules as one script, with no imports or exports. */
export function bundle() {
  const dir = path.join(HERE, '..', 'src', 'components', 'packets');
  return MODULES.map((name) => {
    const source = fs.readFileSync(path.join(dir, name), 'utf8');
    const out = ts.transpileModule(source, {
      compilerOptions: {
        target: ts.ScriptTarget.ES2020,
        module: ts.ModuleKind.ESNext,
      },
    }).outputText;
    return `// ${name}\n` + out
      .replace(/^import [^;]*;\n/gm, '')
      .replace(/^export \{\};\n/gm, '')
      .replace(/^export (const|function|class|let) /gm, '$1 ');
  }).join('\n');
}

/** Evaluates the bundle and returns its NAMES as an object. */
export function load() {
  const body = `${bundle()}\nreturn {${NAMES.join(', ')}};`;
  return new Function(body)();
}
