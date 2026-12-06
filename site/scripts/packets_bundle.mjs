// The packet animations' modules (src/components/packets/) as one
// plain script, for the tests and the standalone demo: each module is
// transpiled with TypeScript and its imports and exports are dropped,
// so the code is the site's own, not a copy.

import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import ts from 'typescript';

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** The modules, in dependency order, from src/components/. */
export const MODULES = [
  'tokens.ts', 'packets/driver.ts', 'packets/voxel.ts', 'packets/glyph.ts',
  'packets/field.ts',
  'packets/scene.ts', 'packets/scenes.ts',
];

/** The names the bundle defines that callers use. */
export const NAMES = [
  'fwlTokens', 'yamlTokens', 'drive', 'parseColor', 'mix', 'luminance',
  'shades', 'projection', 'ISO', 'cubeWidth', 'edgeWidth', 'rng',
  'buildShape', 'extent', 'viewAngle', 'SWAY', 'fieldRenderer', 'hero',
  'wall', 'layers', 'cluster', 'sceneState', 'sceneRenderer', 'activeKey',
  'viewKey', 'decisions', 'nextStop', 'SCENES', 'SCENE_ORDER', 'SPEED',
  'HOLD', 'FADE', 'GAP', 'FALL', 'RAMP', 'lattice', 'level', 'twinkles',
  'GlyphAtlas', 'drawGlyphBox', 'whenFonts', 'SQUARE', 'INSIDE', 'SIDE',
  'TOP', 'EDGE', 'PACKET',
];

/** Returns the modules as one script, with no imports or exports. */
export function bundle() {
  const dir = path.join(HERE, '..', 'src', 'components');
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
