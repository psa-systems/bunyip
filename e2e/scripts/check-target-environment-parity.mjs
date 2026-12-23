#!/usr/bin/env node
// Guards the single-source allowlist: TARGET_ENVIRONMENTS must be declared in
// exactly one module (lib/target-environment.mjs) and imported by both
// lib/env.ts and scripts/health-check.mjs, never redeclared as a local
// literal in either. Run on every PR (no secrets, no network) so a future
// value addition that only edits one consumer fails fast instead of silently
// drifting.

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { TARGET_ENVIRONMENTS } from '../lib/target-environment.mjs';

const here = dirname(fileURLToPath(import.meta.url));

const CONSUMERS = [
  { path: resolve(here, '..', 'lib', 'env.ts'), importPath: './target-environment.mjs' },
  { path: resolve(here, 'health-check.mjs'), importPath: '../lib/target-environment.mjs' },
];

let failed = false;

for (const { path, importPath } of CONSUMERS) {
  const source = readFileSync(path, 'utf8');
  if (!source.includes(`TARGET_ENVIRONMENTS`) || !source.includes(`from '${importPath}'`)) {
    console.error(`${path} does not import TARGET_ENVIRONMENTS from '${importPath}'.`);
    failed = true;
  }
  if (/TARGET_ENVIRONMENTS\s*=\s*\[/.test(source)) {
    console.error(`${path} redeclares TARGET_ENVIRONMENTS as a local literal instead of importing the shared module.`);
    failed = true;
  }
}

if (!Array.isArray(TARGET_ENVIRONMENTS) || TARGET_ENVIRONMENTS.length === 0) {
  console.error('lib/target-environment.mjs exports an empty or invalid TARGET_ENVIRONMENTS.');
  failed = true;
}

if (failed) {
  process.exit(1);
}

console.log(`TARGET_ENVIRONMENTS single-source check passed (${TARGET_ENVIRONMENTS.join(', ')}).`);
