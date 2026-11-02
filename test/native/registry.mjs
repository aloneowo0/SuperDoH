import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateRegistry } from '../../scripts/build-libraries.mjs';
const template = { id: 'alpha', version: '1.0.0', apiVersion: '1', dependencies: {}, operations: ['run'], services: [], resources: [] };
async function fixture(manifests) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'superdoh-libraries-'));
  await mkdir(path.join(root, 'lib'), { recursive: true });
  for (const [directory, manifest, source, files = {}] of manifests) {
    const dir = path.join(root, 'lib', directory); await mkdir(dir, { recursive: true });
    if (manifest !== null) await writeFile(path.join(dir, 'manifest.json'), JSON.stringify(manifest));
    if (source !== null) await writeFile(path.join(dir, 'index.js'), source);
    for (const [name, contents] of Object.entries(files)) { const file = path.join(dir, name); await mkdir(path.dirname(file), { recursive: true }); await writeFile(file, contents); }
  }
  return root;
}
async function rejects(manifests, pattern) {
  const root = await fixture(manifests);
  try { await assert.rejects(generateRegistry({ projectRoot: root }), pattern); }
  finally { await rm(root, { recursive: true, force: true }); }
}
const good = (id, dependencies = {}) => ({ ...template, id, dependencies });
const implementation = (id, dependencies = {}, version = '1.0.0') => `export const library = { id: '${id}', version: '${version}', apiVersion: '1', dependencies: ${JSON.stringify(dependencies)}, resources: [], services: {}, operations: { run: { validate(v) { return v }, execute() { return {} } } } };`;

test('build registry discovers libraries deterministically and emits static imports', async () => {
  const root = await fixture([['zeta', good('zeta'), implementation('zeta')], ['alpha', good('alpha'), implementation('alpha')]]);
  try {
    const output = path.join(root, 'src/generated/libraries.js');
    const found = await generateRegistry({ projectRoot: root, outputFile: output });
    assert.deepEqual(found.map(x => x.id), ['alpha', 'zeta']);
    assert.match(await readFile(output, 'utf8'), /import \{ library as library0 \} from "\.\.\/\.\.\/lib\/alpha\/index\.js"/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('validates service aliases by local imported binding names', async () => {
  const source = `import { service as localService } from './service.js';\n${implementation('alpha').replace('services: {}', 'services: { localService }')}`;
  const root = await fixture([['alpha', { ...good('alpha'), services: ['localService'] }, source, { 'service.js': 'export function service() {}' }]]);
  try {
    const found = await generateRegistry({ projectRoot: root, outputFile: path.join(root, 'registry.js') });
    assert.deepEqual(found[0].services, ['localService']);
  } finally { await rm(root, { recursive: true, force: true }); }
  await rejects([['alpha', { ...good('alpha'), services: ['service'] }, source, { 'service.js': 'export function service() {}' }]], /declared service alpha\.service must be implemented/i);
  const nonFunction = `import { notFunction as handler } from './helper.js';\n${implementation('alpha').replace('services: {}', 'services: { handler }')}`;
  await rejects([['alpha', { ...good('alpha'), services: ['handler'] }, nonFunction, { 'helper.js': 'export const notFunction = 42;' }]], /declared service alpha\.handler must be implemented/i);
});
test('build rejects duplicate IDs, unsupported API/versions, malformed dependencies, missing entries/exports, and dependency errors', async () => {
  await rejects([['a', good('same'), implementation('same')], ['b', good('same'), implementation('same')]], /duplicate library id/i);
  await rejects([['a', { ...good('a'), apiVersion: '2' }, implementation('a')]], /invalid library declaration/i);
  await rejects([['a', { ...good('a'), version: '01.0.0' }, implementation('a')]], /invalid library declaration/i);
  await rejects([['a', { ...good('a'), dependencies: ['b'] }, implementation('a')]], /invalid library declaration/i);
  await rejects([['a', { ...good('a'), dependencies: { b: 2 } }, implementation('a')]], /invalid dependency version/i);
  await rejects([['a', good('a', { absent: '1.0.0' }), implementation('a', { absent: '1.0.0' })]], /missing dependency/i);
  await rejects([['a', good('a', { b: '1.0.0' }), implementation('a', { b: '1.0.0' })], ['b', good('b', { a: '1.0.0' }), implementation('b', { a: '1.0.0' })]], /cyclic library dependency/i);
  await rejects([['a', good('a', { b: '1.0.0' }), implementation('a', { b: '1.0.0' })], ['b', { ...good('b'), version: '2.0.0' }, implementation('b', {}, '2.0.0')]], /incompatible dependency/i);
  await rejects([['a', good('a'), null]], /missing library entry point/i);
  await rejects([['a', good('a'), 'export const somethingElse = 1;']], /must export named library/i);
  await rejects([['a', good('a'), implementation('other')]], /identity id disagrees/i);
  await rejects([['a', good('a'), implementation('a').replace('execute() { return {} }', 'execute: true')]], /must implement validate and execute/i);
});
