import fs from 'node:fs/promises';
const dir = new URL('../examples/meta-cf-ech-env-only/', import.meta.url);
const source = JSON.parse(await fs.readFile(new URL('native-data.json', dir), 'utf8'));
const routes = JSON.parse(await fs.readFile(new URL('meta-routes.json', dir), 'utf8'));
const meta = JSON.parse(await fs.readFile(new URL('../lib/ech-probe/test/fixtures/meta.json', import.meta.url), 'utf8'));
const configuration = {
  version: 1,
  resources: { dns: source.dns, native: source.native },
  steps: [
    { library: 'dns', operation: 'query', input: { upstream: 'resolver' } },
    { end: 'return' },
  ],
};
const report = {
  sourceCommit: routes.commit,
  routeSource: 'meta-routes.json',
  echFixture: 'lib/ech-probe/test/fixtures/meta.json',
  metaEchBytes: Buffer.from(meta.base64, 'base64').byteLength,
  exactRoutes: routes.exact.length,
  suffixRoutes: routes.suffix.length,
  domainLists: Object.fromEntries(Object.entries(source.native.domainLists).map(([name, value]) => [name, value.entries.length])),
  configurationBytes: Buffer.byteLength(JSON.stringify(configuration)),
};
await fs.writeFile(new URL('bindings.json', dir), JSON.stringify(configuration) + '\n');
await fs.writeFile(new URL('dashboard.txt', dir), JSON.stringify(configuration, null, 2) + '\n');
await fs.writeFile(new URL('report.json', dir), JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report));
