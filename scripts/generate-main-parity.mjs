import fs from 'node:fs/promises';
const dir = new URL('../examples/meta-cf-ech-env-only/', import.meta.url);
const configuration = JSON.parse(await fs.readFile(new URL('bindings.json', dir), 'utf8'));
const routes = JSON.parse(await fs.readFile(new URL('meta-routes.json', dir), 'utf8'));
const meta = JSON.parse(await fs.readFile(new URL('../lib/ech-probe/test/fixtures/meta.json', import.meta.url), 'utf8'));
if (configuration.version !== 1 || !configuration.resources?.dns?.upstreams || !configuration.resources?.native?.domainLists || !configuration.resources?.native?.ipLists) {
  throw Error('Run the Native resource generator first; legacy bindings are not accepted.');
}
const call = (library, operation, input, extra = {}) => ({ library, operation, input, ...extra });
const data = (operation, input, as) => ({ data: operation, input, ...(as ? { as } : {}) });
const end = { end: 'return' };
const query = () => call('dns', 'query', { upstream: 'resolver' });
const owner = { from: 'original.name' };
const httpsRecord = { name: owner, type: 'HTTPS', ttl: 300, rdata: { Https: { priority: 1, target: '.', params: [{ key: 1, data: [2, 104, 50, 2, 104, 51] }] } } };
const domainMatch = (name, list, as) => data('matchDomain', { name: list, domain: { from: 'original.name' }, subdomains: true }, as);
const loadDomainLists = [
  data('loadList', { type: 'domain', name: 'meta' }, 'loadMetaDomains'),
  data('loadList', { type: 'domain', name: 'cfRemap' }, 'loadCfDomains'),
  domainMatch('meta', 'meta', 'isMeta'),
  domainMatch('cfRemap', 'cfRemap', 'isCfRemap'),
];
const routeStep = ([name, address]) => ({
  if: `input.original.type == 1 && input.original.name == ${JSON.stringify(name)}`,
  then: [call('dns', 'answer', { records: [{ name: owner, type: 'A', ttl: 300, rdata: { A: { addr: address } } }] }), end],
});
const exactRouteSteps = routes.exact.map(entry => routeStep(entry));
const suffixRouteSteps = routes.suffix.flatMap(([name, address], index) => {
  const list = `routeSuffix${index}`;
  const match = `routeSuffixMatch${index}`;
  configuration.resources.native.domainLists[list] = { kind: 'inline', entries: [name] };
  return [
    data('loadList', { type: 'domain', name: list }, `${list}Loaded`),
    data('matchDomain', { name: list, domain: { from: 'original.name' }, subdomains: true }, match),
    { if: `input.original.type == 1 && input.results.${match} == true`, then: [
      call('dns', 'answer', { records: [{ name: owner, type: 'A', ttl: 300, rdata: { A: { addr: address } } }] }), end,
    ] },
  ];
});
const matchIp = (list, as) => data('matchIp', { name: list, addresses: { from: 'response.answers' } }, as);
const metaHttps = [
  call('dns', 'answer', { records: [httpsRecord] }),
  call('ech', 'loadEch', { config: meta.base64 }, { as: 'metaEch' }),
  call('ech', 'applyEch', { config: { ref: 'results.metaEch' } }),
  end,
];
const metaAddressPath = [
  data('loadList', { type: 'ip', name: 'meta' }, 'loadMetaIps'),
  matchIp('meta', 'metaAddresses'),
  { if: 'input.results.metaAddresses.matched == true', then: [
    call('dns', 'rewriteQuery', { queryType: 'HTTPS' }),
    query(),
    { if: 'input.response.rcode == 0', then: metaHttps, else: [end] },
  ], else: [end] },
];
const fallbackAddressPath = [
  call('dns', 'rewriteQuery', { name: owner, queryType: 'A' }),
  query(),
  end,
];
const preferredAddressPath = [
  call('dns', 'rewriteQuery', { name: 'cf.090227.xyz', queryType: 'A' }),
  { ...query(), onError: 'continue' },
  { if: 'input.lastAction.success == true && input.response.rcode == 0', then: [
    data('loadList', { type: 'ip', name: 'cloudflare' }, 'loadCloudflareIps'),
    matchIp('cloudflare', 'cfAddresses'),
    { if: 'input.results.cfAddresses.matched == true', then: [
      call('dns', 'removeRecords', { where: 'input.item.section == "answer" && input.item.type == 5' }),
      call('dns', 'removeRecords', { where: 'input.item.section == "answer" && input.item.type == 1', addressMatches: { ref: 'results.cfAddresses.addresses' }, addressMatched: false }),
      call('dns', 'setRecordName', { name: owner, where: 'input.item.section == "answer" && input.item.type == 1', addressMatches: { ref: 'results.cfAddresses.addresses' }, addressMatched: true }),
      call('dns', 'setTtl', { ttl: 60, where: 'input.item.section == "answer" && input.item.type == 1', addressMatches: { ref: 'results.cfAddresses.addresses' }, addressMatched: true }),
      end,
    ], else: fallbackAddressPath },
  ], else: fallbackAddressPath },
];
const cfEchPath = [
  { ...call('ech', 'queryEch', { name: 'cloudflare-ech.com', upstream: 'echPrimary', cache: { read: true, write: true, maxTtl: 600 } }, { as: 'primaryEch', onError: 'continue' }) },
  { if: 'input.lastAction.success == true', then: [
    call('dns', 'answer', { records: [httpsRecord] }),
    call('ech', 'applyEch', { config: { ref: 'results.primaryEch' } }),
    end,
  ], else: [
    { ...call('ech', 'queryEch', { name: 'cloudflare-ech.com', upstream: 'echSecondary', cache: { read: true, write: true, maxTtl: 600 } }, { as: 'secondaryEch', onError: 'continue' }) },
    { if: 'input.lastAction.success == true', then: [
      call('dns', 'answer', { records: [httpsRecord] }),
      call('ech', 'applyEch', { config: { ref: 'results.secondaryEch' } }),
      end,
    ], else: [end] },
  ] },
];
const steps = [
  ...loadDomainLists,
  ...exactRouteSteps,
  ...suffixRouteSteps,
  { if: 'input.original.type == 28 && (input.results.isMeta == true || input.results.isCfRemap == true)', then: [call('dns', 'answer', { records: [], rcode: 0 }), end] },
  { if: 'input.original.type == 1 && input.results.isCfRemap == true', then: [
    query(),
    { if: 'input.response.rcode == 0', then: preferredAddressPath, else: [end] },
  ] },
  { if: 'input.original.type == 1', then: [
    query(),
    { if: 'input.response.rcode == 0', then: metaAddressPath, else: [end] },
  ] },
  { if: 'input.original.type == 65 && input.results.isMeta == true', then: [
    query(),
    { if: 'input.response.rcode == 0', then: metaHttps, else: [end] },
  ] },
  { if: 'input.original.type == 65 && input.results.isCfRemap == true', then: [
    query(),
    { if: 'input.response.rcode == 0', then: cfEchPath, else: [end] },
  ] },
  query(),
  end,
];
configuration.steps = steps;
const ordered = { version: configuration.version, resources: configuration.resources, steps };
const report = {
  sourceCommit: routes.commit,
  exactRoutes: routes.exact.length,
  suffixRoutes: routes.suffix.length,
  metaEchBytes: Buffer.from(meta.base64, 'base64').byteLength,
  stepCount: steps.length,
  routeConditionCount: exactRouteSteps.length + routes.suffix.length,
  resourceSizes: Object.fromEntries(Object.entries(ordered.resources).map(([name, value]) => [name, Buffer.byteLength(JSON.stringify(value))])),
  totalBytes: Buffer.byteLength(JSON.stringify(ordered)),
};
if (report.totalBytes > 131072) throw Error('Generated Native configuration exceeds the size budget');
await fs.writeFile(new URL('bindings.json', dir), JSON.stringify(ordered) + '\n');
await fs.writeFile(new URL('dashboard.txt', dir), JSON.stringify(ordered, null, 2) + '\n');
await fs.writeFile(new URL('main-parity-report.json', dir), JSON.stringify(report, null, 2) + '\n');
const previous = JSON.parse(await fs.readFile(new URL('report.json', dir), 'utf8'));
await fs.writeFile(new URL('report.json', dir), JSON.stringify({ ...previous, mainParity: routes.commit, nativeConfigurationBytes: report.totalBytes, nativePlanSteps: report.stepCount }, null, 2) + '\n');
console.log(JSON.stringify(report, null, 2));
