import { mkdir, writeFile, rename, rm } from 'node:fs/promises';
import * as http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildSnapshots } from './lib/build-ip-lists.js';

const root = fileURLToPath(new URL('../', import.meta.url));

/** Build one immutable deployment snapshot. Any failure removes both current and partial artifacts.
 * @param {{sources?: unknown; outputDirectory?: string; fetcher?: typeof fetch}} [options]
 */
export async function buildIpListSnapshots({ sources = process.env.DNS_IP_LIST_SOURCES, outputDirectory = path.join(root, 'src/generated'), fetcher = fetch } = {}) {
  const moduleFile = path.join(outputDirectory, 'ip-lists.js');
  const manifestFile = path.join(outputDirectory, 'ip-lists.manifest.json');
  const moduleTemp = `${moduleFile}.tmp`;
  const manifestTemp = `${manifestFile}.tmp`;
  try {
    const lists = await buildSnapshots(sources, fetcher);
    const manifest = Object.fromEntries(Object.entries(lists).map(([name, { snapshot, ...meta }]) => [name, { ...meta, entries: snapshot.entries, sourceBytes: snapshot.sourceBytes, intervals: snapshot.ranges.reduce((n, family) => n + family.length, 0) }]));
    await mkdir(outputDirectory, { recursive: true });
    await writeFile(moduleTemp, '// Generated at deployment; do not edit.\nexport default ' + JSON.stringify(lists) + ';\n');
    await writeFile(manifestTemp, JSON.stringify(manifest, null, 2) + '\n');
    await rename(manifestTemp, manifestFile);
    await rename(moduleTemp, moduleFile);
    return { moduleFile, manifestFile, manifest };
  } catch (error) {
    await Promise.all([moduleFile, manifestFile, moduleTemp, manifestTemp].map(file => rm(file, { force: true })));
    throw error;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  http.setGlobalProxyFromEnv?.();
  try {
    const result = await buildIpListSnapshots();
    console.log(JSON.stringify({ embeddedIpLists: result.manifest }));
  } catch (error) {
    console.error('IP list build failed:', error?.code ?? error?.name ?? 'BUILD_FAILED');
    process.exitCode = 1;
  }
}
