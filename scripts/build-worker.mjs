import { rm } from 'node:fs/promises';
import path from 'node:path';
import * as http from 'node:http';
import { fileURLToPath } from 'node:url';
import { generateRegistry } from './build-libraries.mjs';
import { buildIpListSnapshots } from './build-ip-lists.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));

/** Validate the static library registry, then build deployment IP snapshots as one fail-closed step.
 * No artifact produced by a failed build remains available for a later bundle or publish command.
 * @param {{projectRoot?: string; libraryRoots?: string[]; outputFile?: string; outputDirectory?: string; ipSources?: unknown; fetcher?: typeof fetch}} [options]
 */
export async function buildWorkerArtifacts(options = {}) {
  const projectRoot = options.projectRoot ?? root;
  const outputFile = options.outputFile ?? path.join(projectRoot, 'src/generated/libraries.js');
  const outputDirectory = options.outputDirectory ?? path.join(projectRoot, 'src/generated');
  const registryOptions = {
    projectRoot,
    outputFile,
    ...(options.libraryRoots ? { libraryRoots: options.libraryRoots } : {}),
  };
  const artifacts = [outputFile, ...['ip-lists.js', 'ip-lists.manifest.json', 'ip-lists.js.tmp', 'ip-lists.manifest.json.tmp'].map(name => path.join(outputDirectory, name))];
  try {
    await generateRegistry(registryOptions);
    const ipOptions = {
      outputDirectory,
      sources: Object.hasOwn(options, 'ipSources') ? options.ipSources : process.env.DNS_IP_LIST_SOURCES,
      ...(options.fetcher ? { fetcher: options.fetcher } : {}),
    };
    await buildIpListSnapshots(ipOptions);
    return { registry: outputFile, ipLists: outputDirectory };
  } catch (error) {
    const removed = await Promise.allSettled(artifacts.map(file => rm(file, { force: true })));
    const cleanupFailures = removed.filter(result => result.status === 'rejected');
    if (cleanupFailures.length) throw new AggregateError([error, ...cleanupFailures.map(result => result.reason)], 'Worker build failed and stale artifact cleanup was incomplete.');
    throw error;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  http.setGlobalProxyFromEnv?.();
  try { await buildWorkerArtifacts(); }
  catch (error) {
    console.error('Worker artifact build failed:', error?.code ?? error?.name ?? 'BUILD_FAILED');
    process.exitCode = 1;
  }
}
