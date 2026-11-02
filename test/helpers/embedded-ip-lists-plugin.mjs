/** Test-only empty snapshot map for HTTP paths that do not exercise embedded lists.
 * List-dependent tests must supply an explicit fixture snapshot; this is never used by deployment builds.
 */
export function embeddedIpListsTestPlugin() {
  return {
    name: 'test-empty-native-ip-list-snapshots',
    setup(build) {
      build.onResolve({ filter: /generated[\\/]ip-lists[.]js$/ }, () => ({ path: 'fixture', namespace: 'test-native-ip-snapshots' }));
      build.onLoad({ filter: /.*/, namespace: 'test-native-ip-snapshots' }, () => ({ contents: 'export default Object.freeze({});', loader: 'js' }));
    },
  };
}
