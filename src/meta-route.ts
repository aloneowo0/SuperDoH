/**
 * Meta class-based static IPv4 routing and dynamic ECH TLS probe targets.
 */

export interface MetaEchProbeTarget {
  readonly hostname: string;
  readonly serverName: string;
}

export const META_ECH_PROBE_TARGETS: readonly MetaEchProbeTarget[] = [
  { hostname: '57.144.44.128', serverName: 'scontent.xx.fbcdn.net' },
  { hostname: '57.144.44.1', serverName: 'scontent.xx.fbcdn.net' },
  { hostname: 'scontent.xx.fbcdn.net', serverName: 'scontent.xx.fbcdn.net' },
];

let metaExactCache: ReadonlyMap<string, readonly Uint8Array[]> | null = null;
let metaWildCache: ReadonlyArray<readonly [string, Uint8Array]> | null = null;

function getMetaExactMap(): ReadonlyMap<string, readonly Uint8Array[]> {
  if (metaExactCache !== null) return metaExactCache;
  metaExactCache = new Map<string, readonly Uint8Array[]>([
    ['facebook.com', [new Uint8Array([57, 144, 44, 1])]],
    ['www.facebook.com', [new Uint8Array([57, 144, 44, 1])]],
    ['m.facebook.com', [new Uint8Array([57, 144, 44, 1])]],
    ['b-graph.facebook.com', [new Uint8Array([57, 144, 44, 1])]],
    ['fbsbx.com', [new Uint8Array([57, 144, 44, 1])]],
    ['instagram.com', [new Uint8Array([57, 144, 44, 34])]],
    ['www.instagram.com', [new Uint8Array([57, 144, 44, 34])]],
    ['i.instagram.com', [new Uint8Array([57, 144, 44, 192])]],
    ['lookaside.facebook.com', [new Uint8Array([57, 144, 44, 128])]],
    ['connect.facebook.net', [new Uint8Array([57, 144, 44, 128])]],
    ['graph.facebook.com', [new Uint8Array([157, 240, 31, 16])]],
    ['edge-mqtt.facebook.com', [new Uint8Array([157, 240, 31, 7])]],
    ['messenger.com', [new Uint8Array([57, 144, 44, 141])]],
    ['www.messenger.com', [new Uint8Array([57, 144, 44, 141])]],
    ['threads.net', [new Uint8Array([57, 144, 44, 192])]],
    ['www.threads.net', [new Uint8Array([57, 144, 44, 192])]],
    ['meta.com', [new Uint8Array([57, 144, 44, 141])]],
    ['whatsapp.com', [new Uint8Array([57, 144, 45, 32])]],
    ['web.whatsapp.com', [new Uint8Array([57, 144, 45, 32])]],
    ['oculus.com', [new Uint8Array([57, 144, 45, 141])]],
    ['thefacebook.com', [new Uint8Array([57, 144, 44, 141])]],
  ]);
  return metaExactCache;
}

function getMetaWildList(): ReadonlyArray<readonly [string, Uint8Array]> {
  if (metaWildCache !== null) return metaWildCache;
  metaWildCache = [
    ['fbcdn.net', new Uint8Array([57, 144, 44, 128])],
    ['xx.fbcdn.net', new Uint8Array([57, 144, 44, 128])],
    ['cdninstagram.com', new Uint8Array([57, 144, 44, 192])],
    ['facebook.com', new Uint8Array([57, 144, 44, 141])],
    ['fb.com', new Uint8Array([57, 144, 44, 141])],
    ['whatsapp.com', new Uint8Array([57, 144, 45, 32])],
    ['whatsapp.net', new Uint8Array([57, 144, 45, 32])],
    ['fbsbx.com', new Uint8Array([57, 144, 44, 128])],
  ];
  return metaWildCache;
}

/**
 * Resolve a Meta domain to known-reachable IPv4 byte arrays from the static class map.
 * Returns `Uint8Array[]` on match, or `null` if the domain is not in the map.
 */
export function resolveMetaFromMap(domain: string): Uint8Array[] | null {
  try {
    if (!domain || typeof domain !== 'string') return null;
    const d = domain.trim().toLowerCase().replace(/\.+$/, '');
    if (!d) return null;

    const exact = getMetaExactMap().get(d);
    if (exact !== undefined) {
      return [...exact];
    }

    const wild = getMetaWildList();
    for (let i = 0; i < wild.length; i++) {
      const [suffix, ip] = wild[i]!;
      if (
        d === suffix ||
        (d.length > suffix.length &&
          d.endsWith(suffix) &&
          d.charCodeAt(d.length - suffix.length - 1) === 46)
      ) {
        return [ip];
      }
    }
    return null;
  } catch {
    return null;
  }
}
