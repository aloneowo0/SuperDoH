import { Cursor, EchProbeError, bytes, extensions, fail } from './bytes.js';
import type {
  ByteInput,
  EchCipherSuite,
  EchConfigList,
  EchExtension,
  EchProbeErrorCode,
  KnownEchConfig,
  ParsedEchConfig,
  ParsedEchConfigList,
  UnknownEchConfig,
} from './types.js';

export { EchProbeError };
export type {
  ByteInput,
  EchCipherSuite,
  EchConfigList,
  EchExtension,
  EchProbeErrorCode,
  KnownEchConfig,
  ParsedEchConfig,
  ParsedEchConfigList,
  UnknownEchConfig,
};

function bytesToBase64(data: Uint8Array): string {
  let text = '';
  for (let i = 0; i < data.length; i += 4096) {
    text += String.fromCharCode(...data.subarray(i, i + 4096));
  }
  return btoa(text);
}

/**
 * Parses an RFC 9849 / draft-18 ECHConfigList from raw wire bytes.
 * Structure only; does not establish identity, freshness, or ECH acceptance.
 */
export function parseEchConfigList(input: ByteInput): ParsedEchConfigList {
  const data = bytes(input);
  if (data.length > 65537) fail('LIMIT', 'ECHConfigList exceeds its uint16 vector size');
  const c = new Cursor(data);
  const list = new Cursor(c.vec16View());
  c.end();
  if (list.remaining === 0) fail('MALFORMED', 'ECHConfigList must not be empty');

  const configs: ParsedEchConfig[] = [];
  while (list.remaining > 0) {
    const version = list.uint16();
    const contents = list.vec16();
    if (version !== 0xfe0d) {
      configs.push({ version, known: false, contents });
      continue;
    }

    const cfg = new Cursor(contents);
    const configId = cfg.uint8();
    const kemId = cfg.uint16();
    const publicKey = cfg.vec16();
    if (publicKey.length === 0 || (kemId === 0x20 && publicKey.length !== 32)) {
      fail('MALFORMED', 'Invalid ECH public key length');
    }

    const suites = new Cursor(cfg.vec16View());
    if (suites.remaining === 0 || (suites.remaining & 3) !== 0) {
      fail('MALFORMED', 'Invalid ECH cipher suites');
    }
    const cipherSuites: EchCipherSuite[] = [];
    while (suites.remaining > 0) {
      cipherSuites.push({ kdfId: suites.uint16(), aeadId: suites.uint16() });
    }

    const maximumNameLength = cfg.uint8();
    const publicName = String.fromCharCode(...cfg.vec8());
    const labels = publicName.split('.');
    const lastLabel = labels[labels.length - 1];
    if (
      publicName.length === 0 ||
      publicName.length > 253 ||
      lastLabel === undefined ||
      !labels.every(
        (label) =>
          label.length >= 1 &&
          label.length <= 63 &&
          /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label),
      ) ||
      /^(?:[0-9]+|0x[0-9a-f]*)$/i.test(lastLabel)
    ) {
      fail('MALFORMED', 'ECH public_name must be an ASCII DNS hostname');
    }

    const extra = extensions(cfg.vec16View());
    cfg.end();
    const extList: EchExtension[] = [];
    for (const [type, value] of extra) extList.push({ type, data: value });

    configs.push({
      version,
      known: true,
      contents,
      configId,
      kemId,
      publicKey,
      cipherSuites,
      maximumNameLength,
      publicName,
      extensions: extList,
    });
  }

  return { bytes: data.slice(), base64: bytesToBase64(data), configs };
}
