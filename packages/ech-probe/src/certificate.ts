import {
  AlgorithmIdentifier,
  Certificate,
  CryptoEngine,
  RSASSAPSSParams,
  RelativeDistinguishedNames,
  fromBER,
  type Asn1Schema,
  type PkiExtension,
} from './vendor/pki-core.js';
import { DEFAULT_CA_INDEX } from './vendor/trust-store.js';
import { EchProbeError, bytes } from './bytes.js';
import type { ByteInput, ChainValidator } from './types.js';

const O = {
  bc: '2.5.29.19',
  ku: '2.5.29.15',
  eku: '2.5.29.37',
  san: '2.5.29.17',
  nc: '2.5.29.30',
  rsa: '1.2.840.113549.1.1.1',
  ec: '1.2.840.10045.2.1',
  ed: '1.3.101.112',
} as const;

const SERVER_AUTH = '1.3.6.1.5.5.7.3.1';
const ANY_EXTENDED_KEY_USAGE = '2.5.29.37.0';
const KNOWN_CRITICAL = new Set<string>([O.bc, O.ku, O.eku, O.san, O.nc]);
const ALLOWED_SIG_OIDS = new Set<string>([
  '1.2.840.10045.4.3.2',
  '1.2.840.10045.4.3.3',
  '1.2.840.10045.4.3.4',
  '1.2.840.113549.1.1.11',
  '1.2.840.113549.1.1.12',
  '1.2.840.113549.1.1.13',
  '1.3.101.112',
]);
const SHA2_OIDS = new Map<string, number>([
  ['2.16.840.1.101.3.4.2.1', 32],
  ['2.16.840.1.101.3.4.2.2', 48],
  ['2.16.840.1.101.3.4.2.3', 64],
]);

const MAX_CERT_BYTES = 65536;
const MAX_ANCHORS = 512;
const MAX_TRUST_BYTES = 2 * 1024 * 1024;
const MAX_CHAIN_CERTS = 16;
const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

interface ParsedCertRecord {
  der: Uint8Array;
  cert: Certificate;
}

const preparedAnchorCache = new WeakMap<object, ParsedCertRecord[]>();
let defaultAnchorRecords: ParsedCertRecord[] | undefined;

/** Private-identity sentinel selecting the lazy built-in Mozilla trust store. */
export const DEFAULT_TRUST_ANCHORS: Readonly<Record<string, never>> = Object.freeze({});

const defaultSubjects: Array<RelativeDistinguishedNames | undefined> = [];
const defaultRecords: Array<ParsedCertRecord | undefined> = [];
let defaultCertificateIds: Set<string> | undefined;

function toAsciiLower(value: string): string {
  let hasUpper = false;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      hasUpper = true;
      break;
    }
  }
  if (!hasUpper) return value;
  let out = '';
  let start = 0;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c >= 65 && c <= 90) {
      if (i > start) out += value.slice(start, i);
      out += String.fromCharCode(c + 32);
      start = i + 1;
    }
  }
  if (start < value.length) out += value.slice(start);
  return out;
}

const engine = () => new CryptoEngine({ name: 'SuperDoH WebCrypto', crypto: globalThis.crypto });

function failCert(message: string, cause?: unknown): never {
  throw new EchProbeError('CERTIFICATE', message, cause !== undefined ? { cause } : undefined);
}

function failHost(message: string): never {
  throw new EchProbeError('HOSTNAME', message);
}

function decodeBase64(value: string): Uint8Array {
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function defaultRecord(index: number): ParsedCertRecord {
  const existing = defaultRecords[index];
  if (existing !== undefined) return existing;
  const entry = DEFAULT_CA_INDEX[index];
  if (!entry) failCert('Invalid built-in trust anchor index');
  const parsed = parseDer(decodeBase64(entry.certificate));
  defaultRecords[index] = parsed;
  return parsed;
}

function* defaultIssuers(issuer: RelativeDistinguishedNames): Generator<ParsedCertRecord> {
  for (let i = 0; i < DEFAULT_CA_INDEX.length; i++) {
    let subject = defaultSubjects[i];
    if (subject === undefined) {
      const entry = DEFAULT_CA_INDEX[i]!;
      const der = decodeBase64(entry.subject);
      const parsed = fromBER(der);
      if (parsed.offset !== der.length) failCert('Invalid built-in trust subject');
      subject = new RelativeDistinguishedNames({ schema: parsed.result });
      defaultSubjects[i] = subject;
    }
    // Preserve PKI.js name equivalence, including string encoding, case and spaces.
    if (issuer.isEqual(subject)) yield defaultRecord(i);
  }
}

function defaultContains(der: Uint8Array): boolean {
  defaultCertificateIds ??= new Set(DEFAULT_CA_INDEX.map((entry) => entry.certificate));
  let binary = '';
  for (let i = 0; i < der.length; i += 8192) {
    binary += String.fromCharCode(...der.subarray(i, i + 8192));
  }
  // Name matching only selects candidates; trust still requires exact DER membership.
  return defaultCertificateIds.has(btoa(binary));
}

function sameDer(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function parseDer(der: Uint8Array): ParsedCertRecord {
  if (!(der instanceof Uint8Array)) throw new TypeError('Certificate DER must be a Uint8Array');
  if (!der.length) throw new RangeError('Certificate DER is empty');
  if (der.length > MAX_CERT_BYTES) throw new RangeError('Certificate DER exceeds 64 KiB');
  const copy = der.slice();
  const parsed = fromBER(copy);
  if (
    parsed.offset !== copy.length ||
    parsed.offset < 0 ||
    parsed.result?.idBlock?.tagClass !== 1 ||
    parsed.result.idBlock.tagNumber !== 16
  ) {
    throw new RangeError('Invalid certificate DER');
  }
  try {
    const cert = new Certificate({ schema: parsed.result });
    const canonical = new Uint8Array(cert.toSchema().toBER(false));
    if (!sameDer(canonical, copy)) {
      throw new RangeError('Certificate is not canonical DER');
    }
    if (
      !cert.signature ||
      !cert.signatureAlgorithm ||
      cert.signature.algorithmId !== cert.signatureAlgorithm.algorithmId
    ) {
      throw new RangeError('Certificate signature algorithm identifiers differ');
    }
    const a = new Uint8Array(cert.signature.toSchema().toBER(false));
    const b = new Uint8Array(cert.signatureAlgorithm.toSchema().toBER(false));
    if (!sameDer(a, b)) {
      throw new RangeError('Certificate signature algorithm parameters differ');
    }
    return { der: copy, cert };
  } catch (cause) {
    if (cause instanceof RangeError) throw cause;
    throw new TypeError('Invalid X.509 certificate DER', { cause });
  }
}

function decodePem(pem: string): ParsedCertRecord[] {
  if (typeof pem !== 'string') throw new TypeError('PEM certificate must be a string');
  if (pem.length > MAX_TRUST_BYTES) throw new RangeError('Trust PEM exceeds 2 MiB');
  const matches = [
    ...pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g),
  ];
  const remainder = pem
    .replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, '')
    .replace(/^##[^\r\n]*$/gm, '')
    .trim();
  if (!matches.length || remainder) throw new TypeError('Invalid certificate PEM');
  return matches.map((match) => {
    const body = match[1] ?? '';
    const base64 = body.replace(/\s/g, '');
    if (
      !base64 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(base64)
    ) {
      throw new TypeError('Invalid certificate PEM base64');
    }
    if (base64.endsWith('==')) {
      const idx = B64_CHARS.indexOf(base64[base64.length - 3]!);
      if ((idx & 0x0f) !== 0) throw new TypeError('Non-canonical certificate PEM base64');
    } else if (base64.endsWith('=')) {
      const idx = B64_CHARS.indexOf(base64[base64.length - 2]!);
      if ((idx & 0x03) !== 0) throw new TypeError('Non-canonical certificate PEM base64');
    }
    return parseDer(decodeBase64(base64));
  });
}

/**
 * Parse PEM/DER trust material without network I/O or chain authentication.
 * When omitted, returns isolated DER copies of the built-in Mozilla root store.
 */
export function prepareTrustAnchors(caCertificates?: readonly (string | ByteInput)[]): Uint8Array[] {
  if (caCertificates === undefined && defaultAnchorRecords !== undefined) {
    const cachedCopies = defaultAnchorRecords.map((record) => record.der.slice());
    preparedAnchorCache.set(cachedCopies, defaultAnchorRecords);
    return cachedCopies;
  }
  if (caCertificates === undefined) {
    defaultAnchorRecords = DEFAULT_CA_INDEX.map((_, i) => defaultRecord(i));
    return prepareTrustAnchors();
  }
  const input = caCertificates;
  if (!Array.isArray(input)) throw new TypeError('caCertificates must be an array');
  if (!input.length) throw new RangeError('caCertificates must not be empty');
  if (input.length > MAX_ANCHORS) throw new RangeError('Too many trust anchor inputs');
  let inputBytes = 0;
  let totalDerBytes = 0;
  const records: ParsedCertRecord[] = [];
  for (const item of input) {
    if (typeof item === 'string') {
      inputBytes += item.length;
      if (inputBytes > MAX_TRUST_BYTES) throw new RangeError('Trust PEM input exceeds 2 MiB');
      const certs = decodePem(item);
      records.push(...certs);
      for (const record of certs) totalDerBytes += record.der.length;
    } else {
      const inputDer =
        item instanceof ArrayBuffer
          ? new Uint8Array(item)
          : ArrayBuffer.isView(item)
            ? new Uint8Array(item.buffer, item.byteOffset, item.byteLength)
            : Array.isArray(item)
              ? bytes(item)
              : null;
      if (!inputDer) throw new TypeError('Trust anchors must be PEM strings or DER byte views');
      const parsed = parseDer(inputDer);
      records.push(parsed);
      totalDerBytes += parsed.der.length;
    }
    if (records.length > MAX_ANCHORS || totalDerBytes > MAX_TRUST_BYTES) {
      throw new RangeError('Trust anchors exceed certificate count or byte budget');
    }
  }
  if (!records.length) throw new RangeError('No trust anchors were supplied');
  // Reuse fully validated records instead of parsing the same DER a second time.
  const copied = records.map((record) => record.der.slice());
  preparedAnchorCache.set(copied, records);
  return copied;
}

function extMap(cert: Certificate): Map<string, PkiExtension> {
  const map = new Map<string, PkiExtension>();
  if (cert.extensions !== undefined && !Array.isArray(cert.extensions)) {
    failCert('Malformed certificate extension list');
  }
  for (const ext of cert.extensions ?? []) {
    if (!ext || typeof ext.extnID !== 'string' || typeof ext.critical !== 'boolean') {
      failCert('Malformed certificate extension');
    }
    if (map.has(ext.extnID)) failCert(`Duplicate certificate extension ${ext.extnID}`);
    map.set(ext.extnID, ext);
    if (ext.critical && (!KNOWN_CRITICAL.has(ext.extnID) || !ext.parsedValue)) {
      failCert(`Unsupported critical certificate extension ${ext.extnID}`);
    }
  }
  return map;
}

function usage(
  exts: Map<string, PkiExtension>,
): { digitalSignature: boolean; keyCertSign: boolean } | null {
  const ext = exts.get(O.ku);
  if (!ext) return null;
  const block = (
    ext.parsedValue as { valueBlock?: { valueHex?: unknown; unusedBits?: unknown } } | undefined
  )?.valueBlock;
  if (!block || !(block.valueHex instanceof ArrayBuffer)) {
    failCert('Malformed keyUsage extension');
  }
  const bitBytes = new Uint8Array(block.valueHex);
  if (
    !bitBytes.length ||
    typeof block.unusedBits !== 'number' ||
    block.unusedBits < 0 ||
    block.unusedBits > 7
  ) {
    failCert('Malformed keyUsage bit string');
  }
  const has = (n: number): boolean =>
    n < bitBytes.length * 8 && Boolean((bitBytes[n >> 3] ?? 0) & (0x80 >> (n & 7)));
  return { digitalSignature: has(0), keyCertSign: has(5) };
}

function constraints(exts: Map<string, PkiExtension>): { ca: boolean; pathLen: number | null } {
  const ext = exts.get(O.bc);
  if (!ext) return { ca: false, pathLen: null };
  const v = ext.parsedValue as { cA?: unknown; pathLenConstraint?: unknown } | undefined;
  if (
    !v ||
    typeof v.cA !== 'boolean' ||
    (v.pathLenConstraint !== undefined &&
      (!Number.isInteger(v.pathLenConstraint) || (v.pathLenConstraint as number) < 0)) ||
    (v.pathLenConstraint !== undefined && !v.cA)
  ) {
    failCert('Malformed basicConstraints extension');
  }
  return {
    ca: v.cA,
    pathLen: (v.pathLenConstraint as number | undefined) ?? null,
  };
}

function extendedUsage(exts: Map<string, PkiExtension>): string[] | null {
  const ext = exts.get(O.eku);
  if (!ext) return null;
  const purposes = (ext.parsedValue as { keyPurposes?: unknown } | undefined)?.keyPurposes;
  if (
    !Array.isArray(purposes) ||
    !purposes.length ||
    purposes.some((p) => typeof p !== 'string')
  ) {
    failCert('Malformed extendedKeyUsage extension');
  }
  return purposes as string[];
}

function canonicalPositiveInteger(item: Asn1Schema | undefined): Uint8Array | null {
  if (
    !item ||
    item.idBlock?.tagClass !== 1 ||
    item.idBlock.tagNumber !== 2 ||
    item.idBlock.isConstructed
  ) {
    return null;
  }
  const raw = item.valueBlock.valueHexView;
  if (!raw || raw.length === 0) return null;
  const b0 = raw[0]!;
  if ((b0 & 0x80) !== 0) return null;
  if (raw.length === 1 && b0 === 0) return null;
  if (raw.length > 1 && b0 === 0 && (raw[1]! & 0x80) === 0) return null;
  return b0 === 0 ? raw.subarray(1) : raw;
}

function getRsaBits(cert: Certificate): number {
  const spki = new Uint8Array(cert.subjectPublicKeyInfo.toSchema().toBER(false));
  const root = fromBER(spki).result;
  const spkiFields = root.valueBlock.value;
  const bitString = spkiFields?.[1];
  if (
    !bitString ||
    bitString.idBlock?.tagClass !== 1 ||
    bitString.idBlock.tagNumber !== 3 ||
    bitString.idBlock.isConstructed ||
    bitString.valueBlock.unusedBits !== 0
  ) {
    return 0;
  }
  const bits = bitString.valueBlock.valueHexView;
  if (!bits || !bits.length) return 0;
  const parsed = fromBER(bits);
  if (
    parsed.offset !== bits.length ||
    parsed.offset < 0 ||
    parsed.result.idBlock?.tagClass !== 1 ||
    parsed.result.idBlock.tagNumber !== 16 ||
    !parsed.result.idBlock.isConstructed
  ) {
    return 0;
  }
  const canonicalKey = new Uint8Array(parsed.result.toBER(false));
  if (!sameDer(canonicalKey, bits)) return 0;
  const rsaFields = parsed.result.valueBlock.value;
  if (!rsaFields || rsaFields.length !== 2) return 0;
  const modulus = canonicalPositiveInteger(rsaFields[0]);
  const exponent = canonicalPositiveInteger(rsaFields[1]);
  if (!modulus || !exponent) return 0;
  const first = modulus[0]!;
  let zeros = 0;
  while (zeros < 8 && !(first & (0x80 >> zeros))) zeros++;
  return modulus.length * 8 - zeros;
}

function checkSignatureAlgorithm(cert: Certificate, isTrustAnchor: boolean): void {
  if (isTrustAnchor) return; // Trust anchors are local policy objects; their self-signature is not validated.
  const oid = cert.signatureAlgorithm.algorithmId;
  if (ALLOWED_SIG_OIDS.has(oid)) return;
  if (oid !== '1.2.840.113549.1.1.10') {
    failCert('Weak or unsupported certificate signature algorithm');
  }
  try {
    if (!cert.signatureAlgorithm.algorithmParams) {
      failCert('RSA-PSS signature parameters are missing');
    }
    const pss = new RSASSAPSSParams({ schema: cert.signatureAlgorithm.algorithmParams });
    const digestBytes = SHA2_OIDS.get(pss.hashAlgorithm.algorithmId);
    if (
      !digestBytes ||
      pss.maskGenAlgorithm.algorithmId !== '1.2.840.113549.1.1.8' ||
      !pss.maskGenAlgorithm.algorithmParams
    ) {
      failCert('RSA-PSS requires SHA-2 and MGF1');
    }
    const mgfHash = new AlgorithmIdentifier({ schema: pss.maskGenAlgorithm.algorithmParams });
    if (
      mgfHash.algorithmId !== pss.hashAlgorithm.algorithmId ||
      !Number.isInteger(pss.saltLength) ||
      pss.saltLength < digestBytes ||
      pss.trailerField !== 1
    ) {
      failCert('Weak or inconsistent RSA-PSS parameters');
    }
  } catch (cause) {
    if (cause instanceof EchProbeError) throw cause;
    failCert('Malformed RSA-PSS certificate parameters', cause);
  }
}

function validity(cert: Certificate, now: Date, isTrustAnchor = false): void {
  const start = cert.notBefore.value?.getTime();
  const end = cert.notAfter.value?.getTime();
  const timestamp = now.getTime();
  if (
    !Number.isFinite(start) ||
    !Number.isFinite(end) ||
    !Number.isFinite(timestamp) ||
    timestamp < start ||
    timestamp > end
  ) {
    failCert('Certificate is outside its validity period');
  }
  checkSignatureAlgorithm(cert, isTrustAnchor);
  if (cert.subjectPublicKeyInfo.algorithm.algorithmId === O.rsa && getRsaBits(cert) < 2048) {
    failCert('RSA public key is weaker than 2048 bits');
  }
}

function sanDns(exts: Map<string, PkiExtension>): string[] {
  const names = (exts.get(O.san)?.parsedValue as { altNames?: unknown } | undefined)?.altNames;
  if (!Array.isArray(names)) failCert('Leaf certificate has no usable subjectAltName');
  const dns: string[] = [];
  for (const n of names) {
    const entry = n as { type?: unknown; value?: unknown };
    if (entry.type === 2 && typeof entry.value === 'string') {
      dns.push(toAsciiLower(entry.value));
    }
  }
  if (!dns.length) failCert('Leaf certificate has no DNS subjectAltName');
  return dns;
}

function normalizeHost(value: string): string {
  if (
    typeof value !== 'string' ||
    !value ||
    value.length > 253 ||
    /[\x00- \x7f/\\:@]/.test(value)
  ) {
    throw new TypeError('serverName must be a DNS hostname');
  }
  const lowered = toAsciiLower(value);
  const host = lowered.endsWith('.') ? lowered.slice(0, -1) : lowered;
  if (
    !host ||
    host
      .split('.')
      .some(
        (label) =>
          !label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
      )
  ) {
    throw new TypeError('serverName must be a valid DNS hostname');
  }
  return host;
}

function matchDns(pattern: string, host: string): boolean {
  if (pattern === host) return true;
  if (!pattern.startsWith('*.')) return false;
  const suffix = pattern.slice(2);
  const prefix = host.slice(0, -(suffix.length + 1));
  return host.endsWith(`.${suffix}`) && prefix.length > 0 && !prefix.includes('.');
}

function validDnsConstraint(value: string): boolean {
  const domain = value.startsWith('.') ? value.slice(1) : value;
  return (
    domain.length <= 253 &&
    !domain.endsWith('.') &&
    domain
      .split('.')
      .every(
        (label) => label.length <= 63 && /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label),
      )
  );
}

interface SubtreeEntry {
  base?: { type?: unknown; value?: unknown };
  minimum?: unknown;
  maximum?: unknown;
}

function checkNameConstraints(path: ParsedCertRecord[], host: string): void {
  for (let issuerIndex = 1; issuerIndex < path.length; issuerIndex++) {
    const ext = extMap(path[issuerIndex]!.cert).get(O.nc);
    if (!ext) continue;
    const nc = ext.parsedValue as
      | { permittedSubtrees?: unknown; excludedSubtrees?: unknown }
      | undefined;
    if (
      !nc ||
      !Array.isArray(nc.permittedSubtrees ?? []) ||
      !Array.isArray(nc.excludedSubtrees ?? [])
    ) {
      failCert('Malformed nameConstraints extension');
    }
    const permitted = (nc.permittedSubtrees ?? []) as SubtreeEntry[];
    const excluded = (nc.excludedSubtrees ?? []) as SubtreeEntry[];
    if (!permitted.length && !excluded.length) failCert('Empty nameConstraints extension');
    for (const subtree of [...permitted, ...excluded]) {
      const value = subtree?.base?.value;
      if (
        subtree?.base?.type !== 2 ||
        typeof value !== 'string' ||
        !validDnsConstraint(value) ||
        (subtree.minimum !== undefined && subtree.minimum !== 0) ||
        subtree.maximum !== undefined
      ) {
        failCert('Unsupported nameConstraints subtree');
      }
    }
    const p = permitted.map((s) => toAsciiLower(s.base!.value as string));
    const e = excluded.map((s) => toAsciiLower(s.base!.value as string));
    const within = (name: string, base: string): boolean =>
      base.startsWith('.') ? name.endsWith(base) : name === base || name.endsWith(`.${base}`);
    const wildcardWithin = (pattern: string, base: string): boolean => {
      const suffix = pattern.slice(2);
      const b = base.startsWith('.') ? base.slice(1) : base;
      return suffix === b || suffix.endsWith(`.${b}`);
    };
    const wildcardMayIntersect = (pattern: string, base: string): boolean => {
      const suffix = pattern.slice(2);
      const b = base.startsWith('.') ? base.slice(1) : base;
      if (base.startsWith('.')) return suffix === b || suffix.endsWith(`.${b}`);
      return suffix === b || suffix.endsWith(`.${b}`) || b.endsWith(`.${suffix}`);
    };
    const dnsNames: string[] = [];
    for (const subordinate of path.slice(0, issuerIndex)) {
      const sans = extMap(subordinate.cert).get(O.san);
      if (!sans) continue;
      const alternatives = (sans.parsedValue as { altNames?: unknown } | undefined)?.altNames;
      if (!Array.isArray(alternatives)) failCert('Malformed subjectAltName under nameConstraints');
      for (const name of alternatives) {
        const entry = name as { type?: unknown; value?: unknown };
        if (entry.type !== 2 || typeof entry.value !== 'string') {
          failCert('Unsupported subjectAltName under nameConstraints');
        }
        dnsNames.push(toAsciiLower(entry.value));
      }
    }
    dnsNames.push(host);
    for (const name of dnsNames) {
      const wildcard = name.startsWith('*.');
      if (e.some((base) => (wildcard ? wildcardMayIntersect(name, base) : within(name, base)))) {
        failCert('DNS name is excluded by nameConstraints');
      }
      if (
        p.length &&
        !p.some((base) => (wildcard ? wildcardWithin(name, base) : within(name, base)))
      ) {
        failCert('DNS name is outside permitted nameConstraints');
      }
    }
  }
}

export async function validateCertificateChain(
  certificates: Uint8Array[],
  serverName: string,
  trustAnchors: Uint8Array[] | typeof DEFAULT_TRUST_ANCHORS,
): Promise<void> {
  if (
    !Array.isArray(certificates) ||
    !certificates.length ||
    certificates.length > MAX_CHAIN_CERTS ||
    certificates.some((c) => !(c instanceof Uint8Array))
  ) {
    throw new TypeError('certificates must be a non-empty bounded Uint8Array array');
  }
  const useDefault = trustAnchors === DEFAULT_TRUST_ANCHORS;
  if (
    !useDefault &&
    (!Array.isArray(trustAnchors) ||
      !trustAnchors.length ||
      trustAnchors.length > MAX_ANCHORS ||
      trustAnchors.some((c) => !(c instanceof Uint8Array)))
  ) {
    throw new TypeError('trustAnchors must be a bounded non-empty DER byte array');
  }
  if (
    certificates.reduce((sum, c) => sum + c.length, 0) > MAX_TRUST_BYTES ||
    (!useDefault && trustAnchors.reduce((sum, c) => sum + c.length, 0) > MAX_TRUST_BYTES)
  ) {
    throw new RangeError('Certificate chain or trust anchors exceed 2 MiB');
  }

  const host = normalizeHost(serverName);
  const decode = (der: Uint8Array): ParsedCertRecord => {
    try {
      return parseDer(der);
    } catch (cause) {
      failCert('Invalid certificate DER', cause);
    }
  };
  const supplied = certificates.map(decode);
  const customAnchors: Uint8Array[] | null = useDefault ? null : (trustAnchors as Uint8Array[]);
  const cachedAnchors = customAnchors === null ? undefined : preparedAnchorCache.get(customAnchors);
  const anchors: ParsedCertRecord[] =
    customAnchors === null
      ? []
      : cachedAnchors &&
          cachedAnchors.length === customAnchors.length &&
          cachedAnchors.every((record, i) => sameDer(record.der, customAnchors[i]!))
        ? cachedAnchors
        : customAnchors.map(decode);

  const now = new Date();
  const cryptoEngine = engine();
  const isTrusted = (record: ParsedCertRecord): boolean =>
    useDefault
      ? defaultContains(record.der)
      : anchors.some((anchor) => sameDer(anchor.der, record.der));

  function* issuers(issuer: RelativeDistinguishedNames): Generator<ParsedCertRecord> {
    yield* supplied.slice(1);
    if (useDefault) yield* defaultIssuers(issuer);
    else yield* anchors;
  }

  let attempts = 0;
  const buildPath = async (path: ParsedCertRecord[]): Promise<ParsedCertRecord[] | null> => {
    const current = path[path.length - 1]!;
    const isAnchor = isTrusted(current);
    validity(current.cert, now, isAnchor);
    const currentExts = extMap(current.cert);
    if (isAnchor) {
      const currentKu = usage(currentExts);
      if (!constraints(currentExts).ca || (currentKu && !currentKu.keyCertSign)) return null;
      return path;
    }
    if (path.length >= 12) return null;
    for (const candidate of issuers(current.cert.issuer)) {
      if (path.includes(candidate) || !current.cert.issuer.isEqual(candidate.cert.subject)) {
        continue;
      }
      if (++attempts > 64) failCert('Certificate path search limit exceeded');
      try {
        const issuerExts = extMap(candidate.cert);
        const issuerBc = constraints(issuerExts);
        const issuerKu = usage(issuerExts);
        if (!issuerBc.ca || (issuerKu && !issuerKu.keyCertSign)) continue;
        if (!(await current.cert.verify(candidate.cert, cryptoEngine))) continue;
        const built = await buildPath([...path, candidate]);
        if (built) return built;
      } catch (error) {
        if (error instanceof EchProbeError && error.code !== 'CERTIFICATE') throw error;
      }
    }
    return null;
  };

  const path = await buildPath([supplied[0]!]);
  if (!path) failCert('Unable to build certificate path to a configured local trust anchor');

  for (let i = 0; i < path.length; i++) {
    const item = path[i]!;
    const exts = extMap(item.cert);
    const anchor = isTrusted(item);
    validity(item.cert, now, anchor);
    if (i > 0) {
      const bc = constraints(exts);
      const ku = usage(exts);
      const eku = extendedUsage(exts);
      if (!bc.ca) failCert('Issuer certificate is not a CA');
      if (ku && !ku.keyCertSign) failCert('Issuer certificate keyUsage lacks keyCertSign');
      if (eku && !eku.includes(SERVER_AUTH) && !eku.includes(ANY_EXTENDED_KEY_USAGE)) {
        failCert('CA EKU does not permit serverAuth');
      }
      if (
        bc.pathLen !== null &&
        path
          .slice(1, i)
          .filter(
            (p) =>
              constraints(extMap(p.cert)).ca && !p.cert.subject.isEqual(p.cert.issuer),
          ).length > bc.pathLen
      ) {
        failCert('Certificate pathLenConstraint exceeded');
      }
    }
  }

  const leafExts = extMap(path[0]!.cert);
  const leafBc = constraints(leafExts);
  const leafKu = usage(leafExts);
  const leafEku = extendedUsage(leafExts);
  if (leafExts.has(O.nc)) failCert('Leaf certificate must not assert nameConstraints');
  if (leafBc.ca) failCert('Leaf certificate is marked as a CA');
  if (leafKu && !leafKu.digitalSignature) failCert('Leaf keyUsage lacks digitalSignature');
  if (leafEku && !leafEku.includes(SERVER_AUTH) && !leafEku.includes(ANY_EXTENDED_KEY_USAGE)) {
    failCert('Leaf EKU does not permit serverAuth');
  }
  if (!sanDns(leafExts).some((name) => matchDns(name, host))) {
    failHost('Leaf certificate DNS SAN does not match serverName');
  }
  checkNameConstraints(path, host);
}

/** Create a `ChainValidator` bound to either the lazy built-in Mozilla trust store or validated custom PEM/DER CAs. */
export function createChainValidator(
  caCertificates?: readonly (string | ByteInput)[],
): ChainValidator {
  const trustAnchors =
    caCertificates === undefined ? DEFAULT_TRUST_ANCHORS : prepareTrustAnchors(caCertificates);
  return (certificates, serverName) =>
    validateCertificateChain(certificates, serverName, trustAnchors);
}
