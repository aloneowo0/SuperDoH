/**
 * Pure zero-dependency ASN.1 DER X.509 SPKI extractor and TLS 1.3 CertificateVerify verifier.
 */

import { EchProbeError, equal, toBufferSource } from './bytes.js';

const U8 = Uint8Array;
const OID_RSA = new U8([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]);
const OID_EC = new U8([0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]);
const OID_P256 = new U8([0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]);
const OID_P384 = new U8([0x2b, 0x81, 4, 0, 0x22]);
const OID_P521 = new U8([0x2b, 0x81, 4, 0, 0x23]);
const OID_ED25519 = new U8([0x2b, 0x65, 0x70]);

// [tag, singleByte, valueStart, valueEnd, raw, val]
type Der = readonly [number, boolean, number, number, Uint8Array, Uint8Array];

function failDer(message = 'Invalid certificate DER', cause?: unknown): never {
  throw new EchProbeError(
    'CERTIFICATE_VERIFY',
    message,
    cause !== undefined ? { cause } : undefined,
  );
}

function readDer(d: Uint8Array, off: number, end: number): Der {
  if (off >= end) failDer();
  const first = d[off]!;
  let pos = off + 1;
  let single = true;
  if ((first & 31) === 31) {
    single = false;
    let num = 0;
    let n = 0;
    while (true) {
      if (pos >= end) failDer();
      const b = d[pos++]!;
      if ((n === 0 && b === 0x80) || ++n > 4) failDer();
      num = (num << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
    if (num < 31) failDer();
  }
  if (pos >= end) failDer();
  const lb = d[pos++]!;
  let len = lb;
  if (lb >= 0x80) {
    const octets = lb & 0x7f;
    if (lb === 0x80 || lb === 0xff || octets > 4 || octets > end - pos || d[pos] === 0) failDer();
    len = 0;
    for (let i = 0; i < octets; i++) len = len * 256 + d[pos + i]!;
    pos += octets;
    if (len < 0x80) failDer();
  }
  if (len > end - pos) failDer();
  const ve = pos + len;
  return [first, single, pos, ve, d.subarray(off, ve), d.subarray(pos, ve)];
}

function expectDer(d: Uint8Array, off: number, end: number, tag: number): Der {
  const el = readDer(d, off, end);
  if (!el[1] || el[0] !== tag) failDer();
  return el;
}

function checkInt(v: Uint8Array, posNonZero: boolean): void {
  const n = v.length;
  if (n === 0) failDer();
  const b0 = v[0]!;
  if (n > 1) {
    const b1 = v[1]!;
    if ((b0 === 0 && (b1 & 0x80) === 0) || (b0 === 0xff && (b1 & 0x80) !== 0)) failDer();
  }
  if (posNonZero && ((b0 & 0x80) !== 0 || (n === 1 && b0 === 0))) failDer();
}

function checkBits(v: Uint8Array): void {
  if (v.length < 1) failDer();
  const u = v[0]!;
  if (u > 7 || (u > 0 && (v.length < 2 || (v[v.length - 1]! & ((1 << u) - 1)) !== 0))) failDer();
}

function checkOid(v: Uint8Array): void {
  if (v.length < 1) failDer();
  for (let i = 0; i < v.length; ) {
    if (v[i] === 0x80) failDer();
    while (i < v.length) {
      const b = v[i++]!;
      if ((b & 0x80) === 0) break;
      if (i >= v.length) failDer();
    }
  }
}

function walkDer(d: Uint8Array, start: number, end: number, depth: number): void {
  if (depth > 32) failDer();
  for (let pos = start; pos < end; ) {
    const el = readDer(d, pos, end);
    if ((el[0] & 0x20) !== 0) {
      if ((el[0] & 0xc0) === 0 && (!el[1] || (el[0] !== 0x30 && el[0] !== 0x31))) failDer();
      walkDer(d, el[2], el[3], depth + 1);
    } else if (el[1]) {
      if (el[0] === 1 && (el[5].length !== 1 || (el[5][0] !== 0 && el[5][0] !== 0xff))) failDer();
      else if (el[0] === 2) checkInt(el[5], false);
      else if (el[0] === 3) checkBits(el[5]);
      else if (el[0] === 5 && el[5].length !== 0) failDer();
      else if (el[0] === 6) checkOid(el[5]);
    }
    pos = el[3];
  }
}

function parseAlgId(d: Uint8Array, el: Der): [Uint8Array, Der | undefined] {
  const oid = expectDer(d, el[2], el[3], 6);
  let params: Der | undefined;
  if (oid[3] < el[3]) {
    params = readDer(d, oid[3], el[3]);
    if (params[3] !== el[3]) failDer();
  }
  return [oid[5], params];
}

function extractSpki(der: Uint8Array): [Uint8Array, Uint8Array, Der | undefined, Uint8Array] {
  if (der.length === 0 || der.length > 65536) failDer();
  const cert = expectDer(der, 0, der.length, 0x30);
  if (cert[3] !== der.length) failDer();
  walkDer(der, cert[2], cert[3], 1);

  const tbs = expectDer(der, cert[2], cert[3], 0x30);
  const outerSig = expectDer(der, tbs[3], cert[3], 0x30);
  parseAlgId(der, outerSig);
  if (expectDer(der, outerSig[3], cert[3], 3)[3] !== cert[3]) failDer();

  let ver = 0;
  let next = readDer(der, tbs[2], tbs[3]);
  if (next[1] && next[0] === 0xa0) {
    const vi = expectDer(der, next[2], next[3], 2);
    if (vi[3] !== next[3] || vi[5].length !== 1 || (vi[5][0] !== 1 && vi[5][0] !== 2)) failDer();
    ver = vi[5][0];
    next = readDer(der, next[3], tbs[3]);
  }
  if (!next[1] || next[0] !== 2) failDer();
  checkInt(next[5], false);
  const tbsSig = expectDer(der, next[3], tbs[3], 0x30);
  if (!equal(tbsSig[4], outerSig[4])) failDer('Certificate signature algorithms differ');
  const issuer = expectDer(der, tbsSig[3], tbs[3], 0x30);
  const validity = expectDer(der, issuer[3], tbs[3], 0x30);
  const subject = expectDer(der, validity[3], tbs[3], 0x30);
  const spki = expectDer(der, subject[3], tbs[3], 0x30);

  for (let pos = spki[3], last = 0; pos < tbs[3]; ) {
    const opt = readDer(der, pos, tbs[3]);
    if (!opt[1] || opt[0] <= last) failDer();
    if (opt[0] === 0x81 || opt[0] === 0x82) {
      if (ver < 1) failDer();
      checkBits(opt[5]);
    } else if (opt[0] === 0xa3) {
      if (ver < 2 || expectDer(der, opt[2], opt[3], 0x30)[3] !== opt[3]) failDer();
    } else failDer();
    last = opt[0];
    pos = opt[3];
  }

  const spkiAlg = expectDer(der, spki[2], spki[3], 0x30);
  const [oid, params] = parseAlgId(der, spkiAlg);
  const bits = expectDer(der, spkiAlg[3], spki[3], 3);
  if (bits[3] !== spki[3] || bits[5][0] !== 0 || bits[5].length < 2) failDer();
  return [spki[4], oid, params, bits[5].subarray(1)];
}

function checkRsaBits(keyBytes: Uint8Array): void {
  const seq = expectDer(keyBytes, 0, keyBytes.length, 0x30);
  if (seq[3] !== keyBytes.length) failDer();
  const modEl = expectDer(keyBytes, seq[2], seq[3], 2);
  const expEl = expectDer(keyBytes, modEl[3], seq[3], 2);
  if (expEl[3] !== seq[3]) failDer();
  checkInt(modEl[5], true);
  checkInt(expEl[5], true);
  const mod = modEl[5][0] === 0 ? modEl[5].subarray(1) : modEl[5];
  let zeros = 0;
  while (zeros < 8 && (mod[0]! & (0x80 >> zeros)) === 0) zeros++;
  if (mod.length * 8 - zeros < 2048) failDer('RSA public key is weaker than 2048 bits');
}

function ecdsaDerToRaw(sig: Uint8Array, width: number): Uint8Array<ArrayBuffer> {
  const seq = expectDer(sig, 0, sig.length, 0x30);
  if (seq[3] !== sig.length) failDer('ECDSA signature is not canonical DER');
  const r = expectDer(sig, seq[2], seq[3], 2);
  const s = expectDer(sig, r[3], seq[3], 2);
  if (s[3] !== seq[3]) failDer('ECDSA signature must contain two integers');
  const out = new U8(width * 2);
  for (let i = 0; i < 2; i++) {
    let p = i === 0 ? r[5] : s[5];
    checkInt(p, true);
    if (p[0] === 0) p = p.subarray(1);
    if (p.length > width) failDer('Oversized ECDSA signature integer');
    out.set(p, i * width + width - p.length);
  }
  return out;
}

const ECDSA_CFG: Readonly<Record<number, readonly [string, string, number, Uint8Array]>> = {
  0x0403: ['P-256', 'SHA-256', 32, OID_P256],
  0x0503: ['P-384', 'SHA-384', 48, OID_P384],
  0x0603: ['P-521', 'SHA-512', 66, OID_P521],
};
const RSA_CFG: Readonly<Record<number, readonly [string, number]>> = {
  0x0804: ['SHA-256', 32],
  0x0805: ['SHA-384', 48],
  0x0806: ['SHA-512', 64],
};

/** Verify a TLS 1.3 CertificateVerify signature directly against the leaf X.509 certificate DER. */
export async function verifyCertificateVerify(
  leafDer: Uint8Array,
  scheme: number,
  signature: Uint8Array,
  signedData: Uint8Array,
): Promise<true> {
  if (!(leafDer instanceof U8) || !(signature instanceof U8) || !(signedData instanceof U8)) {
    throw new TypeError('CertificateVerify inputs must be Uint8Array');
  }
  try {
    const [spkiRaw, oid, params, keyBytes] = extractSpki(leafDer);
    let importAlg: AlgorithmIdentifier | EcKeyImportParams | RsaHashedImportParams;
    let verifyAlg: AlgorithmIdentifier | EcdsaParams | RsaPssParams;
    let sig: Uint8Array = signature;
    const ec = ECDSA_CFG[scheme];
    const rsa = RSA_CFG[scheme];

    if (ec !== undefined) {
      if (!equal(oid, OID_EC)) failDer('ECDSA scheme does not match public key');
      if (params === undefined || !params[1] || params[0] !== 6 || !equal(params[5], ec[3])) {
        failDer('ECDSA curve does not match scheme');
      }
      sig = ecdsaDerToRaw(signature, ec[2]);
      importAlg = { name: 'ECDSA', namedCurve: ec[0] };
      verifyAlg = { name: 'ECDSA', hash: ec[1] };
    } else if (rsa !== undefined) {
      if (!equal(oid, OID_RSA)) failDer('TLS rsa_pss_rsae scheme requires rsaEncryption SPKI');
      if (params !== undefined && (!params[1] || params[0] !== 5 || params[5].length !== 0)) {
        failDer();
      }
      checkRsaBits(keyBytes);
      importAlg = { name: 'RSA-PSS', hash: rsa[0] };
      verifyAlg = { name: 'RSA-PSS', saltLength: rsa[1] };
    } else if (scheme === 0x0807) {
      if (!equal(oid, OID_ED25519) || params !== undefined || keyBytes.length !== 32) {
        failDer('Ed25519 scheme does not match public key');
      }
      importAlg = verifyAlg = { name: 'Ed25519' };
    } else {
      failDer(`Unsupported TLS signature scheme 0x${Number(scheme).toString(16)}`);
    }

    const subtle = crypto.subtle;
    const key = await subtle.importKey('spki', toBufferSource(spkiRaw), importAlg, false, [
      'verify',
    ]);
    if (!(await subtle.verify(verifyAlg, key, toBufferSource(sig), toBufferSource(signedData)))) {
      failDer('CertificateVerify signature is invalid');
    }
    return true;
  } catch (cause) {
    if (cause instanceof EchProbeError) {
      if (cause.code === 'CERTIFICATE') failDer(cause.message, cause);
      throw cause;
    }
    failDer('CertificateVerify signature verification failed', cause);
  }
}
