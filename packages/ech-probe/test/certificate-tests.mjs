import { prepareTrustAnchors, validateCertificateChain } from '../dist/certificate.js';
import { verifyCertificateVerify } from '../dist/spki.js';
import { check, decode, rejects } from './support.mjs';

function rawToDer(raw, width = raw.length / 2) {
  const lengthBytes = (n) => (n < 128 ? [n] : [0x81, n]);
  const integer = (bytes) => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    const body = bytes.subarray(start);
    const pad = body[0] & 0x80 ? new Uint8Array([0]) : new Uint8Array();
    const value = new Uint8Array(pad.length + body.length);
    value.set(pad);
    value.set(body, pad.length);
    return new Uint8Array([2, ...lengthBytes(value.length), ...value]);
  };
  const r = integer(raw.subarray(0, width));
  const s = integer(raw.subarray(width, width * 2));
  const body = new Uint8Array([...r, ...s]);
  return new Uint8Array([0x30, ...lengthBytes(body.length), ...body]);
}

export async function runCertificateTests(fixture) {
  let passed = 0;
  const test = async (name, fn) => {
    try {
      await fn();
      passed++;
    } catch (error) {
      throw new Error(`${name}: ${error?.message ?? String(error)}`, { cause: error });
    }
  };

  const leaf = decode(fixture.leafDerBase64);
  const chain = fixture.chainDerBase64.map(decode);

  await test('valid custom trust chain', async () => {
    const anchors = prepareTrustAnchors([fixture.rootPem]);
    check(anchors.length === 1, 'expected one root');
    await validateCertificateChain(chain, 'example.test', anchors);
    await validateCertificateChain(chain, 'service.example', anchors);
    await validateCertificateChain(chain, 'a.example.test', anchors);
  });

  await test('trust anchor preparation copies input and exposes static defaults', async () => {
    const source = decode(fixture.rootPem.replace(/-----[^-]+-----/g, '').replace(/\s/g, ''));
    const anchors = prepareTrustAnchors([source]);
    check(anchors.length === 1 && anchors[0] !== source, 'DER anchor was not copied');
    source.fill(0);
    await validateCertificateChain(chain, 'example.com', anchors);
    const defaults = prepareTrustAnchors();
    check(defaults.length > 50 && defaults.every((v) => v instanceof Uint8Array && v.length > 0), 'default static roots missing');
  });

  await test('PEM bundles and bounded DER views preserve bytes and independent ownership', async () => {
    const expected = decode(fixture.rootPem.replace(/-----[^-]+-----/g, '').replace(/\s/g, ''));
    const padded = new Uint8Array(expected.length + 4);
    padded.set(expected, 2);
    const forms = [
      fixture.rootPem,
      expected.slice().buffer,
      new DataView(padded.buffer, 2, expected.length),
      Array.from(expected),
    ];
    for (const form of forms) {
      const anchors = prepareTrustAnchors([form]);
      check(
        anchors.length === 1 &&
          anchors[0].length === expected.length &&
          anchors[0].every((b, i) => b === expected[i]),
        'trust representation changed DER bytes',
      );
      await validateCertificateChain(chain, 'example.test', anchors);
    }
    const bundled = prepareTrustAnchors([fixture.rootPem + '\n' + fixture.rootPem]);
    check(bundled.length === 2 && bundled[0] !== bundled[1], 'PEM bundle did not preserve separate outputs');
    bundled[0].fill(0);
    check(bundled[1].every((b, i) => b === expected[i]), 'bundle output arrays alias');
  });

  await test('mutated prepared anchors cannot reuse cached trust and later preparations remain valid', async () => {
    const source = decode(fixture.rootPem.replace(/-----[^-]+-----/g, '').replace(/\s/g, ''));
    const anchors = prepareTrustAnchors([source]);
    source.fill(0);
    await validateCertificateChain(chain, 'example.test', anchors);
    anchors[0].fill(0);
    await rejects(() => validateCertificateChain(chain, 'example.test', anchors), 'CERTIFICATE');
    await validateCertificateChain(chain, 'example.test', prepareTrustAnchors([fixture.rootPem]));
    const defaults = prepareTrustAnchors();
    const first = defaults[0].slice();
    defaults[0].fill(0);
    defaults.pop();
    const fresh = prepareTrustAnchors();
    check(
      fresh.length > 50 && fresh[0].every((b, i) => b === first[i]),
      'default trust cache was mutable through returned arrays',
    );
  });

  await test('unrecognized trust handles cannot select built-in trust', async () => {
    for (const value of [{}, Object.freeze({}), null, { certificates: [] }]) {
      try {
        await validateCertificateChain(chain, 'example.test', value);
        throw new Error('Expected invalid trust handle');
      } catch (error) {
        check(error instanceof TypeError, 'unrecognized trust handle was not rejected');
      }
    }
  });

  await test('empty and malformed anchors throw synchronously', async () => {
    for (const value of [[], ['not PEM'], [new Uint8Array()], ['-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----']]) {
      try {
        prepareTrustAnchors(value);
        throw new Error('Expected invalid trust anchors');
      } catch (error) {
        check(error instanceof TypeError || error instanceof RangeError, `unexpected error ${error}`);
      }
    }
  });

  await test('SAN matching and wildcard depth', async () => {
    const anchors = prepareTrustAnchors([fixture.rootPem]);
    await validateCertificateChain(chain, 'a.example.test', anchors);
    for (const host of ['bad.example', 'deep.a.example.test', 'example.test.evil', '192.0.2.1', 'not-used.example']) {
      await rejects(() => validateCertificateChain(chain, host, anchors), 'HOSTNAME');
    }
  });

  await test('missing intermediate and untrusted root fail closed', async () => {
    await rejects(() => validateCertificateChain(chain, 'example.test', prepareTrustAnchors()), 'CERTIFICATE');
    await rejects(() => validateCertificateChain([leaf], 'example.test', prepareTrustAnchors([fixture.rootPem])), 'CERTIFICATE');
  });

  await test('rejects invalid CA EKU, pathLen, nameConstraints, critical extensions, weak RSA and SHA-1', async () => {
    const anchors = prepareTrustAnchors([fixture.rootPem]);
    for (const [_name, value] of Object.entries(fixture.negativeChains)) {
      const badChain = value.chainDerBase64.map(decode);
      await rejects(() => validateCertificateChain(badChain, 'example.test', anchors), 'CERTIFICATE');
    }
  });

  await test('leading-dot nameConstraints exclude the apex, allow matching subdomains, and reject leaf NC', async () => {
    const cases = fixture.nameConstraintCases;
    const anchors = prepareTrustAnchors([cases.rootPem]);
    await validateCertificateChain(cases.subdomainChainDerBase64.map(decode), 'a.example.test', anchors);
    await rejects(() => validateCertificateChain(cases.apexChainDerBase64.map(decode), 'example.test', anchors), 'CERTIFICATE');
    await rejects(() => validateCertificateChain(cases.leafConstraintChainDerBase64.map(decode), 'example.test', anchors), 'CERTIFICATE');
    await rejects(() => validateCertificateChain(cases.invalidDnsConstraintChainDerBase64.map(decode), 'a.example.test', anchors), 'CERTIFICATE');
  });

  await test('rejects oversized trust-anchor arrays and oversized PEM before parsing', async () => {
    const rootDer = decode(fixture.chainDerBase64[1]);
    try {
      prepareTrustAnchors(Array.from({ length: 513 }, () => rootDer));
      throw new Error('Expected anchor count limit');
    } catch (error) {
      check(error instanceof RangeError, 'anchor count limit did not throw RangeError');
    }
    try {
      prepareTrustAnchors(['x'.repeat(2 * 1024 * 1024 + 1)]);
      throw new Error('Expected PEM input limit');
    } catch (error) {
      check(error instanceof RangeError, 'PEM budget did not throw RangeError');
    }
  });

  await test('malformed and trailing DER are rejected', async () => {
    const roots = prepareTrustAnchors([fixture.rootPem]);
    await rejects(() => validateCertificateChain([new Uint8Array([0x30, 0]), chain[1]], 'example.test', roots));
    const trailing = new Uint8Array(leaf.length + 1);
    trailing.set(leaf);
    await rejects(() => validateCertificateChain([trailing, chain[1]], 'example.test', roots));
  });

  await test('CertificateVerify (zero-PKI spki.ts) checks ECDSA, tampering, scheme mismatch, and canonical DER', async () => {
    const pkcs8 = decode(fixture.leafPrivateKeyPkcs8Base64);
    const data = new TextEncoder().encode('TLS 1.3, server CertificateVerify test');
    const key = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const der = rawToDer(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data)));
    check(await verifyCertificateVerify(leaf, 0x0403, der, data), 'valid signature rejected');

    const changed = data.slice();
    changed[0] ^= 1;
    await rejects(() => verifyCertificateVerify(leaf, 0x0403, der, changed), 'CERTIFICATE_VERIFY');
    await rejects(() => verifyCertificateVerify(leaf, 0x0503, der, data), 'CERTIFICATE_VERIFY');
    await rejects(() => verifyCertificateVerify(leaf, 0x9999, der, data), 'CERTIFICATE_VERIFY');

    // Canonical DER negative checks on ECDSA signature & outer leaf DER
    const nonCanonicalEcdsa = [
      new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]), // r = 0
      new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]), // negative r
      new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]), // redundant leading 0x00
      new Uint8Array([...der, 0x00]), // trailing byte after ECDSA SEQUENCE
      new Uint8Array([0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]), // non-minimal length encoding
    ];
    for (const badSig of nonCanonicalEcdsa) {
      await rejects(() => verifyCertificateVerify(leaf, 0x0403, badSig, data), 'CERTIFICATE_VERIFY');
    }

    // Trailing byte on leaf certificate DER rejected by spki.ts
    const trailingLeaf = new Uint8Array(leaf.length + 1);
    trailingLeaf.set(leaf);
    await rejects(() => verifyCertificateVerify(trailingLeaf, 0x0403, der, data), 'CERTIFICATE_VERIFY');

    // Weak RSA (< 2048-bit) leaf rejected by spki.ts even without PKI chain check
    const weakRsaCase = fixture.negativeChains?.weakRsa;
    if (weakRsaCase?.chainDerBase64?.[0]) {
      const weakLeaf = decode(weakRsaCase.chainDerBase64[0]);
      await rejects(() => verifyCertificateVerify(weakLeaf, 0x0804, new Uint8Array(128), data), 'CERTIFICATE_VERIFY');
    }
  });

  await test('audit regressions: spki.ts OID byte-0/INTEGER/BER-constructed DER and certificate.ts 0x00-padded RSA bypass', async () => {
    const derLen = (n) => (n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >>> 8, n & 255]);
    const tlv = (tag, body) => new Uint8Array([tag, ...derLen(body.length), ...body]);
    const concatAll = (...parts) => {
      const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
      let off = 0;
      for (const p of parts) { out.set(p, off); off += p.length; }
      return out;
    };

    // Export real P-256 SPKI matching fixture.leafPrivateKeyPkcs8Base64
    const pkcs8 = decode(fixture.leafPrivateKeyPkcs8Base64);
    const privKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const data = new TextEncoder().encode('TLS 1.3 spki.ts regression test');
    const validSig = rawToDer(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privKey, data)));

    // Locate the SPKI SEQUENCE inside the real leaf cert (starts with EC OID 1.2.840.10045.2.1: 06 07 2a 86 48 ce 3d 02 01)
    const ecOid = [0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let oidIdx = -1;
    for (let i = 0; i <= leaf.length - ecOid.length; i++) {
      if (ecOid.every((b, j) => leaf[i + j] === b)) { oidIdx = i; break; }
    }
    check(oidIdx > 4, 'EC OID not found in fixture leaf');
    // SPKI is SEQUENCE { SEQUENCE { ecOid, p256Oid }, BIT STRING (65 bytes) } = 91 bytes starting 4 bytes before ecOid
    const spkiStart = oidIdx - 4;
    check(leaf[spkiStart] === 0x30, 'unexpected SPKI tag');
    const spkiBytes = leaf.subarray(spkiStart, spkiStart + 2 + leaf[spkiStart + 1]);

    const sha256EcdsaAlg = tlv(0x30, tlv(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])));
    const makeSynthCert = (extraTbsElement) => {
      const version = tlv(0xa0, tlv(0x02, new Uint8Array([2]))); // v3
      const serial = tlv(0x02, new Uint8Array([1]));
      const emptyName = tlv(0x30, new Uint8Array(0));
      const utc = (s) => tlv(0x17, new TextEncoder().encode(s));
      const validity = tlv(0x30, concatAll(utc('250101000000Z'), utc('350101000000Z')));
      const extWrapper = extraTbsElement ? tlv(0xa3, tlv(0x30, extraTbsElement)) : new Uint8Array(0);
      const tbs = tlv(0x30, concatAll(version, serial, sha256EcdsaAlg, emptyName, validity, emptyName, spkiBytes, extWrapper));
      const sigVal = tlv(0x03, new Uint8Array([0x00, 0x01]));
      return tlv(0x30, concatAll(tbs, sha256EcdsaAlg, sigVal));
    };

    // 1. Valid OID 2.16305 ([0x81, 0x80, 0x01] - middle 0x80 in first VLQ subidentifier) MUST be accepted!
    const validOidExt = tlv(0x30, concatAll(tlv(0x06, new Uint8Array([0x81, 0x80, 0x01])), tlv(0x04, new Uint8Array([0x05, 0x00]))));
    check(await verifyCertificateVerify(makeSynthCert(validOidExt), 0x0403, validSig, data), 'valid OID 2.16305 was wrongly rejected');

    // 2. Malformed first-subidentifier OIDs ([0x80], [0x80, 0x01]) MUST be rejected!
    for (const badOid of [new Uint8Array([0x80]), new Uint8Array([0x80, 0x01])]) {
      const ext = tlv(0x30, concatAll(tlv(0x06, badOid), tlv(0x04, new Uint8Array([0x05, 0x00]))));
      await rejects(() => verifyCertificateVerify(makeSynthCert(ext), 0x0403, validSig, data), 'CERTIFICATE_VERIFY');
    }

    // 3. Non-canonical INTEGER (0x02 0x02 0x00 0x01) in TBS MUST be rejected!
    const nonCanonIntExt = tlv(0x30, concatAll(tlv(0x06, new Uint8Array([0x55, 0x1d, 0x13])), tlv(0x02, new Uint8Array([0x00, 0x01]))));
    await rejects(() => verifyCertificateVerify(makeSynthCert(nonCanonIntExt), 0x0403, validSig, data), 'CERTIFICATE_VERIFY');

    // 4. BER constructed OCTET STRING (tag 0x24) in TBS MUST be rejected!
    const berConstructedExt = tlv(0x30, concatAll(tlv(0x06, new Uint8Array([0x55, 0x1d, 0x13])), tlv(0x24, tlv(0x04, new Uint8Array([0x41])))));
    await rejects(() => verifyCertificateVerify(makeSynthCert(berConstructedExt), 0x0403, validSig, data), 'CERTIFICATE_VERIFY');

    // 5. certificate.ts getRsaBits: forged 0x00-padded 1024-bit RSA key (257-byte modulus starting with 129 leading zeros) MUST fail CERTIFICATE (< 2048 bits)
    const paddedMod = new Uint8Array(257);
    paddedMod[129] = 0x80;
    paddedMod[256] = 0x01;
    const forgedRsaPubKey = tlv(0x30, concatAll(tlv(0x02, paddedMod), tlv(0x02, new Uint8Array([0x01, 0x00, 0x01]))));
    const rsaAlg = tlv(0x30, concatAll(tlv(0x06, new Uint8Array([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01])), tlv(0x05, new Uint8Array(0))));
    const forgedSpki = tlv(0x30, concatAll(rsaAlg, tlv(0x03, concatAll(new Uint8Array([0x00]), forgedRsaPubKey))));
    const cn = tlv(0x30, tlv(0x31, tlv(0x30, concatAll(tlv(0x06, new Uint8Array([0x55, 0x04, 0x03])), tlv(0x13, new TextEncoder().encode('forged.test'))))));
    const utc = (s) => tlv(0x17, new TextEncoder().encode(s));
    const validity = tlv(0x30, concatAll(utc('250101000000Z'), utc('350101000000Z')));
    const forgedTbs = tlv(0x30, concatAll(tlv(0xa0, tlv(0x02, new Uint8Array([2]))), tlv(0x02, new Uint8Array([1])), sha256EcdsaAlg, cn, validity, cn, forgedSpki));
    const forgedCert = tlv(0x30, concatAll(forgedTbs, sha256EcdsaAlg, tlv(0x03, new Uint8Array([0x00, 0x01]))));
    const forgedAnchors = prepareTrustAnchors([forgedCert]);
    await rejects(() => validateCertificateChain([forgedCert], 'forged.test', forgedAnchors), 'CERTIFICATE');
  });

  await test('CertificateVerify (zero-PKI spki.ts) tests P-384, P-521, RSA-PSS SHA-2 and Ed25519', async () => {
    const data = new TextEncoder().encode('TLS 1.3 CertificateVerify variant test');
    for (const item of fixture.signatureVariants) {
      const leafVariant = decode(item.leafDerBase64);
      const pkcs8 = decode(item.privateKeyPkcs8Base64);
      if (item.name === 'p384' || item.name === 'p521') {
        const curve = item.name === 'p384' ? 'P-384' : 'P-521';
        const hash = item.name === 'p384' ? 'SHA-384' : 'SHA-512';
        const width = item.name === 'p384' ? 48 : 66;
        const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'ECDSA', namedCurve: curve }, false, ['sign']);
        const signature = rawToDer(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash }, privateKey, data)), width);
        check(await verifyCertificateVerify(leafVariant, item.scheme, signature, data), `${item.name} CV rejected`);
        const altered = data.slice();
        altered[0] ^= 1;
        await rejects(() => verifyCertificateVerify(leafVariant, item.scheme, signature, altered), 'CERTIFICATE_VERIFY');
      } else if (item.name === 'rsa') {
        for (const [scheme, hash, saltLength] of [
          [0x0804, 'SHA-256', 32],
          [0x0805, 'SHA-384', 48],
          [0x0806, 'SHA-512', 64],
        ]) {
          const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'RSA-PSS', hash }, false, ['sign']);
          const signature = new Uint8Array(await crypto.subtle.sign({ name: 'RSA-PSS', saltLength }, privateKey, data));
          check(await verifyCertificateVerify(leafVariant, scheme, signature, data), `RSA-PSS ${hash} CV rejected`);
          const altered = data.slice();
          altered[0] ^= 1;
          await rejects(() => verifyCertificateVerify(leafVariant, scheme, signature, altered), 'CERTIFICATE_VERIFY');
        }
      } else if (item.name === 'ed25519') {
        const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
        const signature = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, privateKey, data));
        check(await verifyCertificateVerify(leafVariant, item.scheme, signature, data), 'Ed25519 CV rejected');
        const altered = data.slice();
        altered[0] ^= 1;
        await rejects(() => verifyCertificateVerify(leafVariant, item.scheme, signature, altered), 'CERTIFICATE_VERIFY');
      }
    }
  });

  return { passed, failed: 0, total: passed };
}
