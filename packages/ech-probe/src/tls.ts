import {
  Cursor,
  EMPTY_BYTES,
  EchProbeError,
  bytes,
  concat,
  equal,
  extension,
  extensions,
  fail,
  handshake,
  random,
  record,
  toBufferSource,
  u16,
  u24,
  vector,
} from './bytes.js';
import { parseEchConfigList } from './config.js';
import {
  type ApplicationKeys,
  type HandshakeKeys,
  applicationKeys,
  finishedVerifyData,
  handshakeKeys,
  hash,
  nonce,
  verifyFinished,
} from './crypto.js';
import { verifyCertificateVerify } from './spki.js';
import type { ByteInput, ChainValidator, ParsedEchConfigList } from './types.js';

const U8 = Uint8Array;
const ENCODER = new TextEncoder();
const HRR = new U8([
  0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
  0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
  0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
  0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]);
const CV_SCHEMES = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807] as const;
const CERT_SCHEMES = [...CV_SCHEMES, 0x0401, 0x0501, 0x0601] as const;

function bad(m: string): never {
  fail('MALFORMED', m);
}
function unsup(m: string): never {
  fail('UNSUPPORTED', m);
}
function badFin(m: string): never {
  fail('FINISHED', m);
}
function badCv(m: string): never {
  fail('CERTIFICATE_VERIFY', m);
}

function u16List(values: readonly number[]): Uint8Array<ArrayBuffer> {
  const out = new U8(values.length * 2);
  for (let i = 0; i < values.length; i++) {
    const v = values[i]!;
    out[i * 2] = (v >>> 8) & 255;
    out[i * 2 + 1] = v & 255;
  }
  return out;
}

const EXT_SIGALGS = extension(13, vector(u16List(CV_SCHEMES)));
const EXT_SIGALGS_CERT = extension(50, vector(u16List(CERT_SCHEMES)));
const EXT_VERSIONS = extension(43, new U8([2, 3, 4]));
const LEGACY_VER = new U8([3, 3]);
const SID_32 = new U8([32]);
const CIPHERS = vector(u16(0x1301));
const COMP_NONE = new U8([1, 0]);
const ZERO = new U8([0]);
const ONE = new U8([1]);
const TLS13 = new U8([3, 4]);
const HS_INNER = new U8([22]);
const EMPTY_CERT = handshake(11, concat(ZERO, u24(0)));
const ECH_ALERT = new U8([2, 121, 21]);
const CV_PREFIX = concat(new U8(64).fill(0x20), ENCODER.encode('TLS 1.3, server CertificateVerify'), ZERO);

export interface ClientHello {
  key: CryptoKeyPair;
  group: 29 | 23;
  publicKey: Uint8Array<ArrayBuffer>;
  sessionId: Uint8Array<ArrayBuffer>;
  message: Uint8Array<ArrayBuffer>;
  alpn: Uint8Array[];
  serverName: string;
  wire: Uint8Array<ArrayBuffer>;
}

export interface TlsProbeOptions {
  verifyCertificate?: boolean | undefined;
  serverName?: string | undefined;
  chainValidator?: ChainValidator | undefined;
}

export interface TlsReadiness {
  ready: true;
  result: ParsedEchConfigList | null;
  authenticated: boolean;
}

export interface TlsFinishResult {
  records: Uint8Array<ArrayBuffer>[];
  result: ParsedEchConfigList | null;
  authenticated: boolean;
}

// Internal state (short keys allow compact bundling without exposing internal structure)
interface State {
  h: ClientHello | null;
  alpn: Uint8Array[];
  max: number;
  v: boolean;
  sni: string;
  cv: ChainValidator | undefined;
  rec: Uint8Array;
  msg: Uint8Array;
  ss: bigint;
  cs: bigint;
  as: bigint;
  k: HandshakeKeys | null;
  a: ApplicationKeys | null;
  t: Uint8Array<ArrayBuffer>;
  st: number; // 0=sh, 1=ee, 2=cert-or-req, 3=cert, 4=cv, 5=sf, 6=done
  rc: boolean;
  rs: number[] | null;
  leaf: Uint8Array<ArrayBuffer> | null;
  res: ParsedEchConfigList | null;
  rdy: boolean;
  dsp: boolean;
  fin: boolean;
}

export async function createClientHello(
  hostname: string,
  protocols: readonly string[] = [],
): Promise<ClientHello> {
  const subtle = crypto.subtle;
  let key: CryptoKeyPair;
  let group: 29 | 23;
  try {
    key = (await subtle.generateKey('X25519', false, ['deriveBits'])) as CryptoKeyPair;
    group = 29;
  } catch (error) {
    if (!(error instanceof Error) || error.name !== 'NotSupportedError') throw error;
    key = (await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, [
      'deriveBits',
    ])) as CryptoKeyPair;
    group = 23;
  }

  const publicKey = new U8(await subtle.exportKey('raw', key.publicKey));
  const sessionId = random(32);
  const alpn = protocols.map((p) => ENCODER.encode(p));
  const exts: Uint8Array[] = [
    extension(0, vector(concat(ZERO, vector(ENCODER.encode(hostname))))),
    extension(10, vector(u16(group))),
    EXT_SIGALGS,
    EXT_SIGALGS_CERT,
    EXT_VERSIONS,
    extension(51, vector(concat(u16(group), vector(publicKey)))),
  ];

  if (alpn.length > 0) {
    exts.push(extension(16, vector(concat(...alpn.map((p) => concat(new U8([p.length]), p))))));
  }
  exts.push(
    extension(
      0xfe0d,
      concat(ZERO, u16(1), u16(1), random(1), vector(random(32)), vector(random(128))),
    ),
  );

  const message = handshake(
    1,
    concat(LEGACY_VER, random(32), SID_32, sessionId, CIPHERS, COMP_NONE, vector(concat(...exts))),
  );
  return {
    key,
    group,
    publicKey,
    sessionId,
    message,
    alpn,
    serverName: hostname,
    wire: record(22, message),
  };
}

function failAlert(data: Uint8Array): never {
  if (data.length !== 2 || (data[0] !== 1 && data[0] !== 2)) bad('Invalid TLS alert');
  fail('TLS_ALERT', `TLS alert ${data[1]} (level ${data[0]})`);
}

function readSchemes(data: Uint8Array): number[] {
  const c = new Cursor(data);
  const s = new Cursor(c.vec16View());
  c.end();
  if (s.remaining === 0 || (s.remaining & 1) !== 0) bad('Invalid signature_algorithms');
  const out: number[] = [];
  while (s.remaining > 0) out.push(s.uint16());
  return out;
}

async function encryptRec(
  key: CryptoKey,
  iv: Uint8Array,
  seq: bigint,
  plain: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const n = plain.length + 16;
  const hdr = new U8([23, 3, 3, (n >>> 8) & 255, n & 255]);
  const ct = new U8(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce(iv, seq), additionalData: hdr, tagLength: 128 },
      key,
      toBufferSource(plain),
    ),
  );
  return concat(hdr, ct);
}

async function onServerHello(s: State, message: Uint8Array): Promise<void> {
  const h = s.h;
  if (h === null) bad('Unexpected ServerHello');
  const c = new Cursor(message.subarray(4));
  if (c.uint16() !== 0x0303) bad('Invalid ServerHello version');
  if (equal(c.view(32), HRR)) unsup('HelloRetryRequest unsupported');
  if (!equal(c.vec8(), h.sessionId)) bad('Session ID mismatch');
  if (c.uint16() !== 0x1301) unsup('Unsupported cipher suite');
  if (c.uint8() !== 0) bad('Unexpected compression');
  const exts = extensions(c.vec16View());
  c.end();
  const ver = exts.get(43);
  const ks = exts.get(51);
  if (exts.size !== 2 || ver === undefined || ks === undefined) bad('Bad ServerHello extensions');
  if (!equal(ver, TLS13)) unsup('TLS 1.3 required');
  const share = new Cursor(ks);
  const group = share.uint16();
  const peer = share.vec16View();
  share.end();
  if (group !== h.group) unsup('Unoffered key share');
  if (peer.length !== (group === 29 ? 32 : 65)) bad('Invalid key share');
  try {
    const subtle = crypto.subtle;
    const alg: AlgorithmIdentifier | EcKeyImportParams =
      group === 29 ? 'X25519' : { name: 'ECDH', namedCurve: 'P-256' };
    const pub = await subtle.importKey('raw', toBufferSource(peer), alg, false, []);
    const shared = new U8(
      await subtle.deriveBits(
        { name: group === 29 ? 'X25519' : 'ECDH', public: pub },
        h.key.privateKey,
        256,
      ),
    );
    s.t = concat(s.t, message);
    s.k = await handshakeKeys(shared, s.t);
    shared.fill(0);
    s.h = null;
    s.st = 1;
  } catch (cause) {
    throw new EchProbeError('CRYPTO', 'TLS key exchange failed', { cause });
  }
}

function onEE(s: State, body: Uint8Array): void {
  const c = new Cursor(body);
  const exts = extensions(c.vec16View());
  c.end();
  for (const type of exts.keys()) {
    if (type !== 0 && type !== 10 && type !== 16 && type !== 0xfe0d) bad('Unsolicited EE extension');
  }
  const sni = exts.get(0);
  if (sni !== undefined && sni.length !== 0) bad('Nonempty SNI ack');
  const groups = exts.get(10);
  if (groups !== undefined) {
    const gc = new Cursor(groups);
    const list = gc.vec16View();
    gc.end();
    if (list.length === 0 || (list.length & 1) !== 0) bad('Invalid supported_groups');
  }
  const alpn = exts.get(16);
  if (alpn !== undefined) {
    const ac = new Cursor(alpn);
    const list = new Cursor(ac.vec16View());
    ac.end();
    const sel = list.vec8();
    if (!s.alpn.some((p) => equal(sel, p))) bad('Unsolicited ALPN');
    list.end();
  }
  const ech = exts.get(0xfe0d);
  if (ech !== undefined) {
    s.res = parseEchConfigList(ech);
    if (!s.res.configs.some((cfg) => cfg.known)) unsup('No supported ECHConfig');
  }
}

function onCertReq(s: State, body: Uint8Array): void {
  const c = new Cursor(body);
  if (c.vec8().length !== 0) bad('Unsupported CertificateRequest context');
  const exts = extensions(c.vec16View());
  c.end();
  for (const type of exts.keys()) {
    if (type !== 13 && type !== 50 && type !== 47) unsup('Unsupported CertificateRequest ext');
  }
  const sig = exts.get(13);
  if (sig === undefined) bad('Missing signature_algorithms');
  s.rs = readSchemes(sig);
  const sigCert = exts.get(50);
  if (sigCert !== undefined) readSchemes(sigCert);
  const auth = exts.get(47);
  if (auth !== undefined) {
    const ac = new Cursor(auth);
    const names = new Cursor(ac.vec16View());
    ac.end();
    while (names.remaining > 0) names.vec16View();
  }
  s.rc = true;
}

async function onCert(s: State, body: Uint8Array): Promise<void> {
  const c = new Cursor(body);
  if (c.vec8().length !== 0) bad('Unsupported Certificate context');
  const list = new Cursor(c.view(c.uint24()));
  c.end();
  const certs: Uint8Array<ArrayBuffer>[] = [];
  while (list.remaining > 0) {
    if (certs.length >= 16) fail('LIMIT', 'Too many certificates');
    const der = list.take(list.uint24());
    extensions(list.vec16View());
    if (der.length === 0) bad('Empty certificate');
    certs.push(der);
  }
  const leaf = certs[0];
  if (leaf === undefined) fail('CERTIFICATE', 'Empty certificate chain');
  s.leaf = leaf.slice();
  if (s.v) {
    if (s.cv === undefined) fail('CERTIFICATE', 'Validator not configured');
    try {
      await s.cv(certs, s.sni);
    } catch (cause) {
      if (cause instanceof EchProbeError) throw cause;
      throw new EchProbeError('CERTIFICATE', 'Certificate validation failed', { cause });
    }
  }
}

async function onCV(s: State, body: Uint8Array): Promise<void> {
  if (s.leaf === null) badCv('Missing leaf certificate');
  const c = new Cursor(body);
  const scheme = c.uint16();
  const sig = c.vec16View();
  c.end();
  if (!(CV_SCHEMES as readonly number[]).includes(scheme)) badCv('Unsupported scheme');
  try {
    await verifyCertificateVerify(s.leaf, scheme, sig, concat(CV_PREFIX, await hash(s.t)));
  } catch (cause) {
    if (cause instanceof EchProbeError) throw cause;
    throw new EchProbeError('CERTIFICATE_VERIFY', 'CertificateVerify failed', { cause });
  }
}

async function onFinished(s: State, body: Uint8Array, trailing: boolean): Promise<void> {
  if (trailing) bad('Trailing bytes after Finished');
  if (body.length !== 32) badFin('Invalid Finished length');
  const k = s.k;
  if (k === null || !(await verifyFinished(k.shs, await hash(s.t), body))) {
    badFin('Server Finished failed');
  }
  s.t = concat(s.t, new U8([20, 0, 0, body.length]), body);
  s.a = await applicationKeys(k.ms, await hash(s.t));
  s.rdy = true;
  s.st = 6;
}

async function consume(s: State, chunk: Uint8Array): Promise<void> {
  const data = s.msg.length === 0 ? chunk : concat(s.msg, chunk);
  let off = 0;
  try {
    while (!s.rdy && data.length - off >= 4) {
      const len = (data[off + 1]! << 16) | (data[off + 2]! << 8) | data[off + 3]!;
      if (len > s.max) fail('LIMIT', 'Handshake exceeds budget');
      if (data.length - off < len + 4) break;
      const msg = data.subarray(off, off + len + 4);
      off += len + 4;
      const trailing = off < data.length;
      if (s.st === 0) {
        if (msg[0] !== 2 || trailing) bad('Expected standalone ServerHello');
        await onServerHello(s, msg);
      } else {
        const type = msg[0];
        const body = msg.subarray(4);
        if (s.st === 1) {
          if (type !== 8) bad('Expected EncryptedExtensions');
          onEE(s, body);
          s.st = 2;
        } else if (s.st === 2 && type === 13) {
          onCertReq(s, body);
          s.st = 3;
        } else if (s.st === 2 || s.st === 3) {
          if (type !== 11) bad('Expected Certificate');
          await onCert(s, body);
          s.st = 4;
        } else if (s.st === 4) {
          if (type !== 15) bad('Expected CertificateVerify');
          await onCV(s, body);
          s.st = 5;
        } else if (s.st === 5) {
          if (type !== 20) bad('Expected Finished');
          await onFinished(s, body, trailing);
          continue;
        } else bad('Unexpected handshake message');
        s.t = concat(s.t, msg);
      }
    }
  } finally {
    if (!s.dsp) s.msg = off >= data.length ? EMPTY_BYTES : data.slice(off);
  }
}

export class TlsProbe {
  private readonly s: State;
  total = 0;

  constructor(hello: ClientHello, maxBytes: number, options: TlsProbeOptions = {}) {
    const v = options.verifyCertificate === true;
    const cv = v ? options.chainValidator : undefined;
    if (v && typeof cv !== 'function') {
      throw new TypeError('chainValidator is required when verifyCertificate is true');
    }
    this.s = {
      h: hello,
      alpn: hello.alpn,
      max: maxBytes,
      v,
      sni: options.serverName ?? hello.serverName,
      cv,
      rec: EMPTY_BYTES,
      msg: EMPTY_BYTES,
      ss: 0n,
      cs: 0n,
      as: 0n,
      k: null,
      a: null,
      t: hello.message.slice(),
      st: 0,
      rc: false,
      rs: null,
      leaf: null,
      res: null,
      rdy: false,
      dsp: false,
      fin: false,
    };
  }

  get verifyCertificate(): boolean {
    return this.s.v;
  }

  get certificateRequestSchemes(): number[] | null {
    return this.s.rs;
  }

  async push(input: ByteInput): Promise<TlsReadiness | null> {
    const s = this.s;
    if (s.dsp) bad('TLS parser has been disposed');
    if (s.rdy) return { ready: true, result: s.res, authenticated: s.v };
    const chunk = bytes(input);
    this.total += chunk.length;
    if (this.total > s.max) fail('LIMIT', 'TLS receive budget exceeded');

    const owns = s.rec.length !== 0;
    const data = owns ? concat(s.rec, chunk) : chunk;
    let off = 0;
    try {
      while (!s.rdy && data.length - off >= 5) {
        const type = data[off]!;
        const ver = (data[off + 1]! << 8) | data[off + 2]!;
        const len = (data[off + 3]! << 8) | data[off + 4]!;
        if (ver !== 0x0303) unsup('Expected TLS record legacy version 0x0303');
        if (len === 0 || len > (type === 23 ? 16640 : 16384)) bad('Invalid TLS record length');
        if (data.length - off < 5 + len) break;
        const hdr = data.subarray(off, off + 5);
        const pay = data.subarray(off + 5, off + 5 + len);
        off += 5 + len;

        if (type === 20) {
          if (!equal(pay, ONE)) bad('Invalid ChangeCipherSpec');
        } else if (type === 21) {
          if (s.k !== null) bad('Unprotected alert after ServerHello');
          failAlert(pay);
        } else if (type === 22 && s.k === null) {
          await consume(s, pay);
        } else if (type === 23 && s.k !== null) {
          let plain: Uint8Array;
          try {
            plain = new U8(
              await crypto.subtle.decrypt(
                {
                  name: 'AES-GCM',
                  iv: nonce(s.k.s.iv, s.ss++),
                  additionalData: toBufferSource(hdr),
                  tagLength: 128,
                },
                s.k.s.key,
                toBufferSource(pay),
              ),
            );
          } catch (cause) {
            throw new EchProbeError('DECRYPT', 'TLS record authentication failed', { cause });
          }
          let end = plain.length - 1;
          while (end >= 0 && plain[end] === 0) end--;
          if (end < 0 || end > 16384) bad('Invalid TLSInnerPlaintext');
          const inner = plain[end];
          if (inner === 21) failAlert(plain.subarray(0, end));
          if (inner !== 22) bad('Expected encrypted handshake');
          await consume(s, plain.subarray(0, end));
        } else bad('Unexpected TLS record');
        if (s.rdy) break;
      }
    } finally {
      if (!s.dsp) s.rec = off >= data.length ? EMPTY_BYTES : off > 0 || !owns ? data.slice(off) : data;
    }
    return s.rdy ? { ready: true, result: s.res, authenticated: s.v } : null;
  }

  async finishHandshake(): Promise<TlsFinishResult> {
    const s = this.s;
    const k = s.k;
    const a = s.a;
    if (!s.rdy || s.fin || k === null || a === null) badFin('Handshake not ready or already finished');
    const recs: Uint8Array<ArrayBuffer>[] = [];
    if (s.rc) {
      recs.push(await encryptRec(k.c.key, k.c.iv, s.cs++, concat(EMPTY_CERT, HS_INNER)));
      s.t = concat(s.t, EMPTY_CERT);
    }
    const fin = handshake(20, await finishedVerifyData(k.chs, await hash(s.t)));
    s.t = concat(s.t, fin);
    recs.push(await encryptRec(k.c.key, k.c.iv, s.cs++, concat(fin, HS_INNER)));
    recs.push(await encryptRec(a.c.key, a.c.iv, s.as++, ECH_ALERT));
    s.fin = true;
    return { records: recs, result: s.res, authenticated: s.v };
  }

  finish(): never {
    fail('TRUNCATED', 'Connection ended before server Finished');
  }

  dispose(): void {
    const s = this.s;
    if (s.dsp) return;
    s.dsp = true;
    s.t.fill(0);
    s.msg.fill(0);
    s.rec.fill(0);
    for (const v of [s.k?.shs, s.k?.chs, s.k?.ms, s.k?.s.secret, s.k?.c.secret, s.a?.s.secret, s.a?.c.secret]) {
      v?.fill(0);
    }
    s.k = null;
    s.a = null;
    s.h = null;
    s.leaf = null;
    s.cv = undefined;
  }
}
