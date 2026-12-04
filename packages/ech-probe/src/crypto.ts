import { EMPTY_BYTES, fail, toBufferSource } from './bytes.js';

const ENCODER = new TextEncoder();
const ZEROS_32 = new Uint8Array(32);
const HMAC_ALG = { name: 'HMAC', hash: 'SHA-256' } as const;
const EMPTY_SHA256 = new Uint8Array([
  0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
  0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
  0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
  0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
]);
const LABELS = new Map<string, Uint8Array>();

export interface TrafficKeySet {
  key: CryptoKey;
  iv: Uint8Array<ArrayBuffer>;
  secret: Uint8Array<ArrayBuffer>;
}

export interface HandshakeKeys {
  s: TrafficKeySet;
  c: TrafficKeySet;
  shs: Uint8Array<ArrayBuffer>;
  chs: Uint8Array<ArrayBuffer>;
  ms: Uint8Array<ArrayBuffer>;
}

export interface ApplicationKeys {
  s: TrafficKeySet;
  c: TrafficKeySet;
}

export async function hash(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', toBufferSource(data)));
}

export async function hmac(key: Uint8Array, data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const s = crypto.subtle;
  const k = await s.importKey('raw', toBufferSource(key), HMAC_ALG, false, ['sign']);
  return new Uint8Array(await s.sign('HMAC', k, toBufferSource(data)));
}

export async function expandLabel(
  secret: Uint8Array,
  name: string,
  context: Uint8Array,
  length: number,
): Promise<Uint8Array<ArrayBuffer>> {
  let label = LABELS.get(name);
  if (label === undefined) {
    label = ENCODER.encode(`tls13 ${name}`);
    if (LABELS.size < 16) LABELS.set(name, label);
  }
  if (length < 1 || length > 32 || label.length > 255 || context.length > 255) {
    fail('LIMIT', 'Unsupported HKDF label size');
  }
  const n = 4 + label.length + context.length;
  const input = new Uint8Array(n + 1);
  input[0] = (length >>> 8) & 255;
  input[1] = length & 255;
  input[2] = label.length;
  input.set(label, 3);
  input[3 + label.length] = context.length;
  input.set(context, 4 + label.length);
  input[n] = 1;
  const out = await hmac(secret, input);
  return length === 32 ? out : out.slice(0, length);
}

export async function trafficKeys(
  secret: Uint8Array<ArrayBuffer>,
  usage: 'encrypt' | 'decrypt',
): Promise<TrafficKeySet> {
  const [rawKey, iv] = await Promise.all([
    expandLabel(secret, 'key', EMPTY_BYTES, 16),
    expandLabel(secret, 'iv', EMPTY_BYTES, 12),
  ]);
  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, [usage]);
  rawKey.fill(0);
  return { key, iv, secret };
}

export async function handshakeKeys(
  shared: Uint8Array,
  transcript: Uint8Array,
): Promise<HandshakeKeys> {
  const [early, th] = await Promise.all([hmac(ZEROS_32, ZEROS_32), hash(transcript)]);
  const derived = await expandLabel(early, 'derived', EMPTY_SHA256, 32);
  early.fill(0);
  const hs = await hmac(derived, shared);
  derived.fill(0);
  const [shs, chs, md] = await Promise.all([
    expandLabel(hs, 's hs traffic', th, 32),
    expandLabel(hs, 'c hs traffic', th, 32),
    expandLabel(hs, 'derived', EMPTY_SHA256, 32),
  ]);
  hs.fill(0);
  const [s, c, ms] = await Promise.all([
    trafficKeys(shs, 'decrypt'),
    trafficKeys(chs, 'encrypt'),
    hmac(md, ZEROS_32),
  ]);
  md.fill(0);
  return { s, c, shs, chs, ms };
}

export async function applicationKeys(
  ms: Uint8Array,
  th: Uint8Array,
): Promise<ApplicationKeys> {
  const [ss, cs] = await Promise.all([
    expandLabel(ms, 's ap traffic', th, 32),
    expandLabel(ms, 'c ap traffic', th, 32),
  ]);
  const [s, c] = await Promise.all([trafficKeys(ss, 'decrypt'), trafficKeys(cs, 'encrypt')]);
  return { s, c };
}

export async function verifyFinished(
  secret: Uint8Array,
  th: Uint8Array,
  verifyData: Uint8Array,
): Promise<boolean> {
  const sub = crypto.subtle;
  const raw = await expandLabel(secret, 'finished', EMPTY_BYTES, 32);
  const k = await sub.importKey('raw', raw, HMAC_ALG, false, ['verify']);
  raw.fill(0);
  return sub.verify('HMAC', k, toBufferSource(verifyData), toBufferSource(th));
}

export async function finishedVerifyData(
  secret: Uint8Array,
  th: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const k = await expandLabel(secret, 'finished', EMPTY_BYTES, 32);
  const out = await hmac(k, th);
  k.fill(0);
  return out;
}

export function nonce(iv: Uint8Array, seq: bigint): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(iv);
  for (let i = 11; i >= 4; i--) {
    out[i] = out[i]! ^ Number(seq & 255n);
    seq >>= 8n;
  }
  return out;
}
