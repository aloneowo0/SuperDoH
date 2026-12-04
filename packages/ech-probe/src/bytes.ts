import type { EchProbeErrorCode } from './types.js';

export const EMPTY_BYTES: Uint8Array<ArrayBuffer> = new Uint8Array(0);

export class EchProbeError extends Error {
  readonly code: EchProbeErrorCode;

  constructor(code: EchProbeErrorCode, message: string, options?: ErrorOptions | undefined) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'EchProbeError';
    this.code = code;
  }
}

export function fail(code: EchProbeErrorCode, message: string): never {
  throw new EchProbeError(code, message);
}

export function toBufferSource(data: Uint8Array): Uint8Array<ArrayBuffer> {
  return data.buffer instanceof ArrayBuffer
    ? (data as Uint8Array<ArrayBuffer>)
    : new Uint8Array(data);
}

export function bytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (Array.isArray(value)) {
    const out = new Uint8Array(value.length);
    for (let i = 0; i < value.length; i++) {
      const b: unknown = value[i];
      if (typeof b !== 'number' || !Number.isInteger(b) || b < 0 || b > 255) {
        throw new TypeError('Invalid byte array');
      }
      out[i] = b;
    }
    return out;
  }
  throw new TypeError('Expected byte input');
}

export function concat(...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  let total = 0;
  for (let i = 0; i < parts.length; i++) total += parts[i]!.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i]!;
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function u16(n: number): Uint8Array<ArrayBuffer> {
  return new Uint8Array([(n >>> 8) & 255, n & 255]);
}

export function u24(n: number): Uint8Array<ArrayBuffer> {
  return new Uint8Array([(n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
}

export function vector(data: Uint8Array): Uint8Array<ArrayBuffer> {
  return concat(u16(data.length), data);
}

export function extension(type: number, data: Uint8Array): Uint8Array<ArrayBuffer> {
  return concat(u16(type), vector(data));
}

export function handshake(type: number, data: Uint8Array): Uint8Array<ArrayBuffer> {
  return concat(
    new Uint8Array([type, (data.length >>> 16) & 255, (data.length >>> 8) & 255, data.length & 255]),
    data,
  );
}

export function record(type: number, data: Uint8Array): Uint8Array<ArrayBuffer> {
  return concat(new Uint8Array([type, 3, 3]), vector(data));
}

export function random(n: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export class Cursor {
  private readonly d: Uint8Array;
  private o = 0;

  constructor(data: Uint8Array) {
    this.d = data;
  }

  get remaining(): number {
    return this.d.length - this.o;
  }

  private adv(n: number): number {
    if (!Number.isInteger(n) || n < 0 || n > this.d.length - this.o) {
      fail('MALFORMED', 'Truncated protocol field');
    }
    const start = this.o;
    this.o = start + n;
    return start;
  }

  take(n: number): Uint8Array<ArrayBuffer> {
    const i = this.adv(n);
    return this.d.slice(i, i + n);
  }

  view(n: number): Uint8Array {
    const i = this.adv(n);
    return this.d.subarray(i, i + n);
  }

  uint8(): number {
    return this.d[this.adv(1)]!;
  }

  uint16(): number {
    const i = this.adv(2);
    return (this.d[i]! << 8) | this.d[i + 1]!;
  }

  uint24(): number {
    const i = this.adv(3);
    return (this.d[i]! << 16) | (this.d[i + 1]! << 8) | this.d[i + 2]!;
  }

  vec8(): Uint8Array {
    return this.view(this.uint8());
  }

  vec16(): Uint8Array<ArrayBuffer> {
    return this.take(this.uint16());
  }

  vec16View(): Uint8Array {
    return this.view(this.uint16());
  }

  end(): void {
    if (this.o !== this.d.length) fail('MALFORMED', 'Unexpected trailing protocol bytes');
  }
}

export function extensions(data: Uint8Array): Map<number, Uint8Array<ArrayBuffer>> {
  const c = new Cursor(data);
  const out = new Map<number, Uint8Array<ArrayBuffer>>();
  while (c.remaining > 0) {
    const type = c.uint16();
    const value = c.vec16();
    if (out.has(type)) fail('MALFORMED', 'Duplicate extension');
    out.set(type, value);
  }
  return out;
}
