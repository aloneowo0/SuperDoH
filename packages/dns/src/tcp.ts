/**
 * Pure Sans-I/O RFC 1035 DNS-over-TCP 2-byte big-endian length-prefixed framing.
 * Zero WASM and zero network dependencies; works across Workers, Node, Deno, Bun, and browsers.
 */

const MIN_DNS_MESSAGE_BYTES = 12;
const MAX_DNS_MESSAGE_BYTES = 65535;
const DEFAULT_MAX_BUFFER_BYTES = 262144;
const EMPTY_BYTES = new Uint8Array(0);

export interface TcpFramerOptions {
  /** Maximum accepted DNS message size in bytes (12..65535). Default 65535. */
  maxMessageBytes?: number | undefined;
  /** Maximum buffered unread bytes across frames. Default 262144 (256 KiB). */
  maxBufferBytes?: number | undefined;
}

export interface TcpFramer {
  /** Feed an incoming TCP chunk and receive any complete DNS wire messages extracted from it. */
  push(chunk: Uint8Array): Uint8Array[];
  /** Number of buffered incomplete bytes currently held by the framer. */
  readonly bufferedBytes: number;
  /** Reset buffered state. */
  reset(): void;
}

function readUint16Be(bytes: Uint8Array, offset: number): number {
  const hi = bytes[offset];
  const lo = bytes[offset + 1];
  if (hi === undefined || lo === undefined) {
    throw new RangeError('Truncated DNS TCP length prefix.');
  }
  return (hi << 8) | lo;
}

/** Prefix a DNS wire message with its 2-byte big-endian TCP length header. */
export function frameTcpMessage(wire: Uint8Array): Uint8Array {
  if (!(wire instanceof Uint8Array)) {
    throw new TypeError('DNS wire message must be a Uint8Array.');
  }
  if (wire.byteLength < MIN_DNS_MESSAGE_BYTES || wire.byteLength > MAX_DNS_MESSAGE_BYTES) {
    throw new RangeError('DNS TCP message length must be in 12..65535 bytes.');
  }
  const framed = new Uint8Array(wire.byteLength + 2);
  framed[0] = (wire.byteLength >>> 8) & 0xff;
  framed[1] = wire.byteLength & 0xff;
  framed.set(wire, 2);
  return framed;
}

/** Extract a single complete DNS wire message from a length-prefixed TCP frame. */
export function unframeTcpMessage(
  frame: Uint8Array,
  maxMessageBytes: number = MAX_DNS_MESSAGE_BYTES,
): Uint8Array {
  if (!(frame instanceof Uint8Array)) {
    throw new TypeError('TCP frame must be a Uint8Array.');
  }
  if (
    !Number.isInteger(maxMessageBytes) ||
    maxMessageBytes < MIN_DNS_MESSAGE_BYTES ||
    maxMessageBytes > MAX_DNS_MESSAGE_BYTES
  ) {
    throw new RangeError('maxMessageBytes must be an integer in 12..65535.');
  }
  if (frame.byteLength < 2) {
    throw new RangeError('Truncated DNS TCP length prefix.');
  }
  const length = readUint16Be(frame, 0);
  if (length < MIN_DNS_MESSAGE_BYTES) {
    throw new RangeError('Invalid DNS TCP message length (< 12 bytes).');
  }
  if (length > maxMessageBytes) {
    throw new RangeError(`DNS TCP message length ${length} exceeds limit ${maxMessageBytes}.`);
  }
  if (frame.byteLength !== length + 2) {
    throw new RangeError(
      `Expected exact TCP frame of ${length + 2} bytes, received ${frame.byteLength}.`,
    );
  }
  return frame.slice(2);
}

/**
 * Create an incremental streaming DNS-over-TCP deframer.
 * Handles arbitrary TCP segmentation, coalesced multiple frames, and enforces byte limits.
 */
export function createTcpFramer(options: TcpFramerOptions = {}): TcpFramer {
  const maxMessageBytes = options.maxMessageBytes ?? MAX_DNS_MESSAGE_BYTES;
  const maxBufferBytes = options.maxBufferBytes ?? DEFAULT_MAX_BUFFER_BYTES;
  if (
    !Number.isInteger(maxMessageBytes) ||
    maxMessageBytes < MIN_DNS_MESSAGE_BYTES ||
    maxMessageBytes > MAX_DNS_MESSAGE_BYTES
  ) {
    throw new RangeError('maxMessageBytes must be an integer in 12..65535.');
  }
  if (!Number.isSafeInteger(maxBufferBytes) || maxBufferBytes < maxMessageBytes + 2) {
    throw new RangeError('maxBufferBytes must be a safe integer of at least maxMessageBytes + 2.');
  }

  let buffer: Uint8Array = EMPTY_BYTES;

  return {
    get bufferedBytes(): number {
      return buffer.byteLength;
    },
    reset(): void {
      buffer = EMPTY_BYTES;
    },
    push(chunk: Uint8Array): Uint8Array[] {
      if (!(chunk instanceof Uint8Array)) {
        throw new TypeError('TCP chunk must be a Uint8Array.');
      }
      if (chunk.byteLength === 0) return [];
      if (buffer.byteLength + chunk.byteLength > maxBufferBytes) {
        throw new RangeError('DNS TCP framer buffer limit exceeded.');
      }

      let data: Uint8Array;
      let ownsData: boolean;
      if (buffer.byteLength === 0) {
        data = chunk;
        ownsData = false;
      } else {
        const merged = new Uint8Array(buffer.byteLength + chunk.byteLength);
        merged.set(buffer, 0);
        merged.set(chunk, buffer.byteLength);
        data = merged;
        ownsData = true;
      }

      const messages: Uint8Array[] = [];
      let offset = 0;

      while (data.byteLength - offset >= 2) {
        const length = readUint16Be(data, offset);
        if (length < MIN_DNS_MESSAGE_BYTES) {
          buffer = EMPTY_BYTES;
          throw new RangeError('Invalid DNS TCP message length (< 12 bytes).');
        }
        if (length > maxMessageBytes) {
          buffer = EMPTY_BYTES;
          throw new RangeError(
            `DNS TCP message length ${length} exceeds limit ${maxMessageBytes}.`,
          );
        }
        if (data.byteLength - offset < 2 + length) {
          break;
        }
        messages.push(data.slice(offset + 2, offset + 2 + length));
        offset += 2 + length;
      }

      if (offset === data.byteLength) {
        buffer = EMPTY_BYTES;
      } else if (offset > 0) {
        buffer = data.slice(offset);
      } else if (ownsData) {
        buffer = data;
      } else {
        // Copy caller's buffer so later external mutation cannot corrupt buffered state.
        buffer = data.slice();
      }

      return messages;
    },
  };
}

/** Cohesive RFC 1035 DNS-over-TCP framing toolkit (`tcp.*`). */
export const tcp = Object.freeze({
  frame: frameTcpMessage,
  unframe: unframeTcpMessage,
  createFramer: createTcpFramer,
});
