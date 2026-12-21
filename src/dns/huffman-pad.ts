/**
 * Anti-HPACK / QPACK Huffman compression slope and dynamic-table reuse
 * random `X-Padding` generator (RFC 7541 Appendix B).
 *
 * Pure module: zero external dependencies, Web Crypto CSPRNG only.
 */

/**
 * RFC 7541 Appendix B static Huffman code lengths (in bits) for octets
 * `0x00..0xFF`. Shared by HTTP/2 HPACK and HTTP/3 QPACK (RFC 9204).
 *
 * Together with the 30-bit EOS symbol (256), these satisfy the canonical
 * Kraft completeness identity: sum(2^(30 - bits[i])) + 1 === 2^30.
 */
export const HPACK_HUFFMAN_BITS: Uint8Array = new Uint8Array([
  // 0x00..0x0F
  13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
  // 0x10..0x1F
  28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
  // 0x20 (' ')..0x2F ('/')
  6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
  // 0x30 ('0')..0x3F ('?')
  5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
  // 0x40 ('@')..0x4F ('O')
  13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
  // 0x50 ('P')..0x5F ('_')
  7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
  // 0x60 ('`')..0x6F ('o')
  15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
  // 0x70 ('p')..0x7F (DEL)
  6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
  // 0x80..0x8F
  20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
  // 0x90..0x9F
  24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
  // 0xA0..0xAF
  22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
  // 0xB0..0xBF
  21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
  // 0xC0..0xCF
  26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
  // 0xD0..0xDF
  19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
  // 0xE0..0xEF
  20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
  // 0xF0..0xFF
  26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
]);

/**
 * 16 safe alphanumeric characters whose RFC 7541 Huffman code length is
 * strictly 6 bits each (4 bits of entropy per character via nibble mapping).
 */
export const HUFFMAN_6BIT_ALPHABET = '3456789Abdfghlmn';

const utf8Encoder = new TextEncoder();

/**
 * Return the exact byte length of `str` after HPACK / QPACK static Huffman
 * coding (`ceil(sum(bits[byte]) / 8)`). Uses a zero-allocation ASCII fast path
 * and falls back to UTF-8 encoding if any non-ASCII code unit is present.
 */
export function huffmanByteLength(str: string): number {
  let totalBits = 0;
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 0x80) {
      totalBits = 0;
      const bytes = utf8Encoder.encode(str);
      for (let j = 0; j < bytes.length; j++) {
        totalBits += HPACK_HUFFMAN_BITS[bytes[j]!]!;
      }
      return Math.ceil(totalBits / 8);
    }
    totalBits += HPACK_HUFFMAN_BITS[code]!;
  }
  return Math.ceil(totalBits / 8);
}

/**
 * Generate a random `X-Padding` header value drawn uniformly from
 * `HUFFMAN_6BIT_ALPHABET` such that:
 *   1. `currentWireBytes + huffmanByteLength(pad)` is an exact multiple of `blockBytes` (0-byte error).
 *   2. `huffmanByteLength(pad) >= 12` (so `pad.length >= 16`, >= 64 bits of entropy against dynamic-table reuse).
 *   3. `huffmanByteLength(pad) < pad.length`, forcing compliant HPACK/QPACK encoders to select `H=1` Huffman coding.
 */
export function generateHuffmanPadding(
  currentWireBytes: number,
  blockBytes: number = 468,
): string {
  const rem = currentWireBytes % blockBytes;
  let targetPadWireBytes = rem === 0 ? blockBytes : blockBytes - rem;
  if (targetPadWireBytes < 12) {
    targetPadWireBytes += blockBytes;
  }

  // Exact identity for every integer B >= 1: ceil(6 * floor(4B / 3) / 8) === B.
  const charCount = Math.floor((targetPadWireBytes * 4) / 3);
  const randBytes = new Uint8Array(Math.ceil(charCount / 2));
  crypto.getRandomValues(randBytes);

  let out = '';
  for (let i = 0; i < randBytes.length; i++) {
    const b = randBytes[i]!;
    out += HUFFMAN_6BIT_ALPHABET[b & 0x0f]!;
    if (out.length < charCount) {
      out += HUFFMAN_6BIT_ALPHABET[(b >>> 4) & 0x0f]!;
    }
  }
  return out;
}
