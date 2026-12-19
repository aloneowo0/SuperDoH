/**
 * Binary RFC 8484 DoH (`https://`) HTTP POST transport.
 */

import { DNS_MEDIA_TYPE, cancelDohBody, readDohResponse } from '@superdoh/dns/doh';

const DNS_FETCH_HEADERS: Readonly<Record<string, string>> = {
  'Content-Type': DNS_MEDIA_TYPE,
  Accept: DNS_MEDIA_TYPE,
};

function toBodyInit(wire: Uint8Array): BodyInit {
  return wire.buffer instanceof ArrayBuffer ? (wire as BodyInit) : new Uint8Array(wire);
}

/**
 * Send a single binary DNS query wire over HTTP POST (`application/dns-message`).
 */
export async function queryDohEndpoint(
  url: string,
  queryWire: Uint8Array,
  signal: AbortSignal,
): Promise<Uint8Array | null> {
  const res = await fetch(url, {
    method: 'POST',
    headers: DNS_FETCH_HEADERS,
    body: toBodyInit(queryWire),
    signal,
  });

  if (signal.aborted || res.status !== 200) {
    cancelDohBody(res);
    return null;
  }

  return readDohResponse(res, { maxBytes: 65535, signal });
}
