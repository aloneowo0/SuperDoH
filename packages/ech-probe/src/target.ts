import type { CommonProbeOptions, NormalizedTarget } from './types.js';

function toAsciiLower(value: string): string {
  return value.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

export function dnsName(value: unknown, field: string): string {
  if (typeof value !== 'string') {
    throw new TypeError(`${field} must be a DNS hostname`);
  }
  const stripped = value.endsWith('.') ? value.slice(0, -1) : value;
  const name = toAsciiLower(stripped);
  const labels = name.split('.');
  const lastLabel = labels[labels.length - 1];
  if (
    name.length === 0 ||
    name.length > 253 ||
    lastLabel === undefined ||
    !labels.every(
      (label) =>
        label.length >= 1 &&
        label.length <= 63 &&
        /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
    ) ||
    /^(?:[0-9]+|0x[0-9a-f]*)$/i.test(lastLabel)
  ) {
    throw new TypeError(`${field} must be an ASCII DNS hostname`);
  }
  return name;
}

export function target(options: CommonProbeOptions): NormalizedTarget {
  if (typeof options.hostname !== 'string' || options.hostname.length === 0) {
    throw new TypeError('hostname is required');
  }
  let hostname = options.hostname;
  let ip = false;
  if (/^[0-9]+(?:\.[0-9]+){3}$/.test(hostname)) {
    if (
      !hostname
        .split('.')
        .every((part) => Number(part) <= 255 && String(Number(part)) === part)
    ) {
      throw new TypeError('Invalid IPv4 hostname');
    }
    ip = true;
  } else if (hostname.includes(':') || hostname.includes('[') || hostname.includes(']')) {
    const literal =
      hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
    if (!/^[0-9a-f:.]+$/i.test(literal)) {
      throw new TypeError('Invalid IPv6 hostname');
    }
    try {
      hostname = new URL(`http://[${literal}]/`).hostname.slice(1, -1);
    } catch {
      throw new TypeError('Invalid IPv6 hostname');
    }
    ip = true;
  } else {
    hostname = dnsName(hostname, 'hostname');
  }

  if (ip && options.serverName === undefined) {
    throw new TypeError('serverName is required for IP targets');
  }
  const serverName = dnsName(
    options.serverName === undefined ? hostname : options.serverName,
    'serverName',
  );

  const port = options.port === undefined ? 443 : options.port;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new RangeError('port must be in 1..65535');
  }

  const alpn = options.alpn === undefined ? [] : options.alpn;
  if (!Array.isArray(alpn)) throw new TypeError('alpn must be an array');
  const protocols: string[] = [];
  let size = 0;
  for (let i = 0; i < alpn.length; i++) {
    const name: unknown = alpn[i];
    if (typeof name !== 'string' || !/^[\x01-\x7f]{1,255}$/.test(name) || protocols.includes(name)) {
      throw new TypeError('Invalid ALPN protocol name');
    }
    size += name.length + 1;
    if (size > 12000) throw new RangeError('ALPN list too large');
    protocols.push(name);
  }

  return { hostname, port, serverName, alpn: protocols };
}
