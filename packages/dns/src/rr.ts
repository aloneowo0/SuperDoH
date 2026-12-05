/**
 * Ergonomic DNS record factory (`rr.*`), value extractor (`rr.value`),
 * RDATA codec (`rr.encodeRdata` / `rr.decodeRdata`), and plain `DnsMessage` record mutators.
 */

import {
  SVC_PARAMS,
  TYPES,
  addRecords,
  createMessage,
  decodeRdata,
  encodeRdata,
  removeRecords,
  replaceRecords,
  resolveRtype,
  rewriteQuery,
  setRecordName,
  setSvcParam,
  setTtl,
  toBytes,
  u16,
  u32,
} from './core.js';
import { parseEchConfigList } from './ech.js';
import type {
  Bytes,
  DnsRecord,
  NativeRdataMap,
  Rdata,
  ServiceBinding,
  ServiceRecordOptions,
} from './types.js';

function buildServiceRecord(
  name: string,
  rtype: typeof TYPES.HTTPS | typeof TYPES.SVCB,
  options: ServiceRecordOptions = {},
): DnsRecord {
  const priority = u16(options.priority ?? 1, 'priority');
  const target = options.target ?? '.';
  const ttl = u32(options.ttl ?? 300, 'ttl');
  const rclass = u16(options.class ?? 1, 'class');
  const binding: ServiceBinding = {
    priority,
    target,
    params: options.params
      ? options.params.map((p) => ({ key: u16(p.key, 'key'), data: Array.from(toBytes(p.data)) }))
      : [],
  };
  const rec: DnsRecord = {
    name,
    rtype,
    class: rclass,
    ttl,
    rdata: rtype === TYPES.HTTPS ? { Https: binding } : { Svcb: binding },
  };

  if (options.mandatory !== undefined) {
    setSvcParam(rec, SVC_PARAMS.MANDATORY, options.mandatory);
  }
  if (options.alpn !== undefined) {
    setSvcParam(rec, SVC_PARAMS.ALPN, options.alpn);
  }
  if (options.noDefaultAlpn === true) {
    setSvcParam(rec, SVC_PARAMS.NO_DEFAULT_ALPN, null);
  }
  if (options.port !== undefined) {
    setSvcParam(rec, SVC_PARAMS.PORT, options.port);
  }
  if (options.ipv4Hint !== undefined) {
    setSvcParam(rec, SVC_PARAMS.IPV4HINT, options.ipv4Hint);
  }
  if (options.ech !== undefined) {
    setSvcParam(rec, SVC_PARAMS.ECH, parseEchConfigList(options.ech).base64);
  }
  if (options.ipv6Hint !== undefined) {
    setSvcParam(rec, SVC_PARAMS.IPV6HINT, options.ipv6Hint);
  }
  if (options.dohPath !== undefined) {
    setSvcParam(rec, SVC_PARAMS.DOHPATH, options.dohPath);
  }
  if (options.ohttp === true) {
    setSvcParam(rec, SVC_PARAMS.OHTTP, null);
  }
  if (options.tlsSupportedGroups !== undefined) {
    setSvcParam(rec, SVC_PARAMS.TLS_SUPPORTED_GROUPS, options.tlsSupportedGroups);
  }

  return rec;
}

/**
 * Ergonomic DNS record builders, RDATA codecs, and plain message mutators.
 */
export const rr = Object.freeze({
  /** Build an `A` (IPv4) record. */
  a(name: string, addr: string, ttl = 300): DnsRecord {
    return { name, rtype: TYPES.A, class: 1, ttl: u32(ttl, 'ttl'), rdata: { A: { addr } } };
  },

  /** Build an `AAAA` (IPv6) record. */
  aaaa(name: string, addr: string, ttl = 300): DnsRecord {
    return { name, rtype: TYPES.AAAA, class: 1, ttl: u32(ttl, 'ttl'), rdata: { Aaaa: { addr } } };
  },

  /** Build a `CNAME` record. */
  cname(name: string, cname: string, ttl = 300): DnsRecord {
    return { name, rtype: TYPES.CNAME, class: 1, ttl: u32(ttl, 'ttl'), rdata: { Cname: { cname } } };
  },

  /** Build an `NS` record. */
  ns(name: string, nsdname: string, ttl = 300): DnsRecord {
    return { name, rtype: TYPES.NS, class: 1, ttl: u32(ttl, 'ttl'), rdata: { Ns: { nsdname } } };
  },

  /** Build a `PTR` record. */
  ptr(name: string, ptrdname: string, ttl = 300): DnsRecord {
    return { name, rtype: TYPES.PTR, class: 1, ttl: u32(ttl, 'ttl'), rdata: { Ptr: { ptrdname } } };
  },

  /** Build a `DNAME` record. */
  dname(name: string, dname: string, ttl = 300): DnsRecord {
    return { name, rtype: TYPES.DNAME, class: 1, ttl: u32(ttl, 'ttl'), rdata: { Dname: { dname } } };
  },

  /** Build a `TXT` record from a single string or list of character-strings. */
  txt(name: string, texts: string | readonly string[], ttl = 300): DnsRecord {
    const items = typeof texts === 'string' ? [texts] : [...texts];
    return { name, rtype: TYPES.TXT, class: 1, ttl: u32(ttl, 'ttl'), rdata: { Txt: items } };
  },

  /** Build an `MX` record. */
  mx(name: string, exchange: string, preference = 10, ttl = 300): DnsRecord {
    return {
      name,
      rtype: TYPES.MX,
      class: 1,
      ttl: u32(ttl, 'ttl'),
      rdata: { Mx: { preference: u16(preference, 'preference'), exchange } },
    };
  },

  /** Build an `SRV` record. */
  srv(
    name: string,
    target: string,
    port: number,
    options?: { priority?: number | undefined; weight?: number | undefined; ttl?: number | undefined },
  ): DnsRecord {
    return {
      name,
      rtype: TYPES.SRV,
      class: 1,
      ttl: u32(options?.ttl ?? 300, 'ttl'),
      rdata: {
        Srv: {
          priority: u16(options?.priority ?? 0, 'priority'),
          weight: u16(options?.weight ?? 0, 'weight'),
          port: u16(port, 'port'),
          target,
        },
      },
    };
  },

  /** Build an `SOA` record. */
  soa(
    name: string,
    mname: string,
    rname: string,
    serial: number,
    options?: {
      refresh?: number | undefined;
      retry?: number | undefined;
      expire?: number | undefined;
      minimum?: number | undefined;
      ttl?: number | undefined;
    },
  ): DnsRecord {
    return {
      name,
      rtype: TYPES.SOA,
      class: 1,
      ttl: u32(options?.ttl ?? 300, 'ttl'),
      rdata: {
        Soa: {
          mname,
          rname,
          serial: u32(serial, 'serial'),
          refresh: u32(options?.refresh ?? 3600, 'refresh'),
          retry: u32(options?.retry ?? 600, 'retry'),
          expire: u32(options?.expire ?? 86400, 'expire'),
          minimum: u32(options?.minimum ?? 300, 'minimum'),
        },
      },
    };
  },

  /** Build a `CAA` record (`value` may be a UTF-8 string or raw byte view). */
  caa(
    name: string,
    tag: string,
    value: string | Bytes,
    options?: { flags?: number | undefined; ttl?: number | undefined },
  ): DnsRecord {
    const bytes =
      typeof value === 'string'
        ? Array.from(new TextEncoder().encode(value))
        : Array.from(toBytes(value));
    return {
      name,
      rtype: TYPES.CAA,
      class: 1,
      ttl: u32(options?.ttl ?? 300, 'ttl'),
      rdata: { Caa: { flags: u16(options?.flags ?? 0, 'flags'), tag, value: bytes } },
    };
  },

  /** Build an `HTTPS` (type 65) record with typed `alpn`, `ech`, `ipv4Hint`, `port`, etc. */
  https(name: string, options?: ServiceRecordOptions): DnsRecord {
    return buildServiceRecord(name, TYPES.HTTPS, options);
  },

  /** Build an `SVCB` (type 64) record with typed `alpn`, `ech`, `ipv4Hint`, `port`, etc. */
  svcb(name: string, options?: ServiceRecordOptions): DnsRecord {
    return buildServiceRecord(name, TYPES.SVCB, options);
  },

  /** Build a `TLSA` record. */
  tlsa(
    name: string,
    usage: number,
    selector: number,
    matchingType: number,
    data: Bytes,
    ttl = 300,
  ): DnsRecord {
    return {
      name,
      rtype: TYPES.TLSA,
      class: 1,
      ttl: u32(ttl, 'ttl'),
      rdata: {
        Tlsa: {
          usage: u16(usage, 'usage'),
          selector: u16(selector, 'selector'),
          matching_type: u16(matchingType, 'matchingType'),
          data: Array.from(toBytes(data)),
        },
      },
    };
  },

  /** Build a `DS` record. */
  ds(
    name: string,
    keyTag: number,
    algorithm: number,
    digestType: number,
    digestHex: string,
    ttl = 300,
  ): DnsRecord {
    return {
      name,
      rtype: TYPES.DS,
      class: 1,
      ttl: u32(ttl, 'ttl'),
      rdata: {
        Ds: {
          key_tag: u16(keyTag, 'keyTag'),
          algorithm: u16(algorithm, 'algorithm'),
          digest_type: u16(digestType, 'digestType'),
          digest: digestHex,
        },
      },
    };
  },

  /** Build a `DNSKEY` record. */
  dnskey(
    name: string,
    flags: number,
    algorithm: number,
    publicKeyBase64: string,
    options?: { protocol?: number | undefined; ttl?: number | undefined },
  ): DnsRecord {
    return {
      name,
      rtype: TYPES.DNSKEY,
      class: 1,
      ttl: u32(options?.ttl ?? 300, 'ttl'),
      rdata: {
        Dnskey: {
          flags: u16(flags, 'flags'),
          protocol: u16(options?.protocol ?? 3, 'protocol'),
          algorithm: u16(algorithm, 'algorithm'),
          public_key: publicKeyBase64,
        },
      },
    };
  },

  /** Build an `SSHFP` record. */
  sshfp(name: string, algorithm: number, fingerprintType: number, fingerprint: Bytes, ttl = 300): DnsRecord {
    return {
      name,
      rtype: 44,
      class: 1,
      ttl: u32(ttl, 'ttl'),
      rdata: {
        Sshfp: {
          algorithm: u16(algorithm, 'algorithm'),
          fingerprint_type: u16(fingerprintType, 'fingerprintType'),
          fingerprint: Array.from(toBytes(fingerprint)),
        },
      },
    };
  },

  /** Build an `NAPTR` record. */
  naptr(
    name: string,
    order: number,
    preference: number,
    flags: string,
    services: string,
    regexp: string,
    replacement: string,
    ttl = 300,
  ): DnsRecord {
    return {
      name,
      rtype: 35,
      class: 1,
      ttl: u32(ttl, 'ttl'),
      rdata: {
        Naptr: {
          order: u16(order, 'order'),
          preference: u16(preference, 'preference'),
          flags,
          services,
          regexp,
          replacement,
        },
      },
    };
  },

  /** Build an opaque `Raw` record for any standard or custom RR type. */
  raw(name: string, rtype: number | string, data: Bytes, ttl = 300, rclass = 1): DnsRecord {
    return {
      name,
      rtype: resolveRtype(rtype),
      class: u16(rclass, 'class'),
      ttl: u32(ttl, 'ttl'),
      rdata: { Raw: toBytes(data) },
    };
  },

  /** Build any structured `DnsRecord` across all 38 native RR types (`NativeRdataMap`). */
  record<K extends keyof NativeRdataMap>(
    name: string,
    rtype: number | string,
    rdata: { [P in K]: NativeRdataMap[P] } | Rdata,
    ttl = 300,
    rclass = 1,
  ): DnsRecord {
    return {
      name,
      rtype: resolveRtype(rtype),
      class: u16(rclass, 'class'),
      ttl: u32(ttl, 'ttl'),
      rdata: rdata as Rdata,
    };
  },

  /** Extract the primary human-friendly value of a `DnsRecord` (`addr`, `cname`, `Txt`, `ServiceBinding`, etc.). */
  value(record: DnsRecord): unknown {
    const rd = record.rdata;
    if ('A' in rd) return rd.A.addr;
    if ('Aaaa' in rd) return rd.Aaaa.addr;
    if ('Cname' in rd) return rd.Cname.cname;
    if ('Ns' in rd) return rd.Ns.nsdname;
    if ('Ptr' in rd) return rd.Ptr.ptrdname;
    if ('Dname' in rd) return rd.Dname.dname;
    if ('Txt' in rd) return rd.Txt;
    if ('Mx' in rd) return rd.Mx;
    if ('Srv' in rd) return rd.Srv;
    if ('Soa' in rd) return rd.Soa;
    if ('Https' in rd) return rd.Https;
    if ('Svcb' in rd) return rd.Svcb;
    if ('Raw' in rd) return toBytes(rd.Raw);
    const key = Object.keys(rd)[0] as keyof typeof rd | undefined;
    return key !== undefined ? rd[key] : rd;
  },

  /** Create an empty or pre-populated `DnsMessage`. */
  createMessage,
  /** Decode standalone RDATA wire bytes into structured `Rdata`. */
  decodeRdata,
  /** Encode structured `Rdata` into standalone RDATA wire bytes. */
  encodeRdata,
  /** Add record(s) to a `DnsMessage` section. */
  add: addRecords,
  /** Remove matching record(s) from a `DnsMessage`. */
  remove: removeRecords,
  /** Replace matching record(s) in a `DnsMessage`. */
  replace: replaceRecords,
  /** Update TTL on matching record(s) in a `DnsMessage`. */
  setTtl,
  /** Rename owner name on matching record(s) in a `DnsMessage`. */
  rename: setRecordName,
  /** Rewrite a question entry in `DnsMessage.questions`. */
  rewriteQuery,
});
