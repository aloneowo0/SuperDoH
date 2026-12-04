import {
  EDNS_OPTIONS,
  FLAGS,
  SVC_PARAMS,
  TYPES,
  buildQuery,
  editMessage,
  extractIps,
  getSvcParam,
  padMessage,
  parseMessage,
  setSvcParam,
  toDnsJson,
  type DnsMessage,
  type DnsRecord,
  type ParsedMessage,
} from '@superdoh/dns';
import {
  DNS_JSON_MEDIA_TYPE,
  DNS_MEDIA_TYPE,
  DohHttpError,
  createDohRequest,
  createDohResponse,
  finalizeResponse,
  parseDohRequest,
  type ParsedDohRequest,
} from '@superdoh/dns/doh';
import {
  ECH_VERSION_DRAFT_18,
  EchConfigError,
  applyHttpsEch,
  extractHttpsEch,
  getHttpsEch,
  parseEchConfigList,
  setHttpsEch,
  type ParsedEchConfigList,
} from '@superdoh/dns/ech';
import init, { initSync, isInitialized } from '@superdoh/dns/init';
import { createTcpFramer, frameTcpMessage, unframeTcpMessage, type TcpFramer } from '@superdoh/dns/tcp';

async function verifyTypes(request: Request, wasmBytes: Uint8Array): Promise<Response> {
  if (!isInitialized()) {
    await init(wasmBytes);
    initSync(wasmBytes);
  }

  const parsedReq: ParsedDohRequest = await parseDohRequest(request, { allowJson: true });
  const queryWire: Uint8Array = buildQuery('example.com', TYPES.HTTPS, 0x1234, { flags: FLAGS.RD });
  const upstreamReq: Request = createDohRequest('https://cloudflare-dns.com/dns-query', queryWire, {
    method: 'POST',
    headers: { Accept: DNS_MEDIA_TYPE },
  });
  void upstreamReq;
  void DNS_JSON_MEDIA_TYPE;

  const parsed: ParsedMessage = parseMessage(parsedReq.wire, { includeDisplay: false });
  const msg: DnsMessage = padMessage(parsed, 128, 1232);
  const httpsRec: DnsRecord = {
    name: 'example.com',
    rtype: TYPES.HTTPS,
    class: 1,
    ttl: 60,
    rdata: { Https: { priority: 1, target: '.', params: [] } },
  };

  setSvcParam(httpsRec, SVC_PARAMS.DOHPATH, '/dns-query{?dns}');
  setSvcParam(httpsRec, SVC_PARAMS.OHTTP, null);
  setSvcParam(httpsRec, SVC_PARAMS.TLS_SUPPORTED_GROUPS, [29, 23]);
  const dohpath: string | undefined = getSvcParam(httpsRec, SVC_PARAMS.DOHPATH);
  const ohttp: null | undefined = getSvcParam(httpsRec, SVC_PARAMS.OHTTP);
  const groups: number[] | undefined = getSvcParam(httpsRec, SVC_PARAMS.TLS_SUPPORTED_GROUPS);
  void dohpath;
  void ohttp;
  void groups;
  void EDNS_OPTIONS.PADDING;

  const echList: ParsedEchConfigList = parseEchConfigList(new Uint8Array(0));
  void ECH_VERSION_DRAFT_18;
  setHttpsEch(httpsRec, echList.base64);
  const echStr: string | undefined = getHttpsEch(httpsRec);
  const extractedStrs: string[] = extractHttpsEch(msg);
  const extractedParsed: ParsedEchConfigList[] = extractHttpsEch(msg, { parse: true });
  void echStr;
  void extractedStrs;
  void extractedParsed;

  const editor = editMessage(parsedReq.wire, { includeDisplay: false })
    .setTtl(60, { rtype: TYPES.A })
    .setCookie({ client: [1, 2, 3, 4, 5, 6, 7, 8] })
    .setTcpKeepalive({ timeout: 300 })
    .setEcs({ address: '192.0.2.0', source_prefix: 24 })
    .setEde({ code: 0, text: 'ok' })
    .mutate((m) => applyHttpsEch(m, echList.bytes))
    .pad(468, 1232);

  const clonedEditor = editMessage(msg, { clone: true }).pad(128);
  const paddedResponse: Uint8Array | null = editor.toResponseWire(parsedReq.wire, 4096, {
    pad_block_size: 468,
    pad_udp_payload_size: 1232,
  });
  void clonedEditor;
  void paddedResponse;

  const finalWire: Uint8Array = finalizeResponse(editor.message, parsedReq.query, parsedReq.wire, {
    maxResponseBytes: 4096,
    invalidateRrsets: [...editor.invalidatedRrsets],
  });

  const framed: Uint8Array = frameTcpMessage(finalWire);
  const unframed: Uint8Array = unframeTcpMessage(framed);
  const framer: TcpFramer = createTcpFramer({ maxMessageBytes: 65535 });
  const frames: Uint8Array[] = framer.push(framed);
  void unframed;
  void frames;

  const ips = extractIps(finalWire, TYPES.A);
  const dnsJson = toDnsJson(finalWire);
  void ips;
  void dnsJson;
  void DohHttpError;
  void EchConfigError;

  return createDohResponse(finalWire, { format: parsedReq.format });
}

void verifyTypes;
