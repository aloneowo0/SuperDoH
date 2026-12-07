import {
  DnsEditor,
  EDNS_OPTIONS,
  FLAGS,
  SVC_PARAMS,
  TYPES,
  doh as mainDoh,
  ech as mainEch,
  edit,
  edns,
  encode,
  inspect,
  ip,
  pad,
  parse,
  query,
  reply,
  rr,
  sanitizeDohResponseWire,
  serveDoh,
  svcb,
  toDnsJson,
  type DnsMessage,
  type DnsPacketView,
  type DnsRecord,
  type ParsedMessage,
  type SanitizedDohResponse,
} from '@superdoh/dns';
import {
  DNS_JSON_MEDIA_TYPE,
  DNS_MEDIA_TYPE,
  DohHttpError,
  createDohRequest,
  createDohResponse,
  doh,
  finalizeResponse,
  parseDohRequest,
  type ParsedDohRequest,
} from '@superdoh/dns/doh';
import {
  ECH_VERSION_DRAFT_18,
  EchConfigError,
  applyHttpsEch,
  ech,
  extractHttpsEch,
  filterEchConfigList,
  getHttpsEch,
  inspectHttps,
  parseEchConfigList,
  rewriteHttpsEch,
  setHttpsEch,
  type FilteredEchConfigList,
  type ParsedEchConfigList,
} from '@superdoh/dns/ech';
import init, { initSync, isInitialized } from '@superdoh/dns/init';
import {
  createTcpFramer,
  frameTcpMessage,
  tcp,
  unframeTcpMessage,
  type TcpFramer,
} from '@superdoh/dns/tcp';

async function verifyTypes(request: Request, wasmBytes: Uint8Array): Promise<Response> {
  if (!isInitialized()) {
    await init(wasmBytes);
    initSync(wasmBytes);
  }

  void mainDoh;
  void mainEch;
  void doh;
  void ech;
  void tcp;

  const parsedReq: ParsedDohRequest = await parseDohRequest(request, {
    allowJson: true,
    negotiateResponseFormat: true,
    randomizeJsonId: true,
  });

  const queryWire: Uint8Array = query('example.com', TYPES.HTTPS, {
    id: 0x1234,
    flags: FLAGS.RD,
    clientIp: '203.0.113.9',
  });
  const preparedWire: Uint8Array = query.prepare(queryWire, {
    clientIp: '203.0.113.9',
    dnssecOk: 'preserve',
    tcp: true,
  });
  const preparedNoDo: Uint8Array = query.prepare(queryWire, { dnssecOk: false });
  void preparedWire;
  void preparedNoDo;

  const upstreamReq: Request = createDohRequest('https://cloudflare-dns.com/dns-query', queryWire, {
    method: 'POST',
    headers: { Accept: DNS_MEDIA_TYPE },
  });
  void upstreamReq;
  void DNS_JSON_MEDIA_TYPE;

  const parsed: ParsedMessage = parse(parsedReq.wire, { includeDisplay: false });
  const msg: DnsMessage = pad(parsed, 128, 1232);
  const paddedWireDirect: Uint8Array = pad(parsedReq.wire, 128);
  void paddedWireDirect;

  const aRec: DnsRecord = rr.a('example.com', '93.184.216.34', 60);
  const aaaaRec: DnsRecord = rr.aaaa('example.com', '2001:db8::1', 60);
  const txtRec: DnsRecord = rr.txt('example.com', ['v=spf1 -all']);
  const httpsRec: DnsRecord = rr.https('example.com', {
    priority: 1,
    target: '.',
    alpn: ['h2', 'h3'],
    port: 443,
    ipv4Hint: ['93.184.216.34'],
    dohPath: '/dns-query{?dns}',
    ohttp: true,
    tlsSupportedGroups: [29, 23],
  });
  const locRec: DnsRecord = rr.record('example.com', 'MX', {
    Mx: { preference: 10, exchange: 'mail.example.com' },
  });
  const rawRec: DnsRecord = rr.raw('example.com', 65280, [1, 2, 3]);
  void aRec;
  void aaaaRec;
  void txtRec;
  void locRec;
  void rawRec;
  void rr.value(aRec);

  svcb.setParam(httpsRec, SVC_PARAMS.DOHPATH, '/dns-query{?dns}');
  svcb.setParam(httpsRec, SVC_PARAMS.OHTTP, null);
  svcb.setParam(httpsRec, SVC_PARAMS.TLS_SUPPORTED_GROUPS, [29, 23]);
  const alpn: string[] | undefined = svcb.getParam(httpsRec, SVC_PARAMS.ALPN);
  const decodedAlpn: string[] = svcb.decodeParam(SVC_PARAMS.ALPN, [2, 104, 50]);
  const dohpath: string | undefined = svcb.getParam(httpsRec, SVC_PARAMS.DOHPATH);
  const ohttp: null | undefined = svcb.getParam(httpsRec, SVC_PARAMS.OHTTP);
  const groups: number[] | undefined = svcb.getParam(httpsRec, SVC_PARAMS.TLS_SUPPORTED_GROUPS);
  void alpn;
  void decodedAlpn;
  void dohpath;
  void ohttp;
  void groups;
  void EDNS_OPTIONS.PADDING;

  const echList: ParsedEchConfigList = parseEchConfigList(new Uint8Array(0));
  const filteredEch: FilteredEchConfigList = filterEchConfigList(echList.bytes, 'example.com');
  void filteredEch;
  void ECH_VERSION_DRAFT_18;
  setHttpsEch(httpsRec, echList.base64);
  const echStr: string | undefined = getHttpsEch(httpsRec);
  const extractedStrs: string[] = extractHttpsEch(msg);
  const extractedFromWire: string[] = extractHttpsEch(parsedReq.wire);
  const extractedParsed: ParsedEchConfigList[] = extractHttpsEch(msg, { parse: true });
  void echStr;
  void extractedStrs;
  void extractedFromWire;
  void extractedParsed;

  const editor = edit(parsedReq.wire, { includeDisplay: false })
    .a('example.com', '1.1.1.1', 60)
    .ttl(60, { rtype: TYPES.A })
    .edns({ udpPayloadSize: 1232, dnssecOk: true })
    .cookie({ client: [1, 2, 3, 4, 5, 6, 7, 8] })
    .keepalive({ timeout: 300 })
    .ecs({ address: '192.0.2.0', sourcePrefix: 24 })
    .ede({ code: 0, text: 'ok' })
    .ech(echList.bytes)
    .mutate((m) => applyHttpsEch(m, echList.bytes))
    .pad(468, 1232);

  const clonedEditor = edit(msg, { clone: true }).pad(128);
  const reusedFromEditor: DnsEditor = edit(editor);
  const clonedFromEditor: DnsEditor = edit(editor, { clone: true });
  const constructedFromEditor: DnsEditor = new DnsEditor(clonedFromEditor, { clone: true });
  const paddedResponse: Uint8Array | null = editor.toResponseWire(parsedReq.wire, 4096, {
    padBlockSize: 468,
    padUdpPayloadSize: 1232,
  });
  void clonedEditor;
  void reusedFromEditor;
  void clonedFromEditor;
  void constructedFromEditor;
  void paddedResponse;

  const finalWire: Uint8Array = finalizeResponse(editor.message, parsedReq.query, parsedReq.wire, {
    maxResponseBytes: 4096,
    invalidateRrsets: editor.invalidatedRrsets,
  });

  const view: DnsPacketView = inspect(finalWire, parsedReq.wire);
  const isOk: boolean = view.ok;
  const addrStrings: readonly string[] = view.ipStrings;
  const httpsSummary = inspectHttps(finalWire);
  const rewritten = rewriteHttpsEch(finalWire, parsedReq.wire, echList.base64, {
    alpn: ['h2'],
    stripCname: true,
  });
  void isOk;
  void addrStrings;
  void httpsSummary;
  void rewritten;
  void view.edit();

  const fastReply: Uint8Array = reply(parsedReq.wire, ['1.1.1.1', '1.0.0.1'], { ttl: 60 });
  const nxWire: Uint8Array = reply.nxdomain(parsedReq.wire);
  const sfWire: Uint8Array = reply.servfail(parsedReq.wire, { edeCode: 23, edeText: 'boom' });
  const ndWire: Uint8Array = reply.nodata(parsedReq.wire);
  void fastReply;
  void nxWire;
  void sfWire;
  void ndWire;
  void encode(msg);
  void encode.response(msg, parsedReq.wire, 4096);
  void edns.get(msg);
  void edns.ecs.get(msg);

  const framed: Uint8Array = frameTcpMessage(finalWire);
  const unframed: Uint8Array = unframeTcpMessage(framed);
  const framer: TcpFramer = createTcpFramer({ maxMessageBytes: 65535 });
  const frames: Uint8Array[] = framer.push(framed);
  void unframed;
  void frames;

  const ips = ip.extract(finalWire, TYPES.A);
  const firstIpTtl: number | undefined = ips[0]?.ttl;
  const firstIpBytes: Uint8Array | undefined = ips[0]?.bytes;
  void firstIpTtl;
  void firstIpBytes;
  const isPub: boolean = ip.isPublic('8.8.8.8');
  const dnsJson = toDnsJson(finalWire);
  void ips;
  void isPub;
  void dnsJson;
  void DohHttpError;
  void EchConfigError;

  void view.qname;
  void view.qtype;
  void view.qclass;
  void view.qdcount;
  void view.ancount;
  void view.nscount;
  void view.arcount;
  void view.hasEdns;
  void view.ednsVersion;
  void view.ednsUdpPayload;
  void view.ednsDnssecOk;
  void view.clientEcs;
  void view.minAnswerTtl;

  const fastEditor = edit(finalWire)
    .id(0x1234)
    .alignToQuery(parsedReq.wire)
    .clampTtl(60, 300)
    .flattenHttps('example.com')
    .httpsHints({ ipv4: ['1.1.1.1'], ipv6: null });
  const multiWire1: Uint8Array = fastEditor.toWire();
  const multiWire2: Uint8Array = fastEditor.a('example.com', '1.0.0.1', 60).toWire();
  void multiWire1;
  void multiWire2;
  fastEditor.dispose();

  const replyFromView: Uint8Array = reply.ips(view, ['1.1.1.1']);
  const padFromView: Uint8Array = pad(view, 468);
  const inspectFromView = inspectHttps(view);
  void replyFromView;
  void padFromView;
  void inspectFromView;

  const served: Response = await serveDoh(
    request,
    (ctx) => {
      void ctx.name;
      void ctx.typeName;
      void ctx.isHead;
      void ctx.ednsVersion;
      void ctx.hasClientEcs;
      void ctx.clientEcsOptOut;
      void ctx.prepare({ clientIp: '8.8.8.8' });
      return reply(ctx.wire, ['93.184.216.34']);
    },
    { cors: true, allowBadEdnsVersion: true },
  );
  void served;

  const sanitized: SanitizedDohResponse = sanitizeDohResponseWire(finalWire, parsedReq.wire, {
    padBlockSize: 468,
  });
  void doh.sanitizeResponse(sanitized.wire, parsedReq.wire, { padBlockSize: null });

  return createDohResponse(sanitized.wire, {
    format: parsedReq.format,
    isHead: parsedReq.isHead,
  });
}

void verifyTypes;
