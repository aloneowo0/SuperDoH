import { buildQuery, parseMessage } from '../lib/dns-wasm/index.js';
import { executeDnsPlan } from '../src/native/application.js';
import { createWorkerPorts, createIsolatedPorts } from '../src/platform/ports.js';
import { runCases } from '../lib/ip-list/test/cases.mjs';
import { compileList, cidr, createIpListStore } from '../lib/ip-list/index.js';
import { readBody } from '../src/doh/body.js';
import echFixture from '../lib/ech-probe/test/fixtures/meta.json';
import embeddedData from '../src/generated/ip-lists.js';
import cf from '../examples/meta-cf-ech/cloudflare.txt';
import meta from '../examples/meta-cf-ech/facebook.txt';
const fixture='https://superdoh-iplist-fixture-20261028.aloneowo0.workers.dev';
const labels=['text','text2','json','fail','redirect','html','utf8','bad','large','slow','timeout','budget','cancel','entries','state','nullttl'];
const answerStep = { library: 'dns', operation: 'answer', input: { records: [{ name: 'ip-list.fixture', type: 'A', ttl: 30, rdata: { A: { addr: '192.0.2.1' } } }] } };
const answerEch = name => ({ library: 'dns', operation: 'answer', input: { records: [{ name, type: 'HTTPS', ttl: 300, rdata: { Https: { priority: 1, target: '.', params: [{ key: 1, data: [2, 104, 50] }, { key: 3, data: [1, 187] }] } } }] } });
const echSteps = name => [
  answerEch(name),
  { library: 'ech', operation: 'loadEch', input: { config: echFixture.base64 }, as: 'echConfig' },
  { library: 'ech', operation: 'applyEch', input: { config: { ref: 'results.echConfig' } } },
];
function nativeDnsConfig(label) {
  const resources = {
    dns: { upstreams: { resolver: { transport: 'https', url: `${fixture}/dns-${label === 'meta-ip' ? 'meta' : label}` }, echPrimary: { transport: 'https', url: `${fixture}/ech` }, echSecondary: { transport: 'https', url: `${fixture}/ech` } }, cache: { read: false, write: false, maxTtl: 0 } },
    native: { ipLists: { cloudflare: { kind: 'embedded', id: 'cloudflare' }, meta: { kind: 'embedded', id: 'meta' } }, domainLists: { meta: { kind: 'inline', entries: ['facebook.com'] }, noIpv6: { kind: 'inline', entries: ['pixiv.net', 'twitter.com', 'x.com'] } } },
  };
  const query = { library: 'dns', operation: 'query', input: { upstream: 'resolver' } };
  let steps;
  if (label === 'missing') steps = [{ data: 'matchIp', input: { name: 'missing', address: { from: 'client.ip' } }, as: 'missing' }];
  else if (label === 'unused') { resources.native.ipLists.broken = { kind: 'remote', url: `${fixture}/text`, format: 'invalid' }; steps = [{ end: 'return' }]; }
  else if (label === 'selector') steps = [{ library: 'dns', operation: 'removeRecords', input: { where: 'true', addressMatches: { ref: 'results.missing.addresses' }, addressMatched: true } }];
  else if (label === 'negative' || label === 'non' || label === 'v4' || label === 'v6') steps = [query];
  else if (label === 'nov6') steps = [{ library: 'dns', operation: 'answer', input: { records: [], rcode: 0 } }];
  else if (label === 'meta-domain') steps = echSteps('www.facebook.com');
  else if (label === 'meta-ip') steps = [
    query,
    { if: 'input.original.type == 1 && input.response.rcode == 0', then: [
      { data: 'loadList', input: { type: 'ip', name: 'meta' }, as: 'loadMeta' },
      { data: 'matchIp', input: { name: 'meta', addresses: { from: 'response.answers' } }, as: 'metaAddresses' },
      { if: 'input.results.metaAddresses.matched == true', then: [
        { library: 'dns', operation: 'rewriteQuery', input: { queryType: 'HTTPS' } }, query,
        { if: 'input.response.rcode == 0', then: echSteps('example.net'), else: [{ end: 'return' }] },
      ], else: [{ end: 'return' }] },
    ] },
  ];
  else if (label === 'cf') steps = [query, { if: 'input.original.type == 65 && input.response.rcode == 0', then: echSteps('www.cloudflare.com') }];
  else steps = [query];
  return { version: 1, resources, steps };
}
async function nativeDnsFetch(request, label) {
  const queryWire = new Uint8Array(await request.arrayBuffer()), isolated = createWorkerPorts();
  const network = Object.freeze({ ...isolated.network, async fetch(outgoing, signal) {
    if (new URL(outgoing.url).origin !== fixture) throw new Error('Native DNS fixture rejected an unexpected network origin.');
    return isolated.network.fetch(outgoing, signal);
  } });
  const ports = Object.freeze({ ...isolated, network }), events = [];
  try {
    const wire = await executeDnsPlan(queryWire, nativeDnsConfig(label), { ports, embedded: { ipLists: embeddedData }, onEvent: event => events.push(event.code) });
    return new Response(wire, { headers: { 'Content-Type': 'application/dns-message', 'Cache-Control': 'no-store', 'X-Ip-List-Codes': events.join(',') } });
  } catch (error) {
    const failure = queryWire.slice(); failure[2] |= 0x80; failure[3] = (failure[3] & 0xf0) | 2; failure.fill(0, 6, 12);
    return new Response(failure, { headers: { 'Content-Type': 'application/dns-message', 'Cache-Control': 'no-store', 'X-Ip-List-Codes': String(error?.code ?? 'INVALID_CONFIG') } });
  }
}
function nativeRun(ipLists, steps, { limits = {}, signal, useFixtureNetwork = false } = {}) {
  const isolated = useFixtureNetwork ? createWorkerPorts() : createIsolatedPorts();
  const calls = { origin: 0, cacheRead: 0, cacheWrite: 0 };
  const network = Object.freeze({ ...isolated.network, async fetch(request, childSignal) {
    if (!useFixtureNetwork || new URL(request.url).origin !== fixture) throw new Error('Native IP-list test rejected an unexpected network origin.');
    calls.origin++;
    return isolated.network.fetch(request, childSignal);
  } });
  const cache = Object.freeze({ ...isolated.cache,
    async get(...args) { calls.cacheRead++; return isolated.cache.get(...args); },
    async put(...args) { calls.cacheWrite++; return isolated.cache.put(...args); },
  });
  const ports = Object.freeze({ ...isolated, network, cache });
  const config = { version: 1, resources: { native: { ipLists } }, steps };
  return { promise: executeDnsPlan(buildQuery('ip-list.fixture', 1), config, { ports, embedded: { ipLists: embeddedData }, limits, signal }), calls };
}
const passPlan = (listName = 'list') => [
  { data: 'loadList', input: { type: 'ip', name: listName }, as: 'loaded' },
  { data: 'matchIp', input: { name: listName, address: '192.0.2.1' }, as: 'matched' },
  { if: 'input.results.loaded.entries > 0 && input.results.matched == true', then: [answerStep] },
];
export default {async fetch(request,bindings){
  const expires=Number(bindings.EXPIRES), expected=typeof bindings.KEY==='string'?bindings.KEY:'';
  const supplied=request.headers.get('X-Ip-List-Key')??'';
  let difference=expected.length^supplied.length;
  for(let index=0;index<Math.max(expected.length,supplied.length);index++)difference|=(expected.charCodeAt(index)||0)^(supplied.charCodeAt(index)||0);
  if(expected.length<32||!Number.isFinite(expires)||expires<=Date.now()||expires>Date.now()+3600000||difference!==0)return new Response('Not found',{status:404});
  const url=new URL(request.url),[kind,label]=url.pathname.slice(1).split('/');
  if(kind==='suite')return Response.json(await runCases());
  if(kind==='persistent'){
    const cache=await caches.open('superdoh-ip-list-test-l2-v1');
    const source='https://ip-list-fixture.invalid/snapshot?expires='+String(bindings.EXPIRES);
    const bytes=new TextEncoder().encode('192.0.2.0/24\n');let calls=0;
    const keyFor=async identity=>{
      const hash=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(identity));
      return 'https://superdoh-ip-list-test.invalid/l2/'+Array.from(new Uint8Array(hash),b=>b.toString(16).padStart(2,'0')).join('');
    };
    const cacheIO={
      async get(identity){
        const response=await cache.match(await keyFor(identity));if(!response)return undefined;
        const body=await readBody(response.body,8192,new AbortController().signal);
        return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(body));
      },
      async put(identity,data,ttl){
        await cache.put(await keyFor(identity),new Response(JSON.stringify(data),{headers:{'Content-Type':'application/json','Cache-Control':'public, max-age='+ttl}}));
      },
    };
    const options={source,format:'text',cacheTtl:3600,maxBytes:1024,maxEntries:8,maxStates:4,maxStateBytes:4096,cache:cacheIO,load:async()=>{calls++;return bytes;}};
    const first=await createIpListStore().load(options);
    const second=await createIpListStore().load(options);
    return Response.json({first:first.via,second:second.via,calls,firstStoredAt:first.storedAt,secondStoredAt:second.storedAt,match:second.index.contains('192.0.2.1')});
  }
  if(kind==='prepare'&&labels.includes(label)){
    const changes={maxNetworkRequests:label==='budget'?1:4,maxExecutionTimeMs:label==='timeout'?10:5000,...(label==='large'?{maxIpListBytes:8}:{}),...(label==='entries'?{maxIpListEntries:1}:{}),...(label==='state'?{maxIpListStateBytes:1}:{}),...(['slow','timeout'].includes(label)?{ipListTimeoutMs:40}:{})};
    const controller=new AbortController();if(label==='cancel')controller.abort();
    const sourceLabel=label==='timeout'?'slow':['budget','cancel','entries','state'].includes(label)?'text':label;
    const definition={kind:'remote',url:fixture+'/'+sourceLabel,format:label==='json'?'json':'text',cacheTtl:label==='nullttl'?-1:label==='text2'?3600:1};
    const ipLists=label==='budget'?{list:definition,second:{...definition,url:fixture+'/text?second=1'}}:{list:definition};
    const steps=label==='budget' ? [
      {data:'loadList',input:{type:'ip',name:'list'},as:'first'},
      {data:'loadList',input:{type:'ip',name:'second'},as:'second'},
      {library:'dns',operation:'answer',input:{records:[]}},
    ] : passPlan();
    const {promise,calls}=nativeRun(ipLists,steps,{limits:changes,signal:controller.signal,useFixtureNetwork:true});
    try{
      const wire=await promise,packet=parseMessage(wire);
      return Response.json({calls:calls.origin,cacheReads:calls.cacheRead,code:'ok',match:packet.answers.some(record=>record.rdata.A?.addr==='192.0.2.1')});
    }catch(error){return Response.json({calls:calls.origin,cacheReads:calls.cacheRead,code:error?.code??'FAILED'});}
  }
  if(kind==='equivalence'&&['cf','meta'].includes(label)){
    const key=label==='cf'?'cloudflare':'meta',snapshot=label==='cf'?cf:meta;
    const reference=compileList(new TextEncoder().encode(snapshot),'text',4096,262144);
    const limits={maxExecutionTimeMs:10000,maxNetworkRequests:1};
    const ipLists={[key]:{kind:'embedded',id:key}};
    const samples=[];
    for(const range of snapshot.trim().split(/\\r?\\n/).map(cidr).filter(Boolean)){
      const start=range.network<<range.shift,end=start+(1n<<range.shift)-1n;
      for(const bits of [start,end,...(samples.length%20===0?[start-1n,end+1n]:[])]){
        if(bits<0n||bits>=(1n<<BigInt(range.family)))continue;
        const address=range.family===32?[24n,16n,8n,0n].map(shift=>Number((bits>>shift)&255n)).join('.'):
          Array.from({length:8},(_,index)=>Number((bits>>BigInt((7-index)*16))&65535n).toString(16)).join(':');
        samples.push({address,expected:reference.containsKey(`${range.family}:${bits.toString(16)}`)});
      }
    }
    let checked=0;
    for(let offset=0;offset<samples.length;offset+=48){
      const batch=samples.slice(offset,offset+48),steps=[{data:'loadList',input:{type:'ip',name:key},as:'loaded'}];
      for(let index=0;index<batch.length;index++)steps.push({data:'matchIp',input:{name:key,address:batch[index].address},as:`probe${index}`});
      const checks=batch.map((sample,index)=>`input.results.probe${index} == ${sample.expected}`).join(' && ');
      steps.push({if:`input.results.loaded.entries == ${reference.entries} && ${checks}`,then:[answerStep]});
      const {promise}=nativeRun(ipLists,steps,{limits});
      try{const packet=parseMessage(await promise);if(!packet.answers.some(record=>record.ttl===30))throw Error('embedded IP boundary mismatch');}
      catch(error){return Response.json({passed:false,code:error?.code??error?.message,entries:reference.entries,checked});}
      checked+=batch.length;
    }
    return Response.json({passed:checked===samples.length,entries:reference.entries,checked,calls:0});
  }
  if(kind!=='dns'||!['cf','meta','meta-ip','non','negative','meta-domain','nov6','v4','v6','missing','unused','selector'].includes(label))return new Response('Not found',{status:404});
  return nativeDnsFetch(request, label);
}};
