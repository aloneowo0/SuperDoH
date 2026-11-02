export function makePageScript({ workers, schedule, suite, maxRequests, bodyLimit, totalDeadlineMs, perRequestTimeoutMs, expectedHashes }) {
  const configJson = JSON.stringify({ workers }).replace(/</g, '\\u003c');
  const scheduleJson = JSON.stringify(schedule.map(item => ({
    ...item,
    path: `/run/${item.caseId}/${String(item.sample).padStart(2, '0')}`,
    expectedHash: expectedHashes[item.caseId],
  })));
  return `(()=>{
const cfg=${configJson};
const schedule=${scheduleJson};
const driver=document.currentScript;
if(driver)driver.remove();
for(const node of document.querySelectorAll('script'))node.remove();
const output=document.getElementById('cpu-report');
const attempts=[];let attempted=0;let active=null;const deadline=Date.now()+${totalDeadlineMs};
const scrub=()=>{for(const key of ['baseline','candidate'])if(cfg.workers[key])cfg.workers[key].token=''};
const done=()=>{try{document.documentElement.dataset.cpuReady='true'}catch{}};
const report=failure=>{if(active&&attempts.length<attempted){attempts.push({variant:active.variant,caseId:active.caseId,sample:active.sample,outcome:'transport-unknown'});active=null}scrub();try{output.textContent=JSON.stringify({suite:'${suite}',plannedRequests:${maxRequests},attemptedRequests:attempted,attempts,failure})}catch{}done()};
const fail=code=>report(code);
async function boundedText(response){if(!response.body)throw new Error();const reader=response.body.getReader();const chunks=[];let size=0;try{for(;;){const part=await reader.read();if(part.done)break;size+=part.value.byteLength;if(size>${bodyLimit}){await reader.cancel().catch(()=>{});throw new Error()}chunks.push(part.value)}}finally{reader.releaseLock()}const bytes=new Uint8Array(size);let offset=0;for(const chunk of chunks){bytes.set(chunk,offset);offset+=chunk.byteLength}return new TextDecoder('utf-8',{fatal:true}).decode(bytes)}
(async()=>{try{for(const item of schedule){
if(attempted>=${maxRequests}){fail('request-cap');return}
if(Date.now()>=deadline){fail('deadline-exceeded');return}
const worker=cfg.workers[item.variant];const controller=new AbortController();const remaining=deadline-Date.now();const timer=setTimeout(()=>controller.abort(),Math.min(${perRequestTimeoutMs},remaining));active=item;attempted++;
let fetchCompleted=false;let responseStatus=null;
try{
const response=await fetch(worker.origin+item.path,{method:'POST',mode:'cors',credentials:'omit',redirect:'error',signal:controller.signal,headers:{'Content-Type':'text/plain;charset=UTF-8'},body:JSON.stringify({token:worker.token,caseId:item.caseId,sample:item.sample})});
fetchCompleted=true;responseStatus=response.status;
if(responseStatus!==200){attempts.push({variant:item.variant,caseId:item.caseId,sample:item.sample,outcome:'response',status:responseStatus});active=null;fail('http-status');return}
let text;try{text=await boundedText(response);if(text.length>2048)throw new Error()}catch{attempts.push({variant:item.variant,caseId:item.caseId,sample:item.sample,outcome:'response',status:responseStatus});active=null;fail('invalid-response');return}
let body;try{body=JSON.parse(text)}catch{attempts.push({variant:item.variant,caseId:item.caseId,sample:item.sample,outcome:'response',status:responseStatus});active=null;fail('invalid-response');return}
if(!body||Object.keys(body).sort().join(',')!=='caseId,sample,suite,variant,wireSha256'||body.suite!=='${suite}'||body.variant!==item.variant||body.caseId!==item.caseId||body.sample!==item.sample||!/^[a-f0-9]{64}$/.test(body.wireSha256)){attempts.push({variant:item.variant,caseId:item.caseId,sample:item.sample,outcome:'response',status:responseStatus,...(typeof body?.wireSha256==='string'&&/^[a-f0-9]{64}$/.test(body.wireSha256)?{wireSha256:body.wireSha256}:{})});active=null;fail('result-mismatch');return}
if(body.wireSha256!==item.expectedHash){attempts.push({variant:item.variant,caseId:item.caseId,sample:item.sample,outcome:'response',status:responseStatus,wireSha256:body.wireSha256});active=null;fail('result-mismatch');return}
attempts.push({variant:item.variant,caseId:item.caseId,sample:item.sample,outcome:'response',status:responseStatus,wireSha256:body.wireSha256});active=null;
}catch{if(active){attempts.push({variant:item.variant,caseId:item.caseId,sample:item.sample,outcome:'transport-unknown'});active=null}fail(fetchCompleted?'driver-failed':Date.now()>=deadline?'deadline-exceeded':'fetch-failed');return}
finally{clearTimeout(timer)}
}fail(null)}catch{fail('driver-failed')}})().catch(()=>fail('driver-failed'));
})();`;
}
