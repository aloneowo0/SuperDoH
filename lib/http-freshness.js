/** @param {Headers} headers @param {number} nowMs @returns {{age:number,maxTtl:number}} */
export function httpFreshness(headers, nowMs) {
  const raw = headers.get('age'), age = raw === null ? 0 : /^[0-9]+$/.test(raw.trim()) ? Number(raw.trim()) : Infinity;
  let cap = Infinity;
  if (headers.has('set-cookie') || headers.has('vary')) cap = 0;
  for (const item of (headers.get('cache-control') ?? '').split(',')) {
    const directive = item.trim().toLowerCase();
    if (/^(no-store|no-cache|private)(?:$|\s*=)/.test(directive)) cap = 0;
    if (/^(s-maxage|max-age)\s*=/.test(directive)) {
      const match = /^(?:s-maxage|max-age)\s*=\s*"?([0-9]+)"?$/.exec(directive);
      cap = Math.min(cap, match ? Number(match[1]) : 0);
    }
  }
  const date = Date.parse(headers.get('date') ?? ''), dateAge = Number.isFinite(date) ? Math.max(0, Math.floor((nowMs - date) / 1000)) : 0;
  const effectiveAge = Math.max(age, dateAge), expires = Date.parse(headers.get('expires') ?? '');
  if (Number.isFinite(expires)) cap = Math.min(cap, Math.max(0, Math.floor((expires - (Number.isFinite(date) ? date : nowMs)) / 1000)));
  return { age: effectiveAge, maxTtl: Number.isSafeInteger(effectiveAge) ? Math.max(0, cap - effectiveAge) : 0 };
}
