export function mainParityRequestUrl(workerOrigin, checkKey, suite) {
  const origin = new URL(workerOrigin);
  if (origin.protocol !== 'https:' || origin.username || origin.password || origin.search || origin.hash || origin.pathname !== '/') {
    throw new Error('The main-parity Worker origin must be an HTTPS origin.');
  }
  if (typeof checkKey !== 'string' || !checkKey || typeof suite !== 'string' || !suite) throw new TypeError('A check key and suite are required.');
  return new URL(`/${encodeURIComponent(checkKey)}/${encodeURIComponent(suite)}`, origin);
}
