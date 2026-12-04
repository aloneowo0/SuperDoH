(() => {
  const PRESETS = ['google', 'cloudflare_Public', 'quad9', 'adguard', 'opendns', 'yandex', 'dnspod', 'alidns', '360', 'nextdns'];
  const isEn = document.documentElement.lang.startsWith('en');
  const $ = (id) => document.getElementById(id);
  const box = $('cfg-upstreams');
  const form = $('cfg-form');
  const output = $('cfg-output');
  if (!box || !form || !output) return;

  const checks = {};
  for (const name of PRESETS) {
    const lbl = document.createElement('label');
    lbl.className = 'chk';
    const cb = Object.assign(document.createElement('input'), {
      type: 'checkbox', value: name, checked: name === 'google' || name === 'cloudflare_Public'
    });
    checks[name] = cb;
    lbl.append(cb, ' ' + name);
    box.appendChild(lbl);
  }

  const fmtKey = (k) => (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(k) ? k : JSON.stringify(k));
  const intRange = (id, min, max, def, label, errs) => {
    const raw = $(id).value.trim();
    const n = Number(raw);
    if (!raw || !Number.isInteger(n) || n < min || n > max) {
      errs.push(`${label} (${min}..${max})`);
      return def;
    }
    return n;
  };

  const render = () => {
    const errs = [];
    const upLines = PRESETS.filter((k) => checks[k].checked).map((k) => `    ${fmtKey(k)}: true,`);
    if (!upLines.length) errs.push(isEn ? 'Enable at least 1 upstream' : '请至少勾选 1 个上游');

    const ecs4 = intRange('cfg-ecs4', 0, 32, 24, 'ecsPrefix4', errs);
    const ecs6 = intRange('cfg-ecs6', 0, 128, 56, 'ecsPrefix6', errs);
    const conc = intRange('cfg-concurrency', 0, 64, 6, 'autoConcurrency', errs);
    const timeout = intRange('cfg-timeout', 50, 30000, 800, 'hardTimeoutMs', errs);
    const logLevel = $('cfg-loglevel').value || 'info';
    const blocked = $('cfg-blocked').value.trim();

    $('cfg-warn').hidden = !errs.length;
    $('cfg-warn').textContent = errs.length ? (isEn ? 'Notice: ' : '提示：') + errs.join('; ') : '';

    const rCode = $('cfg-region-code').value.trim();
    const regionBlock = rCode ? [
      '  regions: {',
      `    ${fmtKey(rCode)}: {`,
      `      preferredCf: ${JSON.stringify($('cfg-pref-cf').value.trim())},`,
      `      preferredCft: ${JSON.stringify($('cfg-pref-cft').value.trim())},`,
      `      preferredVrc: ${JSON.stringify($('cfg-pref-vrc').value.trim())},`,
      `      remap: ${JSON.stringify($('cfg-remap').value.trim())},`,
      `      ech: ${$('cfg-ech').checked},`,
      `      google: ${$('cfg-google').checked},`,
      '    },',
      '  },'
    ].join('\n') : '  regions: {},';

    output.value = [
      'export default {',
      '  configured: 1,',
      '  upstreams: {',
      upLines.join('\n') || '    google: true,',
      '  },',
      `  ecsPrefix4: ${ecs4},`,
      `  ecsPrefix6: ${ecs6},`,
      `  blockedCidrs: ${JSON.stringify(blocked)},`,
      `  autoConcurrency: ${conc},`,
      `  hardTimeoutMs: ${timeout},`,
      `  logLevel: ${JSON.stringify(logLevel)},`,
      regionBlock,
      '};\n'
    ].join('\n');
  };

  form.addEventListener('input', render);
  form.addEventListener('change', render);
  render();

  window.__loadSuperDohConfig?.().then((cfg) => {
    if (!cfg) return;
    if (cfg.upstreams) {
      const set = new Set(Array.isArray(cfg.upstreams) ? cfg.upstreams.map((u) => u?.name) : Object.keys(cfg.upstreams).filter((k) => cfg.upstreams[k]));
      for (const p of PRESETS) checks[p].checked = set.has(p);
    }
    if (typeof cfg.ecsPrefix4 === 'number') $('cfg-ecs4').value = cfg.ecsPrefix4;
    if (typeof cfg.ecsPrefix6 === 'number') $('cfg-ecs6').value = cfg.ecsPrefix6;
    if (typeof cfg.autoConcurrency === 'number') $('cfg-concurrency').value = cfg.autoConcurrency;
    if (typeof cfg.hardTimeoutMs === 'number') $('cfg-timeout').value = cfg.hardTimeoutMs;
    if (typeof cfg.logLevel === 'string') $('cfg-loglevel').value = cfg.logLevel;
    if (typeof cfg.blockedCidrs === 'string') $('cfg-blocked').value = cfg.blockedCidrs;

    const rMap = cfg.regionConfig || cfg.regions;
    const rk = rMap && typeof rMap === 'object' ? Object.keys(rMap)[0] : '';
    if (rk) {
      const rc = rMap[rk] || {};
      $('cfg-region-code').value = rk;
      $('cfg-pref-cf').value = rc.preferredCf || '';
      $('cfg-pref-cft').value = rc.preferredCft || '';
      $('cfg-pref-vrc').value = rc.preferredVrc || '';
      $('cfg-remap').value = Array.isArray(rc.remap) ? rc.remap.join(' ') : (rc.remap || '');
      $('cfg-ech').checked = Boolean(rc.ech);
      $('cfg-google').checked = rc.google === true || Array.isArray(rc.google);
    }
    render();
  });

  const flash = (msg) => {
    $('cfg-status').textContent = msg;
    setTimeout(() => { $('cfg-status').textContent = ''; }, 2000);
  };

  $('cfg-copy')?.addEventListener('click', () => {
    navigator.clipboard?.writeText(output.value).then(() => flash(isEn ? 'Copied!' : '已复制！'));
  });

  $('cfg-download')?.addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([output.value], { type: 'text/javascript;charset=utf-8' }));
    Object.assign(document.createElement('a'), { href: url, download: 'superdoh.config.js' }).click();
    URL.revokeObjectURL(url);
  });
})();
