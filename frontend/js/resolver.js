(() => {
  const base = typeof window.__BASE_PATH__ === 'string' ? window.__BASE_PATH__ : '';
  const isEn = document.documentElement.lang.startsWith('en');
  const $ = (id) => document.getElementById(id);

  window.__loadSuperDohConfig = () => {
    window.__superDohCfgPromise ||= fetch(`${base}/config.json`, { headers: { Accept: 'application/json' } })
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null);
    return window.__superDohCfgPromise;
  };

  const switchTab = (target) => {
    document.querySelectorAll('[data-tab]').forEach((b) => b.classList.toggle('active', b.dataset.tab === target));
    if ($('tab-home')) $('tab-home').hidden = target !== 'home';
    if ($('tab-config')) $('tab-config').hidden = target !== 'config';
  };

  document.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-tab], [data-goto-tab]');
    if (btn) switchTab(btn.dataset.tab || btn.dataset.gotoTab);
  });

  if (window.__CONFIGURED__ === 0 && $('unconfigured-banner')) $('unconfigured-banner').hidden = false;
  if (location.hash === '#config') switchTab('config');

  const providerSel = $('doh-provider');
  window.__loadSuperDohConfig().then((cfg) => {
    if (!cfg?.upstreams || !providerSel) return;
    const names = Array.isArray(cfg.upstreams) ? cfg.upstreams.map((u) => u?.name).filter(Boolean) : Object.keys(cfg.upstreams);
    for (const n of names) {
      if (n !== 'auto') providerSel.add(new Option(n, n));
    }
  });

  const form = $('doh-form');
  if (!form) return;
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = $('doh-name').value.trim();
    if (!name) return;
    const type = $('doh-type').value || 'A';
    const prov = providerSel ? providerSel.value : 'auto';
    const path = `${base}${prov === 'auto' ? '' : '/' + encodeURIComponent(prov)}/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;

    const btn = $('doh-submit');
    const meta = $('doh-meta');
    const out = $('doh-output');
    btn.disabled = true;
    $('doh-result').hidden = false;
    meta.textContent = isEn ? 'Querying...' : '正在查询...';
    out.textContent = '';

    const t0 = performance.now();
    try {
      const res = await fetch(path, { headers: { Accept: 'application/dns-json' } });
      const rtt = Math.round(performance.now() - t0);
      const upTime = res.headers.get('X-Upstream-Time');
      const reqId = res.headers.get('X-DoH-Request-ID') || '-';
      const txt = await res.text();
      meta.textContent = '';
      for (const tag of [`HTTP ${res.status}`, `X-Upstream-Time: ${upTime ? upTime + 'ms' : rtt + 'ms (RTT)'}`, `X-DoH-Request-ID: ${reqId}`]) {
        const c = document.createElement('code');
        c.textContent = tag;
        meta.appendChild(c);
      }
      try { out.textContent = JSON.stringify(JSON.parse(txt), null, 2); } catch { out.textContent = txt; }
    } catch (err) {
      meta.textContent = (isEn ? 'Failed: ' : '失败：') + (err?.message || String(err));
    } finally {
      btn.disabled = false;
    }
  });
})();
