function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString();
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

let lastInspected = null;

// --- Tabs ---
function switchTab(tabName) {
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === tabName);
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tabName}`);
  });
  if (tabName === 'monitors') loadMonitors();
  if (tabName === 'cron-guide') loadCronLogs();
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

// --- Health & Scheduler Status ---
async function refreshHealth() {
  try {
    const health = await api('/api/health');
    const el = document.getElementById('scheduler-status-text');
    if (health.schedulerRunning) {
      el.textContent = `Scheduler Active · ${health.activeMonitors} / ${health.totalMonitors} monitors`;
    } else if (health.environment === 'vercel-serverless') {
      el.textContent = `Serverless Ready · ${health.activeMonitors} / ${health.totalMonitors} monitors`;
    } else {
      el.textContent = 'Scheduler Stopped';
    }
    document.getElementById('monitors-count').textContent = String(health.totalMonitors);
  } catch {
    document.getElementById('scheduler-status-text').textContent = 'Server unreachable';
  }
}

// --- Instant Inspector ---
function setPill(el, text, tone) {
  el.textContent = text;
  el.className = `pill ${tone}`;
}

function renderKeyValues(container, rows) {
  container.innerHTML = rows
    .map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`)
    .join('');
}

function renderInspection(data) {
  lastInspected = data;
  document.getElementById('inspect-results').classList.remove('hidden');
  document.getElementById('res-title').textContent = `${data.target.hostname}${data.target.domain !== data.target.hostname ? ` (zone: ${data.target.domain})` : ''}`;
  document.getElementById('res-meta').textContent = `Checked ${fmtDate(data.checkedAt)} · Target URL: ${data.target.url}`;

  // Website live card
  const w = data.website;
  const livePill = document.getElementById('res-live-pill');
  if (w.isLive) {
    setPill(livePill, `LIVE · HTTP ${w.statusCode}`, 'ok');
  } else {
    setPill(livePill, w.statusCode ? `HTTP ${w.statusCode}` : 'DOWN / UNREACHABLE', 'err');
  }

  const redirectsText = (w.redirects || []).length > 1
    ? w.redirects.map((r) => `${r.statusCode} → ${esc(r.url)}`).join('<br>')
    : 'None';

  renderKeyValues(document.getElementById('res-live-details'), [
    ['Reachable', w.isLive ? 'Yes' : 'No'],
    ['HTTP Status', w.statusCode ? `${w.statusCode} ${esc(w.statusMessage || '')}` : '—'],
    ['Latency', w.latencyMs !== null ? `${w.latencyMs} ms` : '—'],
    ['Final URL', w.finalUrl ? `<span class="mono">${esc(w.finalUrl)}</span>` : '—'],
    ['Server Header', esc(w.headers?.server || '—')],
    ['Content-Type', esc(w.headers?.contentType || '—')],
    ['Redirects', redirectsText],
    ...(w.error ? [['Error', `<span class="mono">${esc(w.error)}</span>`]] : []),
  ]);

  // TLS card
  const tls = w.tls;
  const tlsPill = document.getElementById('res-tls-pill');
  const tlsDetails = document.getElementById('res-tls-details');
  if (!tls) {
    setPill(tlsPill, 'Not HTTPS', 'warn');
    renderKeyValues(tlsDetails, [['TLS Status', 'Target did not resolve to HTTPS']]);
  } else if (!tls.available) {
    setPill(tlsPill, 'TLS Error', 'err');
    renderKeyValues(tlsDetails, [['Error', esc(tls.error || 'Unavailable')]]);
  } else {
    const tone = !tls.authorized || tls.daysRemaining <= 14 ? 'warn' : 'ok';
    setPill(tlsPill, `${tls.daysRemaining}d remaining`, tone);
    renderKeyValues(tlsDetails, [
      ['Trusted Chain', tls.authorized ? 'Valid' : `Warning (${esc(tls.authorizationError)})`],
      ['Protocol', esc(tls.protocol || '—')],
      ['Subject CN', `<span class="mono">${esc(tls.subject || '—')}</span>`],
      ['Issuer', esc(tls.issuer || '—')],
      ['Valid From', esc(tls.validFrom || '—')],
      ['Valid To', esc(tls.validTo || '—')],
      ['SANs', `<span class="mono">${esc(tls.subjectAltName || '—')}</span>`],
    ]);
  }

  // MX
  const mx = data.dns.mx;
  const mxPill = document.getElementById('res-mx-pill');
  const mxBody = document.getElementById('res-mx-body');
  if (mx.error) {
    setPill(mxPill, 'Query Error', 'err');
    mxBody.innerHTML = `<p class="muted">${esc(mx.error)}</p>`;
  } else if (mx.records.length === 0) {
    setPill(mxPill, 'None', 'warn');
    mxBody.innerHTML = '<p class="muted">No MX records found.</p>';
  } else {
    setPill(mxPill, `${mx.records.length} record(s)`, 'ok');
    mxBody.innerHTML = `
      <table class="record-table">
        <thead><tr><th>Priority</th><th>Mail Exchange</th></tr></thead>
        <tbody>
          ${mx.records.map((r) => `<tr><td>${esc(r.priority)}</td><td class="mono">${esc(r.exchange)}</td></tr>`).join('')}
        </tbody>
      </table>
    `;
  }

  // SPF
  const spf = data.dns.spf;
  const spfPill = document.getElementById('res-spf-pill');
  const spfBody = document.getElementById('res-spf-body');
  const spfTone = spf.status === 'valid' ? 'ok' : (spf.status === 'warning' ? 'warn' : 'err');
  setPill(spfPill, spf.found ? spf.status.toUpperCase() : 'MISSING', spfTone);
  if (!spf.found) {
    spfBody.innerHTML = '<p class="muted">No SPF (v=spf1) TXT record found.</p>';
  } else {
    spfBody.innerHTML = `
      <pre class="code-block">${esc(spf.primary)}</pre>
      <div class="muted">All policy: <code>${esc(spf.allPolicy || 'none')}</code> · DNS lookups: <code>${esc(spf.estimatedDnsLookups)} / 10</code></div>
      ${spf.warnings.length ? `<ul class="warn-list">${spf.warnings.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
    `;
  }

  // DMARC
  const dmarc = data.dns.dmarc;
  const dmarcPill = document.getElementById('res-dmarc-pill');
  const dmarcBody = document.getElementById('res-dmarc-body');
  const dmarcTone = dmarc.status === 'valid' ? 'ok' : (dmarc.found ? 'warn' : 'err');
  setPill(dmarcPill, dmarc.found ? `p=${dmarc.policy || '?'}` : 'MISSING', dmarcTone);
  if (!dmarc.found) {
    dmarcBody.innerHTML = '<p class="muted">No DMARC record found at <code>_dmarc.' + esc(data.dns.domain) + '</code>.</p>';
  } else {
    const tagEntries = Object.entries(dmarc.tags);
    dmarcBody.innerHTML = `
      <pre class="code-block">${esc(dmarc.primary)}</pre>
      <table class="record-table">
        <tbody>
          ${tagEntries.map(([k, v]) => `<tr><th>${esc(k)}</th><td class="mono">${esc(v)}</td></tr>`).join('')}
        </tbody>
      </table>
      ${dmarc.warnings.length ? `<ul class="warn-list">${dmarc.warnings.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>` : ''}
    `;
  }

  // DKIM
  const dkim = data.dns.dkim;
  const dkimPill = document.getElementById('res-dkim-pill');
  const dkimBody = document.getElementById('res-dkim-body');
  if (dkim.found.length > 0) {
    setPill(dkimPill, `${dkim.found.length} found`, 'ok');
    dkimBody.innerHTML = dkim.found.map((item) => `
      <div class="sub-block">
        <div class="sub-title">Selector: ${esc(item.selector)} (${esc(item.host)})</div>
        <pre class="code-block">${esc(item.records.join('\n'))}</pre>
      </div>
    `).join('');
  } else {
    setPill(dkimPill, 'None detected', 'info');
    dkimBody.innerHTML = `<p class="muted">Probed selectors: <code>${esc(dkim.checkedSelectors.join(', '))}</code>. Enter a custom selector above if your provider uses a non-standard selector.</p>`;
  }

  // A, AAAA, CNAME, PTR
  const addr = document.getElementById('res-address-body');
  const aRows = (data.dns.a.records || []).map((r) => `${r.address}${r.ttl !== null ? ` (TTL ${r.ttl}s)` : ''}`);
  const aaaaRows = (data.dns.aaaa.records || []).map((r) => `${r.address}${r.ttl !== null ? ` (TTL ${r.ttl}s)` : ''}`);
  const ptrRows = (data.dns.ptr || []).map((p) => `${p.ip} → ${p.hostnames.length ? p.hostnames.join(', ') : 'none'}`);
  addr.innerHTML = `
    <div class="sub-block">
      <div class="sub-title">A (IPv4)</div>
      <div class="mono">${aRows.length ? aRows.map(esc).join('<br>') : 'None'}</div>
    </div>
    <div class="sub-block">
      <div class="sub-title">AAAA (IPv6)</div>
      <div class="mono">${aaaaRows.length ? aaaaRows.map(esc).join('<br>') : 'None'}</div>
    </div>
    <div class="sub-block">
      <div class="sub-title">CNAME (${esc(data.dns.hostname)})</div>
      <div class="mono">${data.dns.cname.records.length ? data.dns.cname.records.map(esc).join('<br>') : 'None'}</div>
    </div>
    <div class="sub-block">
      <div class="sub-title">PTR (Reverse DNS)</div>
      <div class="mono">${ptrRows.length ? ptrRows.map(esc).join('<br>') : 'None'}</div>
    </div>
  `;

  // NS, SOA, CAA
  const zoneBody = document.getElementById('res-zone-body');
  const soa = data.dns.soa.record;
  const caaRows = (data.dns.caa.records || []).map((c) => {
    const entries = Object.entries(c).map(([k, v]) => `${k}=${v}`).join(' ');
    return entries;
  });
  zoneBody.innerHTML = `
    <div class="sub-block">
      <div class="sub-title">NS (Nameservers)</div>
      <div class="mono">${data.dns.ns.records.length ? data.dns.ns.records.map(esc).join('<br>') : 'None'}</div>
    </div>
    <div class="sub-block">
      <div class="sub-title">SOA (Start of Authority)</div>
      ${soa
        ? `<div class="mono">Primary: ${esc(soa.nsname)}<br>Hostmaster: ${esc(soa.hostmaster)}<br>Serial: ${esc(soa.serial)} · Refresh: ${esc(soa.refresh)}s · Retry: ${esc(soa.retry)}s · Expire: ${esc(soa.expire)}s · MinTTL: ${esc(soa.minttl)}s</div>`
        : '<div class="muted">None</div>'}
    </div>
    <div class="sub-block">
      <div class="sub-title">CAA (Certificate Authority Authorization)</div>
      <div class="mono">${caaRows.length ? caaRows.map(esc).join('<br>') : 'None'}</div>
    </div>
  `;

  // TXT & SRV
  const txtBody = document.getElementById('res-txt-body');
  const srvList = data.dns.srv || [];
  txtBody.innerHTML = `
    <div class="sub-block">
      <div class="sub-title">TXT Records (${data.dns.txt.records.length})</div>
      ${data.dns.txt.records.length
        ? data.dns.txt.records.map((t) => `<pre class="code-block">${esc(t)}</pre>`).join('')
        : '<div class="muted">None</div>'}
    </div>
    ${srvList.length ? `
      <div class="sub-block">
        <div class="sub-title">SRV Records</div>
        ${srvList.map((s) => `<div class="mono">${esc(s.host)}: ${s.records.map((r) => `${r.name}:${r.port} (prio ${r.priority}, wt ${r.weight})`).join(', ')}</div>`).join('')}
      </div>
    ` : ''}
  `;

  // RDAP
  const rdap = data.rdap;
  const rdapBody = document.getElementById('res-rdap-body');
  if (!rdap || !rdap.available) {
    rdapBody.innerHTML = `<p class="muted">RDAP registration info unavailable (${esc(rdap?.error || 'not queried')}).</p>`;
  } else {
    rdapBody.innerHTML = `
      <dl class="kv-list">
        <dt>Registrar</dt><dd>${esc(rdap.registrar || '—')}</dd>
        <dt>Registered</dt><dd>${fmtDate(rdap.registeredAt)}</dd>
        <dt>Expires</dt><dd>${fmtDate(rdap.expiresAt)}</dd>
        <dt>Last Changed</dt><dd>${fmtDate(rdap.lastChangedAt)}</dd>
        <dt>Status</dt><dd class="mono">${rdap.status.length ? rdap.status.map(esc).join(', ') : '—'}</dd>
        <dt>RDAP NS</dt><dd class="mono">${rdap.nameservers.length ? rdap.nameservers.map(esc).join('<br>') : '—'}</dd>
      </dl>
    `;
  }
}

async function runInspect(target, dkimSelector = '') {
  const errEl = document.getElementById('inspect-error');
  const loadingEl = document.getElementById('inspect-loading');
  errEl.classList.add('hidden');
  loadingEl.classList.remove('hidden');

  try {
    const data = await api('/api/inspect', {
      method: 'POST',
      body: JSON.stringify({ target, dkimSelector }),
    });
    renderInspection(data);
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  } finally {
    loadingEl.classList.add('hidden');
  }
}

document.getElementById('inspect-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const target = document.getElementById('inspect-target').value.trim();
  const dkim = document.getElementById('inspect-dkim').value.trim();
  if (target) runInspect(target, dkim);
});

document.querySelectorAll('.example-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.getElementById('inspect-target').value = btn.dataset.target;
    runInspect(btn.dataset.target, document.getElementById('inspect-dkim').value.trim());
  });
});

document.getElementById('add-from-result-btn').addEventListener('click', () => {
  if (!lastInspected) return;
  document.getElementById('mon-target').value = lastInspected.target.input;
  document.getElementById('mon-dkim').value = lastInspected.dns.dkim.customSelector || '';
  switchTab('monitors');
  previewMonitorCron();
});

// --- Monitors & Cron Scheduling ---
const monPreset = document.getElementById('mon-preset');
const monCron = document.getElementById('mon-cron');

monPreset.addEventListener('change', () => {
  if (monPreset.value !== 'custom') {
    monCron.value = monPreset.value;
    previewMonitorCron();
  }
});

monCron.addEventListener('input', () => {
  monPreset.value = 'custom';
  previewMonitorCron();
});

async function previewMonitorCron() {
  const preview = document.getElementById('mon-cron-preview');
  const expr = monCron.value.trim();
  if (!expr) {
    preview.textContent = '';
    return;
  }
  try {
    const res = await api('/api/cron/validate', {
      method: 'POST',
      body: JSON.stringify({ cronExpr: expr }),
    });
    preview.textContent = `${res.description} · Next run: ${fmtDate(res.nextRuns[0])}`;
  } catch (err) {
    preview.textContent = `Invalid cron: ${err.message}`;
  }
}

async function loadMonitors() {
  const container = document.getElementById('monitors-list');
  try {
    const { monitors } = await api('/api/monitors');
    document.getElementById('monitors-count').textContent = String(monitors.length);
    refreshHealth();

    if (monitors.length === 0) {
      container.innerHTML = '<p class="muted">No monitors configured yet. Add one above to run automated checks on a cron schedule.</p>';
      return;
    }

    container.innerHTML = monitors.map((m) => {
      const livePill = m.last_is_live === null
        ? '<span class="pill info">PENDING</span>'
        : (m.last_is_live
          ? `<span class="pill ok">LIVE · ${esc(m.last_status_code)} · ${esc(m.last_latency_ms)}ms</span>`
          : '<span class="pill err">DOWN</span>');

      const spfStatus = m.latest_result?.dns?.spf?.status;
      const dmarcStatus = m.latest_result?.dns?.dmarc?.policy;
      const diffBadge = m.latest_changes?.length
        ? `<span class="diff-tag">${m.latest_changes.length} DNS/status change(s)</span>`
        : '';

      return `
        <div class="monitor-row" data-id="${m.id}">
          <div class="monitor-main">
            <div class="monitor-title">
              <span>${esc(m.domain)}</span>
              ${livePill}
              <span class="pill ${m.enabled ? 'info' : 'warn'}">${m.enabled ? 'CRON ON' : 'PAUSED'}</span>
              ${diffBadge}
            </div>
            <div class="muted">
              URL: <code>${esc(m.url)}</code> ·
              Schedule: <code>${esc(m.cron_expr)}</code> (${esc(m.cron_description)})
            </div>
            <div class="muted">
              Last run: ${fmtDate(m.last_run_at)} ·
              Next run: ${m.enabled ? fmtDate(m.next_run_at) : 'Paused'}
              ${spfStatus ? ` · SPF: <code>${esc(spfStatus)}</code>` : ''}
              ${dmarcStatus ? ` · DMARC: <code>p=${esc(dmarcStatus)}</code>` : ''}
            </div>
          </div>
          <div class="monitor-actions">
            <button class="btn small secondary act-run" data-id="${m.id}">Run Now</button>
            <button class="btn small secondary act-history" data-id="${m.id}">History</button>
            <button class="btn small secondary act-edit" data-id="${m.id}" data-cron="${esc(m.cron_expr)}">Edit Cron</button>
            <button class="btn small secondary act-toggle" data-id="${m.id}" data-enabled="${m.enabled ? '1' : '0'}">${m.enabled ? 'Pause' : 'Resume'}</button>
            <button class="btn small danger act-delete" data-id="${m.id}">Delete</button>
          </div>
        </div>
      `;
    }).join('');
  } catch (err) {
    container.innerHTML = `<div class="alert error">${esc(err.message)}</div>`;
  }
}

document.getElementById('monitors-list').addEventListener('click', async (e) => {
  const btn = e.target.closest('button');
  if (!btn) return;
  const id = Number(btn.dataset.id);

  if (btn.classList.contains('act-run')) {
    btn.disabled = true;
    btn.textContent = 'Running…';
    try {
      await api(`/api/monitors/${id}/run`, { method: 'POST' });
      await loadMonitors();
    } catch (err) {
      alert(err.message);
    }
  } else if (btn.classList.contains('act-toggle')) {
    const currentlyEnabled = btn.dataset.enabled === '1';
    await api(`/api/monitors/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled: !currentlyEnabled }),
    });
    await loadMonitors();
  } else if (btn.classList.contains('act-edit')) {
    const nextExpr = prompt('Enter new 5-field cron expression (or preset like @hourly):', btn.dataset.cron);
    if (nextExpr && nextExpr.trim()) {
      try {
        await api(`/api/monitors/${id}`, {
          method: 'PATCH',
          body: JSON.stringify({ cronExpr: nextExpr.trim() }),
        });
        await loadMonitors();
      } catch (err) {
        alert(err.message);
      }
    }
  } else if (btn.classList.contains('act-delete')) {
    if (confirm('Delete this monitor and its check history?')) {
      await api(`/api/monitors/${id}`, { method: 'DELETE' });
      await loadMonitors();
    }
  } else if (btn.classList.contains('act-history')) {
    await showMonitorHistory(id);
  }
});

async function showMonitorHistory(id) {
  const drawer = document.getElementById('history-drawer');
  const title = document.getElementById('history-title');
  const body = document.getElementById('history-body');
  drawer.classList.remove('hidden');
  body.innerHTML = '<p class="muted">Loading history…</p>';

  try {
    const { monitor, history } = await api(`/api/monitors/${id}/history`);
    title.textContent = `Check History & Diffs: ${monitor.domain}`;
    if (history.length === 0) {
      body.innerHTML = '<p class="muted">No checks recorded yet.</p>';
      return;
    }

    body.innerHTML = `
      <table class="record-table">
        <thead>
          <tr><th>Time</th><th>Trigger</th><th>Status</th><th>Latency</th><th>Changes Detected</th></tr>
        </thead>
        <tbody>
          ${history.map((h) => `
            <tr>
              <td>${fmtDate(h.checked_at)}</td>
              <td><code>${esc(h.trigger_type)}</code></td>
              <td>${h.is_live ? `<span class="pill ok">LIVE ${esc(h.status_code)}</span>` : '<span class="pill err">DOWN</span>'}</td>
              <td>${h.latency_ms !== null ? `${esc(h.latency_ms)} ms` : '—'}</td>
              <td>
                ${h.changes.length === 0
                  ? '<span class="muted">No changes</span>'
                  : h.changes.map((c) => `<div class="mono"><strong>${esc(c.field)}</strong>: ${esc(JSON.stringify(c.before))} → ${esc(JSON.stringify(c.after))}</div>`).join('')}
              </td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  } catch (err) {
    body.innerHTML = `<div class="alert error">${esc(err.message)}</div>`;
  }
}

document.getElementById('close-history-btn').addEventListener('click', () => {
  document.getElementById('history-drawer').classList.add('hidden');
});

document.getElementById('monitor-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const errEl = document.getElementById('monitor-error');
  errEl.classList.add('hidden');

  const target = document.getElementById('mon-target').value.trim();
  const cronExpr = document.getElementById('mon-cron').value.trim();
  const dkimSelector = document.getElementById('mon-dkim').value.trim();

  try {
    await api('/api/monitors', {
      method: 'POST',
      body: JSON.stringify({ target, cronExpr, dkimSelector, runImmediately: true }),
    });
    document.getElementById('mon-target').value = '';
    document.getElementById('mon-dkim').value = '';
    await loadMonitors();
  } catch (err) {
    errEl.textContent = err.message;
    errEl.classList.remove('hidden');
  }
});

document.getElementById('refresh-monitors-btn').addEventListener('click', loadMonitors);

// --- Cron Tester & Logs ---
async function testCronExpression() {
  const input = document.getElementById('cron-test-input').value.trim();
  const output = document.getElementById('cron-test-output');
  try {
    const res = await api('/api/cron/validate', {
      method: 'POST',
      body: JSON.stringify({ cronExpr: input }),
    });
    output.innerHTML = `
      <div class="pill ok">Valid: ${esc(res.normalized)}</div>
      <p>${esc(res.description)}</p>
      <div class="sub-title">Next 5 Scheduled Runs</div>
      <ol class="clean-list">
        ${res.nextRuns.map((t) => `<li class="mono">${fmtDate(t)}</li>`).join('')}
      </ol>
    `;
  } catch (err) {
    output.innerHTML = `<div class="alert error">${esc(err.message)}</div>`;
  }
}

async function loadCronLogs() {
  const body = document.getElementById('cron-logs-body');
  try {
    const { logs } = await api('/api/cron/logs');
    if (logs.length === 0) {
      body.innerHTML = '<p class="muted">No cron or manual monitor runs logged yet.</p>';
      return;
    }
    body.innerHTML = `
      <table class="record-table">
        <thead>
          <tr><th>Finished</th><th>Domain</th><th>Trigger</th><th>Cron</th><th>Result</th><th>Message</th></tr>
        </thead>
        <tbody>
          ${logs.map((l) => `
            <tr>
              <td>${fmtDate(l.finished_at)}</td>
              <td class="mono">${esc(l.domain)}</td>
              <td><code>${esc(l.trigger_type)}</code></td>
              <td><code>${esc(l.cron_expr)}</code></td>
              <td>${l.status === 'success' ? '<span class="pill ok">OK</span>' : '<span class="pill err">ERR</span>'}</td>
              <td>${esc(l.message)}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    `;
  } catch (err) {
    body.innerHTML = `<div class="alert error">${esc(err.message)}</div>`;
  }
}

document.getElementById('cron-test-btn').addEventListener('click', testCronExpression);
document.getElementById('refresh-logs-btn').addEventListener('click', loadCronLogs);

// Initial boot
refreshHealth();
previewMonitorCron();
testCronExpression();
loadMonitors();
