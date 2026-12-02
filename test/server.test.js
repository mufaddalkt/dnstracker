import assert from 'node:assert/strict';
import test from 'node:test';
import { createApp } from '../src/server.js';

function makeFakeInspector() {
  let runCount = 0;
  return async (target) => {
    runCount += 1;
    const isSecondRun = runCount >= 2;
    return {
      target: {
        input: target,
        url: 'https://example.com/',
        hostname: 'example.com',
        domain: 'example.com',
      },
      checkedAt: new Date().toISOString(),
      website: {
        isLive: true,
        checkedUrl: 'https://example.com/',
        finalUrl: 'https://example.com/',
        statusCode: 200,
        statusMessage: 'OK',
        latencyMs: 42,
        redirects: [{ url: 'https://example.com/', statusCode: 200 }],
        headers: { server: 'nginx', contentType: 'text/html' },
        tls: null,
        error: null,
      },
      dns: {
        domain: 'example.com',
        hostname: 'example.com',
        mx: { records: [{ priority: 10, exchange: isSecondRun ? 'mx2.example.com' : 'mx1.example.com' }], error: null },
        spf: { found: true, status: 'valid', records: ['v=spf1 -all'], primary: 'v=spf1 -all', warnings: [] },
        dmarc: { found: true, status: 'valid', records: ['v=DMARC1; p=reject'], primary: 'v=DMARC1; p=reject', policy: 'reject', tags: { v: 'DMARC1', p: 'reject' }, warnings: [] },
        dkim: { checkedSelectors: ['google'], found: [] },
        a: { records: [{ address: '93.184.216.34', ttl: 300 }], error: null },
        aaaa: { records: [], error: null },
        cname: { records: [], error: null },
        ns: { records: ['ns1.example.com'], error: null },
        soa: { record: null, error: null },
        txt: { records: ['v=spf1 -all'], error: null },
        caa: { records: [], error: null },
        ptr: [],
        srv: [],
      },
      rdap: { available: false, skipped: true },
    };
  };
}

test('HTTP API supports inspect, cron validation, monitor lifecycle, diff detection, and logs', async () => {
  const app = createApp({
    dbPath: ':memory:',
    enableScheduler: false,
    inspectFn: makeFakeInspector(),
  });

  await new Promise((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Health
    const healthRes = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);

    // 2. Cron validate
    const validRes = await fetch(`${baseUrl}/api/cron/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cronExpr: '*/5 * * * *' }),
    });
    assert.equal(validRes.status, 200);
    const validJson = await validRes.json();
    assert.equal(validJson.valid, true);
    assert.equal(validJson.nextRuns.length, 5);

    const invalidRes = await fetch(`${baseUrl}/api/cron/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cronExpr: '99 * * * *' }),
    });
    assert.equal(invalidRes.status, 400);

    // 3. Create monitor (runs initial check)
    const createRes = await fetch(`${baseUrl}/api/monitors`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: 'example.com', cronExpr: '*/10 * * * *' }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    const id = created.monitor.id;
    assert.equal(created.monitor.domain, 'example.com');
    assert.equal(created.monitor.last_is_live, true);

    // 4. Trigger second run and verify diff detection (mx1 -> mx2)
    const runRes = await fetch(`${baseUrl}/api/monitors/${id}/run`, { method: 'POST' });
    assert.equal(runRes.status, 200);
    const runData = await runRes.json();
    assert.equal(runData.changes.length, 1);
    assert.equal(runData.changes[0].field, 'dns.mx');

    // 5. History & Cron Logs
    const histRes = await fetch(`${baseUrl}/api/monitors/${id}/history`);
    const histData = await histRes.json();
    assert.equal(histData.history.length, 2);

    const logsRes = await fetch(`${baseUrl}/api/cron/logs`);
    const logsData = await logsRes.json();
    assert.equal(logsData.logs.length, 2);

    // 6. Pause & Delete
    const patchRes = await fetch(`${baseUrl}/api/monitors/${id}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(patchRes.status, 200);
    const patched = await patchRes.json();
    assert.equal(patched.monitor.enabled, false);

    const delRes = await fetch(`${baseUrl}/api/monitors/${id}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);
  } finally {
    await app.close();
  }
});

test('Vercel serverless handler handles pre-parsed req.body and /api/cron/tick', async () => {
  const { default: vercelHandler } = await import('../api/index.js');

  function makeMockRes() {
    let statusCode = 200;
    let body = '';
    let headers = {};
    return {
      writeHead(code, hdrs = {}) {
        statusCode = code;
        headers = hdrs;
      },
      end(chunk) {
        body += chunk ? chunk.toString('utf8') : '';
      },
      read() {
        return {
          statusCode,
          headers,
          text: body,
          get json() {
            return JSON.parse(body);
          },
        };
      },
    };
  }

  const resHtml = makeMockRes();
  await vercelHandler({ method: 'GET', url: '/api/index.js?__path=/', headers: { host: 'example.vercel.app' } }, resHtml);
  assert.equal(resHtml.read().statusCode, 200);
  assert.match(resHtml.read().text, /DNS &amp; Live Website Tracker/);

  const resCss = makeMockRes();
  await vercelHandler({ method: 'GET', url: '/api/index.js?__path=/styles.css', headers: { host: 'example.vercel.app' } }, resCss);
  assert.equal(resCss.read().statusCode, 200);
  assert.match(resCss.read().headers['Content-Type'], /text\/css/);

  const res1 = makeMockRes();
  await vercelHandler({ method: 'GET', url: '/api/index.js?__path=/api/health', headers: { host: 'example.vercel.app' } }, res1);
  assert.equal(res1.read().statusCode, 200);
  assert.equal(res1.read().json.ok, true);

  const res2 = makeMockRes();
  await vercelHandler(
    {
      method: 'POST',
      url: '/api/index.js?__path=/api/cron/validate',
      headers: { host: 'example.vercel.app' },
      body: { cronExpr: '*/10 * * * *' },
    },
    res2,
  );
  assert.equal(res2.read().statusCode, 200);
  assert.equal(res2.read().json.valid, true);

  const res3 = makeMockRes();
  await vercelHandler({ method: 'GET', url: '/api/index.js?__path=/api/cron/tick', headers: { host: 'example.vercel.app' } }, res3);
  assert.equal(res3.read().statusCode, 200);
  assert.equal(res3.read().json.ok, true);
});
