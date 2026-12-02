import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';
import {
  checkWebsiteLive,
  diffInspections,
  fetchDnsRecords,
  normalizeTarget,
  parseDmarcRecords,
  parseSpfRecords,
} from '../src/checker.js';

test('normalizeTarget handles bare domains, www subdomains, and URLs', () => {
  const bare = normalizeTarget('Example.COM');
  assert.equal(bare.hostname, 'example.com');
  assert.equal(bare.domain, 'example.com');
  assert.equal(bare.url, 'https://example.com/');

  const www = normalizeTarget('https://www.example.com/status');
  assert.equal(www.hostname, 'www.example.com');
  assert.equal(www.domain, 'example.com');
  assert.equal(www.hasExplicitScheme, true);

  assert.throws(() => normalizeTarget('not a domain'), /Invalid/);
  assert.throws(() => normalizeTarget(''), /required/);
});

test('parseSpfRecords evaluates valid, warning, and missing SPF records', () => {
  const valid = parseSpfRecords(['v=spf1 include:_spf.google.com -all', 'google-site-verification=abc']);
  assert.equal(valid.found, true);
  assert.equal(valid.status, 'valid');
  assert.equal(valid.allPolicy, '-all');
  assert.equal(valid.estimatedDnsLookups, 1);

  const warn = parseSpfRecords(['v=spf1 +all', 'v=spf1 ~all']);
  assert.equal(warn.status, 'warning');
  assert.equal(warn.warnings.length >= 2, true);

  const missing = parseSpfRecords(['hello=world']);
  assert.equal(missing.found, false);
  assert.equal(missing.status, 'missing');
});

test('parseDmarcRecords extracts tags and policy posture', () => {
  const valid = parseDmarcRecords(['v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:dmarc@example.com']);
  assert.equal(valid.found, true);
  assert.equal(valid.status, 'valid');
  assert.equal(valid.policy, 'reject');
  assert.equal(valid.subdomainPolicy, 'quarantine');
  assert.equal(valid.pct, 100);

  const monitoring = parseDmarcRecords(['v=DMARC1; p=none']);
  assert.equal(monitoring.status, 'monitoring');
  assert.equal(monitoring.warnings.length, 2);

  const missing = parseDmarcRecords([]);
  assert.equal(missing.found, false);
  assert.equal(missing.status, 'missing');
});

test('fetchDnsRecords aggregates MX, SPF, DMARC, DKIM, A, AAAA, CNAME, NS, SOA, CAA, PTR, and SRV', async () => {
  const mockResolver = {
    resolveMx: async () => [{ priority: 20, exchange: 'alt.mail.example.com' }, { priority: 10, exchange: 'mail.example.com' }],
    resolveTxt: async (host) => {
      if (host === '_dmarc.example.com') return [['v=DMARC1; p=reject; rua=mailto:d@example.com']];
      if (host === 'google._domainkey.example.com') return [['v=DKIM1; k=rsa; p=MIGfMA0']];
      if (host === 'example.com') return [['v=spf1 include:_spf.google.com -all'], ['verification=123']];
      throw Object.assign(new Error('Not found'), { code: 'ENOTFOUND' });
    },
    resolve4: async () => [{ address: '93.184.216.34', ttl: 300 }],
    resolve6: async () => [{ address: '2606:2800:220:1:248:1893:25c8:1946', ttl: 300 }],
    resolveCname: async () => [],
    resolveNs: async () => ['ns1.example.com', 'ns2.example.com'],
    resolveSoa: async () => ({ nsname: 'ns1.example.com', hostmaster: 'hostmaster.example.com', serial: 2026120201, refresh: 7200, retry: 900, expire: 1209600, minttl: 300 }),
    resolveCaa: async () => [{ critical: 0, issue: 'letsencrypt.org' }],
    reverse: async () => ['example-edge.example.net'],
    resolveSrv: async (host) => (host === '_imaps._tcp.example.com' ? [{ name: 'imap.example.com', port: 993, priority: 0, weight: 1 }] : []),
  };

  const result = await fetchDnsRecords('example.com', 'example.com', { resolver: mockResolver });
  assert.equal(result.mx.records[0].priority, 10);
  assert.equal(result.spf.status, 'valid');
  assert.equal(result.dmarc.policy, 'reject');
  assert.equal(result.dkim.found.length, 1);
  assert.equal(result.dkim.found[0].selector, 'google');
  assert.equal(result.a.records[0].address, '93.184.216.34');
  assert.equal(result.ptr[0].hostnames[0], 'example-edge.example.net');
  assert.equal(result.soa.record.serial, 2026120201);
  assert.equal(result.caa.records[0].issue, 'letsencrypt.org');
  assert.equal(result.srv.length, 1);
});

test('checkWebsiteLive follows redirects and reports live status against local HTTP server', async () => {
  const server = http.createServer((req, res) => {
    if (req.url === '/old') {
      res.writeHead(302, { Location: '/ok' });
      res.end();
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/plain', Server: 'TestHTTP' });
    res.end('alive');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const live = await checkWebsiteLive(`http://127.0.0.1:${port}/old`);
    assert.equal(live.isLive, true);
    assert.equal(live.statusCode, 200);
    assert.equal(live.redirects.length, 2);
    assert.equal(live.headers.server, 'TestHTTP');
    assert.equal(typeof live.latencyMs, 'number');
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('diffInspections detects live state and DNS changes', () => {
  const prev = {
    website: { isLive: true, statusCode: 200 },
    dns: {
      mx: { records: [{ priority: 10, exchange: 'mx1.example.com' }] },
      spf: { records: ['v=spf1 -all'] },
      dmarc: { records: ['v=DMARC1; p=none'] },
      a: { records: [{ address: '1.1.1.1' }] },
      aaaa: { records: [] },
      ns: { records: ['ns1.example.com'] },
      cname: { records: [] },
      txt: { records: ['v=spf1 -all'] },
      caa: { records: [] },
    },
  };

  const curr = {
    website: { isLive: false, statusCode: 503 },
    dns: {
      mx: { records: [{ priority: 10, exchange: 'mx2.example.com' }] },
      spf: { records: ['v=spf1 -all'] },
      dmarc: { records: ['v=DMARC1; p=reject'] },
      a: { records: [{ address: '1.1.1.1' }] },
      aaaa: { records: [] },
      ns: { records: ['ns1.example.com'] },
      cname: { records: [] },
      txt: { records: ['v=spf1 -all'] },
      caa: { records: [] },
    },
  };

  const changes = diffInspections(prev, curr);
  const fields = changes.map((c) => c.field);
  assert.deepEqual(fields, ['website.isLive', 'website.statusCode', 'dns.mx', 'dns.dmarc']);
});
