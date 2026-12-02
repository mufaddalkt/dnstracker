import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';

const COMMON_DKIM_SELECTORS = [
  'google',
  'selector1',
  'selector2',
  'default',
  'k1',
  's1',
  's2',
  'dkim',
  'mail',
  'smtp',
];

const COMMON_SRV_PREFIXES = [
  '_autodiscover._tcp',
  '_submission._tcp',
  '_imaps._tcp',
  '_sip._tls',
];

function withTimeout(promise, ms, label = 'Operation') {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`${label} timed out after ${ms}ms`);
      err.code = 'ETIMEDOUT';
      reject(err);
    }, ms);
    if (timer.unref) timer.unref();
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Normalizes a user-provided domain or URL into structured check targets.
 */
export function normalizeTarget(rawInput) {
  if (typeof rawInput !== 'string' || !rawInput.trim()) {
    throw new Error('Target website or domain is required');
  }

  let input = rawInput.trim();
  const hasExplicitScheme = /^https?:\/\//i.test(input);
  if (!hasExplicitScheme) {
    input = `https://${input}`;
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    throw new Error(`Invalid URL or domain: "${rawInput}"`);
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
  if (!hostname || !hostname.includes('.') || /[^a-z0-9.-]/i.test(hostname)) {
    throw new Error(`Invalid domain name: "${hostname || rawInput}"`);
  }

  // For www.example.com, check live site at www.example.com and email/zone DNS at example.com
  const domain = hostname.startsWith('www.') && hostname.split('.').length > 2
    ? hostname.slice(4)
    : hostname;

  return {
    input: rawInput.trim(),
    hasExplicitScheme,
    url: parsed.toString(),
    hostname,
    domain,
    port: parsed.port ? Number(parsed.port) : (parsed.protocol === 'http:' ? 80 : 443),
    protocol: parsed.protocol,
  };
}

/**
 * Performs a single HTTP/HTTPS request without auto-following redirects so we can record the chain.
 */
function singleHttpProbe(targetUrl, timeoutMs = 8000) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const transport = parsed.protocol === 'https:' ? https : http;
    const started = performance.now();

    const req = transport.request(
      parsed,
      {
        method: 'GET',
        timeout: timeoutMs,
        headers: {
          'User-Agent': 'DNS-Live-Tracker/1.0 (+https://localhost)',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
      },
      (res) => {
        const latencyMs = Math.round(performance.now() - started);
        // Drain body so socket closes cleanly
        res.resume();
        resolve({
          url: targetUrl,
          statusCode: res.statusCode ?? 0,
          statusMessage: res.statusMessage || '',
          headers: {
            server: res.headers.server || null,
            contentType: res.headers['content-type'] || null,
            location: res.headers.location || null,
            strictTransportSecurity: res.headers['strict-transport-security'] || null,
          },
          latencyMs,
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(Object.assign(new Error(`HTTP request timed out after ${timeoutMs}ms`), { code: 'ETIMEDOUT' }));
    });
    req.on('error', (err) => reject(err));
    req.end();
  });
}

async function followRedirects(startUrl, timeoutMs = 8000, maxHops = 5) {
  let currentUrl = startUrl;
  const chain = [];
  const started = performance.now();

  for (let hop = 0; hop <= maxHops; hop++) {
    const res = await singleHttpProbe(currentUrl, timeoutMs);
    chain.push({
      url: res.url,
      statusCode: res.statusCode,
      statusMessage: res.statusMessage,
      latencyMs: res.latencyMs,
    });

    const isRedirect = res.statusCode >= 300 && res.statusCode < 400 && res.headers.location;
    if (!isRedirect || hop === maxHops) {
      return {
        finalUrl: res.url,
        statusCode: res.statusCode,
        statusMessage: res.statusMessage,
        headers: res.headers,
        totalLatencyMs: Math.round(performance.now() - started),
        redirects: chain,
      };
    }

    currentUrl = new URL(res.headers.location, currentUrl).toString();
  }
}

/**
 * Checks whether a website is live over HTTPS (with HTTP fallback if no scheme was specified).
 */
export async function checkWebsiteLive(target, { timeoutMs = 8000 } = {}) {
  const normalized = typeof target === 'string' ? normalizeTarget(target) : target;

  try {
    const result = await followRedirects(normalized.url, timeoutMs);
    const isLive = result.statusCode >= 200 && result.statusCode < 500;
    const tlsInfo = result.finalUrl.startsWith('https://')
      ? await checkTlsCertificate(new URL(result.finalUrl).hostname, Number(new URL(result.finalUrl).port) || 443, 5000)
      : null;

    return {
      isLive,
      checkedUrl: normalized.url,
      finalUrl: result.finalUrl,
      statusCode: result.statusCode,
      statusMessage: result.statusMessage,
      latencyMs: result.totalLatencyMs,
      redirects: result.redirects,
      headers: result.headers,
      tls: tlsInfo,
      error: null,
    };
  } catch (primaryErr) {
    if (!normalized.hasExplicitScheme && normalized.url.startsWith('https://')) {
      const httpUrl = normalized.url.replace(/^https:\/\//i, 'http://');
      try {
        const result = await followRedirects(httpUrl, timeoutMs);
        const isLive = result.statusCode >= 200 && result.statusCode < 500;
        const tlsInfo = result.finalUrl.startsWith('https://')
          ? await checkTlsCertificate(new URL(result.finalUrl).hostname, Number(new URL(result.finalUrl).port) || 443, 5000)
          : null;

        return {
          isLive,
          checkedUrl: httpUrl,
          finalUrl: result.finalUrl,
          statusCode: result.statusCode,
          statusMessage: result.statusMessage,
          latencyMs: result.totalLatencyMs,
          redirects: result.redirects,
          headers: result.headers,
          tls: tlsInfo,
          httpsError: primaryErr.message,
          error: null,
        };
      } catch (fallbackErr) {
        return {
          isLive: false,
          checkedUrl: normalized.url,
          finalUrl: null,
          statusCode: null,
          statusMessage: null,
          latencyMs: null,
          redirects: [],
          headers: {},
          tls: null,
          error: `${primaryErr.message}; HTTP fallback failed: ${fallbackErr.message}`,
        };
      }
    }

    return {
      isLive: false,
      checkedUrl: normalized.url,
      finalUrl: null,
      statusCode: null,
      statusMessage: null,
      latencyMs: null,
      redirects: [],
      headers: {},
      tls: null,
      error: primaryErr.message,
    };
  }
}

/**
 * Inspects the TLS/SSL certificate of an HTTPS host.
 */
export function checkTlsCertificate(hostname, port = 443, timeoutMs = 5000) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => {
      if (!settled) {
        settled = true;
        resolve(val);
      }
    };

    const socket = tls.connect(
      { host: hostname, port, servername: hostname, rejectUnauthorized: false },
      () => {
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol();
          const authorized = socket.authorized;
          const authError = socket.authorizationError || null;
          socket.end();

          if (!cert || !cert.valid_to) {
            finish({ available: false, error: 'No peer certificate returned' });
            return;
          }

          const validToDate = new Date(cert.valid_to);
          const daysRemaining = Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));

          finish({
            available: true,
            authorized,
            authorizationError: authError,
            protocol,
            subject: cert.subject?.CN || null,
            issuer: cert.issuer?.O || cert.issuer?.CN || null,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            subjectAltName: cert.subjectaltname || null,
          });
        } catch (err) {
          socket.destroy();
          finish({ available: false, error: err.message });
        }
      },
    );

    socket.setTimeout(timeoutMs, () => {
      socket.destroy();
      finish({ available: false, error: 'TLS handshake timed out' });
    });

    socket.on('error', (err) => {
      finish({ available: false, error: err.message });
    });
  });
}

/**
 * Parses SPF TXT records and evaluates basic SPF configuration health.
 */
export function parseSpfRecords(txtRecords) {
  const spfStrings = txtRecords.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  if (spfStrings.length === 0) {
    return {
      found: false,
      status: 'missing',
      records: [],
      mechanisms: [],
      allPolicy: null,
      warnings: ['No SPF record (v=spf1) found in TXT records.'],
    };
  }

  const warnings = [];
  if (spfStrings.length > 1) {
    warnings.push(`Multiple SPF records detected (${spfStrings.length}). RFC 7208 requires at most one SPF record.`);
  }

  const primary = spfStrings[0].trim();
  const tokens = primary.split(/\s+/).slice(1);
  const mechanisms = [];
  let allPolicy = null;
  let lookupCount = 0;

  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (/^[+\-~?]?all$/.test(lower)) {
      allPolicy = lower;
    }
    if (/^(include:|a$|a:|mx$|mx:|ptr|exists:|redirect=)/.test(lower.replace(/^[+\-~?]/, ''))) {
      lookupCount += 1;
    }
    mechanisms.push(token);
  }

  if (!allPolicy) {
    warnings.push('No "all" mechanism found (e.g. -all or ~all).');
  } else if (allPolicy === '+all') {
    warnings.push('Permissive "+all" allows any server to send mail for this domain.');
  }

  if (lookupCount > 10) {
    warnings.push(`SPF record has ${lookupCount} DNS-lookup mechanisms (exceeds the 10-lookup RFC limit).`);
  }

  const status = warnings.length > 0 ? 'warning' : 'valid';
  return {
    found: true,
    status,
    records: spfStrings,
    primary,
    mechanisms,
    allPolicy,
    estimatedDnsLookups: lookupCount,
    warnings,
  };
}

/**
 * Parses DMARC TXT records at _dmarc.<domain> and evaluates policy posture.
 */
export function parseDmarcRecords(dmarcTxtRecords) {
  const matches = dmarcTxtRecords.filter((t) => /^v=DMARC1\b/i.test(t.trim()));
  if (matches.length === 0) {
    return {
      found: false,
      status: 'missing',
      records: [],
      tags: {},
      policy: null,
      warnings: ['No DMARC record found at _dmarc subdomain.'],
    };
  }

  const warnings = [];
  if (matches.length > 1) {
    warnings.push(`Multiple DMARC records found (${matches.length}); only one should exist.`);
  }

  const primary = matches[0].trim();
  const tags = {};
  for (const segment of primary.split(';')) {
    const trimmed = segment.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const val = trimmed.slice(eqIdx + 1).trim();
    tags[key] = val;
  }

  const policy = tags.p ? tags.p.toLowerCase() : null;
  if (!policy) {
    warnings.push('DMARC record is missing required "p=" policy tag.');
  } else if (policy === 'none') {
    warnings.push('DMARC policy is "p=none" (monitoring only; spoofed mail is not quarantined or rejected).');
  }
  if (!tags.rua) {
    warnings.push('No aggregate reporting URI ("rua=") configured.');
  }

  const status = !policy ? 'warning' : (policy === 'none' ? 'monitoring' : 'valid');
  return {
    found: true,
    status,
    records: matches,
    primary,
    tags,
    policy,
    subdomainPolicy: tags.sp || policy,
    pct: tags.pct ? Number(tags.pct) : 100,
    rua: tags.rua || null,
    ruf: tags.ruf || null,
    warnings,
  };
}

async function safeDnsQuery(fn, timeoutMs = 5000) {
  try {
    const data = await withTimeout(fn(), timeoutMs, 'DNS query');
    return { ok: true, data, error: null };
  } catch (err) {
    if (err.code === 'ENODATA' || err.code === 'ENOTFOUND') {
      return { ok: true, data: [], error: null, emptyCode: err.code };
    }
    return { ok: false, data: null, error: err.message || err.code };
  }
}

/**
 * Fetches MX, SPF, DMARC, DKIM, A, AAAA, CNAME, NS, SOA, TXT, CAA, PTR, and SRV records.
 */
export async function fetchDnsRecords(hostname, domain, { dkimSelector = '', timeoutMs = 5000, resolver = dns } = {}) {
  const selectors = [...new Set([
    ...(dkimSelector ? [dkimSelector.trim()] : []),
    ...COMMON_DKIM_SELECTORS,
  ].filter(Boolean))];

  const [
    mxRes,
    txtRes,
    dmarcRes,
    aRes,
    aaaaRes,
    cnameRes,
    nsRes,
    soaRes,
    caaRes,
    dkimResults,
    srvResults,
  ] = await Promise.all([
    safeDnsQuery(() => resolver.resolveMx(domain), timeoutMs),
    safeDnsQuery(() => resolver.resolveTxt(domain), timeoutMs),
    safeDnsQuery(() => resolver.resolveTxt(`_dmarc.${domain}`), timeoutMs),
    safeDnsQuery(() => resolver.resolve4(hostname, { ttl: true }), timeoutMs),
    safeDnsQuery(() => resolver.resolve6(hostname, { ttl: true }), timeoutMs),
    safeDnsQuery(() => resolver.resolveCname(hostname), timeoutMs),
    safeDnsQuery(() => resolver.resolveNs(domain), timeoutMs),
    safeDnsQuery(() => resolver.resolveSoa(domain), timeoutMs),
    safeDnsQuery(() => resolver.resolveCaa(domain), timeoutMs),
    Promise.all(
      selectors.map(async (sel) => {
        const host = `${sel}._domainkey.${domain}`;
        const res = await safeDnsQuery(() => resolver.resolveTxt(host), timeoutMs);
        const joined = (res.data || []).map((chunks) => chunks.join(''));
        return {
          selector: sel,
          host,
          found: joined.length > 0,
          records: joined,
        };
      }),
    ),
    Promise.all(
      COMMON_SRV_PREFIXES.map(async (prefix) => {
        const host = `${prefix}.${domain}`;
        const res = await safeDnsQuery(() => resolver.resolveSrv(host), timeoutMs);
        return {
          service: prefix,
          host,
          records: res.data || [],
        };
      }),
    ),
  ]);

  const mx = (mxRes.data || []).slice().sort((a, b) => a.priority - b.priority);
  const txt = (txtRes.data || []).map((chunks) => chunks.join(''));
  const dmarcTxt = (dmarcRes.data || []).map((chunks) => chunks.join(''));

  const spf = parseSpfRecords(txt);
  const dmarc = parseDmarcRecords(dmarcTxt);
  const dkimFound = dkimResults.filter((r) => r.found);

  const aRecords = (aRes.data || []).map((item) => (
    typeof item === 'string' ? { address: item, ttl: null } : item
  ));
  const aaaaRecords = (aaaaRes.data || []).map((item) => (
    typeof item === 'string' ? { address: item, ttl: null } : item
  ));

  // Reverse PTR lookups for discovered IPv4 addresses (limit 5)
  const ptr = await Promise.all(
    aRecords.slice(0, 5).map(async ({ address }) => {
      const rev = await safeDnsQuery(() => resolver.reverse(address), timeoutMs);
      return {
        ip: address,
        hostnames: rev.data || [],
      };
    }),
  );

  const soa = soaRes.ok && soaRes.data && !Array.isArray(soaRes.data) ? soaRes.data : null;

  return {
    domain,
    hostname,
    mx: { records: mx, error: mxRes.error },
    spf,
    dmarc,
    dkim: {
      checkedSelectors: selectors,
      found: dkimFound,
      customSelector: dkimSelector || null,
    },
    a: { records: aRecords, error: aRes.error },
    aaaa: { records: aaaaRecords, error: aaaaRes.error },
    cname: { records: cnameRes.data || [], error: cnameRes.error },
    ns: { records: nsRes.data || [], error: nsRes.error },
    soa: { record: soa, error: soaRes.error },
    txt: { records: txt, error: txtRes.error },
    caa: { records: caaRes.data || [], error: caaRes.error },
    ptr,
    srv: srvResults.filter((item) => item.records.length > 0),
  };
}

/**
 * Fetches domain registration metadata via RDAP (best-effort, non-blocking on failure).
 */
export async function fetchRdapInfo(domain, { timeoutMs = 4000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  if (timer.unref) timer.unref();

  try {
    const resp = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: controller.signal,
      headers: { Accept: 'application/rdap+json, application/json' },
    });
    if (!resp.ok) {
      return { available: false, error: `RDAP HTTP ${resp.status}` };
    }
    const data = await resp.json();

    const events = {};
    for (const ev of data.events || []) {
      if (ev.eventAction && ev.eventDate) {
        events[ev.eventAction] = ev.eventDate;
      }
    }

    let registrar = null;
    for (const entity of data.entities || []) {
      if (Array.isArray(entity.roles) && entity.roles.includes('registrar')) {
        const vcard = entity.vcardArray?.[1] || [];
        const fnField = vcard.find((f) => f[0] === 'fn');
        registrar = fnField?.[3] || entity.handle || null;
        break;
      }
    }

    return {
      available: true,
      handle: data.handle || null,
      ldhName: data.ldhName || domain,
      registrar,
      status: data.status || [],
      registeredAt: events.registration || null,
      expiresAt: events.expiration || null,
      lastChangedAt: events['last changed'] || null,
      nameservers: (data.nameservers || []).map((n) => n.ldhName).filter(Boolean),
    };
  } catch (err) {
    return { available: false, error: err.name === 'AbortError' ? 'RDAP lookup timed out' : err.message };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Runs a full inspection: live website check, DNS records, and RDAP registration info.
 */
export async function inspectTarget(rawInput, { dkimSelector = '', includeRdap = true, timeoutMs } = {}) {
  const defaultTimeout = process.env.VERCEL ? 5000 : 8000;
  const effectiveTimeout = timeoutMs ?? defaultTimeout;
  const rdapTimeout = process.env.VERCEL ? 2500 : 4000;
  const target = normalizeTarget(rawInput);

  const [website, dnsRecords, rdap] = await Promise.all([
    checkWebsiteLive(target, { timeoutMs: effectiveTimeout }),
    fetchDnsRecords(target.hostname, target.domain, { dkimSelector, timeoutMs: Math.min(effectiveTimeout, 4000) }),
    includeRdap ? fetchRdapInfo(target.domain, { timeoutMs: rdapTimeout }) : Promise.resolve({ available: false, skipped: true }),
  ]);

  return {
    target: {
      input: target.input,
      url: target.url,
      hostname: target.hostname,
      domain: target.domain,
    },
    checkedAt: new Date().toISOString(),
    website,
    dns: dnsRecords,
    rdap,
  };
}

function stableSet(arr) {
  return [...new Set(arr)].sort();
}

/**
 * Computes meaningful differences between a previous and current inspection snapshot.
 */
export function diffInspections(prev, curr) {
  if (!prev || !curr) return [];
  const changes = [];

  if (prev.website?.isLive !== curr.website?.isLive) {
    changes.push({
      field: 'website.isLive',
      type: 'changed',
      before: prev.website?.isLive,
      after: curr.website?.isLive,
    });
  }

  if (prev.website?.statusCode !== curr.website?.statusCode) {
    changes.push({
      field: 'website.statusCode',
      type: 'changed',
      before: prev.website?.statusCode,
      after: curr.website?.statusCode,
    });
  }

  const compareList = (field, prevList, currList) => {
    const a = stableSet(prevList);
    const b = stableSet(currList);
    if (JSON.stringify(a) !== JSON.stringify(b)) {
      changes.push({ field, type: 'changed', before: a, after: b });
    }
  };

  compareList(
    'dns.mx',
    (prev.dns?.mx?.records || []).map((r) => `${r.priority} ${r.exchange}`),
    (curr.dns?.mx?.records || []).map((r) => `${r.priority} ${r.exchange}`),
  );
  compareList(
    'dns.spf',
    prev.dns?.spf?.records || [],
    curr.dns?.spf?.records || [],
  );
  compareList(
    'dns.dmarc',
    prev.dns?.dmarc?.records || [],
    curr.dns?.dmarc?.records || [],
  );
  compareList(
    'dns.a',
    (prev.dns?.a?.records || []).map((r) => r.address || r),
    (curr.dns?.a?.records || []).map((r) => r.address || r),
  );
  compareList(
    'dns.aaaa',
    (prev.dns?.aaaa?.records || []).map((r) => r.address || r),
    (curr.dns?.aaaa?.records || []).map((r) => r.address || r),
  );
  compareList('dns.ns', prev.dns?.ns?.records || [], curr.dns?.ns?.records || []);
  compareList('dns.cname', prev.dns?.cname?.records || [], curr.dns?.cname?.records || []);
  compareList('dns.txt', prev.dns?.txt?.records || [], curr.dns?.txt?.records || []);
  compareList(
    'dns.caa',
    (prev.dns?.caa?.records || []).map((c) => JSON.stringify(c)),
    (curr.dns?.caa?.records || []).map((c) => JSON.stringify(c)),
  );

  return changes;
}
