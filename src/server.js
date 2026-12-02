import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { diffInspections, inspectTarget, normalizeTarget } from './checker.js';
import { CronScheduler, describeCron, getNextRun, getNextRuns, parseCron } from './cron.js';
import { createDatabase } from './db.js';

const __filename = import.meta?.url ? fileURLToPath(import.meta.url) : '';
const __dirname = __filename ? path.dirname(__filename) : process.cwd();
const candidatePublicDirs = [
  path.resolve(__dirname, '..', 'public'),
  path.resolve(process.cwd(), 'public'),
];
const PUBLIC_DIR = candidatePublicDirs.find((d) => fs.existsSync(d)) || candidatePublicDirs[0];

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
  });
  res.end(body);
}

async function readJsonBody(req, maxBytes = 1024 * 64) {
  if (req.body !== undefined) {
    if (typeof req.body === 'string') {
      if (!req.body.trim()) return {};
      try {
        return JSON.parse(req.body);
      } catch {
        throw Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 });
      }
    }
    if (Buffer.isBuffer(req.body)) {
      const raw = req.body.toString('utf8').trim();
      if (!raw) return {};
      try {
        return JSON.parse(raw);
      } catch {
        throw Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 });
      }
    }
    if (typeof req.body === 'object' && req.body !== null) {
      return req.body;
    }
  }

  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw Object.assign(new Error('Request body too large'), { statusCode: 413 });
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw Object.assign(new Error('Invalid JSON payload'), { statusCode: 400 });
  }
}

async function serveStatic(reqPath, res) {
  const normalizedReqPath = !reqPath || reqPath === '/' ? '/index.html' : reqPath;
  const resolved = path.resolve(PUBLIC_DIR, `.${normalizedReqPath}`);
  if (!resolved.startsWith(PUBLIC_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  try {
    const content = await fs.promises.readFile(resolved);
    const ext = path.extname(resolved).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
    res.end(content);
  } catch (err) {
    if (err.code === 'ENOENT') {
      // Fallback to index.html for unknown non-asset GET paths
      if (!path.extname(normalizedReqPath)) {
        try {
          const indexHtml = await fs.promises.readFile(path.join(PUBLIC_DIR, 'index.html'));
          res.writeHead(200, { 'Content-Type': MIME_TYPES['.html'] });
          res.end(indexHtml);
          return;
        } catch {
          // Fall through to 404
        }
      }
      res.writeHead(404);
      res.end('Not found');
    } else {
      res.writeHead(500);
      res.end('Internal server error');
    }
  }
}

export function createApp({
  dbPath,
  enableScheduler = true,
  inspectFn = inspectTarget,
} = {}) {
  const db = createDatabase(dbPath);

  async function executeMonitorCheck(monitor, triggerType = 'cron', now = new Date()) {
    const startedAt = now.toISOString();
    try {
      const prev = db.getLatestCheckForMonitor(monitor.id);
      const inspection = await inspectFn(monitor.url, {
        dkimSelector: monitor.dkim_selector || '',
        includeRdap: true,
      });
      const changes = prev ? diffInspections(prev.result, inspection) : [];
      const nextRun = monitor.enabled ? getNextRun(monitor.cron_expr, new Date()) : null;

      db.saveCheckResult({
        monitorId: monitor.id,
        domain: inspection.target.domain,
        url: inspection.target.url,
        triggerType,
        inspection,
        changes,
        nextRunAt: nextRun ? nextRun.toISOString() : null,
      });

      const finishedAt = new Date().toISOString();
      const statusLabel = inspection.website.isLive
        ? `LIVE (${inspection.website.statusCode})`
        : `DOWN (${inspection.website.error || inspection.website.statusCode || 'unreachable'})`;
      const diffNote = changes.length > 0 ? ` | ${changes.length} change(s) detected` : '';

      db.addCronLog({
        monitorId: monitor.id,
        domain: monitor.domain,
        cronExpr: monitor.cron_expr,
        triggerType,
        startedAt,
        finishedAt,
        status: 'success',
        isLive: inspection.website.isLive,
        changesCount: changes.length,
        message: `${statusLabel}${diffNote}`,
      });

      return { inspection, changes };
    } catch (err) {
      const finishedAt = new Date().toISOString();
      db.addCronLog({
        monitorId: monitor.id,
        domain: monitor.domain,
        cronExpr: monitor.cron_expr,
        triggerType,
        startedAt,
        finishedAt,
        status: 'error',
        isLive: false,
        changesCount: 0,
        message: err.message || 'Check failed',
      });
      throw err;
    }
  }

  const scheduler = new CronScheduler({
    getJobs: () => db.listMonitors(),
    onTrigger: (monitor, now) => executeMonitorCheck(monitor, 'cron', now),
  });

  if (enableScheduler) {
    scheduler.start();
  }

  async function handleRequest(req, res) {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const rawPathParam = urlObj.searchParams.get('__path');
    const rawPathname = rawPathParam !== null
      ? (rawPathParam.startsWith('/') ? rawPathParam : `/${rawPathParam}`)
      : urlObj.pathname;
    const pathname = rawPathname.length > 1 ? rawPathname.replace(/\/+$/, '') : rawPathname;
    const method = req.method || 'GET';

    try {
      // Health check
      if (method === 'GET' && pathname === '/api/health') {
        const monitors = db.listMonitors();
        sendJson(res, 200, {
          ok: true,
          environment: process.env.VERCEL ? 'vercel-serverless' : 'node-server',
          uptimeSeconds: Math.round(process.uptime()),
          schedulerRunning: Boolean(scheduler.timer),
          activeMonitors: monitors.filter((m) => m.enabled).length,
          totalMonitors: monitors.length,
          serverTime: new Date().toISOString(),
        });
        return;
      }

      // Serverless / external cron trigger: runs due enabled monitors (or all enabled if ?force=1)
      if ((method === 'GET' || method === 'POST') && pathname === '/api/cron/tick') {
        if (process.env.CRON_SECRET) {
          const auth = req.headers.authorization || '';
          if (auth !== `Bearer ${process.env.CRON_SECRET}`) {
            sendJson(res, 401, { error: 'Unauthorized cron trigger' });
            return;
          }
        }

        const force = urlObj.searchParams.get('force') === '1';
        const now = new Date();
        const monitors = db.listMonitors().filter((m) => m.enabled);
        const due = monitors.filter((m) => (
          force || !m.next_run_at || new Date(m.next_run_at).getTime() <= now.getTime()
        ));

        const results = [];
        for (const monitor of due) {
          try {
            const check = await executeMonitorCheck(monitor, 'cron', now);
            results.push({ id: monitor.id, domain: monitor.domain, ok: true, isLive: check.inspection.website.isLive });
          } catch (err) {
            results.push({ id: monitor.id, domain: monitor.domain, ok: false, error: err.message });
          }
        }

        sendJson(res, 200, {
          ok: true,
          checkedAt: now.toISOString(),
          triggeredCount: results.length,
          results,
        });
        return;
      }

      // Validate a cron expression & preview next runs
      if (method === 'POST' && pathname === '/api/cron/validate') {
        const body = await readJsonBody(req);
        try {
          const parsed = parseCron(body.cronExpr || '');
          const nextRuns = getNextRuns(parsed, 5, new Date()).map((d) => d.toISOString());
          sendJson(res, 200, {
            valid: true,
            normalized: parsed.expression,
            description: describeCron(parsed.expression),
            nextRuns,
          });
        } catch (err) {
          sendJson(res, 400, { valid: false, error: err.message });
        }
        return;
      }

      // Instant inspection (website live + full DNS + RDAP)
      if (method === 'POST' && pathname === '/api/inspect') {
        const body = await readJsonBody(req);
        if (!body.target) {
          sendJson(res, 400, { error: 'Field "target" (domain or URL) is required' });
          return;
        }
        const inspection = await inspectFn(body.target, {
          dkimSelector: body.dkimSelector || '',
          includeRdap: body.includeRdap !== false,
        });
        sendJson(res, 200, inspection);
        return;
      }

      // List monitors
      if (method === 'GET' && pathname === '/api/monitors') {
        const monitors = db.listMonitors().map((m) => {
          let cronDescription = '';
          try {
            cronDescription = describeCron(m.cron_expr);
          } catch {
            cronDescription = m.cron_expr;
          }
          return { ...m, cron_description: cronDescription };
        });
        sendJson(res, 200, { monitors });
        return;
      }

      // Create monitor
      if (method === 'POST' && pathname === '/api/monitors') {
        const body = await readJsonBody(req);
        const normalized = normalizeTarget(body.target || '');
        const parsedCron = parseCron(body.cronExpr || '*/10 * * * *');
        const enabled = body.enabled !== false;
        const nextRun = enabled ? getNextRun(parsedCron, new Date()) : null;

        const monitor = db.createMonitor({
          target: normalized.input,
          domain: normalized.domain,
          url: normalized.url,
          dkimSelector: (body.dkimSelector || '').trim(),
          cronExpr: parsedCron.expression,
          enabled,
          nextRunAt: nextRun ? nextRun.toISOString() : null,
        });

        let initialCheck = null;
        if (body.runImmediately !== false) {
          initialCheck = await executeMonitorCheck(monitor, 'manual', new Date());
        }

        const updated = db.getMonitor(monitor.id);
        sendJson(res, 201, {
          monitor: { ...updated, cron_description: describeCron(updated.cron_expr) },
          initialCheck,
        });
        return;
      }

      // Monitor-specific routes: /api/monitors/:id...
      const monitorMatch = pathname.match(/^\/api\/monitors\/(\d+)(?:\/(run|history))?$/);
      if (monitorMatch) {
        const id = Number(monitorMatch[1]);
        const action = monitorMatch[2] || null;
        const monitor = db.getMonitor(id);
        if (!monitor) {
          sendJson(res, 404, { error: `Monitor ${id} not found` });
          return;
        }

        if (!action && method === 'PATCH') {
          const body = await readJsonBody(req);
          let nextCronExpr = monitor.cron_expr;
          if (body.cronExpr !== undefined) {
            nextCronExpr = parseCron(body.cronExpr).expression;
          }
          const nextEnabled = body.enabled !== undefined ? Boolean(body.enabled) : monitor.enabled;
          const nextRun = nextEnabled ? getNextRun(nextCronExpr, new Date()) : null;

          const updated = db.updateMonitor(id, {
            cronExpr: nextCronExpr,
            enabled: nextEnabled,
            dkimSelector: body.dkimSelector !== undefined ? String(body.dkimSelector).trim() : undefined,
            nextRunAt: nextRun ? nextRun.toISOString() : null,
          });
          sendJson(res, 200, {
            monitor: { ...updated, cron_description: describeCron(updated.cron_expr) },
          });
          return;
        }

        if (!action && method === 'DELETE') {
          db.deleteMonitor(id);
          sendJson(res, 200, { deleted: true, id });
          return;
        }

        if (action === 'run' && method === 'POST') {
          const result = await executeMonitorCheck(monitor, 'manual', new Date());
          const updated = db.getMonitor(id);
          sendJson(res, 200, {
            monitor: { ...updated, cron_description: describeCron(updated.cron_expr) },
            ...result,
          });
          return;
        }

        if (action === 'history' && method === 'GET') {
          const limit = Math.min(Number(urlObj.searchParams.get('limit') || 25), 100);
          const history = db.getMonitorHistory(id, limit);
          sendJson(res, 200, { monitor, history });
          return;
        }
      }

      // Cron logs
      if (method === 'GET' && pathname === '/api/cron/logs') {
        const limit = Math.min(Number(urlObj.searchParams.get('limit') || 50), 200);
        const logs = db.listCronLogs(limit);
        sendJson(res, 200, { logs });
        return;
      }

      // Static frontend
      if (method === 'GET' && !pathname.startsWith('/api/')) {
        await serveStatic(pathname, res);
        return;
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const code = err.statusCode || (err.message?.includes('Invalid') || err.message?.includes('Expected 5') ? 400 : 500);
      sendJson(res, code, { error: err.message || 'Internal server error' });
    }
  }

  const server = http.createServer(handleRequest);

  return {
    server,
    handleRequest,
    db,
    scheduler,
    executeMonitorCheck,
    close() {
      scheduler.stop();
      db.close();
      server.closeAllConnections?.();
      return new Promise((resolve) => server.close(resolve));
    },
  };
}

const isDirectRun = Boolean(__filename && process.argv?.[1] && path.resolve(process.argv[1]) === __filename);
if (isDirectRun) {
  const port = Number(process.env.PORT || 3000);
  const app = createApp({ enableScheduler: true });
  app.server.listen(port, '127.0.0.1', () => {
    console.log(`DNS & Live Website Tracker listening at http://127.0.0.1:${port}`);
  });
}
