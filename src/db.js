import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const sqliteModuleName = `node:${'sqlite'}`;

function loadSqliteClass() {
  if (process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME) {
    return null;
  }
  try {
    if (!import.meta?.url) return null;
    const req = createRequire(import.meta.url);
    const mod = req(sqliteModuleName);
    return mod?.DatabaseSync || null;
  } catch {
    return null;
  }
}

export function getDefaultDbPath() {
  if (process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME) {
    return '/tmp/dns-tracker.db';
  }
  return path.join(process.cwd(), 'data', 'dns-tracker.db');
}

function createJsonFallbackStore(filePath) {
  const isMemory = !filePath || filePath === ':memory:';
  const jsonPath = isMemory ? null : `${filePath}.json`;
  let state = {
    seq: { monitors: 0, checks: 0, logs: 0 },
    monitors: [],
    checkResults: [],
    cronLogs: [],
  };

  if (jsonPath) {
    try {
      if (fs.existsSync(jsonPath)) {
        const parsed = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
        if (parsed && Array.isArray(parsed.monitors)) {
          state = parsed;
        }
      }
    } catch {
      // Ignore corrupt or unreadable cache in /tmp
    }
  }

  function persist() {
    if (!jsonPath) return;
    try {
      fs.mkdirSync(path.dirname(jsonPath), { recursive: true });
      fs.writeFileSync(jsonPath, JSON.stringify(state));
    } catch {
      // Best-effort persistence on serverless /tmp
    }
  }

  return {
    raw: null,
    close() {},

    listMonitors() {
      return [...state.monitors]
        .sort((a, b) => b.id - a.id)
        .map((m) => {
          const latest = [...state.checkResults]
            .filter((c) => c.monitor_id === m.id)
            .sort((a, b) => b.id - a.id)[0] || null;
          return {
            ...m,
            latest_result: latest ? latest.result : null,
            latest_changes: latest ? latest.changes : [],
          };
        });
    },

    getMonitor(id) {
      const m = state.monitors.find((x) => x.id === id);
      return m ? { ...m } : null;
    },

    createMonitor({ target, domain, url, dkimSelector = '', cronExpr, enabled = true, nextRunAt }) {
      const now = new Date().toISOString();
      const id = ++state.seq.monitors;
      const monitor = {
        id,
        target,
        domain,
        url,
        dkim_selector: dkimSelector,
        cron_expr: cronExpr,
        enabled: Boolean(enabled),
        created_at: now,
        updated_at: now,
        last_run_at: null,
        next_run_at: nextRunAt || null,
        last_is_live: null,
        last_status_code: null,
        last_latency_ms: null,
      };
      state.monitors.push(monitor);
      persist();
      return { ...monitor };
    },

    updateMonitor(id, { cronExpr, enabled, dkimSelector, nextRunAt }) {
      const m = state.monitors.find((x) => x.id === id);
      if (!m) return null;
      if (cronExpr !== undefined) m.cron_expr = cronExpr;
      if (enabled !== undefined) m.enabled = Boolean(enabled);
      if (dkimSelector !== undefined) m.dkim_selector = dkimSelector;
      if (nextRunAt !== undefined) m.next_run_at = nextRunAt;
      m.updated_at = new Date().toISOString();
      persist();
      return { ...m };
    },

    deleteMonitor(id) {
      const before = state.monitors.length;
      state.monitors = state.monitors.filter((m) => m.id !== id);
      state.checkResults = state.checkResults.filter((c) => c.monitor_id !== id);
      state.cronLogs = state.cronLogs.filter((l) => l.monitor_id !== id);
      persist();
      return state.monitors.length < before;
    },

    getLatestCheckForMonitor(monitorId) {
      const row = [...state.checkResults]
        .filter((c) => c.monitor_id === monitorId)
        .sort((a, b) => b.id - a.id)[0];
      return row ? { ...row } : null;
    },

    saveCheckResult({ monitorId = null, domain, url, triggerType, inspection, changes = [], nextRunAt = null }) {
      const id = ++state.seq.checks;
      const isLive = Boolean(inspection.website?.isLive);
      const statusCode = inspection.website?.statusCode ?? null;
      const latencyMs = inspection.website?.latencyMs ?? null;
      const checkedAt = inspection.checkedAt || new Date().toISOString();

      state.checkResults.push({
        id,
        monitor_id: monitorId,
        domain,
        url,
        trigger_type: triggerType,
        checked_at: checkedAt,
        is_live: isLive,
        status_code: statusCode,
        latency_ms: latencyMs,
        result: inspection,
        changes,
      });

      if (monitorId !== null) {
        const m = state.monitors.find((x) => x.id === monitorId);
        if (m) {
          m.last_run_at = checkedAt;
          if (nextRunAt !== null && nextRunAt !== undefined) m.next_run_at = nextRunAt;
          m.last_is_live = isLive;
          m.last_status_code = statusCode;
          m.last_latency_ms = latencyMs;
          m.updated_at = checkedAt;
        }
      }
      persist();
      return id;
    },

    getMonitorHistory(monitorId, limit = 25) {
      return [...state.checkResults]
        .filter((c) => c.monitor_id === monitorId)
        .sort((a, b) => b.id - a.id)
        .slice(0, limit);
    },

    addCronLog({ monitorId, domain, cronExpr, triggerType = 'cron', startedAt, finishedAt, status, isLive, changesCount, message }) {
      const id = ++state.seq.logs;
      state.cronLogs.push({
        id,
        monitor_id: monitorId,
        domain,
        cron_expr: cronExpr,
        trigger_type: triggerType,
        started_at: startedAt,
        finished_at: finishedAt,
        status,
        is_live: isLive === null || isLive === undefined ? null : Boolean(isLive),
        changes_count: changesCount,
        message,
      });
      persist();
    },

    listCronLogs(limit = 50) {
      return [...state.cronLogs].sort((a, b) => b.id - a.id).slice(0, limit);
    },
  };
}

export function createDatabase(dbPath = getDefaultDbPath()) {
  const DatabaseSync = loadSqliteClass();
  if (!DatabaseSync) {
    return createJsonFallbackStore(dbPath);
  }

  let db;
  try {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    db = new DatabaseSync(dbPath);
  } catch {
    try {
      db = new DatabaseSync(':memory:');
    } catch {
      return createJsonFallbackStore(dbPath);
    }
  }

  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS monitors (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      target TEXT NOT NULL,
      domain TEXT NOT NULL,
      url TEXT NOT NULL,
      dkim_selector TEXT NOT NULL DEFAULT '',
      cron_expr TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      last_run_at TEXT,
      next_run_at TEXT,
      last_is_live INTEGER,
      last_status_code INTEGER,
      last_latency_ms INTEGER
    );

    CREATE TABLE IF NOT EXISTS check_results (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      monitor_id INTEGER REFERENCES monitors(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      url TEXT NOT NULL,
      trigger_type TEXT NOT NULL,
      checked_at TEXT NOT NULL,
      is_live INTEGER NOT NULL,
      status_code INTEGER,
      latency_ms INTEGER,
      result_json TEXT NOT NULL,
      changes_json TEXT NOT NULL DEFAULT '[]'
    );

    CREATE INDEX IF NOT EXISTS idx_check_results_monitor
      ON check_results(monitor_id, checked_at DESC);

    CREATE TABLE IF NOT EXISTS cron_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      monitor_id INTEGER REFERENCES monitors(id) ON DELETE CASCADE,
      domain TEXT NOT NULL,
      cron_expr TEXT NOT NULL,
      trigger_type TEXT NOT NULL DEFAULT 'cron',
      started_at TEXT NOT NULL,
      finished_at TEXT NOT NULL,
      status TEXT NOT NULL,
      is_live INTEGER,
      changes_count INTEGER NOT NULL DEFAULT 0,
      message TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_cron_logs_started
      ON cron_logs(started_at DESC);
  `);

  return {
    raw: db,

    close() {
      db.close();
    },

    listMonitors() {
      const rows = db.prepare(`
        SELECT m.*,
          (SELECT result_json FROM check_results cr WHERE cr.monitor_id = m.id ORDER BY cr.id DESC LIMIT 1) AS latest_result_json,
          (SELECT changes_json FROM check_results cr WHERE cr.monitor_id = m.id ORDER BY cr.id DESC LIMIT 1) AS latest_changes_json
        FROM monitors m
        ORDER BY m.id DESC
      `).all();

      return rows.map((row) => ({
        id: row.id,
        target: row.target,
        domain: row.domain,
        url: row.url,
        dkim_selector: row.dkim_selector,
        cron_expr: row.cron_expr,
        enabled: Boolean(row.enabled),
        created_at: row.created_at,
        updated_at: row.updated_at,
        last_run_at: row.last_run_at,
        next_run_at: row.next_run_at,
        last_is_live: row.last_is_live === null ? null : Boolean(row.last_is_live),
        last_status_code: row.last_status_code,
        last_latency_ms: row.last_latency_ms,
        latest_result: row.latest_result_json ? JSON.parse(row.latest_result_json) : null,
        latest_changes: row.latest_changes_json ? JSON.parse(row.latest_changes_json) : [],
      }));
    },

    getMonitor(id) {
      const row = db.prepare('SELECT * FROM monitors WHERE id = ?').get(id);
      if (!row) return null;
      return {
        ...row,
        enabled: Boolean(row.enabled),
        last_is_live: row.last_is_live === null ? null : Boolean(row.last_is_live),
      };
    },

    createMonitor({ target, domain, url, dkimSelector = '', cronExpr, enabled = true, nextRunAt }) {
      const now = new Date().toISOString();
      const stmt = db.prepare(`
        INSERT INTO monitors (target, domain, url, dkim_selector, cron_expr, enabled, created_at, updated_at, next_run_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      const info = stmt.run(target, domain, url, dkimSelector, cronExpr, enabled ? 1 : 0, now, now, nextRunAt);
      return this.getMonitor(Number(info.lastInsertRowid));
    },

    updateMonitor(id, { cronExpr, enabled, dkimSelector, nextRunAt }) {
      const existing = this.getMonitor(id);
      if (!existing) return null;
      const now = new Date().toISOString();
      db.prepare(`
        UPDATE monitors
        SET cron_expr = ?,
            enabled = ?,
            dkim_selector = ?,
            next_run_at = ?,
            updated_at = ?
        WHERE id = ?
      `).run(
        cronExpr ?? existing.cron_expr,
        enabled === undefined ? (existing.enabled ? 1 : 0) : (enabled ? 1 : 0),
        dkimSelector ?? existing.dkim_selector,
        nextRunAt === undefined ? existing.next_run_at : nextRunAt,
        now,
        id,
      );
      return this.getMonitor(id);
    },

    deleteMonitor(id) {
      const info = db.prepare('DELETE FROM monitors WHERE id = ?').run(id);
      return info.changes > 0;
    },

    getLatestCheckForMonitor(monitorId) {
      const row = db.prepare(`
        SELECT * FROM check_results
        WHERE monitor_id = ?
        ORDER BY id DESC
        LIMIT 1
      `).get(monitorId);
      if (!row) return null;
      return {
        ...row,
        is_live: Boolean(row.is_live),
        result: JSON.parse(row.result_json),
        changes: JSON.parse(row.changes_json),
      };
    },

    saveCheckResult({ monitorId = null, domain, url, triggerType, inspection, changes = [], nextRunAt = null }) {
      const isLive = inspection.website?.isLive ? 1 : 0;
      const statusCode = inspection.website?.statusCode ?? null;
      const latencyMs = inspection.website?.latencyMs ?? null;
      const checkedAt = inspection.checkedAt || new Date().toISOString();

      const info = db.prepare(`
        INSERT INTO check_results (monitor_id, domain, url, trigger_type, checked_at, is_live, status_code, latency_ms, result_json, changes_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        monitorId,
        domain,
        url,
        triggerType,
        checkedAt,
        isLive,
        statusCode,
        latencyMs,
        JSON.stringify(inspection),
        JSON.stringify(changes),
      );

      if (monitorId !== null) {
        db.prepare(`
          UPDATE monitors
          SET last_run_at = ?,
              next_run_at = COALESCE(?, next_run_at),
              last_is_live = ?,
              last_status_code = ?,
              last_latency_ms = ?,
              updated_at = ?
          WHERE id = ?
        `).run(checkedAt, nextRunAt, isLive, statusCode, latencyMs, checkedAt, monitorId);
      }

      return Number(info.lastInsertRowid);
    },

    getMonitorHistory(monitorId, limit = 25) {
      const rows = db.prepare(`
        SELECT * FROM check_results
        WHERE monitor_id = ?
        ORDER BY id DESC
        LIMIT ?
      `).all(monitorId, limit);

      return rows.map((row) => ({
        id: row.id,
        monitor_id: row.monitor_id,
        domain: row.domain,
        url: row.url,
        trigger_type: row.trigger_type,
        checked_at: row.checked_at,
        is_live: Boolean(row.is_live),
        status_code: row.status_code,
        latency_ms: row.latency_ms,
        result: JSON.parse(row.result_json),
        changes: JSON.parse(row.changes_json),
      }));
    },

    addCronLog({ monitorId, domain, cronExpr, triggerType = 'cron', startedAt, finishedAt, status, isLive, changesCount, message }) {
      db.prepare(`
        INSERT INTO cron_logs (monitor_id, domain, cron_expr, trigger_type, started_at, finished_at, status, is_live, changes_count, message)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        monitorId,
        domain,
        cronExpr,
        triggerType,
        startedAt,
        finishedAt,
        status,
        isLive === null || isLive === undefined ? null : (isLive ? 1 : 0),
        changesCount,
        message,
      );
    },

    listCronLogs(limit = 50) {
      return db.prepare(`
        SELECT * FROM cron_logs
        ORDER BY id DESC
        LIMIT ?
      `).all(limit).map((row) => ({
        ...row,
        is_live: row.is_live === null ? null : Boolean(row.is_live),
      }));
    },
  };
}
