const MONTH_NAMES = {
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
  jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
};

const DAY_NAMES = {
  sun: 0, mon: 1, tue: 2, wed: 3, thu: 4, fri: 5, sat: 6,
};

export const CRON_PRESETS = {
  '@yearly': '0 0 1 1 *',
  '@annually': '0 0 1 1 *',
  '@monthly': '0 0 1 * *',
  '@weekly': '0 0 * * 0',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@hourly': '0 * * * *',
  '@every_5m': '*/5 * * * *',
  '@every_10m': '*/10 * * * *',
  '@every_15m': '*/15 * * * *',
  '@every_30m': '*/30 * * * *',
};

function replaceNames(token, nameMap) {
  if (!nameMap) return token;
  return token.replace(/[a-z]{3}/gi, (match) => {
    const val = nameMap[match.toLowerCase()];
    if (val === undefined) {
      throw new Error(`Unknown name "${match}" in cron field`);
    }
    return String(val);
  });
}

function parseField(rawField, min, max, { nameMap = null, allowSevenAsZero = false } = {}) {
  const field = rawField.trim();
  if (!field) {
    throw new Error('Empty cron field');
  }

  const values = new Set();
  const isWildcard = field === '*';
  const parts = field.split(',');

  for (const part of parts) {
    if (!part) {
      throw new Error(`Invalid list syntax in "${rawField}"`);
    }

    const slashParts = part.split('/');
    if (slashParts.length > 2) {
      throw new Error(`Invalid step syntax in "${part}"`);
    }

    const rangePart = replaceNames(slashParts[0], nameMap);
    const step = slashParts.length === 2 ? Number(slashParts[1]) : 1;

    if (!Number.isInteger(step) || step <= 0) {
      throw new Error(`Invalid step "${slashParts[1]}" in "${part}"`);
    }

    let start;
    let end;

    if (rangePart === '*') {
      start = min;
      end = max;
    } else if (rangePart.includes('-')) {
      const bounds = rangePart.split('-');
      if (bounds.length !== 2 || bounds[0] === '' || bounds[1] === '') {
        throw new Error(`Invalid range "${rangePart}"`);
      }
      start = Number(bounds[0]);
      end = Number(bounds[1]);
      if (!Number.isInteger(start) || !Number.isInteger(end)) {
        throw new Error(`Non-integer range bounds in "${rangePart}"`);
      }
      if (allowSevenAsZero && end === 7 && start <= 7) {
        // Keep 7 during range iteration, normalize to 0 when inserting
      }
      if (start > end) {
        throw new Error(`Range start ${start} exceeds end ${end} in "${rangePart}"`);
      }
    } else {
      const num = Number(rangePart);
      if (!Number.isInteger(num)) {
        throw new Error(`Invalid number "${rangePart}"`);
      }
      start = num;
      end = slashParts.length === 2 ? max : num;
    }

    const effectiveMax = allowSevenAsZero ? 7 : max;
    if (start < min || end > effectiveMax) {
      throw new Error(`Value out of range [${min}, ${max}] in "${part}"`);
    }

    for (let v = start; v <= end; v += step) {
      values.add(allowSevenAsZero && v === 7 ? 0 : v);
    }
  }

  return { values, isWildcard, raw: rawField };
}

/**
 * Parses a standard 5-field cron expression (minute hour dom month dow) or preset.
 * @param {string} expression
 */
export function parseCron(expression) {
  if (typeof expression !== 'string') {
    throw new Error('Cron expression must be a string');
  }
  const trimmed = expression.trim();
  if (!trimmed) {
    throw new Error('Cron expression cannot be empty');
  }

  const expanded = CRON_PRESETS[trimmed.toLowerCase()] || trimmed;
  const fields = expanded.split(/\s+/);
  if (fields.length !== 5) {
    throw new Error(`Expected 5 cron fields (minute hour day month weekday), got ${fields.length}`);
  }

  return {
    expression: expanded,
    original: trimmed,
    minute: parseField(fields[0], 0, 59),
    hour: parseField(fields[1], 0, 23),
    dayOfMonth: parseField(fields[2], 1, 31),
    month: parseField(fields[3], 1, 12, { nameMap: MONTH_NAMES }),
    dayOfWeek: parseField(fields[4], 0, 6, { nameMap: DAY_NAMES, allowSevenAsZero: true }),
  };
}

/**
 * Checks whether a Date matches a parsed or string cron expression (at minute precision).
 * Uses standard Vixie cron semantics: if both day-of-month and day-of-week are restricted
 * (neither is '*'), either matching satisfies the day check.
 */
export function matchesCron(cronOrExpr, date) {
  const parsed = typeof cronOrExpr === 'string' ? parseCron(cronOrExpr) : cronOrExpr;
  const minute = date.getMinutes();
  const hour = date.getHours();
  const dom = date.getDate();
  const month = date.getMonth() + 1;
  const dow = date.getDay();

  if (!parsed.minute.values.has(minute)) return false;
  if (!parsed.hour.values.has(hour)) return false;
  if (!parsed.month.values.has(month)) return false;

  const domRestricted = !parsed.dayOfMonth.isWildcard;
  const dowRestricted = !parsed.dayOfWeek.isWildcard;

  if (domRestricted && dowRestricted) {
    return parsed.dayOfMonth.values.has(dom) || parsed.dayOfWeek.values.has(dow);
  }
  return parsed.dayOfMonth.values.has(dom) && parsed.dayOfWeek.values.has(dow);
}

/**
 * Computes the next Date strictly after `afterDate` that matches the cron expression.
 * Searches up to 4 years ahead to safely handle leap years.
 */
export function getNextRun(cronOrExpr, afterDate = new Date()) {
  const parsed = typeof cronOrExpr === 'string' ? parseCron(cronOrExpr) : cronOrExpr;
  const candidate = new Date(afterDate.getTime());
  candidate.setSeconds(0, 0);
  candidate.setMinutes(candidate.getMinutes() + 1);

  const maxIterations = 60 * 24 * 366 * 4;
  for (let i = 0; i < maxIterations; i++) {
    const month = candidate.getMonth() + 1;
    if (!parsed.month.values.has(month)) {
      candidate.setMonth(candidate.getMonth() + 1, 1);
      candidate.setHours(0, 0, 0, 0);
      continue;
    }

    const dom = candidate.getDate();
    const dow = candidate.getDay();
    const domRestricted = !parsed.dayOfMonth.isWildcard;
    const dowRestricted = !parsed.dayOfWeek.isWildcard;
    const dayMatches = domRestricted && dowRestricted
      ? parsed.dayOfMonth.values.has(dom) || parsed.dayOfWeek.values.has(dow)
      : parsed.dayOfMonth.values.has(dom) && parsed.dayOfWeek.values.has(dow);

    if (!dayMatches) {
      candidate.setDate(candidate.getDate() + 1);
      candidate.setHours(0, 0, 0, 0);
      continue;
    }

    const hour = candidate.getHours();
    if (!parsed.hour.values.has(hour)) {
      candidate.setHours(candidate.getHours() + 1, 0, 0, 0);
      continue;
    }

    const minute = candidate.getMinutes();
    if (!parsed.minute.values.has(minute)) {
      candidate.setMinutes(candidate.getMinutes() + 1, 0, 0);
      continue;
    }

    return candidate;
  }

  return null;
}

/**
 * Returns the next `count` scheduled run timestamps.
 */
export function getNextRuns(cronOrExpr, count = 5, afterDate = new Date()) {
  const parsed = typeof cronOrExpr === 'string' ? parseCron(cronOrExpr) : cronOrExpr;
  const runs = [];
  let cursor = afterDate;
  for (let i = 0; i < count; i++) {
    const next = getNextRun(parsed, cursor);
    if (!next) break;
    runs.push(next);
    cursor = next;
  }
  return runs;
}

const WEEKDAY_LABELS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

/**
 * Produces a concise human-readable summary of a 5-field cron expression.
 */
export function describeCron(expression) {
  const parsed = parseCron(expression);
  const [minF, hourF, domF, monF, dowF] = parsed.expression.split(/\s+/);

  if (parsed.expression === '* * * * *') return 'Every minute';
  if (/^\*\/(\d+)$/.test(minF) && hourF === '*' && domF === '*' && monF === '*' && dowF === '*') {
    return `Every ${minF.slice(2)} minutes`;
  }
  if (/^\d+$/.test(minF) && hourF === '*' && domF === '*' && monF === '*' && dowF === '*') {
    return `Hourly at minute :${minF.padStart(2, '0')}`;
  }
  if (/^\d+$/.test(minF) && /^\*\/(\d+)$/.test(hourF) && domF === '*' && monF === '*' && dowF === '*') {
    return `Every ${hourF.slice(2)} hours at :${minF.padStart(2, '0')}`;
  }
  if (/^\d+$/.test(minF) && /^\d+$/.test(hourF) && domF === '*' && monF === '*') {
    const timeStr = `${hourF.padStart(2, '0')}:${minF.padStart(2, '0')}`;
    if (dowF === '*') return `Daily at ${timeStr}`;
    const days = [...parsed.dayOfWeek.values].sort((a, b) => a - b).map((d) => WEEKDAY_LABELS[d]);
    return `At ${timeStr} on ${days.join(', ')}`;
  }

  return `Minute [${minF}], Hour [${hourF}], Day [${domF}], Month [${monF}], Weekday [${dowF}]`;
}

/**
 * Lightweight in-process cron scheduler that checks due jobs every minute
 * and avoids overlapping runs for the same job ID.
 */
export class CronScheduler {
  constructor({ getJobs, onTrigger, logger = console }) {
    this.getJobs = getJobs;
    this.onTrigger = onTrigger;
    this.logger = logger;
    this.timer = null;
    this.inFlight = new Set();
    this.lastTickKey = null;
    this.startedAt = null;
  }

  start() {
    if (this.timer) return;
    this.startedAt = new Date();
    // Check every 15 seconds so we never miss a minute boundary even under slight timer drift.
    this.timer = setInterval(() => {
      this.tick(new Date()).catch((err) => {
        this.logger.error('[CronScheduler] tick error:', err);
      });
    }, 15_000);
    if (this.timer.unref) this.timer.unref();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async tick(now = new Date()) {
    const minuteKey = `${now.getFullYear()}-${now.getMonth()}-${now.getDate()}-${now.getHours()}-${now.getMinutes()}`;
    if (minuteKey === this.lastTickKey) return [];
    this.lastTickKey = minuteKey;

    const jobs = this.getJobs();
    const triggered = [];
    const pending = [];

    for (const job of jobs) {
      if (!job.enabled) continue;
      let matches = false;
      try {
        matches = matchesCron(job.cron_expr, now);
      } catch {
        continue;
      }
      if (!matches) continue;
      if (this.inFlight.has(job.id)) continue;

      this.inFlight.add(job.id);
      triggered.push(job.id);
      const runPromise = Promise.resolve()
        .then(() => this.onTrigger(job, now))
        .catch((err) => {
          this.logger.error(`[CronScheduler] job ${job.id} failed:`, err);
        })
        .finally(() => {
          this.inFlight.delete(job.id);
        });
      pending.push(runPromise);
    }

    await Promise.allSettled(pending);
    return triggered;
  }
}
