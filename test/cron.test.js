import assert from 'node:assert/strict';
import test from 'node:test';
import { CronScheduler, describeCron, getNextRun, getNextRuns, matchesCron, parseCron } from '../src/cron.js';

test('parseCron supports wildcards, steps, ranges, lists, names, and presets', () => {
  const step = parseCron('*/15 9-17 * jan,jun mon-fri');
  assert.deepEqual([...step.minute.values], [0, 15, 30, 45]);
  assert.equal(step.hour.values.has(9), true);
  assert.equal(step.hour.values.has(18), false);
  assert.deepEqual([...step.month.values], [1, 6]);
  assert.deepEqual([...step.dayOfWeek.values], [1, 2, 3, 4, 5]);

  const sunday7 = parseCron('0 0 * * 7');
  assert.equal(sunday7.dayOfWeek.values.has(0), true);

  const preset = parseCron('@hourly');
  assert.equal(preset.expression, '0 * * * *');

  const every10m = parseCron('@every_10m');
  assert.equal(every10m.expression, '*/10 * * * *');
});

test('parseCron rejects invalid expressions', () => {
  assert.throws(() => parseCron(''), /empty/i);
  assert.throws(() => parseCron('* * *'), /Expected 5/);
  assert.throws(() => parseCron('61 * * * *'), /out of range/i);
  assert.throws(() => parseCron('*/0 * * * *'), /Invalid step/i);
  assert.throws(() => parseCron('10-5 * * * *'), /exceeds end/i);
});

test('matchesCron and getNextRun compute expected schedules', () => {
  const date = new Date(2026, 0, 15, 9, 30, 0); // Jan 15, 2026 (Thu) 09:30
  assert.equal(matchesCron('30 9 * * 4', date), true);
  assert.equal(matchesCron('30 9 * * 5', date), false);

  // Vixie cron OR semantics when both DOM and DOW are restricted
  assert.equal(matchesCron('30 9 15 * 0', date), true); // DOM 15 matches even though DOW is Sun

  const next = getNextRun('*/15 * * * *', new Date(2026, 0, 15, 9, 17, 45));
  assert.equal(next.getHours(), 9);
  assert.equal(next.getMinutes(), 30);

  const next5 = getNextRuns('0 * * * *', 3, new Date(2026, 0, 15, 9, 10, 0));
  assert.deepEqual(
    next5.map((d) => `${d.getHours()}:${String(d.getMinutes()).padStart(2, '0')}`),
    ['10:00', '11:00', '12:00'],
  );
});

test('describeCron produces readable descriptions', () => {
  assert.equal(describeCron('*/5 * * * *'), 'Every 5 minutes');
  assert.equal(describeCron('0 * * * *'), 'Hourly at minute :00');
  assert.equal(describeCron('30 9 * * *'), 'Daily at 09:30');
});

test('CronScheduler triggers matching enabled jobs once per minute', async () => {
  const triggered = [];
  const jobs = [
    { id: 1, enabled: true, cron_expr: '*/5 * * * *' },
    { id: 2, enabled: false, cron_expr: '* * * * *' },
    { id: 3, enabled: true, cron_expr: '10 * * * *' },
  ];

  const scheduler = new CronScheduler({
    getJobs: () => jobs,
    onTrigger: async (job) => {
      triggered.push(job.id);
    },
  });

  const at05 = new Date(2026, 0, 15, 10, 5, 12);
  const first = await scheduler.tick(at05);
  assert.deepEqual(first, [1]);

  // Same minute should not re-trigger
  const second = await scheduler.tick(new Date(2026, 0, 15, 10, 5, 45));
  assert.deepEqual(second, []);

  // Minute 10 should trigger both 1 and 3
  const third = await scheduler.tick(new Date(2026, 0, 15, 10, 10, 0));
  assert.deepEqual(third, [1, 3]);
  assert.deepEqual(triggered, [1, 1, 3]);
});
