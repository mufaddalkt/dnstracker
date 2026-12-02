# DNS & Live Website Tracker

A zero-dependency Node.js web application and API to check if a website is live, inspect its SSL/TLS certificate, fetch email authentication & domain DNS records, and monitor domains automatically on a **cron schedule**.

## Features

- **Website Live & TLS Check**
  - Probes HTTP/HTTPS reachability, follows redirects (recording the full hop chain), and measures response latency (`ms`).
  - Inspects SSL/TLS certificate validity, issuer, protocol, Subject Alternative Names (SANs), and days remaining before expiry.
- **Email & Authentication DNS Records**
  - **MX**: Mail exchange servers sorted by priority.
  - **SPF**: Extracts `v=spf1` TXT records, parses mechanisms, estimates DNS lookup count (RFC 7208 10-lookup limit), and flags warnings (`+all`, missing `all`, multiple SPF records).
  - **DMARC**: Queries `_dmarc.<domain>`, parses tags (`p`, `sp`, `pct`, `rua`, `ruf`, `adkim`, `aspf`), and highlights policy posture (`reject`, `quarantine`, `none`).
  - **DKIM**: Probes common selectors (`google`, `selector1`, `selector2`, `default`, `k1`, `s1`, `s2`, `dkim`, `mail`, `smtp`) plus any custom selector you specify.
- **Additional Domain DNS & Registration Records**
  - **A / AAAA** (with TTL) + **PTR** (reverse DNS for IPv4 addresses)
  - **CNAME**, **NS**, **SOA**, **CAA**, **TXT**, and common **SRV** records
  - **RDAP** domain registration metadata (registrar, registration date, expiration date, EPP statuses)
- **Built-in Cron Job Scheduler & Change Detection**
  - Schedule recurring checks per domain using standard 5-field cron expressions or presets (`@hourly`, `@daily`, `*/5 * * * *`).
  - Persists monitors, check history, and cron execution logs in SQLite (`node:sqlite`) at `data/dns-tracker.db`.
  - Automatically detects and logs changes between runs (e.g., website UP/DOWN transitions, status code changes, MX/SPF/DMARC/A/NS/TXT updates).

## Requirements

- **Node.js v22+** (tested on Node.js v26.13.0; uses built-in `node:sqlite`, `node:dns/promises`, `node:http`, `node:https`, `node:tls`, and `node:test`). No `npm install` needed.

## Running the App

```bash
node src/server.js
```

Then open `http://127.0.0.1:3000` in your browser.

You can set a custom port with `PORT`:

```powershell
$env:PORT=4000; node src/server.js
```

## Running Tests

```bash
node --test test/cron.test.js test/checker.test.js test/server.test.js
```

---

## What Are Cron Jobs & How to Use Them Here

### What is a Cron Job?
A **cron job** is a scheduled task that runs automatically on a recurring time interval in the background. Instead of manually clicking "Check" every 15 minutes or every morning, you define a **cron expression** — a 5-field schedule string — and a scheduler executes the job whenever the current clock matches that expression.

```text
┌───────────── minute (0 - 59)
│ ┌───────────── hour (0 - 23)
│ │ ┌───────────── day of month (1 - 31)
│ │ │ ┌───────────── month (1 - 12 or jan-dec)
│ │ │ │ ┌───────────── day of week (0 - 6 or sun-sat)
* * * * *
```

Common examples:
- `*/5 * * * *` — Every 5 minutes (high-frequency uptime checks)
- `*/10 * * * *` — Every 10 minutes (**default schedule**)
- `*/15 * * * *` — Every 15 minutes
- `0 * * * *` — Every hour at `:00` (`@hourly`)
- `0 9 * * *` — Every day at 09:00
- `0 9 * * 1-5` — Weekdays (Mon–Fri) at 09:00
- `0 0 * * 0` — Weekly on Sunday at midnight (`@weekly`)

### How This App Uses Cron Jobs
1. **Built-in Scheduler (`src/cron.js`)**:
   - While `src/server.js` is running, `CronScheduler` checks all enabled monitors once every minute (without overlapping in-flight checks for the same monitor).
   - Whenever a monitor's `cron_expr` matches the current minute, the app runs a full live + DNS inspection, compares the result against the previous snapshot (`diffInspections`), updates `last_run_at` / `next_run_at`, and writes a log entry to `cron_logs`.
2. **Managing Cron Jobs in the UI**:
   - Open the **Cron Monitors** tab (or click **+ Schedule Cron Monitor** after any Instant Inspector lookup).
   - Pick a schedule preset or type any 5-field cron expression — the UI validates it live and shows the next scheduled run time.
   - Use **Pause / Resume**, **Edit Cron**, **Run Now**, or **History** to inspect DNS/uptime changes over time.
   - Use the **Cron Jobs & Logs** tab to test custom cron expressions and inspect every scheduled execution result.
3. **Using External OS Cron / Windows Task Scheduler (Optional)**:
   - If you run the server or want an OS-level scheduler to trigger checks externally, you can call the REST API directly:
     - `POST http://127.0.0.1:3000/api/monitors/:id/run` — triggers an immediate check for monitor `:id`
     - `POST http://127.0.0.1:3000/api/inspect` with JSON `{"target":"example.com"}` — runs an ad-hoc check

## API Endpoints

- `GET /api/health` — Server and cron scheduler status
- `POST /api/inspect` — Instant website live + TLS + DNS + RDAP check (`{ target, dkimSelector?, includeRdap? }`)
- `GET /api/monitors` — List all monitors with latest snapshot
- `POST /api/monitors` — Create a cron monitor (`{ target, cronExpr, dkimSelector?, enabled?, runImmediately? }`)
- `PATCH /api/monitors/:id` — Update `cronExpr`, `enabled`, or `dkimSelector`
- `DELETE /api/monitors/:id` — Delete a monitor and its history
- `POST /api/monitors/:id/run` — Trigger a monitor immediately
- `GET /api/monitors/:id/history` — View historical snapshots and DNS/live change diffs
- `POST /api/cron/validate` — Validate a cron expression and preview the next 5 run timestamps
- `GET /api/cron/logs` — View recent cron execution logs
- `GET` / `POST /api/cron/tick` — Trigger due monitors on demand (supports `CRON_SECRET` Bearer auth and `?force=1`)

## Deploying to Vercel

This repo includes [vercel.json](vercel.json) (bundling `public/**` into [api/index.js](api/index.js) and routing all UI + `/api/*` requests through it) so the app runs cleanly on Vercel Serverless Functions:

1. In Vercel **Project Settings -> Build & Development Settings**, keep **Framework Preset** set to **Other** and leave **Build Command** empty.
2. **Important caveats on Vercel**:
   - **Ephemeral Storage**: Vercel serverless containers do not have persistent disk storage; SQLite falls back to `/tmp/dns-tracker.db` per container instance. Instant lookups (`/api/inspect`) always work, while long-term monitor history persists best when hosted on a persistent Node.js server (`node src/server.js`).
   - **10-Minute Cron on Vercel**: Vercel Hobby accounts restrict `vercel.json` `"crons"` to once per day, so `"crons"` is omitted to avoid Hobby deployment failures. To trigger checks every 10 minutes on Vercel, call `GET https://<your-app>.vercel.app/api/cron/tick` from a scheduler (e.g. GitHub Actions, cron-job.org, or Vercel Pro Cron), optionally setting `CRON_SECRET` in Vercel Environment Variables.
