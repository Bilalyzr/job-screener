# 🎯 Job Screener — Fresher SWE & Cyber Security (India)

A daily job-screening agent that scans product-based companies' career boards for
**strictly fresher-level Software Engineer and Cyber Security roles in India**,
extracts the key requirements from each posting, and emails you a daily report.

## How it works

`job_screener.py` (Python 3, **stdlib only — no pip installs**):

1. **Scans 42 sources in parallel**
   - 33 Greenhouse job boards: Stripe, Cloudflare, Elastic, Twilio, Dropbox,
     Discord, Netskope, Okta, PagerDuty, Zscaler, Datadog, ZoomInfo, Rubrik,
     CloudSEK, HackerRank, Groww, Databricks, MongoDB, GitLab, Airbnb, Coinbase,
     Druva, Recorded Future, Figma, Grafana Labs, Anthropic, Roblox, Toast,
     Adyen, Coursera, Ping Identity, Waymo, Fastly
   - Mastercard's Phenom careers site (via sitemap + JSON-LD `JobPosting` blocks)
   - 4 Lever boards (Palantir, Paytm, Meesho, CRED)
   - 3 Ashby boards (OpenAI, Snowflake, Notion)
   - 1 SmartRecruiters board (Freshworks)
   - PwC global careers (recent-jobs RSS feed with full descriptions)
2. **Filters strictly to 0–1-year roles** — a job qualifies only if its title
   carries an explicit marker (intern / graduate / trainee / campus / new grad /
   entry-level / Engineer I / Analyst I / Associate Analyst) or the JD text
   contains entry-level language ("entry-level", "fresher", "0–2 years",
   "currently pursuing"). Any posting that asks for more than 1 year of
   experience is hard-excluded ("2+ years", "1–3 years" and up), as are
   senior / level-II+ / sales roles, and postings older than 60 days (0–2 months).
3. **India-locations only** (configurable via the `INDIA` regex).
4. **Extracts requirements** from each matching posting (Greenhouse job API
   content; Phenom JSON-LD description).
5. **Ranks product-based companies first** (`PRIORITY_COMPANIES` — Mastercard,
   Stripe, Visa, PayPal) in both the email and the UI.
6. **Tracks seen jobs** in `screener-state.json` → 🆕 NEW vs *still open*;
   entries age out after 30 days.
7. **Writes the daily report** to `daily-reports/YYYY-MM-DD.md` (+ `latest.md`)
   with a tech-stack radar table and a capped "near-miss" footer for
   plain-titled roles worth a manual check.
8. **Emails NEW jobs only — no repeats.** If nothing new appeared, you get a
   short "no new fresher jobs today" mail instead. Delivered via Gmail SMTP
   and/or first 4000 chars via Telegram Bot API.
9. **Updates the web UI** (`docs/index.html`) — a cumulative, searchable log of
   every job ever mailed, with stats, filters (track / company / new-today /
   search / latest-scan) and product-company priority sorting. **Latest jobs**
   shows only the roles the most recent scan still found, newest first.
   Optionally auto-commits and
   pushes `docs/` to GitHub (`site.push` in `mailer.json`) so it can be served
   as a GitHub Pages site.

## Setup

```bash
cp mailer.example.json mailer.json   # then fill in your details
python job_screener.py
```

Email delivery uses a [Google App Password](https://myaccount.google.com/security)
(not your real password — never store that). Telegram is optional; empty fields
are silently skipped and delivery errors never break the report.

## Adding companies

One line in the config at the top of `job_screener.py`:

```python
GREENHOUSE_BOARDS["newco"] = "NewCo"          # any Greenhouse board slug
PHENOM_SITES["newco"] = "https://careers.newco.com/us/en"
LEVER_SITES["newco"] = "NewCo"                # any Lever board slug (jobs.lever.co/<slug>)
ASHBY_SITES["newco"] = "NewCo"                # any Ashby board slug (jobs.ashbyhq.com/<slug>)
```

## Scheduling

Run it daily however you like — Task Scheduler, cron, or an agent automation.
The report is idempotent per day and safe to re-run.

## Web UI

`docs/index.html` is regenerated on every run from `docs/jobs.json` — the
cumulative log of every fresher job the screener has mailed you. Open it
locally (just double-click it), or publish it:

**GitHub Pages (one-time):** repo → Settings → Pages → Deploy from a branch →
`main` / `/docs` → Save. Your dashboard then lives at
`https://<your-user>.github.io/job-screener/` and updates itself every time the
screener pushes.

## Files

| File | Purpose |
|---|---|
| `job_screener.py` | the screener + report generator + mailer + UI builder |
| `mailer.example.json` | delivery config template (copy to `mailer.json`) |
| `docs/index.html` | web UI — cumulative daily log (auto-pushed) |
| `docs/jobs.json` | UI data source |
| `screener-state.json` | seen-job tracker (gitignored) |
| `daily-reports/` | generated reports (gitignored) |
