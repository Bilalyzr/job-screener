<div align="center">

# 🎯 HirePulse

**Automated daily job-screening agent that scans 59 tech, product & consulting career boards for strictly fresher-level (0–1 yr) Software Engineer, Cyber Security, and internship roles in India.**

[![Build](https://img.shields.io/github/actions/workflow/status/Bilalyzr/job-screener/daily.yml?branch=main&label=build)](https://github.com/Bilalyzr/job-screener/actions)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)](job_screener.py)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/Bilalyzr/job-screener/pulls)

[**Live Dashboard**](https://bilalyzr.github.io/job-screener/) · [**Actions Runs**](https://github.com/Bilalyzr/job-screener/actions) · [**Report Bug**](https://github.com/Bilalyzr/job-screener/issues/new?labels=bug) · [**Request Feature**](https://github.com/Bilalyzr/job-screener/issues/new?labels=enhancement)

</div>

---

## 📑 Table of Contents

- [Overview](#-overview)
- [Key Features](#-key-features)
- [Tech Stack](#-tech-stack)
- [Architecture](#-architecture)
- [Getting Started](#-getting-started)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
  - [Configuration](#configuration)
- [Usage](#-usage)
- [Project Structure](#-project-structure)
- [Verification](#-verification)
- [Deployment](#-deployment)
- [Roadmap](#-roadmap)
- [Contributing](#-contributing)
- [License](#-license)
- [Contact](#-contact)
- [Acknowledgments](#-acknowledgments)

---

## 🔍 Overview

### The Problem
Fresher Software Engineering and Cyber Security openings at top product-based companies in India are scattered across dozens of ATS platforms (Greenhouse, Lever, Ashby, SmartRecruiters, Phenom, and RSS feeds) and often close within days. Manually checking 40+ career pages every day—and filtering out roles that quietly require 2+ years of experience—is tedious and error-prone.

### The Solution
`job_screener.py` automates the entire discovery, filtering, deduplication, and notification pipeline using **zero third-party dependencies** (Python standard library only). It scans 59 company boards in parallel, enforces strict 0–1 year experience and India-location rules, emails/messages you only newly discovered roles, and publishes a searchable static dashboard via GitHub Pages.

### Impact / Results
- ⚡ Scans **59 company career sources** in parallel using `ThreadPoolExecutor`
- 🎯 Enforces strict **0–1 year experience** (`MAX_YEARS = 1`) and **15-day recency** (`MAX_POST_AGE_DAYS = 15`) filters
- 🚫 **Zero repeat alerts** via persistent seen-job state tracking (`screener-state.json`) and role deduplication
- 📦 **0 external packages** — runs purely on Python 3 stdlib

---

## ✨ Key Features

| Feature | Description |
|---|---|
| 🔎 **Multi-ATS Parallel Scanning** | Scans 33 Greenhouse boards, 4 Lever boards, 3 Ashby boards, 1 Phenom site (Mastercard), 1 SmartRecruiters board (Freshworks), PwC RSS, and 16 direct enterprise career portals (Google, Microsoft, Amazon, Atlassian, DE Shaw & Co, Uber, Capgemini, Zoho, ZS, Publicis Sapient, TCS, Deloitte, Wipro, Accenture, Infosys, Cognizant) in parallel |
| 🛡️ **Strict Fresher Filtering** | Matches explicit entry-level/intern/graduate markers while hard-excluding `2+ years`, `1–3 years`, senior/level-II+ titles, and postings older than 15 days |
| 🇮🇳 **India-First Targeting** | Filters postings to Indian tech hubs (Bengaluru, Hyderabad, Pune, Chennai, Gurugram, Noida, Mumbai, etc.) via configurable regex |
| 🏆 **Priority Company Ranking** | Ranks target product companies (`PRIORITY_COMPANIES`: Mastercard, Stripe, Visa, PayPal) first in both reports and the web UI |
| 📬 **Multi-Channel Alerts** | Sends new-only job digests via Gmail SMTP (Google App Password) and/or Telegram Bot API (first 4,000 chars) |
| 📊 **Auto-Updated Web Dashboard** | Regenerates `docs/index.html` from `docs/jobs.json` with track/company/search/latest-scan filters and auto-pushes to GitHub Pages |
| 📝 **Markdown Daily Reports** | Writes `daily-reports/YYYY-MM-DD.md` and `daily-reports/latest.md` with extracted JD requirements, tech-stack radar, and near-miss roles |

---

## 🛠 Tech Stack

| Layer | Technologies |
|---|---|
| **Core Engine** | Python 3.12+ (`urllib`, `concurrent.futures`, `re`, `smtplib`, `json`, `pathlib`) |
| **Web UI** | Static HTML / CSS / JS (`docs/index.html`) backed by `docs/jobs.json` |
| **Data Sources** | Greenhouse, Lever, Ashby, SmartRecruiters, Phenom, Workday CXS, SAP SuccessFactors, BrassRing, Zoho Recruit, Eightfold, Typesense, PwC RSS, and custom career APIs |
| **Notifications** | Gmail SMTP (`smtp.gmail.com:587`), Telegram Bot API |
| **CI/CD & Hosting** | GitHub Actions (`.github/workflows/daily.yml`), GitHub Pages |

---

## 🏗 Architecture

```mermaid
flowchart LR
    A["59 Career Sources\n(Greenhouse, Lever, Ashby, Phenom,\nSmartRecruiters, Enterprise Portals)"] --> B["Parallel Fetcher\n(ThreadPoolExecutor)"]
    B --> C["Strict Filter & Classifier\n(India + 0–1 yr + <=15d\nSWE / Cyber Security)"]
    C --> D["Deduplication & State\n(screener-state.json)"]
    D --> E["Daily Markdown Report\n(daily-reports/latest.md)"]
    D --> F["Notifications\n(Gmail SMTP / Telegram)"]
    D --> G["Static Web UI\n(docs/jobs.json -> docs/index.html)"]
    G --> H["GitHub Pages\n(Auto-committed by CI)"]
```

**Key design decisions:**
- **Why Python stdlib only?** Eliminates `pip` dependency resolution and virtual environment setup in both local runs and GitHub Actions, keeping CI fast and reliable.
- **Why JSON state + static `docs/` instead of a database?** `screener-state.json` and `docs/jobs.json` can be versioned directly in Git and served natively by GitHub Pages with zero hosting cost.
- **Why `17,47 * * * *` cron in GitHub Actions?** Running every 30 minutes off the `:00`/`:30` mark avoids GitHub Actions scheduler spikes while catching new postings quickly without duplicate emails.

---

## 🚀 Getting Started

### Prerequisites

- [Python](https://www.python.org/) `>= 3.12`
- A [Google App Password](https://myaccount.google.com/security) (for Gmail SMTP delivery)
- *(Optional)* A Telegram Bot token and chat ID for Telegram alerts

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/Bilalyzr/job-screener.git
cd job-screener

# 2. Create your local mailer config from the example template
cp mailer.example.json mailer.json

# 3. Edit mailer.json with your Gmail App Password / Telegram / Git push preferences

# 4. Run the screener
python job_screener.py
```

### Configuration

`mailer.json` (gitignored) controls notifications and auto-push behavior:

| Key | Description | Required | Default |
|---|---|:---:|---|
| `email.sender` | Gmail address sending the digest | ✅ | — |
| `email.app_password` | 16-char Google App Password (never use your real password) | ✅ | — |
| `email.recipient` | Destination email address for reports | ✅ | — |
| `telegram.bot_token` | Telegram Bot API token (skipped if empty) | ❌ | `""` |
| `telegram.chat_id` | Target Telegram chat ID (skipped if empty) | ❌ | `""` |
| `site.push` | Auto-commit and push `docs/` updates to GitHub | ❌ | `true` |

> ⚠️ Never commit `mailer.json`. Use `mailer.example.json` as the template, and store the JSON payload in the `MAILER_JSON` GitHub Actions secret for CI runs.

---

## 💻 Usage

### Running Locally

```bash
python job_screener.py
```

The script is idempotent per day and safe to re-run—already-seen roles in `screener-state.json` will not trigger duplicate alerts.

### Adding New Companies

Add one entry to the corresponding board dictionary at the top of `job_screener.py`:

```python
GREENHOUSE_BOARDS["newco"] = "NewCo"          # Greenhouse board slug
PHENOM_SITES["newco"] = "https://careers.newco.com/us/en"
LEVER_SITES["newco"] = "NewCo"                # jobs.lever.co/<slug>
ASHBY_SITES["newco"] = "NewCo"                # jobs.ashbyhq.com/<slug>
SMARTRECRUITERS_SITES["NewCo"] = "NewCo"      # SmartRecruiters company identifier
```

### Viewing the Web Dashboard

- **Live:** Open [https://bilalyzr.github.io/job-screener/](https://bilalyzr.github.io/job-screener/)
- **Local:** Open `docs/index.html` directly in your browser.

---

## 📁 Project Structure

```
job-screener/
├── .github/
│   └── workflows/
│       └── daily.yml         # Scheduled (30-min) & manual CI workflow + failure alerts
├── daily-reports/            # Generated Markdown reports (YYYY-MM-DD.md & latest.md, gitignored)
├── docs/
│   ├── index.html            # Generated static web dashboard
│   └── jobs.json             # Cumulative matched jobs dataset
├── .gitignore
├── job_screener.py           # Core screener, filter, report generator, mailer, and UI builder
├── mailer.example.json       # Delivery and site-push configuration template
└── screener-state.json       # Seen-job tracker with 30-day aging (gitignored locally, persisted in CI)
```

---

## 🧪 Verification

Validate syntax and run an end-to-end local scan:

```bash
# Syntax check
python -m py_compile job_screener.py

# Run full scan (requires mailer.json for email/Telegram delivery)
python job_screener.py
```

In CI (`.github/workflows/daily.yml`), every run also verifies that `email: sent` appears in the output log and emails an alert if the workflow fails.

---

## 📦 Deployment

Automated via GitHub Actions (`.github/workflows/daily.yml`):

1. **Schedule:** Runs every 30 minutes (`17,47 * * * *`) or manually via `workflow_dispatch`.
2. **Execution:** Restores `mailer.json` from the `MAILER_JSON` repository secret and executes `python job_screener.py`.
3. **Publishing:** Commits updated `screener-state.json` and `docs/` back to `main`, automatically updating the GitHub Pages site (`main` / `/docs`).
4. **Failure Alerting:** Sends an alert email via Gmail SMTP if any step fails.

---

## 🗺 Roadmap

- [x] Parallel scanning across Greenhouse, Lever, Ashby, SmartRecruiters, Phenom, and PwC RSS
- [x] Strict 0–1 year experience & 15-day recency filtering
- [x] Gmail SMTP & Telegram Bot delivery
- [x] Cumulative searchable web dashboard on GitHub Pages
- [x] 24/7 automated polling via GitHub Actions with failure alerts
- [ ] Additional India-focused product & cybersecurity career boards

See [open issues](https://github.com/Bilalyzr/job-screener/issues) for upcoming ideas and bug reports.

---

## 🤝 Contributing

Contributions are welcome! Here's how:

1. Fork the project
2. Create your feature branch: `git checkout -b feature/add-new-board`
3. Commit your changes: `git commit -m "feat: add new company career board"`
4. Push to the branch: `git push origin feature/add-new-board`
5. Open a Pull Request

---

## 📄 License

No license file is currently included in this repository. All rights reserved by the repository owner unless a license is added.

---

## 📬 Contact

**Bilalyzr**

[![GitHub](https://img.shields.io/badge/GitHub-Bilalyzr-181717?style=flat&logo=github&logoColor=white)](https://github.com/Bilalyzr)
[![Email](https://img.shields.io/badge/Email-D14836?style=flat&logo=gmail&logoColor=white)](mailto:bunnyicon004@gmail.com)

Project Link: [https://github.com/Bilalyzr/job-screener](https://github.com/Bilalyzr/job-screener)

---

## 🙏 Acknowledgments

- Public ATS endpoints from Greenhouse, Lever, Ashby, SmartRecruiters, Phenom, and PwC Careers
- [Shields.io](https://shields.io/) for status badges
- [GitHub Pages](https://pages.github.com/) & [GitHub Actions](https://github.com/features/actions) for free automated hosting and scheduling

<div align="center">

⭐ **If you found this useful, consider giving it a star!** ⭐

</div>
