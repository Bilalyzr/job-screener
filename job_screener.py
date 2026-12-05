#!/usr/bin/env python3
"""
Fresher SWE + Cyber Security job screener for product-based companies (India-first).

Sources:
  - Greenhouse public job boards (config below)
  - Phenom career sites via sitemap + JSON-LD (Mastercard)
  - Lever boards via the public postings API (Palantir)

Output:
  - daily-reports/YYYY-MM-DD.md  (also mirrored to daily-reports/latest.md)
  - screener-state.json          (seen-job tracker, marks NEW vs STILL OPEN)

Stdlib only. Run:  python job_screener.py
"""

import json
import re
import html as htmllib
import sys
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, date
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "daily-reports"
STATE_FILE = ROOT / "screener-state.json"
REPORTS.mkdir(exist_ok=True)

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) JobScreener/1.0"

# ---------------------------------------------------------------- config ----
GREENHOUSE_BOARDS = {
    "stripe": "Stripe", "cloudflare": "Cloudflare", "elastic": "Elastic",
    "twilio": "Twilio", "dropbox": "Dropbox", "discord": "Discord",
    "netskope": "Netskope", "okta": "Okta", "pagerduty": "PagerDuty",
    "zscaler": "Zscaler", "datadog": "Datadog", "zoominfo": "ZoomInfo",
    "rubrik": "Rubrik",
    # verified reputable product, fintech & cybersecurity boards with India hiring
    "cloudsek": "CloudSEK", "hackerrank": "HackerRank",
    "groww": "Groww", "databricks": "Databricks", "mongodb": "MongoDB",
    "gitlab": "GitLab", "airbnb": "Airbnb", "coinbase": "Coinbase",
    "druva": "Druva", "recordedfuture": "Recorded Future", "figma": "Figma",
    "grafanalabs": "Grafana Labs", "anthropic": "Anthropic",
    "roblox": "Roblox", "toast": "Toast", "adyen": "Adyen",
    "coursera": "Coursera", "pingidentity": "Ping Identity",
    "waymo": "Waymo", "fastly": "Fastly",
}
PHENOM_SITES = {
    "mastercard": "https://careers.mastercard.com/us/en",
}
LEVER_SITES = {
    "palantir": "Palantir",
    "paytm": "Paytm",
    "meesho": "Meesho",
    "cred": "CRED",
}
ASHBY_SITES = {
    "openai": "OpenAI",
    "snowflake": "Snowflake",
    "notion": "Notion",
}
SMARTRECRUITERS_SITES = {
    "Freshworks": "Freshworks",
}
# top product-based targets: their roles sort first in mail + UI
PRIORITY_COMPANIES = {"mastercard", "stripe", "visa", "paypal"}
DOCS = ROOT / "docs"
# PwC global careers publishes a recent-jobs RSS feed (full JDs included)
PWC_RSS = "https://careers.pwc.com/sitemap-index.xml"

# ------------------------------------------------------------- filters -----
INDIA = re.compile(r"(india|bangalore|bengaluru|hyderabad|chennai|pune|mumbai|"
                   r"gurugram|gurgaon|noida|mohali|ahmedabad|kolkata|delhi|"
                   r"kochi|trivandrum|thiruvananthapuram|coimbatore|jaipur|indore)", re.I)
FRESHER_TITLE = re.compile(
    r"(\bintern(ship|s)?\b|graduate|trainee|campus|fresher|new grad|university|"
    r"entry[ -]level|apprentice|\bjunior\b|\bjr\.?\b|early\s+career|\bco-?op\b|"
    r"(sde|swe|sdet|engineer|developer|analyst|scientist)\s*[- ]?(i|1)\b|"
    r"associate\s+(?:software\s+|security\s+|cyber\s+|qa\s+|cloud\s+|systems?\s+|"
    r"data\s+|platform\s+|backend\s+|frontend\s+|full.?stack\s+)?"
    r"(analyst|engineer|developer|consultant))", re.I)
ENTRY_DESC = re.compile(
    r"(entry[ -]level|fresher|recent graduate|new graduate|"
    r"0\s*[-\u2013to]+\s*[12]\s+years?|currently\s+(pursuing|enrolled)|"
    r"final year|penultimate|graduat(?:e|ing)\s+(?:in\s+)?202[5-8]|"
    r"class\s+of\s+202[5-8]|no\s+prior\s+experience)", re.I)
# strict 0-1: a role asking for more than this many years of experience is out
MAX_YEARS = 1
# only include roles posted within the last 0-2 months (60 days)
MAX_POST_AGE_DAYS = 60
_NUM = (r"(?:\d{1,2}|one|two|three|four|five|six|seven|eight|nine|ten|"
        r"eleven|twelve)")
_NUM_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
              "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11,
              "twelve": 12}
# "<low>[-high][+] years" — "0-2 years" is entry-level, "1-3 years" is not
YEARS_SPAN = re.compile(
    rf"(?<![\w.\-])({_NUM})(?:\s*\(\s*\d{{1,2}}\s*\))?(?:\s+or\s+more)?\s*(?:\+|plus)?\s*"
    rf"(?:(?:[-\u2013]|to)\s*({_NUM})\s*(?:\+|plus)?\s*)?(?:years?|yrs?)\b", re.I)
# "within the last 2 years", "less than 2 years": a time window, not a requirement
NOT_A_REQUIREMENT = re.compile(
    r"(?:\b(?:last|past|previous|recent)\s+|\bless\s+than\s+|\bunder\s+)$", re.I)
TECH = re.compile(r"(software|sde|swe|backend|frontend|full.?stack|developer|platform|"
                  r"devops|site reliability|sre|data engineer|qa|sdet|test automation|"
                  r"machine learning|\bml\b|\bai\b|data scien|android|ios|mobile|"
                  r"embedded|firmware|cloud engineer|network engineer|systems? engineer|"
                  r"security|cyber|\bsoc\b|appsec|devsecops|grc|vulnerab|threat|"
                  r"penetration|identity|infosec|red team|blue team|incident response|"
                  r"malware|\biam\b)", re.I)
CYBER = re.compile(r"(security|cyber|\bsoc\b|appsec|devsecops|grc|vulnerab|threat|"
                   r"penetration|identity|infosec|red team|blue team|incident response|"
                   r"malware|\biam\b)", re.I)
SWE = re.compile(r"(software|sde|swe|backend|frontend|full.?stack|developer|platform|"
                 r"devops|site reliability|sre|data engineer|qa|sdet|test automation|"
                 r"machine learning|\bml\b|\bai\b|data scien|android|ios|mobile|"
                 r"embedded|firmware|cloud engineer|network engineer|systems? engineer)", re.I)
SENIOR = re.compile(r"(senior|\bsr\b|staff|principal|manager|director|\blead\b|"
                    r"architect|head of|\bvp\b|president|"
                    r"\b(ii|iii|iv|v|vi)\b|\bl\s?[2-9]\b)", re.I)
EXCLUDE = re.compile(r"(account executive|\bsales\b|business development|\bmarketing\b|"
                     r"recruit(er|ing)|customer success|solutions? architect|"
                     r"pre.?sales|partner )", re.I)
INTERN = re.compile(r"\bintern(ship|s)?\b", re.I)

SKILL_RADAR = ["python", "java", "javascript", "typescript", "golang", "sql",
               "aws", "azure", "gcp", "kubernetes", "docker", "terraform",
               "git", "ci/cd", "linux", "rest api", "react", "spring",
               "selenium", "pytest", "data structures", "algorithms",
               "siem", "burp", "wireshark", "owasp", "iso 27001", "soc 2",
               "networking", "tcp/ip", "penetration testing", "machine learning"]

SECTION_MARKERS = re.compile(
    r"(what we.{0,20}looking for|all about you|about you|qualifications|"
    r"requirements|what you.{0,20}need|skills? and|must have|essential skills)", re.I)

# ------------------------------------------------------------- http --------
def fetch(url, rng=None, timeout=25, retries=2):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    if rng:
        req.add_header("Range", f"bytes=0-{rng}")
    last: Exception = RuntimeError(f"failed to fetch {url}")
    for _ in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001 - one bad source must not kill run
            last = e
    raise last


def strip_html(text):
    text = htmllib.unescape(text or "")
    text = re.sub(r"<(br|/p|/li|/h\d)[^>]*>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n", text)
    return text.strip()


def extract_requirements(desc_text, limit=900):
    """Pull the requirements-ish section out of a cleaned JD text."""
    m = SECTION_MARKERS.search(desc_text)
    seg = desc_text[m.start():] if m else desc_text
    seg = re.split(r"(corporate security responsibility|equal opportunity|"
                   r"privacy notice|eeo )", seg, flags=re.I)[0]
    lines = [l.strip(" \u2022-\u2013\u2022") for l in seg.split("\n")]
    bullets = [l for l in lines if 20 < len(l) < 300][:10]
    out = "\n".join(f"    - {b}" for b in bullets)
    return out[:limit] if out else "    - (see posting link for full requirements)"


# ------------------------------------------------------- greenhouse --------
def fetch_greenhouse(board, company):
    url = f"https://boards-api.greenhouse.io/v1/boards/{board}/jobs"
    data = json.loads(fetch(url))
    out = []
    for j in data.get("jobs", []):
        out.append({
            "key": f"gh:{j['id']}",
            "company": company,
            "title": j.get("title", ""),
            "location": (j.get("location") or {}).get("name", ""),
            "url": j.get("absolute_url", ""),
            "posted": (j.get("first_published") or "")[:10],
            "desc": "",
        })
    return out


def greenhouse_detail(board, job):
    """Fetch full JD content for a matched job (adds 'desc')."""
    jid = job["key"].split(":", 1)[1]
    try:
        data = json.loads(fetch(
            f"https://boards-api.greenhouse.io/v1/boards/{board}/jobs/{jid}"))
        job["desc"] = strip_html(data.get("content", ""))
    except Exception:
        job["desc"] = ""
    return job


# --------------------------------------------------------------- lever -------
def fetch_lever(site, company):
    """Lever public postings API: one request, full JD text included.
    Requirement sections go first so the mail's excerpt starts with them."""
    data = json.loads(fetch(f"https://api.lever.co/v0/postings/{site}?mode=json"))
    out = []
    for p in data:
        cats = p.get("categories") or {}
        parts = [strip_html(l.get("content", "")) for l in p.get("lists", [])]
        parts += [p.get("descriptionBodyPlain", ""), p.get("descriptionPlain", ""),
                  p.get("openingPlain", ""), p.get("additionalPlain", "")]
        created = p.get("createdAt")
        out.append({
            "key": f"lv:{p['id']}",
            "company": company,
            "title": p.get("text", ""),
            "location": cats.get("location", ""),
            "url": p.get("hostedUrl", ""),
            "posted": (datetime.fromtimestamp(created / 1000).date().isoformat()
                       if isinstance(created, (int, float)) else ""),
            "desc": "\n".join(x for x in parts if x),
        })
    return out


# --------------------------------------------------------------- ashby -------
def fetch_ashby(site, company):
    """Ashby public job-board API: one request, full JD text included."""
    data = json.loads(fetch(f"https://api.ashbyhq.com/posting-api/job-board/{site}"))
    out = []
    for p in data.get("jobs", []):
        locs = [p.get("location") or ""]
        for sec in p.get("secondaryLocations") or []:
            if sec.get("location"):
                locs.append(sec["location"])
        loc = ", ".join(x for x in locs if x)
        desc = p.get("descriptionPlain") or strip_html(p.get("descriptionHtml", ""))
        out.append({
            "key": f"ab:{p['id']}",
            "company": company,
            "title": p.get("title", ""),
            "location": loc,
            "url": p.get("jobUrl", ""),
            "posted": (p.get("publishedAt") or "")[:10],
            "desc": desc,
        })
    return out


# ------------------------------------------------------- smartrecruiters ----
def fetch_smartrecruiters(site, company):
    """SmartRecruiters public postings API (paginated)."""
    out, offset = [], 0
    while True:
        data = json.loads(fetch(
            f"https://api.smartrecruiters.com/v1/companies/{site}/postings"
            f"?limit=100&offset={offset}"))
        items = data.get("content") or []
        for p in items:
            loc_obj = p.get("location") or {}
            loc = loc_obj.get("fullLocation") or ", ".join(
                x for x in (loc_obj.get("city"), loc_obj.get("country")) if x)
            out.append({
                "key": f"sr:{p['id']}",
                "company": company,
                "title": p.get("name", ""),
                "location": loc,
                "url": f"https://jobs.smartrecruiters.com/{site}/{p['id']}",
                "posted": (p.get("releasedDate") or "")[:10],
                "desc": "",
            })
        offset += len(items)
        if not items or offset >= (data.get("totalFound") or 0):
            break
    return out


def smartrecruiters_detail(site, job):
    """Fetch full JD content and canonical URL for a SmartRecruiters posting."""
    pid = job["key"].split(":", 1)[1]
    try:
        data = json.loads(fetch(
            f"https://api.smartrecruiters.com/v1/companies/{site}/postings/{pid}"))
        if data.get("postingUrl"):
            job["url"] = data["postingUrl"]
        secs = (data.get("jobAd") or {}).get("sections") or {}
        parts = [strip_html((secs.get(k) or {}).get("text", ""))
                 for k in ("qualifications", "jobDescription", "additionalInformation")]
        job["desc"] = "\n".join(x for x in parts if x)
    except Exception:
        job["desc"] = ""
    return job


# ------------------------------------------------------------ phenom -------
def fetch_phenom(site_name, base):
    jobs = []
    idx = fetch(f"{base}/sitemap_index.xml").decode("utf-8", "replace")
    maps = re.findall(r"<loc>([^<]+sitemap\d+\.xml)</loc>", idx)
    urls = re.findall(r"<loc>([^<]+/job/[^<]+)</loc>", idx) if not maps else []
    for sm in maps:
        xml = fetch(sm).decode("utf-8", "replace")
        urls += re.findall(r"<loc>([^<]+/job/[^<]+)</loc>", xml)
    # pre-filter on URL slug to avoid fetching all pages
    for u in urls:
        slug = u.rsplit("/job/", 1)[1].split("/", 1)[1] if "/job/" in u else ""
        norm = slug.replace("-", " ").lower()
        if TECH.search(norm) and not SENIOR.search(norm):
            jobs.append({"key": f"ph:{u.split('/job/')[1].split('/')[0]}",
                         "company": site_name.title(), "title": "",
                         "location": "", "url": u, "posted": "",
                         "desc": "", "_fetch": True})
    def detail(j):
        try:
            raw = fetch(j["url"], rng=90000).decode("utf-8", "replace")
            for b in re.findall(
                    r'<script type="application/ld\+json">(.*?)</script>', raw, re.S):
                try:
                    d = json.loads(b)
                except Exception:
                    continue
                if isinstance(d, dict) and d.get("@type") == "JobPosting":
                    j["title"] = d.get("title", "")
                    jl = d.get("jobLocation", [])
                    jl = jl if isinstance(jl, list) else [jl]
                    j["location"] = "; ".join(
                        f"{l.get('address', {}).get('addressLocality','')}, "
                        f"{l.get('address', {}).get('addressCountry','')}".strip(", ")
                        for l in jl if isinstance(l, dict))
                    j["posted"] = (d.get("datePosted") or "")[:10]
                    j["desc"] = strip_html(d.get("description", ""))
                    break
        except Exception:
            pass
        return j
    with ThreadPoolExecutor(max_workers=8) as ex:
        jobs = list(ex.map(detail, jobs))
    return jobs


# ------------------------------------------------------------- notify ------
NOTIFY_FILE = ROOT / "mailer.json"


def load_notify():
    if NOTIFY_FILE.exists():
        try:
            return json.loads(NOTIFY_FILE.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


def plain_text(md):
    txt = re.sub(r"^#{1,6}\s*", "", md, flags=re.M)
    txt = txt.replace("**", "")
    txt = re.sub(r"^\|---\|.*$", "", txt, flags=re.M)
    return txt


def send_email(subject, body):
    import smtplib
    from email.message import EmailMessage
    cfg = load_notify().get("email", {})
    sender, pw, to = cfg.get("sender"), cfg.get("app_password"), cfg.get("recipient")
    if not (sender and pw and to):
        return "email: not configured (fill mailer.json)"
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, sender, to
    msg.set_content(body)
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as s:
        s.starttls()
        s.login(sender, pw)
        s.send_message(msg)
    return f"email: sent to {to}"


def send_telegram(text):
    cfg = load_notify().get("telegram", {})
    tok, chat = cfg.get("bot_token"), cfg.get("chat_id")
    if not (tok and chat):
        return "telegram: not configured (fill mailer.json)"
    if len(text) > 4000:
        text = text[:4000] + "\n…(truncated — full report in daily-reports/)"
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{tok}/sendMessage",
        data=json.dumps({"chat_id": chat, "text": text}).encode(),
        headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=20).read()
    return f"telegram: sent to chat {chat}"


# ---------------------------------------------------------------- site ------
INDEX_TMPL = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Fresher Job Radar</title>
<style>
:root{
  --bg:#070b14; --surface:#0f172a; --surface2:#0a101d; --surface-hi:#162238;
  --line:rgba(148,163,184,.14); --line-hi:rgba(148,163,184,.32);
  --text:#f1f5f9; --muted:#94a3b8; --dim:#64748b;
  --primary:#60a5fa; --primary-soft:rgba(96,165,250,.14);
  --accent:#f5b73b; --ok:#34d399; --warn:#fbbf24;
  --sp-1:4px; --sp-2:8px; --sp-3:12px; --sp-4:16px; --sp-5:20px; --sp-6:24px; --sp-8:32px;
  --fs-12:12px; --fs-13:13px; --fs-14:14px; --fs-16:16px; --fs-18:18px; --fs-20:20px; --fs-28:28px;
  --rad:14px; --rad-s:9px;
}
*{box-sizing:border-box;margin:0;padding:0;scrollbar-color:#1e293b transparent;scrollbar-width:thin}
@keyframes pulseDot{
  0%,100%{box-shadow:0 0 0 0 rgba(52,211,153,.55),0 0 8px rgba(52,211,153,.7)}
  50%{box-shadow:0 0 0 5px rgba(52,211,153,0),0 0 12px rgba(52,211,153,.9)}
}
@keyframes fadeUp{
  from{opacity:0;transform:translateY(8px)}
  to{opacity:1;transform:translateY(0)}
}
@keyframes fadeIn{
  from{opacity:0;transform:translateY(-4px)}
  to{opacity:1;transform:translateY(0)}
}
@keyframes growX{
  from{transform:scaleX(0)}
  to{transform:scaleX(1)}
}
body{
  background:
    radial-gradient(ellipse 80% 45% at 50% -12%,rgba(96,165,250,.15),transparent 70%),
    radial-gradient(ellipse 50% 35% at 88% 8%,rgba(52,211,153,.07),transparent 65%),
    var(--bg);
  color:var(--text);
  font:15px/1.55 'Inter','Segoe UI',system-ui,-apple-system,sans-serif;
  -webkit-font-smoothing:antialiased;
  padding:var(--sp-6) var(--sp-4) var(--sp-8);
  min-height:100vh;
}
.wrap{max-width:1140px;margin:0 auto}
header{
  display:flex;justify-content:space-between;align-items:center;gap:var(--sp-4);
  flex-wrap:wrap;margin-bottom:var(--sp-6);padding-bottom:var(--sp-5);
  border-bottom:1px solid var(--line);
}
.brand h1{font-size:var(--fs-28);font-weight:700;letter-spacing:-.025em;line-height:1.2}
.brand h1 em{
  background:linear-gradient(135deg,#fde68a,#f59e0b);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;font-style:normal;
}
.tagline{font-size:var(--fs-13);color:var(--muted);margin-top:4px}
.updated{
  display:inline-flex;align-items:center;gap:8px;
  font-size:var(--fs-12);color:var(--muted);font-variant-numeric:tabular-nums;
  background:var(--surface);border:1px solid var(--line);border-radius:999px;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.04);
  padding:6px 13px;
}
.updated::before{
  content:"";width:7px;height:7px;border-radius:50%;background:var(--ok);
  animation:pulseDot 2.4s ease-in-out infinite;
}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(155px,1fr));gap:var(--sp-3);margin-bottom:var(--sp-6)}
.stat{
  background:linear-gradient(180deg,rgba(255,255,255,.035),rgba(255,255,255,0)),var(--surface);
  border:1px solid var(--line);border-radius:var(--rad);padding:var(--sp-4);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.04);
  transition:border-color .2s,transform .2s,box-shadow .2s;
  animation:fadeUp .35s cubic-bezier(.16,1,.3,1) both;
}
.stat:hover{border-color:var(--line-hi);transform:translateY(-2px);box-shadow:0 8px 22px rgba(0,0,0,.35),inset 0 1px 0 rgba(255,255,255,.06)}
.stat b{display:block;font-size:var(--fs-28);font-weight:700;line-height:1.15;font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.stat span{display:block;margin-top:4px;font-size:11px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.07em}
.stat.hl{border-color:rgba(52,211,153,.35);background:linear-gradient(180deg,rgba(52,211,153,.1),transparent),var(--surface)}
.stat.hl b{color:var(--ok)}
.srcs-label{font-size:11px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.07em;margin-bottom:var(--sp-2)}
.sources{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:var(--sp-5)}
.src{
  display:inline-flex;align-items:center;gap:6px;min-height:32px;padding:0 11px;
  font-size:var(--fs-13);font-weight:500;color:var(--text);
  background:var(--surface);border:1px solid var(--line);border-radius:999px;
  cursor:pointer;transition:all .18s cubic-bezier(.16,1,.3,1);
}
.src:hover{border-color:var(--line-hi);background:var(--surface-hi);transform:translateY(-1px)}
.src:active{transform:scale(.97)}
.src .n{
  color:var(--muted);font-size:11px;font-variant-numeric:tabular-nums;
  background:rgba(148,163,184,.12);padding:1px 6px;border-radius:999px;
}
.src.dim{color:var(--dim);opacity:.65}
.src.dim:hover{opacity:1}
.src.on{border-color:var(--primary);background:var(--primary-soft);color:#dbeafe;box-shadow:0 0 14px rgba(96,165,250,.18)}
.src.on .n{background:rgba(96,165,250,.28);color:#eff6ff}
.toolbar{
  display:flex;flex-wrap:wrap;gap:var(--sp-2);align-items:center;
  background:rgba(15,23,42,.82);backdrop-filter:blur(12px);
  border:1px solid var(--line);border-radius:var(--rad);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.04),0 6px 20px rgba(0,0,0,.22);
  padding:var(--sp-3);margin-bottom:var(--sp-4);
}
input,select{
  min-height:40px;background:var(--surface2);border:1px solid var(--line);
  color:var(--text);border-radius:var(--rad-s);padding:0 var(--sp-3);font-size:var(--fs-14);
  transition:border-color .18s,background .18s,box-shadow .18s;
}
input[type="search"]{flex:1 1 230px;min-width:210px}
input:hover,select:hover{border-color:var(--line-hi);background:#0d1526}
input:focus,select:focus{border-color:var(--primary);box-shadow:0 0 0 3px rgba(96,165,250,.14)}
:focus-visible{outline:2px solid var(--primary);outline-offset:2px}
.check{
  display:inline-flex;align-items:center;gap:7px;min-height:40px;padding:0 12px;
  font-size:var(--fs-13);font-weight:500;color:var(--muted);cursor:pointer;
  background:var(--surface2);border:1px solid var(--line);border-radius:var(--rad-s);
  user-select:none;transition:all .18s ease;
}
.check:hover{color:var(--text);border-color:var(--line-hi);background:#0d1526}
.check:has(input:checked){color:#dbeafe;border-color:rgba(96,165,250,.5);background:var(--primary-soft);box-shadow:0 0 12px rgba(96,165,250,.12)}
.check input{min-width:15px;min-height:15px;width:15px;accent-color:var(--primary);cursor:pointer}
.result-line{font-size:var(--fs-13);color:var(--muted);margin:0 0 var(--sp-3);font-variant-numeric:tabular-nums}
.jobs{display:grid;gap:var(--sp-3)}
.job{
  background:linear-gradient(180deg,rgba(255,255,255,.028),rgba(255,255,255,0)),var(--surface);
  border:1px solid var(--line);border-radius:var(--rad);padding:var(--sp-4) var(--sp-5);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.035);
  transition:border-color .2s,box-shadow .2s,transform .2s;
  animation:fadeUp .32s cubic-bezier(.16,1,.3,1) both;
}
.job:nth-child(2){animation-delay:.03s}.job:nth-child(3){animation-delay:.06s}
.job:nth-child(4){animation-delay:.09s}.job:nth-child(5){animation-delay:.12s}
.job:hover{border-color:var(--line-hi);box-shadow:0 10px 28px rgba(0,0,0,.38),inset 0 1px 0 rgba(255,255,255,.06);transform:translateY(-2px)}
.job:focus-within{border-color:var(--primary)}
.job.pri{border-left:3px solid var(--accent)}
.job-row{display:flex;justify-content:space-between;align-items:flex-start;gap:var(--sp-4);flex-wrap:wrap}
.job-main{flex:1 1 420px;min-width:0}
.top{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.badge{font-size:11px;font-weight:700;letter-spacing:.05em;padding:3px 9px;border-radius:999px}
.badge.new{background:rgba(52,211,153,.15);color:var(--ok);border:1px solid rgba(52,211,153,.32)}
.badge.pri{background:rgba(245,183,59,.15);color:var(--accent);border:1px solid rgba(245,183,59,.32)}
.badge.watch{background:rgba(251,191,36,.12);color:var(--warn);border:1px solid rgba(251,191,36,.28)}
.badge.intern{background:rgba(96,165,250,.15);color:#93c5fd;border:1px solid rgba(96,165,250,.32)}
.chip{font-size:11px;font-weight:600;padding:2px 9px;border-radius:999px;border:1px solid;letter-spacing:.04em}
.chip.swe{color:#93c5fd;border-color:rgba(96,165,250,.35);background:rgba(96,165,250,.08)}
.chip.cyber{color:#6ee7b7;border-color:rgba(52,211,153,.35);background:rgba(52,211,153,.08)}
.chip.other{color:#c4b5fd;border-color:rgba(167,139,250,.35);background:rgba(167,139,250,.08)}
.who{font-size:var(--fs-12);color:var(--muted);margin-left:2px}
.t{font-size:var(--fs-18);font-weight:600;letter-spacing:-.01em;line-height:1.35;margin:10px 0 4px;color:#f8fafc}
.meta{font-size:var(--fs-13);color:var(--muted);font-variant-numeric:tabular-nums}
.act{flex-shrink:0;align-self:center}
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:40px;padding:0 var(--sp-4);
  background:linear-gradient(135deg,#60a5fa,#3b82f6);color:#061224;font-weight:600;font-size:var(--fs-14);
  border-radius:var(--rad-s);text-decoration:none;border:0;cursor:pointer;
  box-shadow:0 2px 12px rgba(59,130,246,.32);transition:filter .18s,transform .18s,box-shadow .18s;
}
.btn:hover{filter:brightness(1.1);transform:translateY(-1px);box-shadow:0 6px 18px rgba(59,130,246,.42)}
.btn:active{transform:translateY(0)}
.btn.ghost{background:var(--surface2);color:var(--text);border:1px solid var(--line);box-shadow:none}
.btn.ghost:hover{border-color:var(--line-hi);background:var(--surface-hi)}
details{margin-top:var(--sp-3);border-top:1px solid var(--line);padding-top:var(--sp-2)}
summary{cursor:pointer;color:var(--muted);font-size:var(--fs-13);font-weight:500;min-height:28px;display:flex;align-items:center;transition:color .15s}
summary:hover{color:var(--text)}
details[open] pre{animation:fadeIn .22s ease-out both}
pre{
  white-space:pre-wrap;max-width:80ch;font-family:inherit;font-size:var(--fs-13);line-height:1.6;
  color:#cbd5e1;background:var(--surface2);border:1px solid var(--line);
  border-radius:var(--rad-s);padding:var(--sp-3) var(--sp-4);margin-top:var(--sp-2);
}
.empty{text-align:center;padding:var(--sp-8) var(--sp-4);background:var(--surface);border:1px dashed var(--line-hi);border-radius:var(--rad);animation:fadeUp .28s ease-out both}
.empty h2{font-size:var(--fs-20);margin-bottom:var(--sp-2)}
.empty p{font-size:var(--fs-14);color:var(--muted);margin-bottom:var(--sp-4)}
.radar{margin-top:var(--sp-8);background:var(--surface);border:1px solid var(--line);border-radius:var(--rad);padding:var(--sp-5);box-shadow:inset 0 1px 0 rgba(255,255,255,.035)}
.radar h2{font-size:var(--fs-20);font-weight:700;letter-spacing:-.015em;margin-bottom:4px}
.radar .sub{font-size:var(--fs-13);color:var(--muted);margin-bottom:var(--sp-4)}
.focus{border-left:3px solid var(--ok);background:var(--surface2);border-radius:var(--rad-s);padding:var(--sp-3) var(--sp-4);margin-bottom:var(--sp-5);font-size:var(--fs-14)}
.focus b{color:var(--ok)}
.dom{margin-bottom:var(--sp-5)}
.dom:last-child{margin-bottom:0}
.dom-h{display:flex;justify-content:space-between;align-items:baseline;font-size:var(--fs-14);font-weight:600;margin-bottom:var(--sp-2)}
.dom-h .n{font-size:var(--fs-12);color:var(--muted);font-weight:500;font-variant-numeric:tabular-nums}
.dom-bar{height:5px;background:var(--surface2);border-radius:999px;margin-bottom:var(--sp-3);overflow:hidden}
.dom-bar i{display:block;height:100%;background:linear-gradient(90deg,#3b82f6,#60a5fa);border-radius:999px;transform-origin:left;animation:growX .55s cubic-bezier(.16,1,.3,1) both}
.skill{display:grid;grid-template-columns:150px 1fr 40px;gap:var(--sp-2);align-items:center;font-size:var(--fs-13);margin-bottom:6px;color:#cbd5e1}
.skill .bar{height:7px;background:var(--surface2);border-radius:999px;overflow:hidden}
.skill .bar i{display:block;height:100%;background:linear-gradient(90deg,#3b82f6,#818cf8);opacity:.9;border-radius:999px;transform-origin:left;animation:growX .6s cubic-bezier(.16,1,.3,1) both}
.skill .c{text-align:right;color:var(--muted);font-size:var(--fs-12);font-variant-numeric:tabular-nums}
footer{margin-top:var(--sp-8);padding-top:var(--sp-4);border-top:1px solid var(--line);color:var(--muted);font-size:var(--fs-12);text-align:center}
footer a{color:var(--primary);text-decoration:none}
footer a:hover{text-decoration:underline}
@media (max-width:680px){
  .toolbar{display:grid}
  input[type="search"],select,.check,.act,.btn{width:100%}
  .job{padding:var(--sp-4)}
}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important;transform:none!important}}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div class="brand">
    <h1>🎯 Fresher Job <em>Radar</em></h1>
    <p class="tagline">Strict 0–1 yr Software Engineering &amp; Cyber Security · India · Posted within 60 days</p>
  </div>
  <div class="updated">Updated __UPDATED__</div>
</header>
<section class="stats" id="stats" aria-label="Summary statistics"></section>
<p class="srcs-label">Monitored companies — click to filter</p>
<div class="sources" id="srcs" role="group" aria-label="All monitored companies"></div>
<form class="toolbar" role="search" onsubmit="return false">
  <input id="q" type="search" aria-label="Search by title, company, or location" placeholder="Search title, company, location…">
  <select id="trk" aria-label="Filter by job track">
    <option value="">All tracks</option><option value="swe">Software Eng</option>
    <option value="cyber">Cyber Security</option><option value="other">Other tech</option>
  </select>
  <select id="tier" aria-label="Filter by experience level">
    <option value="">All levels</option><option value="fresher">Fresher (mailed)</option>
    <option value="watch">Watch — verify level</option>
  </select>
  <select id="cmp" aria-label="Filter by company"><option value="">All companies</option></select>
  <label class="check"><input type="checkbox" id="newonly"> New today only</label>
  <label class="check" title="Only roles the latest daily scan still found, newest first"><input type="checkbox" id="latest"> Latest jobs</label>
  <label class="check"><input type="checkbox" id="intern"> Internships only</label>
  <label class="check"><input type="checkbox" id="pri" checked> ⭐ Priority first</label>
</form>
<p class="result-line" id="count"></p>
<div class="jobs" id="list"></div>
<section class="radar" id="radar" aria-label="Tech stack demand across tracked roles"></section>
<footer>daily log · email shows only <b>new</b> fresher roles ·
<a href="https://github.com/Bilalyzr/job-screener">Bilalyzr/job-screener</a></footer>
</div>
<script>
const CUTOFF=Date.now()-60*864e5;
const JOBS=__DATA__.filter(j=>{const d=(j.posted||j.first_seen||"").slice(0,10);return !d||Date.parse(d)>=CUTOFF;}),SOURCES=__SOURCES__,TODAY="__TODAY__";
const $=id=>document.getElementById(id);
const PRIORITY=["mastercard","stripe","visa","paypal"];
[...new Set(JOBS.map(j=>j.company))].sort().forEach(c=>{const o=document.createElement("option");o.textContent=c;$("cmp").appendChild(o);});
const esc=s=>(s||"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
function sources(){
  const counts={};JOBS.forEach(j=>counts[j.company]=(counts[j.company]||0)+1);
  const sel=$("cmp").value;
  $("srcs").innerHTML=SOURCES.map(c=>{
    const n=counts[c]||0;
    const star=PRIORITY.includes(c.toLowerCase())?"⭐ ":"";
    return `<button type="button" class="src ${n?"":"dim"} ${sel===c?"on":""}" data-c="${esc(c)}" title="${n} tracked role${n===1?"":"s"}">${star}${esc(c)} <span class="n">${n}</span></button>`;
  }).join("");
}
function stats(){
  const n={total:JOBS.length,new:JOBS.filter(j=>j.first_seen===TODAY).length,
           fres:JOBS.filter(j=>j.tier!=="watch").length,
           watch:JOBS.filter(j=>j.tier==="watch").length,
           cyber:JOBS.filter(j=>j.track==="cyber").length,
           intern:JOBS.filter(j=>/\\bintern(ship|s)?\\b/i.test(j.title)).length};
  $("stats").innerHTML=[["Tracked",n.total],["New today",n.new,"hl"],["Fresher",n.fres],
                        ["Watch",n.watch],["Cyber",n.cyber],["Internships",n.intern]]
    .map(([k,v,hl])=>`<div class="stat ${hl||""}"><b>${v}</b><span>${k}</span></div>`).join("");
}
const LAST_SCAN=JOBS.reduce((m,j)=>(j.last_seen||"")>m?j.last_seen:m,"");
function render(){
  const q=$("q").value.toLowerCase(),trk=$("trk").value,cmp=$("cmp").value,
        no=$("newonly").checked,tier=$("tier").value,lat=$("latest").checked,
        intOnly=$("intern").checked;
  let js=JOBS.filter(j=>(!trk||j.track===trk)&&(!cmp||j.company===cmp)&&
        (!tier||j.tier===tier)&&(!no||j.first_seen===TODAY)&&
        (!lat||j.last_seen===LAST_SCAN)&&
        (!intOnly||/\\bintern(ship|s)?\\b/i.test(j.title))&&
        (!q||(j.title+j.company+j.location).toLowerCase().includes(q)));
  js.sort((a,b)=>{
    if(lat&&(b.first_seen||"")!==(a.first_seen||""))
      return (b.first_seen||"").localeCompare(a.first_seen||"");
    if($("pri").checked&&!!b.priority!=!!a.priority)return a.priority?-1:1;
    if((a.tier==="watch")!==(b.tier==="watch"))return a.tier==="watch"?1:-1;
    return (b.first_seen||"").localeCompare(a.first_seen||"")||a.company.localeCompare(b.company);});
  $("count").textContent=`Showing ${js.length} of ${JOBS.length} tracked roles`+
    (lat?` — latest scan ${LAST_SCAN.slice(0,16)}, newest first`:"");
  $("list").innerHTML=js.length?js.map(j=>`
   <article class="job ${j.priority?"pri":""}">
    <div class="job-row">
      <div class="job-main">
        <div class="top">
          ${j.first_seen===TODAY?'<span class="badge new">NEW</span>':""}
          ${j.priority?'<span class="badge pri">⭐ PRIORITY</span>':""}
          ${j.tier==="watch"?'<span class="badge watch">VERIFY LEVEL</span>':""}
          ${/\\bintern(ship|s)?\\b/i.test(j.title)?'<span class="badge intern">INTERNSHIP</span>':""}
          <span class="chip ${j.track}">${j.track==="cyber"?"CYBER":j.track==="swe"?"SWE":"TECH"}</span>
          <span class="who">${esc(j.company)} · first seen ${j.first_seen}</span>
        </div>
        <h2 class="t">${esc(j.title)}</h2>
        <p class="meta">📍 ${esc(j.location)} · posted ${esc(j.posted||"n/a")}</p>
      </div>
      <div class="act"><a class="btn" href="${esc(j.url)}" target="_blank" rel="noopener">View &amp; apply →</a></div>
    </div>
    ${j.reqs?`<details><summary>Key requirements</summary><pre>${esc(j.reqs)}</pre></details>`:""}
   </article>`).join("")
   :`<div class="empty"><h2>No jobs match your filters</h2>
     <p>Try a different keyword — or reset the filters to see every tracked role.</p>
     <button class="btn ghost" id="reset" type="button">Reset filters</button></div>`;
  const r=$("reset");
  if(r)r.onclick=()=>{$("q").value="";$("trk").value="";$("tier").value="";
    $("cmp").value="";$("newonly").checked=$("latest").checked=$("intern").checked=false;render();};
  stats();
  sources();
  const ctx=[cmp?`company: ${cmp}`:"",trk?`track: ${trk}`:"",
             tier?`level: ${tier}`:"",no?"new today only":"",
             lat?"latest scan":"",intOnly?"internships only":""]
    .filter(Boolean).join(" · ");
  buildRadar(js,ctx);
}
const SKILLS=[["python","Programming"],["java","Programming"],["javascript","Programming"],["typescript","Programming"],["golang","Programming"],
["sql","Data & Databases"],["machine learning","Data & Databases"],["data structures","CS Fundamentals"],["algorithms","CS Fundamentals"],
["react","Web & APIs"],["spring","Web & APIs"],["rest api","Web & APIs"],["microservices","Web & APIs"],
["aws","Cloud & DevOps"],["azure","Cloud & DevOps"],["gcp","Cloud & DevOps"],["kubernetes","Cloud & DevOps"],["docker","Cloud & DevOps"],["terraform","Cloud & DevOps"],["ci/cd","Cloud & DevOps"],["git","Cloud & DevOps"],["linux","Cloud & DevOps"],
["selenium","Testing & QA"],["pytest","Testing & QA"],["test automation","Testing & QA"],
["owasp","Security"],["siem","Security"],["penetration","Security"],["burp","Security"],["wireshark","Security"],["iso 27001","Security"],["soc 2","Security"],["networking","Security"]];
const STRENGTH=new Set(["Web & APIs","Programming"]);
const ADVICE={"Cloud & DevOps":"start with Docker + one cloud (AWS first) and wire a CI pipeline into a project",
"Security":"your cyber track — OWASP Top 10 hands-on, networking (TCP/IP, TLS) and Linux",
"CS Fundamentals":"keep the daily DSA habit in Python",
"Data & Databases":"SQL joins and aggregations first, then basic ML with scikit-learn",
"Testing & QA":"pytest + Selenium already map to Phase 2 of your prep plan",
"Programming":"deepen Python and stay Java-literate",
"Web & APIs":"already your strength from the internship — maintain it"};
function buildRadar(js,ctx){
  const w=js.filter(j=>j.reqs);
  const nJD=w.length;
  if(!nJD){$("radar").innerHTML=`<h2>📊 Tech stack demand</h2><p class="sub">No requirement text in this view${ctx?" · "+ctx:""}.</p><p class="sub">Clear the filters to see demand across every tracked role.</p>`;return;}
  const corpus=w.map(j=>((j.title||"")+" "+(j.reqs||"")).toLowerCase()).join(" ");
  const rows=SKILLS.map(([s,d])=>{const m=corpus.match(new RegExp("\\\\b"+s+"\\\\b","g"));return{s,d,c:m?m.length:0};}).filter(r=>r.c>0);
  if(!rows.length){$("radar").innerHTML=`<h2>📊 Tech stack demand</h2><p class="sub">${nJD} job description${nJD>1?"s":""} in view${ctx?" · "+ctx:""} — no tracked skills mentioned yet.</p>`;return;}
  const doms={};rows.forEach(r=>doms[r.d]=(doms[r.d]||0)+r.c);
  const order=Object.entries(doms).sort((a,b)=>b[1]-a[1]);
  let h=`<h2>📊 Tech stack demand</h2><p class="sub">${nJD} job description${nJD>1?"s":""} in view${ctx?" · "+ctx:" · full log"} — grows with the daily log</p>`;
  if(nJD>=3){
    const target=order.find(([d])=>!STRENGTH.has(d))||order[0];
    h+=`<div class="focus"><b>🎯 Improve next: ${target[0]}</b> — highest demand (${target[1]} mentions) in this view, outside your current strengths. ${ADVICE[target[0]]||"Keep building fundamentals."}</div>`;
  }
  const maxD=order[0][1];
  order.forEach(([d,tot])=>{
    const srows=rows.filter(r=>r.d===d).sort((a,b)=>b.c-a.c);
    const maxS=srows[0].c;
    h+=`<div class="dom"><div class="dom-h"><span>${d}${STRENGTH.has(d)?' <span class="who">· your strength</span>':""}</span><span class="n">${tot} mentions</span></div><div class="dom-bar"><i style="width:${Math.round(tot/maxD*100)}%"></i></div>`;
    srows.forEach(r=>{h+=`<div class="skill"><span>${r.s}</span><span class="bar"><i style="width:${Math.round(r.c/maxS*100)}%"></i></span><span class="c">${r.c}</span></div>`;});
    h+="</div>";
  });
  $("radar").innerHTML=h;
}
["q","trk","tier","cmp","newonly","latest","intern","pri"].forEach(id=>$(id).addEventListener("input",render));
$("srcs").addEventListener("click",e=>{
  const b=e.target.closest(".src");if(!b)return;
  $("cmp").value=$("cmp").value===b.dataset.c?"":b.dataset.c;
  render();
});
render();
</script>
</body></html>
"""


def load_db():
    dbf = DOCS / "jobs.json"
    if dbf.exists():
        try:
            return json.loads(dbf.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"jobs": []}


def _role_sig(company, title, location=""):
    return re.sub(r"\s+", " ", f"{company}|{title}|{location}".lower()).strip()


def _dedupe_jobs(jobs, seen_sigs=None):
    seen_keys = set()
    sigs = set(seen_sigs or ())
    out = []
    for j in jobs:
        sig = _role_sig(j["company"], j["title"], j.get("location", ""))
        if j["key"] in seen_keys or sig in sigs:
            continue
        seen_keys.add(j["key"])
        sigs.add(sig)
        out.append(j)
    return out


def update_db(db, matched, watch, today, state=None, active_companies=None):
    prev_jobs = db.get("jobs", [])
    by_key = {j["key"]: dict(j) for j in prev_jobs}
    by_sig = {_role_sig(r["company"], r["title"], r.get("location", "")): r
              for r in by_key.values()}
    # one timestamp per run: a role's last_seen is the scan that saw it, so the
    # UI's "Latest jobs" is exactly the latest scan
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # the state file starts a fresh 'first' when a role is re-listed after its
    # old entry expired (30 days) — keep the log's recency in step with it
    for k, rec in by_key.items():
        st = (state or {}).get(k)
        if isinstance(st, dict) and st.get("first", "") > rec.get("first_seen", ""):
            rec["first_seen"] = st["first"]
    for tier, jobs in (("fresher", matched), ("watch", watch)):
        for j in jobs:
            pri = j["company"].lower() in PRIORITY_COMPANIES
            sig = _role_sig(j["company"], j["title"], j.get("location", ""))
            rec = by_key.get(j["key"]) or by_sig.get(sig)
            if rec:
                rec.update(last_seen=stamp, title=j["title"], location=j["location"],
                           url=j["url"], posted=j["posted"], track=j["track"],
                           priority=pri, tier=tier)
                if j.get("desc") and not rec.get("reqs"):
                    rec["reqs"] = extract_requirements(j["desc"])
            else:
                rec = {
                    "key": j["key"], "company": j["company"], "title": j["title"],
                    "location": j["location"], "url": j["url"], "posted": j["posted"],
                    "track": j["track"], "tier": tier,
                    "first_seen": today, "last_seen": stamp,
                    "priority": pri,
                    "reqs": extract_requirements(j.get("desc", "")) if j.get("desc") else "",
                }
                by_key[j["key"]] = rec
                by_sig[sig] = rec
    today_d = date.fromisoformat(today)
    def _recent(rec):
        ref = (rec.get("posted") or rec.get("first_seen") or "")[:10]
        if not ref:
            return True
        try:
            return (today_d - date.fromisoformat(ref)).days <= MAX_POST_AGE_DAYS
        except ValueError:
            return True
    allowed = set(monitored_companies())
    new_jobs = [
        r for r in by_key.values()
        if _recent(r) and r.get("company") in allowed
        and (active_companies is None
             or r.get("company") not in active_companies
             or r.get("last_seen") == stamp)
    ]
    def _snap(items):
        return {r["key"]: {k: v for k, v in r.items() if k != "last_seen"} for r in items}
    if _snap(new_jobs) == _snap(prev_jobs):
        return db, False
    db["jobs"] = new_jobs
    db["updated"] = stamp[:16]
    return db, True


def monitored_companies():
    names = set(GREENHOUSE_BOARDS.values())
    names |= {n.title() for n in PHENOM_SITES}
    names |= set(LEVER_SITES.values())
    names |= set(ASHBY_SITES.values())
    names |= set(SMARTRECRUITERS_SITES.values())
    names.add("PwC")
    return sorted(names)


def write_site(db, today):
    DOCS.mkdir(exist_ok=True)
    (DOCS / "jobs.json").write_text(
        json.dumps(db, indent=1, ensure_ascii=False), encoding="utf-8")
    page = (INDEX_TMPL
            .replace("__DATA__", json.dumps(db["jobs"], ensure_ascii=False))
            .replace("__SOURCES__", json.dumps(monitored_companies(),
                                               ensure_ascii=False))
            .replace("__UPDATED__", db.get("updated", ""))
            .replace("__TODAY__", today))
    (DOCS / "index.html").write_text(page, encoding="utf-8")
    return DOCS / "index.html"


def push_site(today):
    import subprocess
    if not load_notify().get("site", {}).get("push"):
        return "site push: disabled (set site.push=true in mailer.json)"
    for args in (["git", "add", "docs"],
                 ["git", "add", "-f", "screener-state.json"],
                 ["git", "commit", "-m", f"daily log {today}"],
                 ["git", "push"]):
        r = subprocess.run(args, cwd=str(ROOT), capture_output=True,
                           text=True, timeout=120)
        out = (r.stdout or "") + (r.stderr or "")
        if r.returncode != 0 and "nothing to commit" not in out \
                and "nothing added to commit" not in out \
                and "no changes added" not in out:
            return f"site push: FAILED - {out.strip()[:140]}"
    return "site push: ok"


# ------------------------------------------------------------------ pwc -----
def fetch_pwc():
    """PwC recent-jobs RSS: title carries '(City, CC)'; description = full JD."""
    raw = fetch(PWC_RSS, timeout=30).decode("utf-8", "replace")
    jobs = []
    for it in re.findall(r"<item>(.*?)</item>", raw, re.S):
        t = re.search(r"<title>(.*?)</title>", it, re.S)
        l = re.search(r"<link>(.*?)</link>", it, re.S)
        gid = re.search(r"<g:id>(.*?)</g:id>", it, re.S)
        d = re.search(r"<description><!\[CDATA\[(.*?)\]\]></description>", it, re.S)
        if not (t and l):
            continue
        full = htmllib.unescape(t.group(1)).strip()
        m = re.match(r"(.+?)\s*\(([^,()]+,\s*[A-Za-z]{2})\)\s*$", full)
        jobs.append({
            "key": f"pwc:{gid.group(1) if gid else l.group(1).rstrip('/').rsplit('/', 1)[-1]}",
            "company": "PwC",
            "title": (m.group(1).strip() if m else full),
            "location": (m.group(2).strip() if m else ""),
            "url": l.group(1).strip(),
            "posted": "",
            "desc": strip_html(htmllib.unescape(d.group(1))) if d else "",
        })
    return jobs


# ------------------------------------------------------------- pipeline ----
def classify(job):
    t = job["title"]
    if CYBER.search(t):
        return "cyber"
    if SWE.search(t):
        return "swe"
    return "other"


def is_fresher(job):
    """Strict fresher check: explicit title marker, or entry-level language in JD."""
    t = job.get("title") or ""
    if FRESHER_TITLE.search(t):
        return True
    desc = job.get("desc") or ""
    if desc and ENTRY_DESC.search(desc[:6000]):
        return True
    return False


def wants_experience(job):
    """True when the JD asks for more than MAX_YEARS of experience. A range is
    read by its bounds: '0-2 years' is entry-level, '1-3 years' is not."""
    desc = (job.get("desc") or "")[:6000]
    for m in YEARS_SPAN.finditer(desc):
        raw_before = desc[max(0, m.start() - 60):m.start()]
        raw_after = desc[m.end():m.end() + 60]
        context = (re.split(r"[.;\n]", raw_after)[0] + " " +
                   re.split(r"[.;\n]", raw_before)[-1])
        if not re.search(r"experien|\bexp\b", context, re.I):
            continue
        if NOT_A_REQUIREMENT.search(raw_before):
            continue
        low, high = m.group(1), m.group(2)
        low = int(low) if low.isdigit() else _NUM_WORDS[low.lower()]
        high = (int(high) if high.isdigit() else _NUM_WORDS[high.lower()]) if high else low
        if high > MAX_YEARS and low > 0:
            return True
    return False


def is_recent(job):
    """True when the role was posted within MAX_POST_AGE_DAYS (0-2 months)."""
    posted = (job.get("posted") or "")[:10]
    if not posted:
        return True
    try:
        return (date.today() - date.fromisoformat(posted)).days <= MAX_POST_AGE_DAYS
    except ValueError:
        return True


def base_match(job):
    t = job.get("title") or ""
    return (len(t) > 3
            and is_recent(job)
            and INDIA.search(job.get("location") or "")
            and TECH.search(t)
            and not SENIOR.search(t)
            and not EXCLUDE.search(t))


def is_match(job):
    return base_match(job) and is_fresher(job) and not wants_experience(job)


def main():
    today = date.today().isoformat()
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    all_jobs, errors, failed_companies = [], [], set()

    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch_greenhouse, b, c): (b, c)
                for b, c in GREENHOUSE_BOARDS.items()}
        for fu in as_completed(futs):
            b, c = futs[fu]
            try:
                all_jobs += fu.result()
            except Exception as e:
                errors.append(f"greenhouse/{b}: {e}")
                failed_companies.add(c)

    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch_lever, site, c): (site, c)
                for site, c in LEVER_SITES.items()}
        for fu in as_completed(futs):
            site, c = futs[fu]
            try:
                all_jobs += fu.result()
            except Exception as e:
                errors.append(f"lever/{site}: {e}")
                failed_companies.add(c)

    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch_ashby, site, c): (site, c)
                for site, c in ASHBY_SITES.items()}
        for fu in as_completed(futs):
            site, c = futs[fu]
            try:
                all_jobs += fu.result()
            except Exception as e:
                errors.append(f"ashby/{site}: {e}")
                failed_companies.add(c)

    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fetch_smartrecruiters, site, c): (site, c)
                for site, c in SMARTRECRUITERS_SITES.items()}
        for fu in as_completed(futs):
            site, c = futs[fu]
            try:
                all_jobs += fu.result()
            except Exception as e:
                errors.append(f"smartrecruiters/{site}: {e}")
                failed_companies.add(c)

    for name, base in PHENOM_SITES.items():
        try:
            all_jobs += fetch_phenom(name, base)
        except Exception as e:
            errors.append(f"phenom/{name}: {e}")
            failed_companies.add(name.title())

    try:
        all_jobs += fetch_pwc()
    except Exception as e:
        errors.append(f"pwc: {e}")
        failed_companies.add("PwC")

    matched = [j for j in all_jobs if j.get("title") and is_match(j)]

    # enrich greenhouse and smartrecruiters matches with full JD text
    detail_futs = []
    with ThreadPoolExecutor(max_workers=6) as ex:
        for j in matched:
            if j["key"].startswith("gh:"):
                board = [b for b, c in GREENHOUSE_BOARDS.items()
                         if c == j["company"]][0]
                detail_futs.append(ex.submit(greenhouse_detail, board, j))
            elif j["key"].startswith("sr:"):
                site = [s for s, c in SMARTRECRUITERS_SITES.items()
                        if c == j["company"]][0]
                detail_futs.append(ex.submit(smartrecruiters_detail, site, j))
        for fu in as_completed(detail_futs):
            fu.result()

    # drop roles whose full JD turns out to ask for more than MAX_YEARS
    matched = [j for j in matched if not wants_experience(j)]

    # watch tier: India tech roles without an explicit fresher marker.
    # Logged in the UI (never mailed); the JD check drops roles asking for
    # more than MAX_YEARS and can promote genuinely entry-level JDs into the
    # fresher (mailed) tier.
    watch = [j for j in all_jobs
             if j.get("title") and base_match(j) and not is_fresher(j)
             and j["key"] not in {m["key"] for m in matched}]
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = []
        for j in watch[:60]:
            if j["key"].startswith("gh:"):
                board = next(b for b, c in GREENHOUSE_BOARDS.items()
                             if c == j["company"])
                futs.append(ex.submit(greenhouse_detail, board, j))
            elif j["key"].startswith("sr:"):
                site = next(s for s, c in SMARTRECRUITERS_SITES.items()
                            if c == j["company"])
                futs.append(ex.submit(smartrecruiters_detail, site, j))
        for f in as_completed(futs):
            f.result()
    promoted, kept = [], []
    for j in watch:
        if wants_experience(j):
            continue
        (promoted if is_fresher(j) else kept).append(j)
    matched = _dedupe_jobs(matched + promoted)
    watch = _dedupe_jobs(kept, {_role_sig(j["company"], j["title"], j.get("location", ""))
                               for j in matched})
    near_miss = watch[:6]

    for j in matched + watch:
        j["track"] = classify(j)

    # state / diff
    state = {}
    if STATE_FILE.exists():
        try:
            state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            state = {}
    for j in matched:
        k = j["key"]
        if k not in state:
            state[k] = {"first": today, "title": j["title"]}
            j["is_new"] = True
        else:
            j["is_new"] = False
        state[k]["last"] = today
    horizon = date.today().toordinal() - 30
    state = {k: v for k, v in state.items()
             if not (isinstance(v, dict) and "last" in v)   # keep markers (last_mail, mailed)
             or date.fromisoformat(v["last"]).toordinal() >= horizon}
    STATE_FILE.write_text(json.dumps(state, indent=1), encoding="utf-8")

    # skill radar over matched JD text
    corpus = " ".join(j.get("desc", "") + " " + j["title"] for j in matched).lower()
    radar = sorted(((s, len(re.findall(rf"\b{re.escape(s)}\b", corpus))) for s in SKILL_RADAR),
                   key=lambda x: -x[1])
    radar = [(s, c) for s, c in radar if c > 0][:12]

    # report
    def block(jobs):
        lines = []
        for j in sorted(jobs, key=lambda x: (not x["is_new"],
                                             x["company"].lower() not in PRIORITY_COMPANIES,
                                             x["company"])):
            tag = "🆕 NEW" if j["is_new"] else "still open"
            lines.append(f"### {j['title']}\n")
            lines.append(f"- **Company:** {j['company']}  |  **Location:** {j['location']}")
            lines.append(f"- **Posted:** {j['posted'] or 'n/a'}  |  **Status:** {tag}")
            lines.append(f"- **Apply:** {j['url']}")
            if j.get("desc"):
                lines.append(f"- **Key requirements:**\n{extract_requirements(j['desc'])}")
            lines.append("")
        return "\n".join(lines)

    new_cyber = [j for j in matched if j["track"] == "cyber" and j["is_new"]]
    new_swe = [j for j in matched if j["track"] == "swe" and j["is_new"]]
    new_other = [j for j in matched if j["track"] == "other" and j["is_new"]]
    open_cyber = [j for j in matched if j["track"] == "cyber" and not j["is_new"]]
    open_swe = [j for j in matched if j["track"] == "swe" and not j["is_new"]]

    rep = ["# 🎯 Fresher SWE & Cyber Security Jobs — Daily Report",
           f"**Date:** {today}   |  **Generated:** {now}",
           f"**Sources:** {len(GREENHOUSE_BOARDS)} Greenhouse boards + "
           f"{len(PHENOM_SITES)} Phenom sites + {len(LEVER_SITES)} Lever boards + "
           f"{len(ASHBY_SITES)} Ashby boards + {len(SMARTRECRUITERS_SITES)} SmartRecruiters boards  |  "
           f"**Total postings scanned:** {len(all_jobs)}  |  "
           f"**India fresher-tech matches:** {len(matched)} "
           f"({len(new_cyber)+len(new_swe)+len(new_other)} new)\n"]
    if errors:
        rep.append(f"> ⚠️ Source errors today: {'; '.join(errors)}\n")
    rep.append("---\n## 🛡️ Cyber Security — NEW\n" + (block(new_cyber) or "_None today._\n"))
    rep.append("\n## 💻 Software Engineering — NEW\n" + (block(new_swe) or "_None today._\n"))
    if new_other:
        rep.append("\n## 🔧 Other tech fresher roles — NEW\n" + block(new_other))
    rep.append("\n## 📌 Still open from earlier\n")
    rep.append("### Cyber Security\n" + (block(open_cyber) or "_None._\n"))
    rep.append("### Software Engineering\n" + (block(open_swe) or "_None._\n"))
    if near_miss:
        rep.append("\n## 🔍 Near-miss (no explicit fresher marker — open link to verify)\n")
        rep += [f"- {j['company']} — {j['title']} — {j['location']} — {j['url']}"
                for j in near_miss]
    rep.append("\n## 📊 Tech-stack radar (mentions across today's matches)\n")
    if radar:
        rep.append("| Skill | Mentions |\n|---|---|")
        rep += [f"| {s} | {c} |" for s, c in radar]
    else:
        rep.append("_No matches today to build radar from._")
    rep.append("\n---\n_Tips: apply within 48h of posting; keep transcript ready; "
               "verify each role's eligibility windows before applying._\n")

    out = REPORTS / f"{today}.md"
    out.write_text("\n".join(rep), encoding="utf-8")
    (REPORTS / "latest.md").write_text("\n".join(rep), encoding="utf-8")
    today_d = date.fromisoformat(today)
    for md in REPORTS.glob("*.md"):
        if md.name == "latest.md":
            continue
        try:
            if (today_d - date.fromisoformat(md.stem)).days > MAX_POST_AGE_DAYS:
                md.unlink()
        except ValueError:
            pass

    # ---- UI: cumulative job log (docs/index.html) — every mailed job lands here
    db = load_db()
    try:
        active = set(monitored_companies()) - failed_companies
        db, db_changed = update_db(db, matched, watch, today, state, active)
        if db_changed or not (DOCS / "index.html").exists():
            idx = write_site(db, today)
            print(f"[screener] ui: {idx} (fresher={len(matched)} watch={len(watch)})")
        else:
            print(f"[screener] ui: unchanged (fresher={len(matched)} watch={len(watch)})")
    except Exception as e:
        print(f"[screener] ui failed: {e}")

    # ---- deliver: NEW jobs only; explicit "no new jobs" mail otherwise
    mailed = state.get("mailed") if isinstance(state.get("mailed"), dict) else {}
    mailed_sigs = state.get("mailed_sigs") if isinstance(state.get("mailed_sigs"), dict) else {}
    db_mailed_sigs = {_role_sig(r["company"], r["title"], r.get("location", ""))
                      for r in db.get("jobs", []) if r.get("key") in mailed}
    # mail-worthy = never mailed (by key or role signature) AND first seen within 3 days
    _recent = date.today().toordinal() - 3

    def _mailworthy(j):
        sig = _role_sig(j["company"], j["title"], j.get("location", ""))
        if j["key"] in mailed or sig in mailed_sigs or sig in db_mailed_sigs:
            return False
        st = state.get(j["key"])
        first = st.get("first") if isinstance(st, dict) else None
        try:
            return first is None or date.fromisoformat(first).toordinal() >= _recent
        except Exception:
            return True

    new_jobs = [j for j in matched if _mailworthy(j)]
    if new_jobs:
        lines = [f"NEW FRESHER JOBS - {today}", ""]
        for track, label in (("cyber", "Cyber Security"),
                             ("swe", "Software Engineering"),
                             ("other", "Other tech fresher roles")):
            tjs = [j for j in new_jobs if j["track"] == track]
            if not tjs:
                continue
            lines.append(f"== {label} ==")
            for j in tjs:
                star = "  [PRIORITY]" if j["company"].lower() in PRIORITY_COMPANIES else ""
                if INTERN.search(j["title"]):
                    star += "  [INTERNSHIP]"
                lines.append(f"* {j['company']} - {j['title']}{star}")
                lines.append(f"  {j['location']} | posted {j['posted'] or 'n/a'}")
                lines.append(f"  {j['url']}")
                if j.get("desc"):
                    lines.append(extract_requirements(j["desc"]))
            lines.append("")
        lines.append(f"-- \n{len(matched)} role(s) tracked in total. "
                     f"Full log: docs/index.html in the job-screener repo.")
        body = "\n".join(lines)
        n_int = sum(1 for j in new_jobs if INTERN.search(j["title"]))
        subject = (f"NEW fresher jobs - {len(new_jobs)} found"
                   + (f" (incl. {n_int} internship)" if n_int else "")
                   + f" - {today}")
    else:
        body = (f"No new fresher jobs available today ({today}).\n\n"
                f"Still being tracked: {len(matched)} role(s) from earlier days "
                f"(view them in the UI: docs/index.html).\n"
                f"Keep prepping - new postings usually drop Mon-Wed.")
        subject = f"No new fresher jobs today - {today}"
    if "--no-mail" in sys.argv:
        print("[screener] mail skipped (--no-mail)")
    elif not new_jobs and state.get("last_mail") == today:
        # already notified today and nothing unmailed — stay quiet
        print("[screener] email: sent earlier today (skipping duplicate)")
    else:
        try:
            result = send_email(subject, body)
            print("[screener]", result)
            if result.startswith("email: sent"):
                state["last_mail"] = today
                horizon = date.today().toordinal() - 30
                state["mailed"] = {k: v for k, v in mailed.items()
                                   if date.fromisoformat(v).toordinal() >= horizon}
                sig_horizon = date.today().toordinal() - MAX_POST_AGE_DAYS
                state["mailed_sigs"] = {k: v for k, v in mailed_sigs.items()
                                        if date.fromisoformat(v).toordinal() >= sig_horizon}
                for j in new_jobs:
                    state["mailed"][j["key"]] = today
                    state["mailed_sigs"][_role_sig(j["company"], j["title"], j.get("location", ""))] = today
                STATE_FILE.write_text(json.dumps(state, indent=1),
                                      encoding="utf-8")
        except Exception as e:
            print(f"[screener] email failed: {e}")
        try:
            print("[screener]", send_telegram(body))
        except Exception as e:
            print(f"[screener] telegram failed: {e}")
    if "--no-push" in sys.argv:
        print("[screener] site push skipped (--no-push)")
    else:
        try:
            print("[screener]", push_site(today))
        except Exception as e:
            print(f"[screener] site push failed: {e}")

    print(f"[screener] scanned={len(all_jobs)} matched={len(matched)} "
          f"new={len(new_cyber)+len(new_swe)+len(new_other)} "
          f"errors={len(errors)}")
    print(f"[screener] report: {out}")
    for j in matched:
        mark = "*" if j["is_new"] else " "
        print(f" {mark} [{j['track']:5}] {j['company']:12} {j['title'][:60]} | {j['location'][:40]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
