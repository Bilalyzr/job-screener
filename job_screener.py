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

import hashlib
import json
import re
import html as htmllib
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, date, timedelta, timezone
from email.utils import parsedate_to_datetime
from http.cookiejar import CookieJar
from pathlib import Path
import urllib.parse

IST = timezone(timedelta(hours=5, minutes=30), "IST")
DAILY_HEARTBEAT_IST = (5, 50)  # earliest IST time for "No new jobs" digest (6:00 AM window)


def now_ist():
    return datetime.now(IST)


def today_ist():
    return now_ist().date()


def ts_to_ist_date(ts):
    return datetime.fromtimestamp(ts, tz=IST).date().isoformat()

ROOT = Path(__file__).resolve().parent
REPORTS = ROOT / "daily-reports"
STATE_FILE = ROOT / "screener-state.json"
REPORTS.mkdir(exist_ok=True)

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")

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
    "pingidentity": "Ping Identity",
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
GOV_PRIORITY = {"cert-in", "c-dac", "dic / digital india", "nic / nicsi",
                "sets chennai", "tnega (tn e-gov)", "elcot (tn govt)"}
DOCS = ROOT / "docs"
# PwC global careers publishes a recent-jobs RSS feed (full JDs included)
PWC_RSS = "https://careers.pwc.com/sitemap-index.xml"

# ------------------------------------------------------------- filters -----
INDIA = re.compile(r"\b(india|bangalore|bengaluru|hyderabad|chennai|pune|mumbai|"
                   r"gurugram|gurgaon|noida|mohali|ahmedabad|kolkata|delhi|"
                   r"kochi|trivandrum|thiruvananthapuram|coimbatore|jaipur|indore|"
                   r"nagpur|bhubanesh?war|mysor?e|mysuru|chandigarh|mangalor?e|"
                   r"mangaluru|visakhapatnam|vadodara)\b", re.I)
FRESHER_TITLE = re.compile(
    r"(\bintern(ship|s)?\b|graduate|trainee|campus|fresher|new grad|university|"
    r"entry[ -]level|apprentice|\bjunior\b|\bjr\.?\b|early\s+career|\bco-?op\b|"
    r"(sde|swe|sdet|engineer|developer|analyst|scientist)\s*[- ]?(i|1|l1)\b|"
    r"associate\s+(?:software\s+|security\s+|cyber\s+|qa\s+|cloud\s+|systems?\s+|"
    r"data\s+|platform\s+|backend\s+|frontend\s+|full.?stack\s+)?"
    r"(analyst|engineer|developer|consultant))", re.I)
ENTRY_DESC = re.compile(
    r"(entry[ -]level|fresher|recent graduate|new graduate|"
    r"(?:0|1)\s*[-\u2013to]+\s*[12]\s+(?:years?|yrs?)|"
    r"(?:up\s*to|max(?:imum)?(?:\s+of)?)\s*[12]\s+(?:years?|yrs?)|"
    r"\b1\s*\+?\s*(?:year|yr)s?\s+(?:of\s+)?(?:[\w-]+\s+){0,4}experien|"
    r"\bminimum\s+(?:of\s+)?[01]\s*\+?\s*(?:year|yr)s?\s+(?:of\s+)?experien|"
    r"currently\s+(pursuing|enrolled)|"
    r"final year|penultimate|graduat(?:e|ing)\s+(?:in\s+)?202[5-8]|"
    r"class\s+of\s+202[5-8]|no\s+prior\s+experience)", re.I)
# strict 0-2: a role asking for more than this many years of experience is out
MAX_YEARS = 2
# only include roles posted within the last 15 days (45 days for slower govt cycles)
MAX_POST_AGE_DAYS = 15
GOV_MAX_POST_AGE_DAYS = 45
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
CYBER = re.compile(r"(security|cyber|\bsoc\b|appsec|devsecops|grc|vulnerab|threat|"
                   r"penetration|identity|infosec|red team|blue team|incident response|"
                   r"malware|\biam\b)", re.I)
SWE = re.compile(r"(software|sde|swe|backend|frontend|full.?stack|developer|"
                 r"programmer|application developer|android|ios|mobile|react\s+native|"
                 r"embedded|firmware|platform\s+engineer|systems?\s+engineer|"
                 r"devops|site reliability|\bsre\b|"
                 r"(?:ai|ml|machine\s+learning)\s+engineer)", re.I)
TECH = re.compile(rf"(?:{SWE.pattern}|{CYBER.pattern})", re.I)
SENIOR = re.compile(r"(senior|\bsr\b|staff|principal|manager|director|\blead\b|"
                    r"architect|head of|\bvp\b|president|supervisor|superintendent|"
                    r"\b(ii|iii|iv|v|vi)\b|\bl\s?[2-9]\b|"
                    r"\b(?:sde|swe|sdet|engineer|developer|analyst|scientist|level)"
                    r"\s*[- ]?(?:[2-9]|ii|iii|iv|v|vi)\b)", re.I)
EXCLUDE = re.compile(r"(account executive|\bsales\b|business development|\bmarketing\b|"
                     r"recruit(er|ing)|customer success|solutions? architect|"
                     r"pre.?sales|partner |executive assistant|secretary|"
                     r"data\s+center\s+security|physical\s+security|"
                     r"power\s*bi|power\s+platform|pega|mulesoft|creatio|"
                     r"sfdc|salesforce|\bsap\b|workday|servicenow|"
                     r"computerized\s+system\s+validation|contact\s+cent(?:re|er)|"
                     r"compliance\s+specialist|finance\s+transformation|"
                     r"supply\s+chain\s+analytics|data\s+science\s+consultant|"
                     r"consultant\s+data\s+science)", re.I)
GOV_TECH = re.compile(
    rf"(?:{TECH.pattern}|\b(?:computer\s+science|cs/it|\bit\b|information\s+technology|"
    r"network\s+engineer|cloud|ai/ml|devops|data\s+analytics|project\s+engineer|"
    r"project\s+associate|project\s+scientist|junior\s+research\s+fellow|\bjrf\b|"
    r"scientist\s*[-'\"]?\s*b|scientist/engineer|cryptology|hardware\s+security|"
    r"quantum\s+security|technical\s+assistant|executive[- ]it|database\s+admin)\b)", re.I)
EXP_0_1 = re.compile(
    r"\b(?:0\s*[-\u2013to]+\s*1|up\s*to\s*1|max(?:imum)?\s*1|1)\s*\+?\s*(?:year|yr)s?\b", re.I)
GOV_EXCLUDE = re.compile(
    r"(account\s+officer|accounts?\s+officer|medical\s+officer|nurse|pharmacist|"
    r"fireman|stenographer|driver|multi-tasking|\bmts\b|hindi\s+officer|rajbhasha|"
    r"procurement\s+consultant|video\s+editor|graphic\s+designer|content\s+writer|"
    r"language\s+expert|finance|chief\s+human\s+resource|\bchro\b|engagement\s+manager|"
    r"state\s+coordinator|accounts|hospital|librar|industrial\s+engineering|"
    r"civil|mechanical|chemical|metallurg)", re.I)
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
def fetch(url, rng=None, timeout=25, retries=2, data=None, headers=None, opener=None):
    hdrs = {"User-Agent": UA}
    if headers:
        hdrs.update(headers)
    if rng:
        hdrs["Range"] = f"bytes=0-{rng}"
    req = urllib.request.Request(url, data=data, headers=hdrs)
    last: Exception = RuntimeError(f"failed to fetch {url}")
    for attempt in range(retries + 1):
        try:
            open_fn = opener.open if opener else urllib.request.urlopen
            with open_fn(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (400, 401, 403, 404, 410):
                raise
            if e.code == 429 and attempt < retries:
                time.sleep(1.5 * (attempt + 1))
        except Exception as e:  # noqa: BLE001 - one bad source must not kill run
            last = e
    raise last


def _cookie_opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _extract_jsonld_job(raw_html):
    """Return the first schema.org JobPosting dict found in an HTML document."""
    for b in re.findall(
            r'<script[^>]+type="application/ld(?:\+|&#x2[Bb];|&#43;)json"[^>]*>(.*?)</script>',
            raw_html, re.S | re.I):
        try:
            d = json.loads(b)
        except Exception:
            continue
        if isinstance(d, dict) and d.get("@type") == "JobPosting":
            return d
        if isinstance(d, list):
            for item in d:
                if isinstance(item, dict) and item.get("@type") == "JobPosting":
                    return item
    return None


def strip_html(text):
    text = htmllib.unescape(text or "")
    text = re.sub(r"<(br|/p|/li|/h\d)[^>]*>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n+", "\n", text)
    return text.strip()


def extract_requirement_points(desc_text, max_points=6, limit=900):
    """Extract concise bullet points from a cleaned JD text."""
    if not (desc_text or "").strip():
        return ["(see posting link for full requirements)"]
    m = SECTION_MARKERS.search(desc_text)
    seg = desc_text[m.start():] if m else desc_text
    seg = re.split(r"(corporate security responsibility|equal opportunity|"
                   r"privacy notice|eeo )", seg, flags=re.I)[0]
    raw_lines = [l.strip(" \t\r•-\u2013\u2022*") for l in seg.split("\n")]
    points = [l for l in raw_lines if 20 < len(l) < 260]
    if not points:
        flat = re.sub(r"\s+", " ", seg).strip()
        chunks = [c.strip(" \t•-\u2013*") for c in re.split(r"(?<=[.;])\s+", flat)]
        points = [c for c in chunks if len(c) > 20]
    out, used = [], 0
    for p in points:
        p = p[:220].rstrip(" ,;:") + ("…" if len(p) > 220 else "")
        if used + len(p) > limit and out:
            break
        out.append(p)
        used += len(p)
        if len(out) >= max_points:
            break
    return out or ["(see posting link for full requirements)"]


def extract_requirements(desc_text, limit=900):
    """Pull the requirements-ish section out of a cleaned JD text."""
    pts = extract_requirement_points(desc_text, max_points=8, limit=limit)
    return "\n".join(f"    - {b}" for b in pts)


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
            "posted": (ts_to_ist_date(created / 1000)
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
    jobs, seen_ids = [], set()
    idx = fetch(f"{base}/sitemap_index.xml").decode("utf-8", "replace")
    maps = re.findall(r"<loc>([^<]+sitemap\d+\.xml)</loc>", idx)
    urls = re.findall(r"<loc>([^<]+/job/[^<]+)</loc>", idx) if not maps else []
    for sm in maps:
        xml = fetch(sm).decode("utf-8", "replace")
        urls += re.findall(r"<loc>([^<]+/job/[^<]+)</loc>", xml)
    # pre-filter on URL slug to avoid fetching all pages
    for u in urls:
        jid = u.split("/job/")[1].split("/")[0]
        slug = u.rsplit("/job/", 1)[1].split("/", 1)[1] if "/job/" in u else ""
        norm = slug.replace("-", " ").lower()
        if jid not in seen_ids and TECH.search(norm) and not SENIOR.search(norm):
            seen_ids.add(jid)
            jobs.append({"key": f"ph:{jid}",
                         "company": site_name.title(), "title": "",
                         "location": "", "url": u, "posted": "",
                         "desc": "", "_fetch": True})
    if site_name.lower() == "mastercard":
        for frm in range(0, 60, 10):
            try:
                sr_html = fetch(
                    f"{base}/search-results?keywords=&p=ChIJkbeSa_BfYzARphNChaFPjNc&location=India&from={frm}&s=1",
                    timeout=20, retries=1,
                ).decode("utf-8", "replace")
                m = re.search(r"phApp\.ddo\s*=\s*(\{.*?\});", sr_html, re.S)
                if not m:
                    break
                batch = ((json.loads(m.group(1)).get("eagerLoadRefineSearch") or {}).get("data") or {}).get("jobs") or []
                if not batch:
                    break
                for item in batch:
                    jid = str(item.get("reqId") or item.get("jobId") or "")
                    title = item.get("title") or ""
                    if not jid or jid in seen_ids or not title:
                        continue
                    if not (TECH.search(title) and not SENIOR.search(title) and not EXCLUDE.search(title)):
                        continue
                    seen_ids.add(jid)
                    slug = re.sub(r"[^A-Za-z0-9]+", "-", title).strip("-")
                    loc = item.get("cityStateCountry") or item.get("location") or ""
                    if isinstance(item.get("multi_location"), list) and item["multi_location"]:
                        loc = "; ".join(dict.fromkeys([loc, *item["multi_location"]])) if loc else "; ".join(item["multi_location"])
                    jobs.append({
                        "key": f"ph:{jid}",
                        "company": site_name.title(),
                        "title": title,
                        "location": loc,
                        "url": f"{base}/job/{jid}/{slug}",
                        "posted": (item.get("postedDate") or "")[:10],
                        "desc": strip_html(item.get("descriptionTeaser") or ""),
                    })
            except Exception:
                break
    def detail(j):
        try:
            raw = fetch(j["url"], rng=180000).decode("utf-8", "replace")
            for b in re.findall(
                    r'<script type="application/ld\+json">(.*?)</script>', raw, re.S):
                try:
                    d = json.loads(b)
                except Exception:
                    continue
                if isinstance(d, dict) and d.get("@type") == "JobPosting":
                    j["title"] = d.get("title", "") or j["title"]
                    jl = d.get("jobLocation", [])
                    jl = jl if isinstance(jl, list) else [jl]
                    loc = "; ".join(
                        f"{l.get('address', {}).get('addressLocality','')}, "
                        f"{l.get('address', {}).get('addressCountry','')}".strip(", ")
                        for l in jl if isinstance(l, dict))
                    if loc:
                        j["location"] = loc
                    if d.get("datePosted"):
                        j["posted"] = d["datePosted"][:10]
                    if d.get("description"):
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


def send_email(subject, body, html_body=None):
    import smtplib
    from email.message import EmailMessage
    cfg = load_notify().get("email", {})
    sender, pw, to = cfg.get("sender"), cfg.get("app_password"), cfg.get("recipient")
    if not (sender and pw and to):
        return "email: not configured (fill mailer.json)"
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, sender, to
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=30) as s:
        s.starttls()
        s.login(sender, pw)
        s.send_message(msg)
    return f"email: sent to {to}"


def build_digest_email(today, new_jobs, gov_new, total_priv, total_gov):
    """Build structured plain-text and HTML email digests."""
    all_new = new_jobs + gov_new
    priv_url = "https://bilalyzr.github.io/job-screener/"
    gov_url = "https://bilalyzr.github.io/job-screener/gov.html"
    e = lambda s: htmllib.escape(str(s or ""), quote=True)

    sections = []
    for track, label in (("cyber", "Cyber Security"),
                         ("swe", "Software Engineering"),
                         ("other", "Other Tech Fresher Roles")):
        items = [j for j in new_jobs if j.get("track") == track]
        if items:
            sections.append((label, items, "#2563eb"))
    if gov_new:
        sections.append(("Government & Tamil Nadu (SWE & Cyber)", gov_new, "#059669"))

    if not all_new:
        subject = f"[HirePulse] No new fresher jobs today - {today}"
        body = (
            f"HirePulse Daily Digest — {today}\n"
            f"{'=' * 40}\n\n"
            f"No new fresher jobs found today.\n\n"
            f"Currently Tracked:\n"
            f"  - Private Sector: {total_priv} role(s) -> {priv_url}\n"
            f"  - Government & Tamil Nadu: {total_gov} role(s) -> {gov_url}\n\n"
            f"Keep prepping — new postings usually drop Mon-Wed."
        )
        html_body = f"""<!doctype html><html><body style="margin:0;padding:24px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
<div style="max-width:620px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
  <div style="background:#0f172a;padding:20px 24px;color:#f8fafc;">
    <div style="font-size:20px;font-weight:700;letter-spacing:-0.01em;">🎯 Hire<span style="color:#f59e0b;">Pulse</span></div>
    <div style="font-size:13px;color:#94a3b8;margin-top:4px;">Daily Job Digest · {e(today)}</div>
  </div>
  <div style="padding:24px;">
    <p style="margin:0 0 12px;font-size:15px;font-weight:600;color:#0f172a;">No new fresher openings today.</p>
    <p style="margin:0 0 18px;font-size:14px;line-height:1.55;color:#475569;">Your tracker is up to date and actively monitoring private product boards and Indian / Tamil Nadu government portals:</p>
    <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:14px 16px;font-size:13px;color:#334155;line-height:1.7;">
      <div>• <strong>Private Sector:</strong> {total_priv} active role(s) tracked</div>
      <div>• <strong>Government &amp; Tamil Nadu:</strong> {total_gov} active role(s) tracked</div>
    </div>
    <div style="margin-top:18px;">
      <a href="{priv_url}" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-size:13px;font-weight:600;padding:9px 16px;border-radius:6px;margin-right:8px;">Open Private Board →</a>
      <a href="{gov_url}" style="display:inline-block;background:#0f172a;color:#ffffff;text-decoration:none;font-size:13px;font-weight:600;padding:9px 16px;border-radius:6px;">Open Govt Board →</a>
    </div>
  </div>
  <div style="background:#f8fafc;border-top:1px solid #e2e8f0;padding:12px 24px;font-size:12px;color:#64748b;">
    Tip: new postings typically drop Mon–Wed. Keep your resume &amp; prep plan ready.
  </div>
</div></body></html>"""
        return subject, body, html_body

    n_int = sum(1 for j in all_new if INTERN.search(j["title"]))
    subject = (f"[HirePulse] NEW fresher jobs - {len(all_new)} found"
               + (f" (incl. {n_int} internship)" if n_int else "")
               + f" - {today}")

    txt_lines = [f"HirePulse — NEW FRESHER JOBS ({today})", "=" * 46, ""]
    sec_blocks = []
    for label, items, accent in sections:
        txt_lines.append(f"== {label} ({len(items)}) ==")
        cards_html = []
        for idx, j in enumerate(items, 1):
            is_pri = j["company"].lower() in PRIORITY_COMPANIES or j["company"].lower() in GOV_PRIORITY
            is_int = bool(INTERN.search(j["title"]))
            tags = []
            if is_pri:
                tags.append("[PRIORITY]")
            if is_int:
                tags.append("[INTERNSHIP]")
            tag_str = ("  " + " ".join(tags)) if tags else ""
            pts = extract_requirement_points(j.get("desc", ""))

            txt_lines.append(f"{idx}. {j['company'].upper()} — {j['title']}{tag_str}")
            txt_lines.append(f"   Location: {j.get('location') or 'India'} | Posted: {j.get('posted') or 'n/a'}")
            txt_lines.append(f"   Apply: {j['url']}")
            txt_lines.append("   Key Requirements:")
            for p in pts:
                txt_lines.append(f"     - {p}")
            txt_lines.append("")

            badges_html = ""
            if is_pri:
                badges_html += '<span style="display:inline-block;background:#fef3c7;color:#92400e;border:1px solid #fcd34d;font-size:10px;font-weight:700;padding:2px 7px;border-radius:999px;margin-left:6px;vertical-align:middle;">★ PRIORITY</span>'
            if is_int:
                badges_html += '<span style="display:inline-block;background:#dbeafe;color:#1e40af;border:1px solid #93c5fd;font-size:10px;font-weight:700;padding:2px 7px;border-radius:999px;margin-left:6px;vertical-align:middle;">INTERNSHIP</span>'

            li_html = "".join(
                f'<li style="margin:0 0 5px;color:#334155;font-size:13px;line-height:1.5;">{e(p)}</li>'
                for p in pts
            )
            cards_html.append(f"""
      <div style="background:#f8fafc;border:1px solid #e2e8f0;border-left:4px solid {accent};border-radius:8px;padding:15px 18px;margin-bottom:14px;">
        <div style="font-size:13px;color:#475569;margin-bottom:4px;">
          <strong style="color:#0f172a;font-size:14px;">{e(j['company'])}</strong>{badges_html}
        </div>
        <div style="font-size:16px;font-weight:700;color:#0f172a;line-height:1.35;margin-bottom:4px;">{e(j['title'])}</div>
        <div style="font-size:12px;color:#64748b;margin-bottom:10px;">📍 {e(j.get('location') or 'India')} &nbsp;·&nbsp; Posted {e(j.get('posted') or 'n/a')}</div>
        <div style="font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.05em;color:#475569;margin:8px 0 5px;">Key Requirements</div>
        <ul style="margin:0 0 12px;padding-left:18px;">{li_html}</ul>
        <a href="{e(j['url'])}" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;font-size:13px;font-weight:600;padding:8px 14px;border-radius:6px;">View &amp; Apply →</a>
      </div>""")

        sec_blocks.append(f"""
    <div style="margin-bottom:22px;">
      <div style="font-size:13px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:#1e293b;border-bottom:2px solid #e2e8f0;padding-bottom:6px;margin-bottom:12px;">
        {e(label)} <span style="color:#64748b;font-weight:600;">({len(items)})</span>
      </div>
      {''.join(cards_html)}
    </div>""")

    txt_lines.append(f"--\nTracked: {total_priv} Private ({priv_url}) | {total_gov} Government ({gov_url})")
    body = "\n".join(txt_lines)

    html_body = f"""<!doctype html><html><body style="margin:0;padding:24px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;color:#0f172a;">
<div style="max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:12px;overflow:hidden;">
  <div style="background:#0f172a;padding:20px 24px;color:#f8fafc;">
    <div style="font-size:21px;font-weight:700;letter-spacing:-0.01em;">🎯 Hire<span style="color:#f59e0b;">Pulse</span></div>
    <div style="font-size:13px;color:#94a3b8;margin-top:4px;">{len(all_new)} new fresher / 0–2 yr match(es) &nbsp;·&nbsp; {e(today)}</div>
  </div>
  <div style="padding:22px 24px 8px;">
    {''.join(sec_blocks)}
  </div>
  <div style="background:#f8fafc;border-top:1px solid #e2e8f0;padding:14px 24px;font-size:12px;color:#475569;line-height:1.6;">
    <strong>Tracked Totals:</strong> {total_priv} Private · {total_gov} Government &nbsp;|&nbsp;
    <a href="{priv_url}" style="color:#2563eb;text-decoration:none;font-weight:600;">Private Board</a> &nbsp;·&nbsp;
    <a href="{gov_url}" style="color:#2563eb;text-decoration:none;font-weight:600;">Government Board</a>
  </div>
</div></body></html>"""
    return subject, body, html_body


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
<title>__TITLE__</title>
<link rel="icon" type="image/svg+xml" href="favicon.svg">
<style>
:root{
  color-scheme:dark;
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
.ico{width:14px;height:14px;flex-shrink:0;display:inline-block;vertical-align:-2px}
.ico-star{color:var(--accent)}
.brand{display:flex;align-items:center;gap:14px}
.brand-logo{width:44px;height:44px;flex-shrink:0;border-radius:11px;box-shadow:0 8px 20px -4px rgba(0,0,0,.6),0 0 22px rgba(245,183,59,.10)}
.brand-text{min-width:0}
.brand h1{font-size:var(--fs-28);font-weight:700;letter-spacing:-.025em;line-height:1.15}
.brand h1 em{
  background:linear-gradient(135deg,#fde68a,#f59e0b);
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;font-style:normal;
}
.tagline{font-size:var(--fs-13);color:var(--muted);margin-top:4px}
.header-right{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.sector-nav{
  display:inline-flex;background:var(--surface);border:1px solid var(--line);
  border-radius:999px;padding:3px;gap:3px;box-shadow:inset 0 1px 0 rgba(255,255,255,.04);
}
.sector-tab{
  display:inline-flex;align-items:center;gap:6px;min-height:30px;padding:0 13px;
  border-radius:999px;text-decoration:none;color:var(--muted);border:1px solid transparent;
  font-size:var(--fs-12);font-weight:600;transition:all .15s ease;white-space:nowrap;
}
.sector-tab:hover{color:var(--text)}
.sector-tab.on{
  background:var(--primary-soft);color:#eff6ff;border-color:rgba(96,165,250,.45);
  box-shadow:0 0 12px rgba(96,165,250,.15);
}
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
.agent-btn{
  display:inline-flex;align-items:center;gap:7px;min-height:36px;padding:0 14px;
  border-radius:999px;border:1px solid rgba(245,183,59,.45);cursor:pointer;
  background:linear-gradient(135deg,rgba(245,183,59,.16),rgba(96,165,250,.16));
  color:#fde68a;font-size:var(--fs-12);font-weight:700;letter-spacing:.02em;
  box-shadow:0 0 16px rgba(245,183,59,.14),inset 0 1px 0 rgba(255,255,255,.08);
  transition:all .18s cubic-bezier(.16,1,.3,1);white-space:nowrap;
}
.agent-btn:hover{
  border-color:rgba(245,183,59,.78);color:#fffbeb;transform:translateY(-1px);
  box-shadow:0 4px 20px rgba(245,183,59,.26),inset 0 1px 0 rgba(255,255,255,.12);
}
.agent-btn:active{transform:scale(.98)}
.agent-btn .ico{color:var(--accent)}
.ag-backdrop{
  position:fixed;inset:0;z-index:1000;display:flex;align-items:center;justify-content:center;
  padding:var(--sp-4);background:rgba(4,7,15,.78);backdrop-filter:blur(8px);
  animation:fadeIn .18s ease-out both;
}
.ag-backdrop[hidden]{display:none}
.ag-dialog{
  width:100%;max-width:860px;max-height:90vh;display:flex;flex-direction:column;
  background:linear-gradient(180deg,rgba(255,255,255,.035),rgba(255,255,255,0)),var(--surface);
  border:1px solid var(--line-hi);border-radius:18px;
  box-shadow:0 24px 64px rgba(0,0,0,.65),inset 0 1px 0 rgba(255,255,255,.08);
  overflow:hidden;animation:fadeUp .22s cubic-bezier(.16,1,.3,1) both;
}
.ag-head{
  display:flex;justify-content:space-between;align-items:center;gap:var(--sp-3);
  padding:var(--sp-4) var(--sp-5);border-bottom:1px solid var(--line);background:rgba(10,16,29,.65);
}
.ag-title-wrap{display:flex;align-items:center;gap:10px;min-width:0}
.ag-badge-ico{
  width:34px;height:34px;border-radius:10px;display:grid;place-items:center;flex-shrink:0;
  background:linear-gradient(135deg,rgba(245,183,59,.2),rgba(96,165,250,.2));
  border:1px solid rgba(245,183,59,.35);color:var(--accent);
}
.ag-head h2{font-size:var(--fs-18);font-weight:700;letter-spacing:-.015em;line-height:1.2}
.ag-head p{font-size:var(--fs-12);color:var(--muted);margin-top:2px}
.ag-close{
  width:34px;height:34px;border-radius:9px;border:1px solid var(--line);
  background:var(--surface2);color:var(--muted);font-size:20px;line-height:1;
  cursor:pointer;display:grid;place-items:center;transition:all .15s;flex-shrink:0;
}
.ag-close:hover{color:var(--text);border-color:var(--line-hi);background:var(--surface-hi)}
.ag-body{padding:var(--sp-5);overflow-y:auto;display:flex;flex-direction:column;gap:var(--sp-4)}
.ag-form{display:flex;flex-direction:column;gap:var(--sp-3)}
.ag-row{display:grid;grid-template-columns:1.5fr 1fr 1fr 1fr;gap:var(--sp-2)}
.ag-chips{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.ag-chips-lbl{font-size:11px;font-weight:600;color:var(--dim);text-transform:uppercase;letter-spacing:.06em;margin-right:4px}
.ag-chip{
  min-height:28px;padding:0 11px;border-radius:999px;border:1px solid var(--line);
  background:var(--surface2);color:var(--muted);font-size:var(--fs-12);font-weight:500;
  cursor:pointer;transition:all .15s;
}
.ag-chip:hover{color:var(--text);border-color:var(--primary);background:var(--primary-soft)}
.ag-actions{display:flex;gap:var(--sp-2);align-items:center;flex-wrap:wrap}
.ag-status{
  background:var(--surface2);border:1px solid var(--line);border-radius:var(--rad-s);
  padding:var(--sp-3) var(--sp-4);font-size:var(--fs-13);color:var(--muted);
}
.ag-status[hidden]{display:none}
.ag-prog-bar{height:5px;background:rgba(148,163,184,.14);border-radius:999px;margin-top:8px;overflow:hidden}
.ag-prog-bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,var(--accent),var(--primary));border-radius:999px;transition:width .2s ease}
.ag-notify{
  display:flex;align-items:center;justify-content:space-between;gap:var(--sp-3);flex-wrap:wrap;
  padding:var(--sp-3) var(--sp-4);border-radius:var(--rad-s);font-size:var(--fs-13);font-weight:500;
  border:1px solid var(--line);background:var(--surface2);color:var(--text);
}
.ag-notify[hidden]{display:none}
.ag-notify.ok{border-color:rgba(52,211,153,.4);background:rgba(52,211,153,.1);color:#a7f3d0}
.ag-notify.info{border-color:rgba(96,165,250,.4);background:rgba(96,165,250,.1);color:#dbeafe}
.ag-notify.warn{border-color:rgba(251,191,36,.4);background:rgba(251,191,36,.1);color:#fde68a}
.ag-notify a{color:inherit;font-weight:700;text-decoration:underline}
.ag-badge-dup{background:rgba(148,163,184,.14);color:#cbd5e1;border:1px solid rgba(148,163,184,.3)}
.ag-badge-mail{background:rgba(52,211,153,.16);color:var(--ok);border:1px solid rgba(52,211,153,.35)}
.ag-results{display:grid;gap:var(--sp-2)}
.ag-card{
  display:flex;justify-content:space-between;align-items:center;gap:var(--sp-3);flex-wrap:wrap;
  background:var(--surface2);border:1px solid var(--line);border-radius:var(--rad-s);
  padding:var(--sp-3) var(--sp-4);transition:border-color .15s,background .15s;
}
.ag-card:hover{border-color:var(--line-hi);background:#0d1526}
.ag-card-main{flex:1 1 320px;min-width:0}
.ag-card-top{display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-bottom:4px}
.ag-badge-live{background:rgba(245,183,59,.16);color:var(--accent);border:1px solid rgba(245,183,59,.35)}
.ag-badge-tr{background:rgba(52,211,153,.14);color:var(--ok);border:1px solid rgba(52,211,153,.3)}
.ag-card-title{font-size:var(--fs-14);font-weight:600;color:#f8fafc;line-height:1.35}
.ag-card-meta{font-size:var(--fs-12);color:var(--muted);margin-top:2px}
.ag-portals{
  border-top:1px solid var(--line);padding-top:var(--sp-3);
  display:flex;flex-direction:column;gap:8px;
}
.ag-portals-h{font-size:11px;font-weight:700;color:var(--muted);text-transform:uppercase;letter-spacing:.07em}
.ag-portal-grid{display:flex;flex-wrap:wrap;gap:8px}
.ag-portal{
  display:inline-flex;align-items:center;gap:6px;min-height:32px;padding:0 12px;
  border-radius:var(--rad-s);border:1px solid var(--line);background:var(--surface2);
  color:var(--text);font-size:var(--fs-12);font-weight:600;text-decoration:none;transition:all .15s;
}
.ag-portal:hover{border-color:var(--primary);background:var(--primary-soft);color:#fff}
.ag-foot{
  display:flex;justify-content:space-between;align-items:center;gap:var(--sp-3);flex-wrap:wrap;
  padding:var(--sp-3) var(--sp-5);border-top:1px solid var(--line);background:rgba(10,16,29,.65);
  font-size:var(--fs-12);color:var(--muted);
}
.ag-foot a{color:var(--primary);text-decoration:none;font-weight:600}
.ag-foot a:hover{text-decoration:underline}
@media (max-width:740px){.ag-row{grid-template-columns:1fr 1fr}}
@media (max-width:500px){.ag-row{grid-template-columns:1fr}}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:var(--sp-3);margin-bottom:var(--sp-6)}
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
.srcs-panel{
  background:linear-gradient(180deg,rgba(255,255,255,.028),rgba(255,255,255,0)),var(--surface);
  border:1px solid var(--line);border-radius:var(--rad);padding:var(--sp-4);
  box-shadow:inset 0 1px 0 rgba(255,255,255,.04);margin-bottom:var(--sp-5);
}
.srcs-head{
  display:flex;justify-content:space-between;align-items:center;gap:var(--sp-3);
  flex-wrap:wrap;margin-bottom:var(--sp-3);
}
.srcs-title-wrap{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.srcs-label{font-size:12px;font-weight:700;color:var(--text);text-transform:uppercase;letter-spacing:.07em}
.srcs-meta{
  font-size:11px;font-weight:600;color:var(--muted);font-variant-numeric:tabular-nums;
  background:var(--surface2);border:1px solid var(--line);border-radius:999px;padding:3px 9px;
}
.srcs-active-pill{
  display:inline-flex;align-items:center;gap:6px;
  font-size:11px;font-weight:600;color:#dbeafe;background:var(--primary-soft);
  border:1px solid rgba(96,165,250,.45);border-radius:999px;padding:3px 10px;
  cursor:pointer;transition:all .15s ease;
}
.srcs-active-pill:hover{background:rgba(96,165,250,.24);border-color:var(--primary)}
.srcs-active-pill[hidden]{display:none}
.srcs-controls{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.srcs-controls .srcs-search{
  min-height:32px;min-width:0;flex:0 0 185px;width:185px;padding:0 10px;font-size:var(--fs-12);
  background:var(--surface2);border:1px solid var(--line);border-radius:var(--rad-s);color:var(--text);
}
.srcs-seg{
  display:inline-flex;background:var(--surface2);border:1px solid var(--line);
  border-radius:var(--rad-s);padding:2px;gap:2px;
}
.srcs-tab{
  min-height:28px;padding:0 10px;border:0;border-radius:7px;cursor:pointer;
  background:transparent;color:var(--muted);font-size:var(--fs-12);font-weight:600;
  transition:all .15s ease;font-variant-numeric:tabular-nums;
}
.srcs-tab:hover{color:var(--text)}
.srcs-tab.on{background:var(--surface-hi);color:var(--text);box-shadow:inset 0 1px 0 rgba(255,255,255,.06)}
.sources{
  display:grid;grid-template-columns:repeat(auto-fill,minmax(168px,1fr));gap:8px;
  max-height:260px;overflow-y:auto;padding-right:2px;
}
.src{
  display:flex;align-items:center;justify-content:space-between;gap:8px;
  min-height:36px;padding:6px 10px;text-align:left;
  font-size:var(--fs-13);font-weight:500;color:var(--text);
  background:var(--surface2);border:1px solid var(--line);border-radius:var(--rad-s);
  cursor:pointer;transition:all .16s cubic-bezier(.16,1,.3,1);
}
.src-name{
  display:inline-flex;align-items:center;gap:6px;min-width:0;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
}
.src-dot{width:6px;height:6px;border-radius:50%;flex-shrink:0;background:var(--dim);opacity:.5}
.src.live .src-dot{background:var(--ok);opacity:1;box-shadow:0 0 6px rgba(52,211,153,.55)}
.src.pri-c{border-color:rgba(245,183,59,.25)}
.src:hover{border-color:var(--line-hi);background:var(--surface-hi);transform:translateY(-1px)}
.src:active{transform:scale(.98)}
.src .n{
  flex-shrink:0;color:var(--muted);font-size:11px;font-weight:600;font-variant-numeric:tabular-nums;
  background:rgba(148,163,184,.12);padding:2px 7px;border-radius:999px;
}
.src.live .n{color:#a7f3d0;background:rgba(52,211,153,.14)}
.src.dim{color:var(--dim);opacity:.62}
.src.dim:hover{opacity:1;color:var(--muted)}
.src.on{
  border-color:var(--primary);background:var(--primary-soft);color:#eff6ff;
  box-shadow:0 0 14px rgba(96,165,250,.18);opacity:1;
}
.src.on .n{background:rgba(96,165,250,.32);color:#fff}
.srcs-empty{grid-column:1/-1;padding:14px;text-align:center;color:var(--muted);font-size:var(--fs-13)}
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
.job.applied{border-color:rgba(52,211,153,.32);background:linear-gradient(180deg,rgba(52,211,153,.055),rgba(52,211,153,0)),var(--surface)}
.job.applied .t{color:#cbd5e1}
.job.applied .btn{
  background:var(--surface2);color:#a7f3d0;border:1px solid rgba(52,211,153,.32);box-shadow:none;
}
.job.applied .btn:hover{
  filter:none;background:rgba(52,211,153,.14);border-color:rgba(52,211,153,.5);box-shadow:none;
}
.who-company{display:inline-flex;align-items:center;gap:6px;flex-wrap:nowrap}
.app-toggle{
  display:inline-flex;align-items:center;gap:5px;height:22px;padding:0 9px 0 6px;flex-shrink:0;
  font-size:11px;font-weight:600;line-height:1;letter-spacing:.03em;color:var(--muted);cursor:pointer;
  background:rgba(148,163,184,.06);border:1px solid rgba(148,163,184,.22);border-radius:999px;
  user-select:none;transition:all .16s ease;white-space:nowrap;
}
.app-toggle:hover{color:var(--text);border-color:rgba(96,165,250,.4);background:rgba(96,165,250,.1)}
.app-toggle:has(input:checked){color:#a7f3d0;border-color:rgba(52,211,153,.45);background:rgba(52,211,153,.14);box-shadow:0 0 10px rgba(52,211,153,.12)}
.app-toggle:has(input:focus-visible){outline:2px solid var(--primary);outline-offset:2px}
.app-toggle input{
  appearance:none;-webkit-appearance:none;position:relative;flex-shrink:0;
  width:13px;height:13px;min-width:13px;min-height:13px;padding:0;margin:0;border-radius:4px;
  background:rgba(7,11,20,.65);border:1.5px solid rgba(148,163,184,.45);cursor:pointer;transition:all .15s ease;
}
.app-toggle:hover input{border-color:var(--primary);background:rgba(15,23,42,.9)}
.app-toggle input:focus{outline:none;box-shadow:none;border-color:var(--primary);background:rgba(7,11,20,.65)}
.app-toggle input:checked,.app-toggle input:checked:hover,.app-toggle input:checked:focus{
  background:var(--ok);border-color:var(--ok);box-shadow:none;
}
.app-toggle input:checked::after{
  content:"";position:absolute;left:3px;top:0.8px;width:3.5px;height:6.5px;
  border:solid #061224;border-width:0 1.8px 1.8px 0;transform:rotate(45deg);
}
.job-row{display:flex;justify-content:space-between;align-items:flex-start;gap:var(--sp-4);flex-wrap:wrap}
.job-main{flex:1 1 420px;min-width:0}
.top{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
.badge{font-size:11px;font-weight:700;letter-spacing:.05em;padding:3px 9px;border-radius:999px}
.badge.new{background:rgba(52,211,153,.15);color:var(--ok);border:1px solid rgba(52,211,153,.32)}
.badge.pri{display:inline-flex;align-items:center;gap:4px;background:rgba(245,183,59,.15);color:var(--accent);border:1px solid rgba(245,183,59,.32)}
.badge.pri .ico{width:11px;height:11px;vertical-align:0}
.badge.watch{background:rgba(251,191,36,.12);color:var(--warn);border:1px solid rgba(251,191,36,.28)}
.badge.intern{background:rgba(96,165,250,.15);color:#93c5fd;border:1px solid rgba(96,165,250,.32)}
.chip{font-size:11px;font-weight:600;padding:2px 9px;border-radius:999px;border:1px solid;letter-spacing:.04em}
.chip.swe{color:#93c5fd;border-color:rgba(96,165,250,.35);background:rgba(96,165,250,.08)}
.chip.cyber{color:#6ee7b7;border-color:rgba(52,211,153,.35);background:rgba(52,211,153,.08)}
.chip.other{color:#c4b5fd;border-color:rgba(167,139,250,.35);background:rgba(167,139,250,.08)}
.who{font-size:var(--fs-12);color:var(--muted);margin-left:2px}
.t{font-size:var(--fs-18);font-weight:600;letter-spacing:-.01em;line-height:1.35;margin:10px 0 4px;color:#f8fafc}
.meta{display:flex;align-items:center;gap:6px;font-size:var(--fs-13);color:var(--muted);font-variant-numeric:tabular-nums}
.meta .ico{width:13px;height:13px;color:var(--dim);vertical-align:0}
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
.radar h2{display:flex;align-items:center;gap:8px;font-size:var(--fs-20);font-weight:700;letter-spacing:-.015em;margin-bottom:4px}
.radar h2 .ico{width:20px;height:20px;color:var(--primary);vertical-align:0}
.radar .sub{font-size:var(--fs-13);color:var(--muted);margin-bottom:var(--sp-4)}
.focus{border-left:3px solid var(--ok);background:var(--surface2);border-radius:var(--rad-s);padding:var(--sp-3) var(--sp-4);margin-bottom:var(--sp-5);font-size:var(--fs-14)}
.focus b{display:inline-flex;align-items:center;gap:6px;color:var(--ok)}
.focus b .ico{width:15px;height:15px;vertical-align:0}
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
  input[type="search"],select,.check,.act,.btn,.srcs-controls .srcs-search{width:100%;flex:1 1 auto}
  .sources{grid-template-columns:repeat(auto-fill,minmax(140px,1fr))}
  .job{padding:var(--sp-4)}
}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important;transform:none!important}}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div class="brand">
    <svg class="brand-logo" viewBox="0 0 40 40" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="hp-bg" x1="4" y1="2" x2="36" y2="38" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#1e293b"/><stop offset="52%" stop-color="#0f172a"/><stop offset="100%" stop-color="#060a13"/></linearGradient>
        <radialGradient id="hp-sheen" cx="12" cy="8" r="28" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#60a5fa" stop-opacity=".22"/><stop offset="60%" stop-color="#f59e0b" stop-opacity=".06"/><stop offset="100%" stop-color="#000" stop-opacity="0"/></radialGradient>
        <linearGradient id="hp-ring" x1="2" y1="2" x2="38" y2="38" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#93c5fd" stop-opacity=".55"/><stop offset="50%" stop-color="#475569" stop-opacity=".35"/><stop offset="100%" stop-color="#f59e0b" stop-opacity=".5"/></linearGradient>
        <linearGradient id="hp-bevel" x1="20" y1="2" x2="20" y2="38" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#fff" stop-opacity=".16"/><stop offset="40%" stop-color="#fff" stop-opacity=".02"/><stop offset="100%" stop-color="#000" stop-opacity=".35"/></linearGradient>
        <linearGradient id="hp-pulse" x1="7" y1="20" x2="33" y2="20" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#60a5fa"/><stop offset="48%" stop-color="#f59e0b"/><stop offset="100%" stop-color="#fde68a"/></linearGradient>
      </defs>
      <rect x="1.5" y="1.5" width="37" height="37" rx="10" fill="url(#hp-bg)" stroke="url(#hp-ring)" stroke-width="1.4"/>
      <rect x="2.5" y="2.5" width="35" height="35" rx="9" fill="url(#hp-sheen)" stroke="url(#hp-bevel)" stroke-width="1"/>
      <circle cx="20" cy="20" r="11.5" stroke="#60a5fa" stroke-opacity=".14" stroke-width="1"/>
      <circle cx="20" cy="20" r="7.5" stroke="#94a3b8" stroke-opacity=".1" stroke-width="1" stroke-dasharray="2 3"/>
      <path d="M7.5 21h4.8l2.9-8.5 4.1 14.5 3.7-8.5 2.3 2.5h7.2" stroke="url(#hp-pulse)" stroke-opacity=".24" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M7.5 21h4.8l2.9-8.5 4.1 14.5 3.7-8.5 2.3 2.5h7.2" stroke="url(#hp-pulse)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="32.5" cy="21" r="4.2" fill="#34d399" fill-opacity=".22"/>
      <circle cx="32.5" cy="21" r="2.2" fill="#10b981"/>
      <circle cx="31.9" cy="20.3" r=".75" fill="#d1fae5"/>
    </svg>
    <div class="brand-text">
      <h1>Hire<em>Pulse</em></h1>
      <p class="tagline">__TAGLINE__</p>
    </div>
  </div>
  <div class="header-right">
    <nav class="sector-nav" aria-label="Job sector">
      <a __PRIV_TAB_ATTR__ href="index.html"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="2" width="16" height="20" rx="2"/><path d="M9 22v-4h6v4"/><path d="M8 6h.01M16 6h.01M8 10h.01M16 10h.01M8 14h.01M16 14h.01"/></svg>Private Sector</a>
      <a __GOV_TAB_ATTR__ href="gov.html"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 22h18"/><path d="M6 18v-7"/><path d="M10 18v-7"/><path d="M14 18v-7"/><path d="M18 18v-7"/><path d="M12 2 2 7h20z"/></svg>Government Sector</a>
    </nav>
    <button type="button" class="agent-btn" id="agent-open" aria-haspopup="dialog" aria-controls="agent-modal" title="Manually search live company boards &amp; portals for jobs or internships">
      <svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/><path d="M11 8v6"/><path d="M8 11h6"/></svg>
      <span>Job Agent</span>
    </button>
    <div class="updated">Updated __UPDATED__</div>
  </div>
</header>
<section class="stats" id="stats" aria-label="Summary statistics"></section>
<section class="srcs-panel" aria-label="__ORG_LABEL__">
  <div class="srcs-head">
    <div class="srcs-title-wrap">
      <span class="srcs-label">__ORG_LABEL__</span>
      <span class="srcs-meta" id="srcs-meta"></span>
      <button type="button" class="srcs-active-pill" id="srcs-clear" hidden title="Clear filter"></button>
    </div>
    <div class="srcs-controls">
      <input id="srcq" class="srcs-search" type="search" aria-label="Find __ORG_SEARCH_PH__" placeholder="__ORG_SEARCH_PH__">
      <div class="srcs-seg" role="tablist" aria-label="View mode">
        <button type="button" class="srcs-tab on" data-mode="active" role="tab" aria-selected="true">With roles</button>
        <button type="button" class="srcs-tab" data-mode="all" role="tab" aria-selected="false">All</button>
      </div>
    </div>
  </div>
  <div class="sources" id="srcs" role="group" aria-label="__ORG_LABEL__"></div>
</section>
<form class="toolbar" role="search" onsubmit="return false">
  <input id="q" type="search" aria-label="Search by title, organization, or location" placeholder="Search title, org, location…">
  <select id="trk" aria-label="Filter by job track">
    <option value="">All tracks</option><option value="swe">Software Dev</option>
    <option value="cyber">Cyber Security</option>
  </select>
  <select id="tier" aria-label="Filter by experience level">
    <option value="">All levels</option><option value="fresher">Fresher (mailed)</option>
    <option value="watch">Watch — verify level</option>
  </select>
  <select id="cmp" aria-label="__ORG_FILTER_LABEL__"><option value="">__ALL_ORGS__</option></select>
  <select id="app" aria-label="Filter by application status">
    <option value="">All statuses</option>
    <option value="unapplied">Not applied yet</option>
    <option value="applied">Applied</option>
  </select>
  <label class="check"><input type="checkbox" id="newonly"> New today only</label>
  <label class="check" title="Only roles the latest daily scan still found, newest first"><input type="checkbox" id="latest"> Latest jobs</label>
  <label class="check"><input type="checkbox" id="intern"> Internships only</label>
  __EXTRA_FILTERS__
  <label class="check"><input type="checkbox" id="pri" checked><svg class="ico ico-star" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 2.5l2.9 5.88 6.49.94-4.7 4.58 1.11 6.46L12 17.3l-5.8 3.06 1.11-6.46-4.7-4.58 6.49-.94z"/></svg>Priority first</label>
</form>
<p class="result-line" id="count"></p>
<div class="jobs" id="list"></div>
<section class="radar" id="radar" aria-label="Tech stack demand across tracked roles"></section>
<footer>daily log · email shows only <b>new</b> fresher roles ·
<a href="https://github.com/Bilalyzr/job-screener">Bilalyzr/job-screener</a></footer>
</div>
<div class="ag-backdrop" id="agent-modal" hidden role="dialog" aria-modal="true" aria-labelledby="ag-title">
  <div class="ag-dialog">
    <div class="ag-head">
      <div class="ag-title-wrap">
        <div class="ag-badge-ico" aria-hidden="true">
          <svg class="ico" style="width:18px;height:18px" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a4 4 0 0 1 4 4v2h2a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2h2V6a4 4 0 0 1 4-4Z"/><circle cx="9" cy="13" r="1"/><circle cx="15" cy="13" r="1"/><path d="M9 17h6"/></svg>
        </div>
        <div>
          <h2 id="ag-title">HirePulse Manual Job Agent</h2>
          <p>Backend automatic rules: 0–2 yr · SWE &amp; Cyber Security · Posted within __CUTOFF_DAYS__ days · Reputed companies</p>
        </div>
      </div>
      <button type="button" class="ag-close" id="ag-close" aria-label="Close Job Agent">&times;</button>
    </div>
    <div class="ag-body">
      <form class="ag-form" id="ag-form" onsubmit="return false">
        <div class="ag-row">
          <input id="ag-q" type="search" aria-label="Role or skill keyword" placeholder="Optional keyword (e.g. python, react, soc)…">
          <select id="ag-trk" aria-label="Job track">
            <option value="all">SWE &amp; Cyber Security</option>
            <option value="swe">Software Dev (SWE)</option>
            <option value="cyber">Cyber Security</option>
          </select>
          <select id="ag-type" aria-label="Role type">
            <option value="all">Jobs &amp; Internships</option>
            <option value="intern">Internships only</option>
            <option value="job">Full-time / Fresher jobs</option>
          </select>
          <select id="ag-loc" aria-label="Location filter">
            <option value="india">India (all hubs)</option>
            <option value="tn">Tamil Nadu / Chennai</option>
            <option value="bengaluru">Bengaluru</option>
            <option value="hyderabad">Hyderabad</option>
            <option value="pune">Pune</option>
            <option value="ncr">Delhi NCR / Gurugram / Noida</option>
            <option value="remote">Remote</option>
          </select>
        </div>
        <div class="ag-chips">
          <span class="ag-chips-lbl">Quick fill:</span>
          <button type="button" class="ag-chip" data-q="software intern" data-t="intern">SWE Intern</button>
          <button type="button" class="ag-chip" data-q="software engineer" data-t="job">Fresher SWE</button>
          <button type="button" class="ag-chip" data-q="cyber security" data-t="all">Cyber Security</button>
          <button type="button" class="ag-chip" data-q="python backend" data-t="all">Backend / Python</button>
          <button type="button" class="ag-chip" data-q="frontend react" data-t="all">Frontend / React</button>
          <button type="button" class="ag-chip" data-q="machine learning" data-t="all">Data / ML</button>
        </div>
        <div class="ag-actions">
          <button type="submit" class="btn" id="ag-run">Run Live Agent Search</button>
          <button type="button" class="btn ghost" id="ag-stop" hidden>Stop Scan</button>
          <label class="check" title="Automatically email newly discovered roles not already on this page"><input type="checkbox" id="ag-email" checked> Email new roles</label>
        </div>
      </form>
      <div class="ag-status" id="ag-status" hidden>
        <div id="ag-status-txt">Ready to scan.</div>
        <div class="ag-prog-bar"><i id="ag-prog"></i></div>
      </div>
      <div class="ag-notify" id="ag-notify" hidden></div>
      <div class="ag-results" id="ag-results"></div>
      <div class="ag-portals">
        <div class="ag-portals-h">Search external portals with your exact query</div>
        <div class="ag-portal-grid" id="ag-portals"></div>
      </div>
    </div>
    <div class="ag-foot">
      <span>Runs the backend Python agent when served locally (<code>--serve</code>), or scans live ATS boards directly in browser.</span>
      <a href="https://github.com/Bilalyzr/job-screener/actions/workflows/daily.yml" target="_blank" rel="noopener">Run full 59-source cloud agent on GitHub Actions →</a>
    </div>
  </div>
</div>
<script>
const SECTOR="__SECTOR__";
const CUTOFF=Date.now()-__CUTOFF_DAYS__*864e5;
const JOBS=__DATA__.filter(j=>{const d=(j.posted||j.first_seen||"").slice(0,10);return !d||Date.parse(d)>=CUTOFF;}),SOURCES=__SOURCES__,TODAY="__TODAY__",LIVE_BOARDS=__LIVE_BOARDS__;
const $=id=>document.getElementById(id);
const ICO_STAR='<svg class="ico ico-star" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M12 2.5l2.9 5.88 6.49.94-4.7 4.58 1.11 6.46L12 17.3l-5.8 3.06 1.11-6.46-4.7-4.58 6.49-.94z"/></svg>';
const ICO_PIN='<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg>';
const ICO_CHART='<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 3v18h18"/><path d="M18 17V9"/><path d="M13 17V5"/><path d="M8 17v-3"/></svg>';
const ICO_TARGET='<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/></svg>';
const PRIORITY=__PRIORITY__;
[...new Set([...SOURCES,...JOBS.map(j=>j.company)])].sort().forEach(c=>{const o=document.createElement("option");o.textContent=c;$("cmp").appendChild(o);});
const esc=s=>(s||"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const APP_STORE="hirepulse_applied_v1";
let APPLIED={};
try{APPLIED=JSON.parse(localStorage.getItem(APP_STORE)||"{}")||{};}catch(e){APPLIED={};}
const isApplied=j=>!!(j&&j.key&&APPLIED[j.key]);
function setApplied(key,val){
  if(!key)return;
  if(val)APPLIED[key]=TODAY;else delete APPLIED[key];
  try{localStorage.setItem(APP_STORE,JSON.stringify(APPLIED));}catch(e){}
}
let srcMode="active";
function sources(){
  const counts={};JOBS.forEach(j=>counts[j.company]=(counts[j.company]||0)+1);
  const all=[...new Set([...SOURCES,...Object.keys(counts)])];
  const activeCount=all.filter(c=>counts[c]>0).length;
  const sel=$("cmp").value;
  const sq=($("srcq").value||"").trim().toLowerCase();
  const effectiveMode=sq?"all":srcMode;
  $("srcs-meta").textContent=`${activeCount} with openings · ${all.length} tracked`;
  const clr=$("srcs-clear");
  if(sel){clr.hidden=false;clr.textContent=`Filtering: ${sel} ×`;}
  else{clr.hidden=true;}
  document.querySelectorAll(".srcs-tab").forEach(t=>{
    const m=t.dataset.mode;
    const on=m===effectiveMode;
    t.classList.toggle("on",on);
    t.setAttribute("aria-selected",on?"true":"false");
    if(m==="active")t.textContent=`With roles (${activeCount})`;
    else t.textContent=`All (${all.length})`;
  });
  let list=all.filter(c=>{
    if(sq&&!c.toLowerCase().includes(sq))return false;
    if(effectiveMode==="active"&&!counts[c]&&c!==sel)return false;
    return true;
  });
  list.sort((a,b)=>{
    const ca=counts[a]||0,cb=counts[b]||0;
    if((cb>0)!==(ca>0))return cb>0?1:-1;
    const pa=PRIORITY.includes(a.toLowerCase()),pb=PRIORITY.includes(b.toLowerCase());
    if(pa!==pb)return pa?-1:1;
    if(cb!==ca)return cb-ca;
    return a.localeCompare(b);
  });
  $("srcs").innerHTML=list.length?list.map(c=>{
    const n=counts[c]||0;
    const pri=PRIORITY.includes(c.toLowerCase());
    const star=pri?ICO_STAR:"";
    return `<button type="button" class="src ${n?"live":"dim"} ${pri?"pri-c":""} ${sel===c?"on":""}" data-c="${esc(c)}" title="${n} tracked role${n===1?"":"s"}"><span class="src-name"><i class="src-dot" aria-hidden="true"></i>${star}${esc(c)}</span><span class="n">${n}</span></button>`;
  }).join(""):`<div class="srcs-empty">No monitored __ORG_NOUN__ match "${esc($("srcq").value)}".</div>`;
}
function stats(){
  const appCount=JOBS.filter(isApplied).length;
  const n={total:JOBS.length,new:JOBS.filter(j=>j.first_seen===TODAY).length,
           applied:appCount,unapplied:JOBS.length-appCount,
           fres:JOBS.filter(j=>j.tier!=="watch").length,
           watch:JOBS.filter(j=>j.tier==="watch").length,
           cyber:JOBS.filter(j=>j.track==="cyber").length,
           intern:JOBS.filter(j=>/\\bintern(ship|s)?\\b/i.test(j.title)).length};
  $("stats").innerHTML=[["Tracked",n.total],["New today",n.new,"hl"],
                        ["Applied",n.applied,n.applied?"hl":""],["Not applied",n.unapplied],
                        ["Fresher",n.fres],["Watch",n.watch],["Cyber",n.cyber],["Internships",n.intern]]
    .map(([k,v,hl])=>`<div class="stat ${hl||""}"><b>${v}</b><span>${k}</span></div>`).join("");
}
const LAST_SCAN=JOBS.reduce((m,j)=>(j.last_seen||"")>m?j.last_seen:m,"");
function render(){
  const q=$("q").value.toLowerCase(),trk=$("trk").value,cmp=$("cmp").value,app=$("app").value,
        no=$("newonly").checked,tier=$("tier").value,lat=$("latest").checked,
        intOnly=$("intern").checked,tnOnly=!!($("tnonly")&&$("tnonly").checked);
  let js=JOBS.filter(j=>(!trk||j.track===trk)&&(!cmp||j.company===cmp)&&
        (!app||(app==="applied"?isApplied(j):!isApplied(j)))&&
        (!tier||j.tier===tier)&&(!no||j.first_seen===TODAY)&&
        (!lat||j.last_seen===LAST_SCAN)&&
        (!intOnly||/\\bintern(ship|s)?\\b/i.test(j.title))&&
        (!tnOnly||/tamil\\s*nadu|chennai|coimbatore|madurai|trichy|salem/i.test(j.location+j.title))&&
        (!q||(j.title+j.company+j.location).toLowerCase().includes(q)));
  js.sort((a,b)=>{
    if(lat&&(b.first_seen||"")!==(a.first_seen||""))
      return (b.first_seen||"").localeCompare(a.first_seen||"");
    if($("pri").checked&&!!b.priority!=!!a.priority)return a.priority?-1:1;
    if((a.tier==="watch")!==(b.tier==="watch"))return a.tier==="watch"?1:-1;
    return (b.first_seen||"").localeCompare(a.first_seen||"")||a.company.localeCompare(b.company);});
  $("count").textContent=`Showing ${js.length} of ${JOBS.length} tracked roles`+
    (lat?` — latest scan ${LAST_SCAN.slice(0,16)}, newest first`:"");
  $("list").innerHTML=js.length?js.map(j=>{
    const done=isApplied(j);
    return `
   <article class="job ${j.priority?"pri":""} ${done?"applied":""}">
    <div class="job-row">
      <div class="job-main">
        <div class="top">
          ${j.first_seen===TODAY?'<span class="badge new">NEW</span>':""}
          ${j.priority?`<span class="badge pri">${ICO_STAR}PRIORITY</span>`:""}
          ${j.tier==="watch"?'<span class="badge watch">VERIFY LEVEL</span>':""}
          ${/\\bintern(ship|s)?\\b/i.test(j.title)?'<span class="badge intern">INTERNSHIP</span>':""}
          <span class="chip ${j.track}">${j.track==="cyber"?"CYBER":j.track==="swe"?"SWE":"TECH"}</span>
          <span class="who-company">
            <span class="who">${esc(j.company)}</span>
            <label class="app-toggle" title="Check to mark this job as applied">
              <input type="checkbox" class="app-box" data-key="${esc(j.key)}" ${done?"checked":""}>
              <span>Applied</span>
            </label>
          </span>
          <span class="who">· first seen ${j.first_seen}</span>
        </div>
        <h2 class="t">${esc(j.title)}</h2>
        <p class="meta">${ICO_PIN}<span>${esc(j.location)} · posted ${esc(j.posted||"n/a")}</span></p>
      </div>
      <div class="act"><a class="btn" href="${esc(j.url)}" target="_blank" rel="noopener">View &amp; apply →</a></div>
    </div>
    ${j.reqs?`<details><summary>Key requirements</summary><pre>${esc(j.reqs)}</pre></details>`:""}
   </article>`;}).join("")
   :`<div class="empty"><h2>No jobs match your filters</h2>
     <p>Try a different keyword — or reset the filters to see every tracked role.</p>
     <button class="btn ghost" id="reset" type="button">Reset filters</button></div>`;
  const r=$("reset");
  if(r)r.onclick=()=>{$("q").value="";$("srcq").value="";$("trk").value="";$("tier").value="";
    $("cmp").value="";$("app").value="";$("newonly").checked=$("latest").checked=$("intern").checked=false;
    if($("tnonly"))$("tnonly").checked=false;render();
};
  stats();
  sources();
  const ctx=[cmp?`__ORG_CTX__: ${cmp}`:"",trk?`track: ${trk}`:"",
             app?`status: ${app==="applied"?"applied":"not applied"}`:"",
             tier?`level: ${tier}`:"",no?"new today only":"",
             lat?"latest scan":"",intOnly?"internships only":"",
             tnOnly?"Tamil Nadu only":""]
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
  if(!nJD){$("radar").innerHTML=`<h2>${ICO_CHART}Tech stack demand</h2><p class="sub">No requirement text in this view${ctx?" · "+ctx:""}.</p><p class="sub">Clear the filters to see demand across every tracked role.</p>`;return;}
  const corpus=w.map(j=>((j.title||"")+" "+(j.reqs||"")).toLowerCase()).join(" ");
  const rows=SKILLS.map(([s,d])=>{const m=corpus.match(new RegExp("\\\\b"+s+"\\\\b","g"));return{s,d,c:m?m.length:0};}).filter(r=>r.c>0);
  if(!rows.length){$("radar").innerHTML=`<h2>${ICO_CHART}Tech stack demand</h2><p class="sub">${nJD} job description${nJD>1?"s":""} in view${ctx?" · "+ctx:""} — no tracked skills mentioned yet.</p>`;return;}
  const doms={};rows.forEach(r=>doms[r.d]=(doms[r.d]||0)+r.c);
  const order=Object.entries(doms).sort((a,b)=>b[1]-a[1]);
  let h=`<h2>${ICO_CHART}Tech stack demand</h2><p class="sub">${nJD} job description${nJD>1?"s":""} in view${ctx?" · "+ctx:" · full log"} — grows with the daily log</p>`;
  if(nJD>=3){
    const target=order.find(([d])=>!STRENGTH.has(d))||order[0];
    h+=`<div class="focus"><b>${ICO_TARGET}Improve next: ${target[0]}</b> — highest demand (${target[1]} mentions) in this view, outside your current strengths. ${ADVICE[target[0]]||"Keep building fundamentals."}</div>`;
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
["q","trk","tier","cmp","app","newonly","latest","intern","pri","tnonly"].forEach(id=>{if($(id))$(id).addEventListener("input",render);});
$("list").addEventListener("change",e=>{
  const cb=e.target.closest(".app-box");if(!cb)return;
  setApplied(cb.dataset.key,cb.checked);
  if($("app").value)render();

  else{
    const card=cb.closest(".job");
    if(card)card.classList.toggle("applied",cb.checked);
    stats();
  }
});
$("srcq").addEventListener("input",sources);
$("srcs-clear").addEventListener("click",()=>{$("cmp").value="";render();
});
document.querySelectorAll(".srcs-tab").forEach(t=>t.addEventListener("click",()=>{
  srcMode=t.dataset.mode;
  if(srcMode==="active")$("srcq").value="";
  sources();
}));
$("srcs").addEventListener("click",e=>{
  const b=e.target.closest(".src");if(!b)return;
  $("cmp").value=$("cmp").value===b.dataset.c?"":b.dataset.c;
  render();

});
render();
const AG_INDIA_RE=/\\b(india|bengaluru|bangalore|hyderabad|pune|chennai|gurugram|gurgaon|noida|mumbai|delhi|ncr|kolkata|ahmedabad|kochi|coimbatore|jaipur|indore|chandigarh|nagpur|bhubanesh?war|mysor?e|mysuru|mangalor?e|mangaluru|visakhapatnam|vadodara|thiruvananthapuram|trivandrum)\\b/i;
const AG_LOC_MAP={
  india:l=>AG_INDIA_RE.test(l),
  tn:l=>/\\b(tamil\\s*nadu|chennai|coimbatore|madurai|trichy|salem)\\b/i.test(l),
  bengaluru:l=>/\\b(bengaluru|bangalore)\\b/i.test(l),
  hyderabad:l=>/\\bhyderabad\\b/i.test(l),
  pune:l=>/\\bpune\\b/i.test(l),
  ncr:l=>/\\b(delhi|ncr|gurugram|gurgaon|noida)\\b/i.test(l),
  remote:l=>/\\bremote\\b/i.test(l)&&(AG_INDIA_RE.test(l)||/\\b(anywhere|global|worldwide|apac)\\b/i.test(l))
};
const AG_INTERN_RE=/\\b(intern|internship|interns)\\b/i;
const AG_FRESHER_RE=/(\\bintern(ship|s)?\\b|graduate|trainee|campus|fresher|new grad|university|entry[ -]level|apprentice|\\bjunior\\b|\\bjr\\.?\\b|early\\s+career|\\bco-?op\\b|(sde|swe|sdet|engineer|developer|analyst|scientist)\\s*[- ]?(i|1|l1)\\b|associate\\s+(?:software\\s+|security\\s+|cyber\\s+|qa\\s+|cloud\\s+|systems?\\s+|data\\s+|platform\\s+|backend\\s+|frontend\\s+|full.?stack\\s+)?(analyst|engineer|developer|consultant))/i;
const AG_ENTRY_DESC_RE=/(entry[ -]level|fresher|recent graduate|new graduate|(?:0|1)\\s*[-\\u2013to]+\\s*[12]\\s+(?:years?|yrs?)|(?:up\\s*to|max(?:imum)?(?:\\s+of)?)\\s*[12]\\s+(?:years?|yrs?)|\\b1\\s*\\+?\\s*(?:year|yr)s?\\s+(?:of\\s+)?(?:[\\w-]+\\s+){0,4}experien|\\bminimum\\s+(?:of\\s+)?[01]\\s*\\+?\\s*(?:year|yr)s?\\s+(?:of\\s+)?experien|currently\\s+(pursuing|enrolled)|final year|penultimate|graduat(?:e|ing)\\s+(?:in\\s+)?202[5-8]|class\\s+of\\s+202[5-8]|no\\s+prior\\s+experience)/i;
const AG_CYBER_RE=/(security|cyber|\\bsoc\\b|appsec|devsecops|grc|vulnerab|threat|penetration|identity|infosec|red team|blue team|incident response|malware|\\biam\\b)/i;
const AG_SWE_RE=/(software|sde|swe|backend|frontend|full.?stack|developer|programmer|application developer|android|ios|mobile|react\\s+native|embedded|firmware|platform\\s+engineer|systems?\\s+engineer|devops|site reliability|\\bsre\\b|(?:ai|ml|machine\\s+learning)\\s+engineer)/i;
const AG_TECH_RE=new RegExp("(?:("+AG_SWE_RE.source+")|("+AG_CYBER_RE.source+"))","i");
const AG_SENIOR_RE=/(senior|\\bsr\\b|staff|principal|manager|director|\\blead\\b|architect|head of|\\bvp\\b|president|supervisor|superintendent|\\b(ii|iii|iv|v|vi)\\b|\\bl\\s?[2-9]\\b|\\b(?:sde|swe|sdet|engineer|developer|analyst|scientist|level)\\s*[- ]?(?:[2-9]|ii|iii|iv|v|vi)\\b)/i;
const AG_EXCLUDE_RE=/(account executive|\\bsales\\b|business development|\\bmarketing\\b|recruit(er|ing)|customer success|solutions? architect|pre.?sales|partner |executive assistant|secretary|data\\s+center\\s+security|physical\\s+security|power\\s*bi|power\\s+platform|pega|mulesoft|creatio|sfdc|salesforce|\\bsap\\b|workday|servicenow|computerized\\s+system\\s+validation|contact\\s+cent(?:re|er)|compliance\\s+specialist|finance\\s+transformation|supply\\s+chain\\s+analytics|data\\s+science\\s+consultant|consultant\\s+data\\s+science)/i;
const AG_NUM_WORDS={one:1,two:2,three:3,four:4,five:5,six:6,seven:7,eight:8,nine:9,ten:10,eleven:11,twelve:12};
const AG_NOT_REQ_RE=/(?:\\b(?:last|past|previous|recent)\\s+|\\bless\\s+than\\s+|\\bunder\\s+)$/i;
const AG_DEGREE_OR_TIME_RE=/\\b(bachelor|master|degree|diploma|b\\.?\\s*tech|b\\.?\\s*e\\.?|m\\.?\\s*tech|m\\.?\\s*s\\.?|phd|graduate|university|college|school|course|program|last|past|previous|recent|founded|established|history|ago|next|within\\s+(?:the\\s+)?(?:last|past)|less\\s+than|under)\\b/i;
const AG_EXP_HINT_RE=/(experien|\\bexp\\b|background|track\\s+record|hands[- ]on|professional|industry|relevant|minimum|at\\s+least|qualifications|required|\\bin\\s+(?:sre|software|security|cyber|engineering|development|backend|frontend|devops|cloud|platform|infrastructure|testing|qa|data|ml|ai)|\\b(?:building|developing|designing|architecting|managing|leading|working|coding|programming|deploying)\\b)/i;
const AG_YEARS_RE=/(?<![\\w.\\-])(\\d{1,2}|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)(?:\\s*\\(\\s*\\d{1,2}\\s*\\))?(?:\\s+or\\s+more)?\\s*(?:\\+|plus)?\\s*(?:(?:-|\\u2013|to)\\s*(\\d{1,2}|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve)\\s*(?:\\+|plus)?\\s*)?(?:years?|yrs?)\\b/gi;
function agTooMuchExp(text){
  if(!text)return false;
  const s=text.slice(0,10000);
  AG_YEARS_RE.lastIndex=0;
  let m;
  while((m=AG_YEARS_RE.exec(s))!==null){
    const rb=s.slice(Math.max(0,m.index-100),m.index);
    const ra=s.slice(m.index+m[0].length,m.index+m[0].length+140);
    const ctx=(ra.split(/[.;\\n]/)[0]||"")+" "+(rb.split(/[.;\\n]/).slice(-1)[0]||"");
    if(AG_DEGREE_OR_TIME_RE.test(ctx)||AG_NOT_REQ_RE.test(rb))continue;
    const toN=v=>!v?null:(/^\\d+$/.test(v)?parseInt(v,10):AG_NUM_WORDS[v.toLowerCase()]||null);
    const lo=toN(m[1]),hi=toN(m[2]);
    const standalone=(hi!==null)||/^[\\s\\W\\d]*(?:years?|yrs?)[\\s\\W]*$/i.test(ctx);
    if(!AG_EXP_HINT_RE.test(ctx)&&!standalone)continue;
    if(lo===null)continue;
    if(lo===0&&hi!==null&&hi<=2)continue;
    const req=hi!==null?Math.max(lo,hi):lo;
    if(req>2)return true;
  }
  return false;
}
function agDayOrd(s){
  const m=/^(\\d{4})-(\\d{2})-(\\d{2})/.exec(s||"");
  return m?Math.floor(Date.UTC(+m[1],+m[2]-1,+m[3])/864e5):null;
}
const TODAY_ORD=agDayOrd(TODAY);
function agIsRecent(j){
  const d=agDayOrd(j.posted||j.first_seen||"");
  return d===null||TODAY_ORD===null||(TODAY_ORD-d)<=__CUTOFF_DAYS__;
}
let agCtrl=null;
let agBackendActive=false;
function agUpdatePortals(){
  const raw=($("ag-q").value||"").trim()||($("ag-trk").value==="cyber"?"cyber security":"software engineer");
  const type=$("ag-type").value;
  const loc=$("ag-loc").value;
  const locTxt=loc==="tn"?"Chennai":loc==="bengaluru"?"Bengaluru":loc==="hyderabad"?"Hyderabad":loc==="pune"?"Pune":loc==="ncr"?"Delhi NCR":loc==="remote"?"Remote India":"India";
  const roleSuffix=type==="intern"?" internship":" fresher";
  const qFull=(raw+roleSuffix+" "+locTxt).trim();
  const eq=encodeURIComponent(qFull),eRaw=encodeURIComponent((raw+roleSuffix).trim()),eLoc=encodeURIComponent(locTxt||"India");
  const slug=raw.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"")||"software-engineer";
  const liExp=type==="intern"?"&f_E=1":"&f_E=1%2C2";
  const links=[
    ["LinkedIn",`https://www.linkedin.com/jobs/search/?keywords=${eRaw}&location=${eLoc}${liExp}`],
    ["Naukri",`https://www.naukri.com/${slug}-jobs?experience=0`],
    ["Unstop",`https://unstop.com/jobs?search=${eRaw}`],
    ["Indeed",`https://in.indeed.com/jobs?q=${eRaw}&l=${eLoc}`],
    ["Wellfound",`https://wellfound.com/jobs?q=${eRaw}`],
    ["Google Jobs",`https://www.google.com/search?q=${eq}+jobs`]
  ];
  if(document.title.includes("Government")){
    links.push(["NCS India",`https://www.ncs.gov.in/`],["AICTE Internships",`https://internship.aicte-india.org/`]);
  }
  $("ag-portals").innerHTML=links.map(([name,href])=>`<a class="ag-portal" href="${href}" target="_blank" rel="noopener">${esc(name)} ↗</a>`).join("");
}
function agMatches(job,terms,trk,type,locFn){
  const t=job.title||"",l=job.location||"",d=job.desc||job.reqs||"";
  if(!agIsRecent(job))return false;
  if(!locFn(l+" "+t))return false;
  if(SECTOR==="gov"){
    if(trk==="swe"&&job.track&&job.track!=="swe")return false;
    else if(trk==="cyber"&&job.track&&job.track!=="cyber")return false;
  }else{
    if(AG_EXCLUDE_RE.test(t)||AG_SENIOR_RE.test(t))return false;
    if(trk==="swe"&&!AG_SWE_RE.test(t))return false;
    else if(trk==="cyber"&&!AG_CYBER_RE.test(t))return false;
    else if(trk==="all"&&!AG_TECH_RE.test(t))return false;
  }
  if(type==="intern"&&!AG_INTERN_RE.test(t))return false;
  if(type==="job"&&AG_INTERN_RE.test(t))return false;
  if(agTooMuchExp(t)||agTooMuchExp(d))return false;
  if(terms.length){
    const hay=(t+" "+(job.company||"")+" "+l+" "+d).toLowerCase();
    if(!terms.every(w=>hay.includes(w)))return false;
  }
  return true;
}
function agClassifyTier(job){
  const t=job.title||"",d=job.desc||job.reqs||"";
  if(AG_FRESHER_RE.test(t)||AG_ENTRY_DESC_RE.test(d))return "fresher";
  return "watch";
}
async function agFetchDetail(kind,site,job,signal){
  if(!job||!job.key)return job;
  const pid=job.key.split(":")[1];
  if(!pid)return job;
  try{
    if(kind==="gh"){
      const r=await fetch(`https://boards-api.greenhouse.io/v1/boards/${encodeURIComponent(site)}/jobs/${encodeURIComponent(pid)}`,{signal});
      if(r.ok){
        const data=await r.json();
        job.desc=(data.content||"").replace(/<[^>]+>/g," ");
      }
    }else if(kind==="sr"){
      const r=await fetch(`https://api.smartrecruiters.com/v1/companies/${encodeURIComponent(site)}/postings/${encodeURIComponent(pid)}`,{signal});
      if(r.ok){
        const data=await r.json();
        const secs=((data.jobAd||{}).sections||{});
        job.desc=["jobDescription","qualifications","additionalInformation"].map(k=>(secs[k]&&secs[k].text)||"").join(" ").replace(/<[^>]+>/g," ");
      }
    }
  }catch(e){}
  return job;
}
async function agFetchBoard(entry,signal){
  const [kind,site,company]=entry;
  const ctrl=new AbortController();
  const tOut=setTimeout(()=>ctrl.abort(),8000);
  if(signal){
    if(signal.aborted)ctrl.abort();
    else signal.addEventListener("abort",()=>ctrl.abort(),{once:true});
  }
  try{
    if(kind==="gh"){
      const r=await fetch(`https://boards-api.greenhouse.io/v1/boards/${encodeURIComponent(site)}/jobs`,{signal:ctrl.signal});
      if(!r.ok)return[];
      const data=await r.json();
      return (data.jobs||[]).map(j=>({key:"gh:"+j.id,company,title:j.title||"",location:(j.location&&j.location.name)||"",url:j.absolute_url||"",posted:(j.first_published||"").slice(0,10),live:true}));
    }
    if(kind==="lv"){
      const r=await fetch(`https://api.lever.co/v0/postings/${encodeURIComponent(site)}?mode=json`,{signal:ctrl.signal});
      if(!r.ok)return[];
      const data=await r.json();
      return (Array.isArray(data)?data:[]).map(p=>({key:"lv:"+p.id,company,title:p.text||"",location:(p.categories&&p.categories.location)||"",url:p.hostedUrl||"",posted:typeof p.createdAt==="number"?new Date(p.createdAt).toISOString().slice(0,10):"",desc:p.descriptionPlain||"",live:true}));
    }
    if(kind==="ab"){
      const r=await fetch(`https://api.ashbyhq.com/posting-api/job-board/${encodeURIComponent(site)}`,{signal:ctrl.signal});
      if(!r.ok)return[];
      const data=await r.json();
      return (data.jobs||[]).map(p=>{
        const locs=[p.location||"",...((p.secondaryLocations||[]).map(s=>s&&s.location||""))].filter(Boolean);
        return{key:"ab:"+p.id,company,title:p.title||"",location:locs.join(", "),url:p.jobUrl||"",posted:(p.publishedAt||"").slice(0,10),desc:p.descriptionPlain||"",live:true};
      });
    }
    if(kind==="sr"){
      const r=await fetch(`https://api.smartrecruiters.com/v1/companies/${encodeURIComponent(site)}/postings?limit=100`,{signal:ctrl.signal});
      if(!r.ok)return[];
      const data=await r.json();
      return (data.content||[]).map(p=>{
        const lo=p.location||{};
        const loc=lo.fullLocation||[lo.city,lo.country].filter(Boolean).join(", ");
        return{key:"sr:"+p.id,company,title:p.name||"",location:loc,url:`https://jobs.smartrecruiters.com/${site}/${p.id}`,posted:(p.releasedDate||"").slice(0,10),live:true};
      });
    }
  }catch(e){return[];}finally{clearTimeout(tOut);}
  return[];
}
function agRenderResults(items){
  if(!items.length){
    $("ag-results").innerHTML=`<div class="empty" style="padding:20px"><h2>No matching roles found</h2><p>All filters match the automatic rule (0–2 yr · SWE &amp; Cyber Security · ≤__CUTOFF_DAYS__ days · reputed companies). Try broadening your keyword or location, or check the external portal links below.</p></div>`;
    return;
  }
  const ordered=[...items].sort((a,b)=>(b.emailed?1:0)-(a.emailed?1:0)||(a.alreadyOnPage?1:0)-(b.alreadyOnPage?1:0)||((a.tier==="watch")-(b.tier==="watch")));
  $("ag-results").innerHTML=ordered.slice(0,80).map(j=>{
    const isInt=AG_INTERN_RE.test(j.title||"");
    const statusBadge=j.emailed
      ?'<span class="badge ag-badge-mail">NEW · EMAILED</span>'
      :(j.alreadyOnPage
        ?'<span class="badge ag-badge-dup">ALREADY ON PAGE</span>'
        :'<span class="badge ag-badge-live">NEW · LIVE</span>');
    const tierBadge=j.tier==="watch"?'<span class="badge watch">VERIFY LEVEL</span>':"";
    return `<div class="ag-card">
      <div class="ag-card-main">
        <div class="ag-card-top">
          ${statusBadge}
          ${tierBadge}
          ${isInt?'<span class="badge intern">INTERNSHIP</span>':""}
          <span class="who">${esc(j.company)}</span>
        </div>
        <div class="ag-card-title">${esc(j.title)}</div>
        <div class="ag-card-meta">${esc(j.location||"Location n/a")} · posted ${esc(j.posted||"recent")}</div>
      </div>
      <a class="btn" href="${esc(j.url)}" target="_blank" rel="noopener">Apply →</a>
    </div>`;
  }).join("");
}
function agRoleSig(j){
  return ((j.company||"")+"|"+(j.title||"")+"|"+(j.location||"")).toLowerCase().replace(/\\s+/g," ").trim();
}
function agSetNotify(cls,html){
  const el=$("ag-notify");
  el.className="ag-notify "+(cls||"info");
  el.innerHTML=html;
  el.hidden=false;
}
async function agNotifyNew(query,newJobs,existingCount){
  const lines=newJobs.slice(0,15).map(j=>`- ${j.company}: ${j.title} (${j.location||"n/a"}) -> ${j.url}`).join("\\n");
  const mailto=`mailto:?subject=${encodeURIComponent("HirePulse Manual Agent: "+newJobs.length+" new role(s)")}&body=${encodeURIComponent(lines)}`;
  if(!$("ag-email").checked){
    agSetNotify("info",`<span>Found <b>${newJobs.length}</b> new role(s) not on the page${existingCount?` · <b>${existingCount}</b> already exist on the page`:""} (auto-email unchecked).</span><a href="${mailto}">Send via Mail app →</a>`);
    return;
  }
  agSetNotify("info",`<span>Found <b>${newJobs.length}</b> new role(s) not on the page — sending email…</span>`);
  try{
    const r=await fetch("/api/agent-notify",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({query:query||"(all)",new_jobs:newJobs,existing_count:existingCount})
    });
    const data=await r.json().catch(()=>({}));
    if(r.ok&&data.ok){
      agSetNotify("ok",`<span><b>${newJobs.length}</b> new role(s) emailed (${esc(data.status)})${existingCount?` · <b>${existingCount}</b> already existed on the page`:""}.</span>`);
    }else{
      agSetNotify("warn",`<span>Found <b>${newJobs.length}</b> new role(s), but email failed: ${esc(data.error||data.status||"unknown error")}.</span><a href="${mailto}">Send via Mail app →</a>`);
    }
  }catch(e){
    agSetNotify("warn",`<span>Found <b>${newJobs.length}</b> new role(s) (run locally via <code>--serve</code> for auto-SMTP email).</span><a href="${mailto}">Send via Mail app →</a>`);
  }
}
async function agRunScan(){
  if(agCtrl)agCtrl.abort();
  agCtrl=new AbortController();
  const sig=agCtrl.signal;
  const raw=($("ag-q").value||"").trim().toLowerCase();
  const terms=raw?raw.split(/\\s+/).filter(Boolean):[];
  const trk=$("ag-trk").value;
  const type=$("ag-type").value;
  const locVal=$("ag-loc").value;
  const locFn=AG_LOC_MAP[locVal]||AG_LOC_MAP.india;
  const sector=SECTOR;
  const emailNew=$("ag-email").checked;
  agUpdatePortals();
  $("ag-notify").hidden=true;
  $("ag-status").hidden=false;
  $("ag-stop").hidden=false;
  $("ag-run").disabled=true;
  $("ag-prog").style.width="12%";
  const started=Date.now();
  $("ag-status-txt").textContent="Running backend Python agent across all reputed sources (0–2 yr · SWE & Cyber · ≤__CUTOFF_DAYS__d)…";
  const timer=setInterval(()=>{
    const sec=Math.round((Date.now()-started)/1000);
    const pct=Math.min(92,12+Math.round(sec*0.8));
    $("ag-prog").style.width=pct+"%";
    $("ag-status-txt").textContent=`Backend Python agent scanning all sources (${sec}s)…`;
  },1000);
  agBackendActive=true;
  try{
    const resp=await fetch("/api/agent-scan",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({sector,query:raw,trk,type,loc:locVal,email_new:emailNew}),
      signal:sig
    });
    clearInterval(timer);
    agBackendActive=false;
    if(resp.ok){
      const data=await resp.json();
      if(data&&data.ok){
        if(Array.isArray(data.page_jobs)){
          JOBS.splice(0,JOBS.length,...data.page_jobs);
          render();
        }
        agRenderResults(data.results||[]);
        $("ag-prog").style.width="100%";
        $("ag-stop").hidden=true;
        $("ag-run").disabled=false;
        const newEmailed=data.new_emailed_count||0;
        const newAdded=data.new_on_page_count||0;
        const existing=data.existing_count||0;
        $("ag-status-txt").textContent=`Backend scan done — scanned ${data.scanned} postings (${data.errors||0} errors) · ${newEmailed+newAdded} new, ${existing} already on page`;
        if(newEmailed>0&&String(data.mail_status||"").startsWith("email: sent")){
          agSetNotify("ok",`<span>Backend agent detected <b>${newEmailed}</b> new role(s) and sent mail (${esc(data.mail_status)})${existing?` · <b>${existing}</b> matching role(s) already existed on the page`:""}.</span>`);
        }else if(newEmailed>0){
          agSetNotify("warn",`<span>Backend agent detected <b>${newEmailed}</b> new role(s), mail status: ${esc(data.mail_status||"skipped")}${existing?` · <b>${existing}</b> already existed on the page`:""}.</span>`);
        }else if(newAdded>0){
          agSetNotify("info",`<span>Backend agent added <b>${newAdded}</b> new verify-level role(s) to the page${existing?` · <b>${existing}</b> matching role(s) already existed on the page`:""} (no new fresher/intern role to mail).</span>`);
        }else if(existing>0){
          agSetNotify("info",`<span>All <b>${existing}</b> matching role(s) already exist on this page — no new roles to email.</span>`);
        }else{
          agSetNotify("info",`<span>Backend scan completed (${data.scanned} postings checked) — no matching roles for the current filter.</span>`);
        }
        return;
      }
    }else if(resp.status===409||resp.status>=500){
      const errData=await resp.json().catch(()=>({}));
      $("ag-stop").hidden=true;
      $("ag-run").disabled=false;
      $("ag-prog").style.width="0%";
      $("ag-status-txt").textContent=errData.error||`Backend error (HTTP ${resp.status}).`;
      agSetNotify("warn",`<span>${esc(errData.error||`Backend scan failed (HTTP ${resp.status}).`)}</span>`);
      return;
    }
  }catch(e){
    clearInterval(timer);
    agBackendActive=false;
    if(sig.aborted){
      $("ag-stop").hidden=true;
      $("ag-run").disabled=false;
      $("ag-status-txt").textContent="Backend scan stopped.";
      return;
    }
  }
  clearInterval(timer);
  agBackendActive=false;
  const pageKeys=new Set(JOBS.map(j=>j.key).filter(Boolean));
  const pageSigs=new Set(JOBS.map(agRoleSig));
  const seen=new Set();
  const results=[];
  const addItem=j=>{
    const k=agRoleSig(j);
    if(seen.has(k))return false;
    seen.add(k);
    const onPage=(j.key&&pageKeys.has(j.key))||pageSigs.has(k);
    results.push({...j,alreadyOnPage:onPage,tier:j.tier||agClassifyTier(j)});
    return true;
  };
  JOBS.filter(j=>agMatches(j,terms,trk,type,locFn)).forEach(j=>addItem({...j,live:false}));
  agRenderResults(results);
  const total=LIVE_BOARDS.length;
  if(!total){
    $("ag-prog").style.width="100%";
    $("ag-stop").hidden=true;
    $("ag-run").disabled=false;
    $("ag-status-txt").textContent=`Filtered ${results.length} tracked role(s) on this page (run locally via --serve for live ${SECTOR==="gov"?"government portal":"full-source"} refresh).`;
    if(results.length){
      agSetNotify("info",`<span>Showing <b>${results.length}</b> tracked role(s) matching your query. Run <code>python job_screener.py --serve</code> to scan live portals directly.</span>`);
    }
    return;
  }
  let done=0,okBoards=0;
  $("ag-prog").style.width="4%";
  $("ag-status-txt").textContent=`Found ${results.length} matching role(s) already on the page · scanning ${total} reputed company boards…`;
  const queue=[...LIVE_BOARDS];
  const workers=Array.from({length:8},async()=>{
    while(queue.length&&!sig.aborted){
      const entry=queue.shift();
      const [kind,site]=entry;
      const batch=await agFetchBoard(entry,sig);
      done++;
      if(batch.length)okBoards++;
      let candidates=batch.filter(j=>agMatches(j,[],trk,type,locFn));
      if((kind==="gh"||kind==="sr")&&candidates.length){
        await Promise.all(candidates.map(j=>agFetchDetail(kind,site,j,sig)));
      }
      candidates=candidates.filter(j=>agMatches(j,terms,trk,type,locFn));
      let added=false;
      candidates.forEach(j=>{
        if(addItem(j))added=true;
      });
      if(added)agRenderResults(results);
      $("ag-prog").style.width=Math.round(done/total*100)+"%";
      $("ag-status-txt").textContent=`Scanned ${done}/${total} reputed boards (${okBoards} responded) · ${results.length} matching role${results.length===1?"":"s"}`;
    }
  });
  await Promise.all(workers);
  $("ag-stop").hidden=true;
  $("ag-run").disabled=false;
  const newLive=results.filter(j=>!j.alreadyOnPage);
  const existingMatches=results.filter(j=>j.alreadyOnPage);
  if(sig.aborted){
    $("ag-status-txt").textContent=`Scan stopped at ${done}/${total} boards · ${newLive.length} new · ${existingMatches.length} already on page`;
    return;
  }
  $("ag-status-txt").textContent=`Done — scanned ${total} live boards (${okBoards} responded) · ${newLive.length} new, ${existingMatches.length} already on page`;
  if(newLive.length){
    await agNotifyNew(raw,newLive,existingMatches.length);
  }else if(existingMatches.length){
    agSetNotify("info",`<span>All <b>${existingMatches.length}</b> matching role(s) already exist on this page — no new roles to email.</span>`);
  }
}
function agOpen(){
  $("agent-modal").hidden=false;
  agUpdatePortals();
  setTimeout(()=>$("ag-q").focus(),30);
}
function agCancelScan(){
  if(agCtrl)agCtrl.abort();
  if(agBackendActive){
    agBackendActive=false;
    fetch("/api/agent-cancel",{method:"POST"}).catch(()=>{});
  }
}
function agClose(){
  agCancelScan();
  $("agent-modal").hidden=true;
}
$("agent-open").addEventListener("click",agOpen);
$("ag-close").addEventListener("click",agClose);
$("agent-modal").addEventListener("click",e=>{if(e.target===$("agent-modal"))agClose();});
document.addEventListener("keydown",e=>{if(e.key==="Escape"&&!$("agent-modal").hidden)agClose();});
$("ag-form").addEventListener("submit",agRunScan);
$("ag-stop").addEventListener("click",agCancelScan);
["ag-q","ag-trk","ag-type","ag-loc"].forEach(id=>$(id).addEventListener("input",agUpdatePortals));
document.querySelectorAll(".ag-chip").forEach(c=>c.addEventListener("click",()=>{
  $("ag-q").value=c.dataset.q||"";
  if(c.dataset.t)$("ag-type").value=c.dataset.t;
  agUpdatePortals();
  agRunScan();
}));
</script>
</body></html>
"""


def load_db(filename="jobs.json"):
    dbf = DOCS / filename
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


def update_db(db, matched, watch, today, state=None, active_companies=None,
              allowed_companies=None, max_age_days=MAX_POST_AGE_DAYS,
              tech_re=TECH, exclude_re=EXCLUDE, priority_set=PRIORITY_COMPANIES,
              check_reqs=False):
    prev_jobs = db.get("jobs", [])
    by_key = {j["key"]: dict(j) for j in prev_jobs}
    by_sig = {_role_sig(r["company"], r["title"], r.get("location", "")): r
              for r in by_key.values()}
    # one timestamp per run: a role's last_seen is the scan that saw it, so the
    # UI's "Latest jobs" is exactly the latest scan
    stamp = now_ist().strftime("%Y-%m-%d %H:%M:%S")
    # the state file starts a fresh 'first' when a role is re-listed after its
    # old entry expired (30 days) — keep the log's recency in step with it
    for k, rec in by_key.items():
        st = (state or {}).get(k)
        if isinstance(st, dict) and st.get("first", "") > rec.get("first_seen", ""):
            rec["first_seen"] = st["first"]
    for tier, jobs in (("fresher", matched), ("watch", watch)):
        for j in jobs:
            pri = j["company"].lower() in priority_set
            sig = _role_sig(j["company"], j["title"], j.get("location", ""))
            rec = by_key.get(j["key"]) or by_sig.get(sig)
            if rec:
                rec.update(last_seen=stamp, title=j["title"], location=j["location"],
                           url=j["url"], posted=j["posted"], track=j["track"],
                           priority=pri, tier=tier)
                if j.get("desc") and not rec.get("reqs"):
                    reqs = extract_requirements(j["desc"])
                    if check_reqs and not tech_re.search(reqs):
                        reqs = "    - " + re.sub(r"\s+", " ", j["desc"])[:700]
                    rec["reqs"] = reqs
            else:
                reqs = extract_requirements(j.get("desc", "")) if j.get("desc") else ""
                if check_reqs and j.get("desc") and not tech_re.search(reqs):
                    reqs = "    - " + re.sub(r"\s+", " ", j["desc"])[:700]
                rec = {
                    "key": j["key"], "company": j["company"], "title": j["title"],
                    "location": j["location"], "url": j["url"], "posted": j["posted"],
                    "track": j["track"], "tier": tier,
                    "first_seen": today, "last_seen": stamp,
                    "priority": pri,
                    "reqs": reqs,
                }
                by_key[j["key"]] = rec
                by_sig[sig] = rec
    today_d = date.fromisoformat(today)
    def _recent(rec):
        ref = (rec.get("posted") or rec.get("first_seen") or "")[:10]
        if not ref:
            return True
        try:
            return (today_d - date.fromisoformat(ref)).days <= max_age_days
        except ValueError:
            return True
    allowed = set(allowed_companies if allowed_companies is not None else monitored_companies())
    def _keeps(rec):
        t = rec.get("title", "")
        hay = t + (" " + rec.get("reqs", "") if check_reqs else "")
        seen_now = rec.get("last_seen") == stamp
        return (
            _recent(rec) and rec.get("company") in allowed
            and not SENIOR.search(t)
            and not wants_experience({"desc": rec.get("reqs", "")})
            and (seen_now or (tech_re.search(hay) and not exclude_re.search(t)))
            and (active_companies is None
                 or rec.get("company") not in active_companies
                 or seen_now)
        )
    new_jobs = [r for r in by_key.values() if _keeps(r)]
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
    names |= set(CUSTOM_FETCHERS)
    names.add("PwC")
    return sorted(names)


def monitored_gov_agencies():
    return sorted(GOV_FETCHERS)


def _live_boards():
    boards = [("gh", b, c) for b, c in GREENHOUSE_BOARDS.items()]
    boards += [("lv", s, c) for s, c in LEVER_SITES.items()]
    boards += [("ab", s, c) for s, c in ASHBY_SITES.items()]
    boards += [("sr", s, c) for s, c in SMARTRECRUITERS_SITES.items()]
    return boards


def _render_page(jobs, sources, updated, today, *, title, tagline,
                 org_label, org_noun, org_search_ph, org_filter_label,
                 all_orgs, org_ctx, priority_list, cutoff_days,
                 priv_active, extra_filters=""):
    priv_attr = 'class="sector-tab on" aria-current="page"' if priv_active else 'class="sector-tab"'
    gov_attr = 'class="sector-tab"' if priv_active else 'class="sector-tab on" aria-current="page"'
    return (INDEX_TMPL
            .replace("__SECTOR__", "priv" if priv_active else "gov")
            .replace("__TITLE__", title)
            .replace("__TAGLINE__", tagline)
            .replace("__PRIV_TAB_ATTR__", priv_attr)
            .replace("__GOV_TAB_ATTR__", gov_attr)
            .replace("__ORG_LABEL__", org_label)
            .replace("__ORG_NOUN__", org_noun)
            .replace("__ORG_SEARCH_PH__", org_search_ph)
            .replace("__ORG_FILTER_LABEL__", org_filter_label)
            .replace("__ALL_ORGS__", all_orgs)
            .replace("__ORG_CTX__", org_ctx)
            .replace("__EXTRA_FILTERS__", extra_filters)
            .replace("__CUTOFF_DAYS__", str(cutoff_days))
            .replace("__PRIORITY__", json.dumps(priority_list, ensure_ascii=False))
            .replace("__DATA__", json.dumps(jobs, ensure_ascii=False))
            .replace("__SOURCES__", json.dumps(sources, ensure_ascii=False))
            .replace("__LIVE_BOARDS__", json.dumps(_live_boards() if priv_active else [], ensure_ascii=False))
            .replace("__UPDATED__", updated)
            .replace("__TODAY__", today))


def write_site(db, today, gov_db=None):
    DOCS.mkdir(exist_ok=True)
    (DOCS / "jobs.json").write_text(
        json.dumps(db, indent=1, ensure_ascii=False), encoding="utf-8")
    priv_html = _render_page(
        db.get("jobs", []), monitored_companies(), db.get("updated", ""), today,
        title="HirePulse",
        tagline="Strict 0–2 yr Software Development &amp; Cyber Security · India · Posted within 15 days",
        org_label="Monitored companies",
        org_noun="companies",
        org_search_ph="Filter companies…",
        org_filter_label="Filter by company",
        all_orgs="All companies",
        org_ctx="company",
        priority_list=sorted(PRIORITY_COMPANIES),
        cutoff_days=MAX_POST_AGE_DAYS,
        priv_active=True,
    )
    (DOCS / "index.html").write_text(priv_html, encoding="utf-8")
    if gov_db is not None:
        (DOCS / "gov.json").write_text(
            json.dumps(gov_db, indent=1, ensure_ascii=False), encoding="utf-8")
        gov_html = _render_page(
            gov_db.get("jobs", []), monitored_gov_agencies(),
            gov_db.get("updated", db.get("updated", "")), today,
            title="HirePulse · Government Sector",
            tagline="Indian &amp; Tamil Nadu Government · Software Dev, Cyber Security &amp; Internships (0–2 yr)",
            org_label="Monitored agencies &amp; PSUs",
            org_noun="agencies",
            org_search_ph="Filter agencies…",
            org_filter_label="Filter by agency",
            all_orgs="All agencies",
            org_ctx="agency",
            priority_list=sorted(GOV_PRIORITY),
            cutoff_days=GOV_MAX_POST_AGE_DAYS,
            priv_active=False,
            extra_filters='<label class="check"><input type="checkbox" id="tnonly"><svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 10c0 6-8 12-8 12s-8-6-8-12a8 8 0 0 1 16 0Z"/><circle cx="12" cy="10" r="3"/></svg>Tamil Nadu only</label>',
        )
        (DOCS / "gov.html").write_text(gov_html, encoding="utf-8")
    return DOCS / "index.html"


def _subproc_kw():
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return {"creationflags": flags} if flags else {}


def _git(args, timeout=60):
    try:
        r = subprocess.run(["git", *args], cwd=str(ROOT),
                           capture_output=True, text=True, timeout=timeout,
                           **_subproc_kw())
        return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()
    except (subprocess.TimeoutExpired, OSError) as exc:
        return 1, str(exc)


def _abort_rebase_if_active():
    rm = ROOT / ".git" / "rebase-merge"
    ra = ROOT / ".git" / "rebase-apply"
    if rm.exists() or ra.exists():
        _git(["rebase", "--abort"], timeout=30)
        # Corrupted rebase directories (e.g. missing head-name) leave rebase-merge behind
        if rm.exists() or ra.exists():
            shutil.rmtree(rm, ignore_errors=True)
            shutil.rmtree(ra, ignore_errors=True)
            _git(["reset", "--merge"], timeout=30)


def _is_generated_path(path):
    p = path.strip().replace("\\", "/")
    return p == "screener-state.json" or p.startswith("docs/")


def _only_generated_divergence():
    rc, diff_out = _git(["diff", "--name-only", "origin/main..HEAD"], timeout=30)
    if rc != 0:
        return False
    files = [line for line in diff_out.splitlines() if line.strip()]
    if files and not all(_is_generated_path(f) for f in files):
        return False
    rc2, log_out = _git(["log", "--format=%s", "origin/main..HEAD"], timeout=30)
    if rc2 != 0:
        return False
    msgs = [line for line in log_out.splitlines() if line.strip()]
    return all(m.startswith("daily log ") for m in msgs)


def _working_tree_only_generated():
    rc, st_out = _git(["status", "--porcelain"], timeout=30)
    if rc != 0:
        return False
    for line in st_out.splitlines():
        if not line.strip():
            continue
        path = line[3:].split(" -> ")[-1].strip().strip('"')
        if not _is_generated_path(path):
            return False
    return True


def _merge_state_dicts(base, overlay):
    merged = dict(base or {})
    for k, v in (overlay or {}).items():
        if k in ("mailed", "mailed_sigs") and isinstance(v, dict):
            cur = dict(merged.get(k) or {})
            for mk, mv in v.items():
                if mk not in cur or str(mv) > str(cur[mk]):
                    cur[mk] = mv
            merged[k] = cur
        elif k == "last_mail":
            if str(v or "") > str(merged.get("last_mail") or ""):
                merged["last_mail"] = v
        elif isinstance(v, dict) and isinstance(merged.get(k), dict):
            c = dict(merged[k])
            if str(v.get("last", "")) >= str(c.get("last", "")):
                c["last"] = v.get("last", c.get("last", ""))
            if str(v.get("first", "")) and (not c.get("first") or str(v["first"]) < str(c["first"])):
                c["first"] = v["first"]
            merged[k] = c
        else:
            merged[k] = v
    return merged


def _read_origin_state():
    rc, raw = _git(["show", "origin/main:screener-state.json"], timeout=30)
    if rc == 0 and raw:
        try:
            return json.loads(raw)
        except Exception:
            pass
    return {}


def _sync_repo():
    out = ""
    for attempt in range(2):
        _abort_rebase_if_active()
        local_state = {}
        cleaned_dirty = False
        if _working_tree_only_generated():
            rc_st, st_out = _git(["status", "--porcelain"], timeout=30)
            if rc_st == 0 and st_out.strip():
                if STATE_FILE.exists():
                    try:
                        local_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                    except Exception:
                        local_state = {}
                _git(["checkout", "--", "docs", "screener-state.json"], timeout=30)
                cleaned_dirty = True
        rc, out = _git(["pull", "--rebase", "--autostash", "origin", "main"], timeout=60)
        if rc == 0:
            if cleaned_dirty and local_state and STATE_FILE.exists():
                try:
                    cur_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                    merged = _merge_state_dicts(cur_state, local_state)
                    STATE_FILE.write_text(json.dumps(merged, indent=1), encoding="utf-8")
                except Exception:
                    pass
            return "sync ok" if "Already up to date" not in out else "already up to date"
        _abort_rebase_if_active()
        if "Could not resolve host" not in out and _only_generated_divergence() and _working_tree_only_generated():
            if not local_state and STATE_FILE.exists():
                try:
                    local_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                except Exception:
                    local_state = {}
            rc_f, _ = _git(["fetch", "origin", "main"], timeout=60)
            if rc_f == 0:
                rc_r, _ = _git(["reset", "--hard", "origin/main"], timeout=30)
                if rc_r == 0:
                    origin_state = {}
                    if STATE_FILE.exists():
                        try:
                            origin_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                        except Exception:
                            origin_state = {}
                    merged = _merge_state_dicts(origin_state, local_state)
                    if merged:
                        STATE_FILE.write_text(json.dumps(merged, indent=1), encoding="utf-8")
                    return "sync ok (reconciled generated logs)"
        if attempt == 0:
            time.sleep(5)
    return f"sync failed: {out[:160]}"


def push_site(today):
    if not load_notify().get("site", {}).get("push"):
        return "site push: disabled (set site.push=true in mailer.json)"
    _abort_rebase_if_active()
    for args in (["add", "docs"], ["add", "-f", "screener-state.json"]):
        rc, out = _git(args, timeout=120)
        if rc != 0:
            return f"site push: FAILED - {out[:140]}"
    rc_diff, _ = _git(["diff", "--cached", "--quiet"], timeout=30)
    if rc_diff != 0:
        rc_c, out_c = _git(["commit", "-m", f"daily log {today}"], timeout=120)
        if rc_c != 0 and "nothing to commit" not in out_c:
            return f"site push: FAILED - {out_c[:140]}"

    for attempt in range(2):
        rc_p, out_p = _git(["pull", "--rebase", "--autostash", "origin", "main"], timeout=120)
        if rc_p != 0:
            _abort_rebase_if_active()
            # Resolve generated-file conflicts by replaying our fresh docs + merged state onto origin/main
            if _only_generated_divergence() and _working_tree_only_generated():
                doc_files = {p.name: p.read_bytes() for p in DOCS.iterdir() if p.is_file()} if DOCS.exists() else {}
                local_state = {}
                if STATE_FILE.exists():
                    try:
                        local_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                    except Exception:
                        local_state = {}
                rc_f, out_f = _git(["fetch", "origin", "main"], timeout=60)
                if rc_f != 0:
                    return f"site push: FAILED - {out_f[:140]}"
                origin_state = _read_origin_state()
                rc_r, out_r = _git(["reset", "--hard", "origin/main"], timeout=30)
                if rc_r != 0:
                    return f"site push: FAILED - {out_r[:140]}"
                DOCS.mkdir(exist_ok=True)
                for name, raw in doc_files.items():
                    (DOCS / name).write_bytes(raw)
                merged = _merge_state_dicts(origin_state, local_state)
                STATE_FILE.write_text(json.dumps(merged, indent=1), encoding="utf-8")
                _git(["add", "docs"], timeout=60)
                _git(["add", "-f", "screener-state.json"], timeout=60)
                rc_d2, _ = _git(["diff", "--cached", "--quiet"], timeout=30)
                if rc_d2 != 0:
                    rc_c2, out_c2 = _git(["commit", "-m", f"daily log {today}"], timeout=60)
                    if rc_c2 != 0:
                        return f"site push: FAILED - {out_c2[:140]}"
            else:
                return f"site push: FAILED - {out_p[:140]}"
        rc_ahead, ahead_out = _git(["rev-list", "--count", "origin/main..HEAD"], timeout=30)
        if rc_ahead == 0 and ahead_out.strip() == "0":
            return "site push: nothing new to commit"
        rc_push, out_push = _git(["push"], timeout=120)
        if rc_push == 0:
            return "site push: ok"
        if attempt == 0 and ("rejected" in out_push or "non-fast-forward" in out_push or "fetch first" in out_push):
            time.sleep(3)
            continue
        return f"site push: FAILED - {out_push[:140]}"
    return "site push: FAILED - retry limit exceeded"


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


# ----------------------------------------------------------- custom boards --
def _parse_date(val):
    """Best-effort YYYY-MM-DD normalization for RSS/meta/Workday date strings."""
    s = re.sub(r"\s+", " ", (val or "").strip())
    if not s:
        return ""
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}", s):
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                return dt.astimezone(IST).date().isoformat()
        except ValueError:
            pass
    if re.match(r"^\d{4}-\d{2}-\d{2}", s):
        return s[:10]
    low = s.lower()
    today_d = today_ist()
    if "today" in low:
        return today_d.isoformat()
    if "yesterday" in low:
        return (today_d - timedelta(days=1)).isoformat()
    m = re.search(r"(\d+)\+?\s+days?\s+ago", low)
    if m:
        return (today_d - timedelta(days=int(m.group(1)))).isoformat()
    for fmt in ("%B %d, %Y", "%b %d, %Y", "%d-%b-%Y", "%m/%d/%Y", "%m/%d/%y"):
        try:
            return datetime.strptime(s, fmt).date().isoformat()
        except ValueError:
            pass
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone(IST)
        return dt.date().isoformat()
    except Exception:
        return ""


def _jsonld_locations(d):
    jl = d.get("jobLocation") or []
    jl = jl if isinstance(jl, list) else [jl]
    locs = []
    for l in jl:
        if not isinstance(l, dict):
            continue
        addr = l.get("address") or {}
        if isinstance(addr, dict):
            part = ", ".join(x for x in (
                addr.get("addressLocality"), addr.get("addressRegion"),
                addr.get("addressCountry")) if isinstance(x, str) and x)
            if part or l.get("name"):
                locs.append(part or l["name"])
        elif l.get("name"):
            locs.append(l["name"])
    return "; ".join(dict.fromkeys(locs))


def fetch_google():
    """Google Careers India early-career & internship listings (embedded ds:1)."""
    queries = [
        "location=India&target_level=EARLY&target_level=INTERN_AND_APPRENTICE",
        "location=India&q=software+intern",
        "location=India&q=security+intern",
    ]
    seen, out = set(), []
    for qs in queries:
        max_pages = 5 if "target_level" in qs else 1
        for page in range(1, max_pages + 1):
            raw = fetch(
                f"https://www.google.com/about/careers/applications/jobs/results/?{qs}&page={page}"
            ).decode("utf-8", "replace")
            m = re.search(
                r"AF_initDataCallback\(\{key:\s*'ds:1',\s*hash:[^,]+,\s*data:(.*?),\s*sideChannel:",
                raw, re.S)
            if not m:
                break
            rows = (json.loads(m.group(1)) or [[]])[0] or []
            for it in rows:
                if not isinstance(it, list) or len(it) < 10:
                    continue
                jid = str(it[0])
                if jid in seen:
                    continue
                seen.add(jid)
                locs = "; ".join(
                    x[0] for x in (it[9] or [])
                    if isinstance(x, list) and x and isinstance(x[0], str))
                ts = it[12][0] if len(it) > 12 and isinstance(it[12], list) and it[12] else None
                parts = [it[i][1] for i in (3, 4, 10)
                         if len(it) > i and isinstance(it[i], list) and len(it[i]) > 1 and it[i][1]]
                out.append({
                    "key": f"goog:{jid}",
                    "company": "Google",
                    "title": it[1] or "",
                    "location": locs,
                    "url": f"https://www.google.com/about/careers/applications/jobs/results/{jid}",
                    "posted": (ts_to_ist_date(ts)
                               if isinstance(ts, (int, float)) else ""),
                    "desc": strip_html("\n".join(parts)),
                })
            if len(rows) < 20:
                break
    return out


def _ms_opener():
    op = _cookie_opener()
    fetch("https://apply.careers.microsoft.com/careers?location=India", opener=op)
    return op


def fetch_microsoft():
    """Microsoft Careers India via Eightfold PCSX search API."""
    op = _ms_opener()
    out, start, total = [], 0, None
    while total is None or start < min(total, 300):
        raw = fetch(
            f"https://apply.careers.microsoft.com/api/pcsx/search"
            f"?domain=microsoft.com&query=&location=India&start={start}",
            headers={"Accept": "application/json"}, opener=op)
        data = (json.loads(raw) or {}).get("data") or {}
        if total is None:
            total = data.get("count") or 0
        positions = data.get("positions") or []
        if not positions:
            break
        for p in positions:
            ts = p.get("postedTs")
            out.append({
                "key": f"ms:{p['id']}",
                "company": "Microsoft",
                "title": p.get("name", ""),
                "location": "; ".join(p.get("locations") or []),
                "url": f"https://apply.careers.microsoft.com{p.get('positionUrl', '')}",
                "posted": (ts_to_ist_date(ts)
                           if isinstance(ts, (int, float)) else ""),
                "desc": "",
            })
        start += len(positions)
    return out


def microsoft_detail(job, opener):
    pid = job["key"].split(":", 1)[1]
    try:
        raw = fetch(
            f"https://apply.careers.microsoft.com/api/pcsx/position_details"
            f"?position_id={pid}&domain=microsoft.com",
            headers={"Accept": "application/json"}, opener=opener)
        d = (json.loads(raw) or {}).get("data") or {}
        job["desc"] = strip_html(d.get("jobDescription", ""))
    except Exception:
        job["desc"] = ""
    return job


def fetch_amazon():
    """Amazon Jobs India: tech categories + internships sorted by recency."""
    queries = [
        ("is_intern[]=1", 200),
        ("category[]=software-development", 300),
        ("category[]=systems-quality-security-engineering", 200),
        ("category[]=machine-learning-science", 200),
        ("category[]=data-science", 100),
        ("category[]=operations-it-support-engineering", 100),
    ]
    seen, out = set(), []
    cutoff = today_ist().toordinal() - MAX_POST_AGE_DAYS
    for q, cap in queries:
        for offset in range(0, cap, 100):
            raw = fetch(
                f"https://www.amazon.jobs/en/search.json?normalized_country_code[]=IND"
                f"&{q}&sort=recent&result_limit=100&offset={offset}",
                headers={"Accept": "application/json"})
            items = (json.loads(raw) or {}).get("jobs") or []
            if not items:
                break
            old_page = True
            for j in items:
                jid = str(j.get("id_icims") or j.get("id") or "")
                if not jid or jid in seen:
                    continue
                seen.add(jid)
                posted = _parse_date(j.get("posted_date", ""))
                if not posted or date.fromisoformat(posted).toordinal() >= cutoff:
                    old_page = False
                parts = [strip_html(j.get(k, "")) for k in (
                    "basic_qualifications", "preferred_qualifications", "description")]
                out.append({
                    "key": f"amz:{jid}",
                    "company": "Amazon",
                    "title": j.get("title", ""),
                    "location": j.get("normalized_location") or j.get("location") or "",
                    "url": f"https://www.amazon.jobs{j.get('job_path', '')}",
                    "posted": posted,
                    "desc": "\n".join(x for x in parts if x),
                })
            if len(items) < 100 or old_page:
                break
    return out


def _find_atlassian_jobs(obj):
    if isinstance(obj, list) and obj and isinstance(obj[0], dict) and "title" in (obj[0].get("fields") or {}):
        return obj
    if isinstance(obj, dict):
        for v in obj.values():
            r = _find_atlassian_jobs(v)
            if r:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _find_atlassian_jobs(v)
            if r:
                return r
    return None


def fetch_atlassian():
    """Atlassian Careers via SSR jobs gallery payload (plus optional iCIMS JD)."""
    raw_html = fetch("https://www.atlassian.com/company/careers/all-jobs", timeout=25).decode("utf-8", "replace")
    m = re.search(
        r"window\._uniformPreloadedComposition\s*=\s*(\{.*?\})\s*(?:;|</script>|\n\s*window\.)",
        raw_html, re.S,
    )
    items = []
    if m:
        comp = json.loads(m.group(1))
        items = _find_atlassian_jobs(comp) or []
    out = []
    for entry in items:
        f = entry.get("fields") or {}
        jid = str(f.get("id") or (entry.get("sys") or {}).get("id") or "")
        title = f.get("title") or ""
        if not jid or not title:
            continue
        loc = "; ".join(f.get("locations") or [])
        meta_desc = " ".join(x for x in (f.get("category"), f.get("type")) if x)
        out.append({
            "key": f"atl:{jid}",
            "company": "Atlassian",
            "title": title,
            "location": loc,
            "url": f"https://www.atlassian.com/company/careers/details/{jid}",
            "posted": "",
            "desc": meta_desc,
            "_apply": f.get("applyUrl") or "",
        })

    def _enrich(j):
        ap = j.pop("_apply", "")
        if not ap or not (INDIA.search(j["location"]) and TECH.search(j["title"]) and not SENIOR.search(j["title"])):
            return j
        try:
            iframe_url = ap.split("?", 1)[0] + "?in_iframe=1"
            raw_d = fetch(iframe_url, timeout=8, retries=0).decode("utf-8", "replace")
            d = _extract_jsonld_job(raw_d)
            if d:
                if d.get("datePosted"):
                    j["posted"] = d["datePosted"][:10]
                if d.get("description"):
                    j["desc"] = strip_html(d["description"])
        except Exception:
            pass
        return j

    if out:
        with ThreadPoolExecutor(max_workers=4) as ex:
            out = list(ex.map(_enrich, out))
    return out


def fetch_deshaw():
    """D. E. Shaw & Co. India + global internships (from Next.js __NEXT_DATA__)."""
    seen, out = set(), []
    for base_url, is_india_site in (
        ("https://www.deshawindia.com/careers", True),
        ("https://www.deshaw.com/careers", False),
    ):
        raw = fetch(base_url).decode("utf-8", "replace")
        m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', raw, re.S)
        if not m:
            continue
        pp = (json.loads(m.group(1)).get("props") or {}).get("pageProps") or {}
        for bucket in ("regularJobs", "internships"):
            for item in pp.get(bucket) or []:
                d = item.get("data") if isinstance(item, dict) else None
                if not isinstance(d, dict) or not d.get("id"):
                    continue
                jid = str(d["id"])
                if jid in seen:
                    continue
                title = d.get("displayName", "")
                desc = strip_html((d.get("jobDescription") or {}).get("websiteDescription", ""))
                loc = "India" if is_india_site else ""
                if not is_india_site and not INDIA.search(f"{title} {desc[:800]}"):
                    continue
                if is_india_site:
                    cities = sorted(set(INDIA.findall(f"{title} {desc[:800]}")))
                    if cities:
                        loc = ", ".join(dict.fromkeys(c.title() for c in cities))
                        if "india" not in loc.lower():
                            loc += ", India"
                seen.add(jid)
                out.append({
                    "key": f"des:{jid}",
                    "company": "DE Shaw & Co",
                    "title": title,
                    "location": loc,
                    "url": f"{base_url}/{d.get('jobUrl', '')}",
                    "posted": "",
                    "desc": desc,
                })
    return out


def fetch_uber():
    """Uber Careers India across major Indian engineering hubs."""
    cities = ("Bengaluru", "Hyderabad", "Gurugram", "Mumbai", "Pune", "Chennai", "Delhi", "Noida")
    seen, out = set(), []

    def fetch_city(city):
        items = []
        for page in range(1, 5):
            raw = fetch(
                f"https://jobs.uber.com/api/jobs/search/?location={urllib.parse.quote(city)}"
                f"&page={page}&pageSize=50",
                headers={"Accept": "application/json"})
            data = json.loads(raw)
            jobs = data.get("jobs") or []
            if not jobs:
                break
            items.extend((city, j) for j in jobs)
            if page >= (data.get("totalPages") or 1):
                break
        return items

    with ThreadPoolExecutor(max_workers=4) as ex:
        for batch in ex.map(fetch_city, cities):
            for city, j in batch:
                jid = str(j.get("Id") or "")
                if not jid or jid in seen:
                    continue
                seen.add(jid)
                locs = "; ".join(
                    l.get("Address") or l.get("City") or ""
                    for l in (j.get("Locations") or []) if isinstance(l, dict))
                urls = j.get("Urls") or []
                path = urls[0].get("Url") if urls and isinstance(urls[0], dict) else f"/en/jobs/{jid}/"
                out.append({
                    "key": f"ubr:{jid}",
                    "company": "Uber",
                    "title": j.get("Title", ""),
                    "location": locs or f"{city}, India",
                    "url": f"https://jobs.uber.com{path}",
                    "posted": (j.get("DisplayDate") or "")[:10],
                    "desc": strip_html(j.get("Description", "")),
                })
    return out


def fetch_capgemini():
    """Capgemini India public jobs via WordPress LLM jobs index API."""
    base = "https://www.capgemini.com/wp-json/llm/v1/jobs?country_code=en-in&size=50"
    hdrs = {"Accept": "application/json"}
    non_exp_ids = set()
    try:
        non_exp = json.loads(fetch(
            f"{base}&experience_level=Students/Graduates,Professionals&page=1",
            headers=hdrs))
        for j in non_exp.get("items") or []:
            if j.get("id"):
                non_exp_ids.add(str(j["id"]))
        for p in range(2, min(int(non_exp.get("total_pages") or 1), 10) + 1):
            for j in json.loads(fetch(
                    f"{base}&experience_level=Students/Graduates,Professionals&page={p}",
                    headers=hdrs)).get("items") or []:
                if j.get("id"):
                    non_exp_ids.add(str(j["id"]))
    except Exception:
        pass
    first = json.loads(fetch(f"{base}&page=1", headers=hdrs))
    total_pages = min(int(first.get("total_pages") or 1), 25)
    pages_items = [first.get("items") or []]
    if total_pages > 1:
        def _page(p):
            return json.loads(fetch(f"{base}&page={p}", headers=hdrs)).get("items") or []
        with ThreadPoolExecutor(max_workers=6) as ex:
            pages_items.extend(ex.map(_page, range(2, total_pages + 1)))
    seen, out = set(), []
    for items in pages_items:
        for j in items:
            jid = str(j.get("id") or "")
            if not jid or jid in seen:
                continue
            seen.add(jid)
            title = j.get("title", "")
            if jid not in non_exp_ids and not FRESHER_TITLE.search(title):
                continue
            out.append({
                "key": f"cap:{jid}",
                "company": "Capgemini",
                "title": title,
                "location": j.get("location") or "India",
                "url": j.get("html_url") or "",
                "posted": "",
                "desc": "",
                "_llm": j.get("llm_url") or "",
            })
    return out


def capgemini_detail(job):
    """Fetch full JD, canonical apply URL, and date for a Capgemini role."""
    llm_url = job.pop("_llm", None)
    if not llm_url:
        return job
    try:
        det = json.loads(fetch(llm_url, headers={"Accept": "application/json"}, retries=1))
        if det.get("apply_url") or det.get("canonical_url"):
            job["url"] = det.get("apply_url") or det.get("canonical_url")
        posted = _parse_date(det.get("date_published") or det.get("last_updated") or "")
        if posted:
            job["posted"] = posted
        job["desc"] = strip_html(det.get("content") or det.get("summary") or "")
        exp_lvl = (det.get("experience_level") or "").lower()
        if "experienced" in exp_lvl and not FRESHER_TITLE.search(job.get("title", "")):
            job["_experienced"] = True
    except Exception:
        pass
    return job


def fetch_zoho():
    """Zoho Corp public Recruit Job_Openings API."""
    data = json.loads(fetch(
        "https://careers.zohocorp.com/recruit/v2/public/Job_Openings?pagename=Careers",
        headers={"Accept": "application/json"}))
    out = []
    for j in data.get("data") or []:
        loc = ", ".join(x for x in (j.get("City"), j.get("State"), j.get("Country1")) if x)
        out.append({
            "key": f"zoh:{j['id']}",
            "company": "Zoho",
            "title": j.get("Posting_Title") or j.get("Job_Opening_Name") or "",
            "location": loc,
            "url": j.get("$url", ""),
            "posted": (j.get("Date_Opened") or "")[:10],
            "desc": strip_html(j.get("Job_Description", "")),
        })
    return out


def fetch_zs():
    """ZS Associates India jobs API."""
    seen, out = set(), []
    for page in range(1, 6):
        data = json.loads(fetch(
            f"https://jobs.zs.com/api/jobs?page={page}&location=India&limit=100",
            headers={"Accept": "application/json"}))
        items = data.get("jobs") or []
        if not items:
            break
        for item in items:
            d = item.get("data") or {}
            jid = str(d.get("req_id") or d.get("slug") or "")
            if not jid or jid in seen:
                continue
            seen.add(jid)
            parts = [strip_html(d.get(k, "")) for k in (
                "qualifications", "responsibilities", "description")]
            out.append({
                "key": f"zs:{jid}",
                "company": "ZS",
                "title": d.get("title", ""),
                "location": d.get("full_location") or d.get("location_name") or d.get("country") or "",
                "url": f"https://jobs.zs.com/jobs/{d.get('slug', jid)}?lang=en-us",
                "posted": (d.get("posted_date") or "")[:10],
                "desc": "\n".join(x for x in parts if x),
            })
        if len(items) < 100:
            break
    return out


def fetch_publicis_sapient():
    """Publicis Sapient India jobs via AEM Solr search endpoint."""
    seen, out, start = set(), [], 0
    while True:
        raw = fetch(
            f"https://careers.publicissapient.com/bin/ps-redesign/careersJobsearch"
            f"?searchType=%2Fsearch&lang=en&q=&start={start}&rows=100&country=India",
            headers={"Accept": "application/json",
                     "Referer": "https://careers.publicissapient.com/job-search"})
        resp = (json.loads(raw) or {}).get("response") or {}
        docs = resp.get("docs") or []
        if not docs:
            break
        for j in docs:
            jid = str(j.get("id") or j.get("jobId") or "")
            if not jid or jid in seen:
                continue
            seen.add(jid)
            exp = (j.get("experienceLevel") or "").lower()
            if any(w in exp for w in ("senior", "director", "executive")):
                continue
            loc = j.get("displayLocation") or ", ".join(
                x for x in (j.get("city"), j.get("region"), j.get("countryName")) if x)
            out.append({
                "key": f"ps:{jid}",
                "company": "Publicis Sapient",
                "title": j.get("name", ""),
                "location": loc,
                "url": f"https://careers.publicissapient.com{j.get('jobDetailUrl', '')}",
                "posted": (j.get("releasedDate") or "")[:10],
                "desc": "",
            })
        start += len(docs)
        if start >= (resp.get("numFound") or 0) or len(docs) < 100:
            break
    return out


def publicis_sapient_detail(job):
    try:
        raw = fetch(job["url"]).decode("utf-8", "replace")
        d = _extract_jsonld_job(raw)
        if d:
            job["desc"] = strip_html(d.get("description", ""))
    except Exception:
        job["desc"] = ""
    return job


def _tcs_session():
    op = _cookie_opener()
    fetch("https://ibegin.tcsapps.com/candidate/next/", opener=op)
    req = urllib.request.Request(
        "https://ibegin.tcsapps.com/candidate/next/api/candidate",
        headers={"User-Agent": UA, "Accept": "application/json",
                 "Referer": "https://ibegin.tcsapps.com/candidate/next/"})
    with op.open(req, timeout=20) as r:
        tok = r.headers.get("X-NEXT-XSRF-TOKEN") or ""
        r.read()
    return op, tok


def fetch_tcs():
    """TCS iBegin India entry-level jobs."""
    op, tok = _tcs_session()
    out, page, total_pages = [], 1, 1
    hdrs = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "NEXT-XSRF-TOKEN": tok,
        "Origin": "https://ibegin.tcsapps.com",
        "Referer": "https://ibegin.tcsapps.com/candidate/next/en-IN/jobs/search",
    }
    while page <= min(total_pages, 15):
        payload = json.dumps({
            "includeRegularJob": True, "includeWalkIn": False,
            "searchTerms": [], "jobLocationFilters": [], "jobDomainFilters": [],
            "experienceLevelFilters": ["entry_level"], "skillFilters": [],
            "relevancySortOrder": "desc", "recentSortOrder": None,
            "lastDateToApplySortOrder": None, "page": page, "resultsPerPage": 50,
        }).encode()
        raw = fetch("https://ibegin.tcsapps.com/candidate/next/api/en-IN/search/jobs",
                    data=payload, headers=hdrs, opener=op)
        pl = (json.loads(raw) or {}).get("payload") or {}
        total_pages = pl.get("totalPages") or 1
        items = pl.get("content") or []
        if not items:
            break
        for j in items:
            min_exp = j.get("minimumExperienceInYears")
            if isinstance(min_exp, (int, float)) and min_exp > MAX_YEARS:
                continue
            title = j.get("title", "")
            if not (TECH.search(title) and not SENIOR.search(title)):
                continue
            loc = j.get("location") or "India"
            if "india" not in loc.lower():
                loc = f"{loc}, India"
            jid = str(j["id"])
            out.append({
                "key": f"tcs:{jid}",
                "company": "TCS",
                "title": title,
                "location": loc,
                "url": f"https://ibegin.tcsapps.com/candidate/next/en-IN/jobs/{jid}",
                "posted": "",
                "desc": ", ".join(j.get("skills") or []),
            })
        page += 1
    if out:
        with ThreadPoolExecutor(max_workers=4) as ex:
            out = list(ex.map(lambda j: tcs_detail(j, op), out[:20]))
    return out


def tcs_detail(job, opener):
    jid = job["key"].split(":", 1)[1].rstrip("JWjw")
    try:
        raw = fetch(
            f"https://ibegin.tcsapps.com/candidate/next/api/en-IN/job/desc/{jid}",
            headers={"Accept": "application/json",
                     "Referer": "https://ibegin.tcsapps.com/candidate/next/"},
            opener=opener)
        pl = (json.loads(raw) or {}).get("payload") or {}
        exp_raw = str(pl.get("experience") or "").strip()
        parts = [f"Experience: {exp_raw}" if exp_raw else "", pl.get("qualifications", ""),
                 pl.get("skilldetail", ""), strip_html(pl.get("description", ""))]
        job["desc"] = "\n".join(x for x in parts if x)
    except Exception:
        pass
    return job


def fetch_successfactors_sitemap(company, sitemap_url, key_prefix, ind_only=False):
    """Fetch tech fresher/non-senior India roles from SAP SuccessFactors sitemaps."""
    xml = fetch(sitemap_url, timeout=30).decode("utf-8", "replace")
    urls = re.findall(r"<loc>([^<]+/job/[^<]+)</loc>", xml)
    candidates = []
    for u in urls:
        u = htmllib.unescape(u)
        if ind_only and "-IND-" not in u and not INDIA.search(u):
            continue
        slug = u.split("/job/", 1)[1].strip("/").rsplit("/", 1)[0]
        norm = urllib.parse.unquote(slug).replace("-", " ").lower()
        if TECH.search(norm) and not SENIOR.search(norm) and not EXCLUDE.search(norm):
            jid = u.rstrip("/").rsplit("/", 1)[-1]
            candidates.append((jid, u, norm))
    candidates.sort(key=lambda x: not FRESHER_TITLE.search(x[2]))

    def detail(item):
        jid, u, _ = item
        try:
            raw = fetch(u, timeout=20, retries=1).decode("utf-8", "replace")
            tm = re.search(r'itemprop="title"[^>]*>([^<]+)<', raw)
            title = htmllib.unescape(tm.group(1)).strip() if tm else ""
            dp = re.search(r'itemprop="datePosted"\s+content="([^"]+)"', raw)
            if not dp:
                dp = re.search(r'Posting Start Date:\s*</span>\s*<span[^>]*>\s*([^<\s]+)', raw)
            posted = _parse_date(dp.group(1)) if dp else ""
            city_m = re.search(r'City:\s*</span>\s*<span[^>]*>\s*([^<]+)', raw)
            state_m = re.search(r'State/Province:\s*</span>\s*<span[^>]*>\s*([^<]+)', raw)
            if city_m:
                loc = ", ".join(x.strip() for x in (
                    city_m.group(1), state_m.group(1) if state_m else "", "India") if x and x.strip())
            else:
                slug_city = urllib.parse.unquote(u.split("/job/", 1)[1]).split("-", 1)[0]
                loc = f"{slug_city}, India" if INDIA.search(slug_city) else "India"
            descs = re.findall(r'itemprop="description"[^>]*>(.*?)</span>\s*</div>', raw, re.S)
            if not descs:
                m_jd = re.search(r'<span class="jobdescription">(.*?)</span>\s*</div>', raw, re.S)
                if m_jd:
                    descs = [m_jd.group(1)]
            desc = strip_html("\n".join(descs))
            return {
                "key": f"{key_prefix}:{jid}",
                "company": company,
                "title": title,
                "location": loc,
                "url": u,
                "posted": posted,
                "desc": desc,
            }
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=8) as ex:
        return [j for j in ex.map(detail, candidates[:150]) if j and j.get("title")]


def fetch_deloitte():
    return fetch_successfactors_sitemap(
        "Deloitte", "https://southasiacareers.deloitte.com/sitemap.xml", "del")


def fetch_wipro():
    return fetch_successfactors_sitemap(
        "Wipro", "https://careers.wipro.com/sitemap.xml", "wip", ind_only=True)


def fetch_accenture():
    """Accenture India jobs via Workday CXS API."""
    url = "https://accenture.wd103.myworkdayjobs.com/wday/cxs/accenture/AccentureCareers/jobs"
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    india_id = "c4f78be1a8f14da0ab49ce1162348a5e"
    queries = [("", 5), ("intern", 2), ("associate", 3), ("analyst", 2), ("graduate", 2), ("fresher", 2)]
    seen, out = set(), []
    for kw, pages in queries:
        for page in range(pages):
            body = json.dumps({
                "appliedFacets": {"locationCountry": [india_id]},
                "limit": 20, "offset": page * 20, "searchText": kw,
            }).encode()
            try:
                data = json.loads(fetch(url, data=body, headers=hdrs, retries=1))
            except Exception:
                break
            postings = data.get("jobPostings") or []
            if not postings:
                break
            for p in postings:
                ep = p.get("externalPath") or ""
                if not ep or ep in seen:
                    continue
                seen.add(ep)
                bullets = p.get("bulletFields") or []
                req_id = bullets[0] if bullets else ep.rsplit("_", 1)[-1]
                loc = bullets[1] if len(bullets) > 1 else "India"
                if "india" not in loc.lower():
                    loc = f"{loc}, India"
                out.append({
                    "key": f"acc:{req_id}",
                    "company": "Accenture",
                    "title": p.get("title", ""),
                    "location": loc,
                    "url": f"https://accenture.wd103.myworkdayjobs.com/en-US/AccentureCareers{ep}",
                    "posted": _parse_date(p.get("postedOn", "")),
                    "desc": "",
                    "_wd": ep,
                })
            if len(postings) < 20:
                break
    return out


def accenture_detail(job):
    ep = job.pop("_wd", None)
    if not ep:
        return job
    try:
        time.sleep(0.5)
        raw = fetch(
            f"https://accenture.wd103.myworkdayjobs.com/wday/cxs/accenture/AccentureCareers{ep}",
            headers={"Accept": "application/json"}, retries=1)
        ji = (json.loads(raw) or {}).get("jobPostingInfo") or {}
        if ji.get("externalUrl"):
            job["url"] = ji["externalUrl"]
        if ji.get("startDate"):
            job["posted"] = ji["startDate"][:10]
        job["desc"] = strip_html(ji.get("jobDescription", ""))
    except Exception:
        pass
    return job


def fetch_infosys():
    """Infosys jobs via BrassRing (Experienced + Campus) & SmartDreamers Typesense."""
    seen, out = set(), []
    op = _cookie_opener()
    for sid in (5439, 5440):
        try:
            home = f"https://sjobs.brassring.com/TGnewUI/Search/Home/Home?partnerid=25633&siteid={sid}"
            html = fetch(home, opener=op).decode("utf-8", "replace")
            m = re.search(r'name="__RequestVerificationToken"[^>]+value="([^"]+)"', html)
            if not m:
                continue
            body = json.dumps({
                "partnerId": 25633, "siteId": sid, "keyword": "", "location": "",
                "keywordCustomSolrFields": "", "locationCustomSolrFields": "",
                "linkId": "", "EncryptionValue": "",
                "facetfilterfields": {"Facet": []},
                "powersearchoptions": {"PowerSearchOption": []},
                "SortType": "LastUpdated", "pageNumber": 1, "encryptedSessionValue": "",
            }).encode()
            raw = fetch(
                "https://sjobs.brassring.com/TgNewUI/Search/Ajax/ProcessSortAndShowMoreJobs",
                data=body,
                headers={"Content-Type": "application/json;charset=UTF-8",
                         "Accept": "application/json",
                         "__RequestVerificationToken": m.group(1), "Referer": home},
                opener=op)
            for j in ((json.loads(raw) or {}).get("Jobs") or {}).get("Job") or []:
                qs = {q.get("QuestionName"): q.get("Value") or "" for q in j.get("Questions") or []}
                jid = str(qs.get("reqid") or qs.get("autoreq") or "")
                if not jid or jid in seen:
                    continue
                loc = qs.get("formtext2") or ""
                desc = strip_html(qs.get("jobdescription", ""))
                if not INDIA.search(loc) and not INDIA.search(desc[:800]):
                    continue
                seen.add(jid)
                out.append({
                    "key": f"inf:{jid}",
                    "company": "Infosys",
                    "title": qs.get("jobtitle", ""),
                    "location": loc or "India",
                    "url": j.get("Link", home),
                    "posted": _parse_date(qs.get("lastupdated", "")),
                    "desc": desc,
                })
        except Exception:
            pass
    try:
        ts = json.loads(fetch(
            "https://search.smartdreamers.com/collections/production_Infosys_jobs/documents/search"
            "?q=India&query_by=title,country,city&per_page=100",
            headers={"X-TYPESENSE-API-KEY": "NWg8OnzBAL9tKphbA4j6NbaZRZDH65l9",
                     "Accept": "application/json"}))
        for h in ts.get("hits") or []:
            doc = h.get("document") or {}
            loc = ", ".join(x for x in (*(doc.get("city") or []), *(doc.get("country") or [])) if x)
            if not INDIA.search(loc):
                continue
            jid = str(doc.get("reqid") or doc.get("id") or "")
            if not jid or jid in seen:
                continue
            seen.add(jid)
            slug = (doc.get("url_slug") or [""])[0]
            ts_sec = doc.get("created_at")
            out.append({
                "key": f"inf:{jid}",
                "company": "Infosys",
                "title": (doc.get("title") or [""])[0] if isinstance(doc.get("title"), list) else (doc.get("title") or ""),
                "location": loc,
                "url": f"https://digitalcareers.infosys.com/infosys/global-careers/{slug}",
                "posted": (ts_to_ist_date(ts_sec)
                           if isinstance(ts_sec, (int, float)) else ""),
                "desc": strip_html("\n".join(doc.get("summary") or [])),
            })
    except Exception:
        pass
    return out


def fetch_cognizant():
    """Cognizant India careers sitemap + JobPosting JSON-LD."""
    xml = fetch("https://careers.cognizant.com/sitemap.xml", timeout=30).decode("utf-8", "replace")
    urls = [u for u in re.findall(r"<loc>([^<]+)</loc>", xml)
            if "/india-en/jobs/" in u and len(u) > 45]
    candidates = []
    for u in urls:
        slug = u.rstrip("/").rsplit("/", 1)[-1].replace("-", " ").lower()
        if TECH.search(slug) and not SENIOR.search(slug) and not EXCLUDE.search(slug):
            jid = u.rstrip("/").rsplit("/", 2)[-2]
            candidates.append((jid, u, slug))
    candidates.sort(key=lambda x: not FRESHER_TITLE.search(x[2]))

    def detail(item):
        jid, u, _ = item
        try:
            raw = fetch(u, timeout=20, retries=1).decode("utf-8", "replace")
            d = _extract_jsonld_job(raw)
            if not d:
                return None
            return {
                "key": f"cog:{jid}",
                "company": "Cognizant",
                "title": d.get("title", ""),
                "location": _jsonld_locations(d) or "India",
                "url": d.get("url") or u,
                "posted": (d.get("datePosted") or "")[:10],
                "desc": strip_html(d.get("description", "")),
            }
        except Exception:
            return None

    with ThreadPoolExecutor(max_workers=8) as ex:
        return [j for j in ex.map(detail, candidates[:150]) if j and j.get("title")]


CUSTOM_FETCHERS = {
    "Google": fetch_google,
    "Microsoft": fetch_microsoft,
    "Amazon": fetch_amazon,
    "Atlassian": fetch_atlassian,
    "DE Shaw & Co": fetch_deshaw,
    "Uber": fetch_uber,
    "Capgemini": fetch_capgemini,
    "Zoho": fetch_zoho,
    "ZS": fetch_zs,
    "Publicis Sapient": fetch_publicis_sapient,
    "TCS": fetch_tcs,
    "Deloitte": fetch_deloitte,
    "Wipro": fetch_wipro,
    "Accenture": fetch_accenture,
    "Infosys": fetch_infosys,
    "Cognizant": fetch_cognizant,
}


# ------------------------------------------------------- government India ---
def _gov_key(prefix, seed):
    return f"{prefix}:{hashlib.sha1(seed.encode('utf-8')).hexdigest()[:12]}"


def _clean_text(raw):
    return re.sub(r"\s+", " ", htmllib.unescape(re.sub(r"<[^>]+>", " ", raw or ""))).strip()


def _parse_in_date(text):
    m = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", text or "")
    if m:
        return m.group(1)
    m = re.search(r"\b(\d{1,2})[/.\-](\d{1,2})[/.\-](20\d{2})\b", text or "")
    if m:
        d, mo, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if 1 <= mo <= 12 and 1 <= d <= 31:
            return f"{y:04d}-{mo:02d}-{d:02d}"
    return ""


def fetch_dic():
    """Digital India Corporation (MeitY) careers & BHASHINI internships."""
    html = fetch("https://www.dic.gov.in/careers", timeout=12, retries=1).decode("utf-8", "replace")
    cards = []
    for chunk in html.split('grid-item jobgrid')[1:]:
        u = re.search(r'href="(https?://dic\.gov\.in/jobs/[^"]+)"', chunk)
        t = re.search(r'<span class="job-title">\s*(.*?)\s*</span>', chunk, re.S)
        loc = re.search(r'<div class="job-location">.*?</i>\s*(.*?)\s*</div>', chunk, re.S)
        if u and t:
            cards.append((u.group(1), _clean_text(t.group(1)), _clean_text(loc.group(1)) if loc else "India"))
    seen, out = set(), []
    def detail(item):
        url, title, loc = item
        slug = url.rstrip("/").split("/")[-1]
        posted, desc = "", ""
        try:
            page = fetch(url, timeout=12, retries=1).decode("utf-8", "replace")
            dp = re.search(r'"datePublished"\s*:\s*"(20\d{2}-\d{2}-\d{2})', page)
            if dp:
                posted = dp.group(1)
            dm = re.search(
                r'<div class="job-description[^"]*">(.*?)(?:<div class="job-features"|<form class="jobpost-form"|<!-- Start Job Application Form)',
                page, re.S)
            desc = strip_html(dm.group(1)) if dm else ""
        except Exception:
            pass
        return {
            "key": f"dic:{slug}", "company": "DIC / Digital India",
            "title": title, "location": loc or "India",
            "url": url, "posted": posted, "desc": desc,
        }
    deduped = []
    for c in cards:
        if c[0] not in seen:
            seen.add(c[0])
            deduped.append(c)
    with ThreadPoolExecutor(max_workers=5) as ex:
        out = list(ex.map(detail, deduped[:25]))
    return out


def fetch_cdac():
    """C-DAC Current Job Opportunities across centres in India."""
    html = fetch("https://cdac.in/index.aspx?id=current_jobs", timeout=12, retries=1).decode("utf-8", "replace")
    skip = re.compile(
        r"(cancel|selected candidate|select list|written examination result|"
        r"list of shortlisted|corrigendum|final selection|result\b|"
        r"admit card|hall ticket)", re.I)
    cities = ("Pune|Bengaluru|Bangalore|Noida|Hyderabad|Chennai|"
              "Thiruvananthapuram|Guwahati|Mohali|Delhi|Mumbai|Kolkata|Imphal")
    seen, out = set(), []
    for block in re.findall(r"<p>(.*?)</p>", html, re.S | re.I):
        a = re.search(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', block, re.S | re.I)
        if not a:
            continue
        href, link_txt = a.group(1).strip(), _clean_text(a.group(2))
        txt = _clean_text(block)
        title = link_txt if len(link_txt) > 12 else txt
        if not title or skip.search(txt):
            continue
        if not re.search(r"(engineer|associate|consultant|developer|scientist|intern|project staff|c-dac)", txt, re.I):
            continue
        url = urllib.parse.urljoin("https://cdac.in/", htmllib.unescape(href))
        if url in seen:
            continue
        seen.add(url)
        loc_m = re.search(rf"\b({cities})\b", txt, re.I)
        city = loc_m.group(1) if loc_m else ""
        loc = "Chennai, Tamil Nadu, India" if city.lower() == "chennai" else (f"{city}, India" if city else "India")
        out.append({
            "key": _gov_key("cdac", url + "|" + title[:60]),
            "company": "C-DAC",
            "title": title[:160],
            "location": loc,
            "url": url,
            "posted": _parse_in_date(txt),
            "desc": txt,
        })
    return out


def fetch_nicsi():
    """NICSI (NIC / MeitY) technical vacancies and internship programme."""
    out = []
    html = fetch("https://nicsi.nic.in/nicsi/vacancies/", timeout=12, retries=1).decode("utf-8", "replace")
    for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", html, re.S | re.I):
        tds = re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S | re.I)
        if len(tds) < 5:
            continue
        part = _clean_text(tds[1])
        pos = _clean_text(tds[2])
        pub = _parse_in_date(_clean_text(tds[3]))
        last_dt = _clean_text(tds[4])
        link = re.search(r'href=["\']([^"\']+)["\']', tds[5] if len(tds) > 5 else tr)
        url = urllib.parse.urljoin("https://nicsi.nic.in", link.group(1)) if link else "https://nicsi.nic.in/nicsi/vacancies/"
        title = pos or part
        if not title:
            continue
        out.append({
            "key": _gov_key("nicsi", title + "|" + pub),
            "company": "NIC / NICSI",
            "title": title[:160],
            "location": "New Delhi, India",
            "url": url,
            "posted": pub,
            "desc": f"{part}. Positions: {pos}. Last date: {last_dt}",
        })
    try:
        ih = fetch("https://nicsi.nic.in/nicsi/internship/", timeout=12, retries=1).decode("utf-8", "replace")
        if re.search(r"NICSI Internship Programme", ih, re.I) and re.search(r"apply", ih, re.I):
            out.append({
                "key": "nicsi:internship-programme",
                "company": "NIC / NICSI",
                "title": "NICSI Internship Programme (Software / Cyber Security / Cloud)",
                "location": "New Delhi, India",
                "url": "https://nicsi.nic.in/nicsi/internship/",
                "posted": _parse_in_date(_clean_text(ih[:25000])),
                "desc": "MeitY / NICSI technical internship for engineering & MCA students in Cyber Security, SOC, Cloud, and Software Engineering.",
            })
    except Exception:
        pass
    return out


def fetch_becil():
    """BECIL (Govt. of India Enterprise) current recruitment notices."""
    html = fetch("https://www.becil.com/", timeout=30, retries=1).decode("utf-8", "replace")
    seen, out = set(), []
    for href, raw_txt in re.findall(r'<a[^>]+href=["\']([^"\']*sites/default/files/[^"\']+\.pdf)["\'][^>]*>(.*?)</a>', html, re.S | re.I):
        txt = _clean_text(raw_txt)
        if not txt or re.search(
                r"(result of vacancy|corrigendum|\btender\b|\brfp\b|\beoi\b|"
                r"expression of interest|request for proposal|empanelment)", txt, re.I):
            continue
        url = urllib.parse.urljoin("https://www.becil.com/", href)
        if url in seen:
            continue
        seen.add(url)
        out.append({
            "key": _gov_key("becil", url),
            "company": "BECIL",
            "title": re.sub(r"^\d{2}-\d{2}-20\d{2}\s*\|\s*[^|]+\|\s*", "", txt)[:160],
            "location": "Delhi NCR, India" if re.search(r"delhi|ncr|dmrc", txt, re.I) else "India",
            "url": url,
            "posted": _parse_in_date(txt),
            "desc": txt,
        })
    return out


def fetch_isro():
    """ISRO Careers & ICRB/Centre recruitment announcements."""
    html = fetch("https://www.isro.gov.in/Careers.html", timeout=12, retries=1).decode("utf-8", "replace")
    skip = re.compile(
        r"(answer key|selection panel|results of|revised response|short-listed|"
        r"skill test|document verification|interview|extension of time)", re.I)
    seen, out = set(), []
    for href, raw_txt in re.findall(r'<td[^>]*class=["\']news["\'][^>]*>\s*<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.S | re.I):
        txt = _clean_text(raw_txt).replace("Read More", "").strip()
        if not txt or skip.search(txt):
            continue
        url = urllib.parse.urljoin("https://www.isro.gov.in/", href)
        if url in seen:
            continue
        seen.add(url)
        out.append({
            "key": _gov_key("isro", url + "|" + txt[:60]),
            "company": "ISRO",
            "title": txt[:160],
            "location": "India",
            "url": url,
            "posted": _parse_in_date(txt),
            "desc": txt,
        })
    return out


def fetch_certin():
    """CERT-In (MeitY) direct recruitment & cyber security notices."""
    html = fetch("https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLISTRE", timeout=12, retries=1).decode("utf-8", "replace")
    seen, out = set(), []
    for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", html, re.S | re.I):
        txt = _clean_text(tr)
        if not re.search(r"(scientist|intern|recruit|vacanc)", txt, re.I) or len(txt) > 350:
            continue
        if re.search(r"cut-off|shortlist|admit card|result", txt, re.I):
            continue
        a = re.search(r'href=["\']([^"\']+)["\']', tr, re.I)
        url = urllib.parse.urljoin("https://www.cert-in.org.in/", a.group(1)) if a else "https://www.cert-in.org.in/s2cMainServlet?pageid=VLNLISTRE"
        if txt in seen:
            continue
        seen.add(txt)
        out.append({
            "key": _gov_key("certin", txt[:80]),
            "company": "CERT-In",
            "title": txt[:160],
            "location": "New Delhi, India",
            "url": url,
            "posted": _parse_in_date(txt),
            "desc": txt,
        })
    return out


def fetch_drdo():
    """DRDO RAC recruitment & GATE Scientist 'B' notices."""
    html = fetch("https://rac.gov.in/", timeout=12, retries=1).decode("utf-8", "replace")
    seen, out = set(), []
    for href, raw_txt in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.S | re.I):
        txt = _clean_text(raw_txt)
        if not txt or href.lower().startswith("javascript"):
            continue
        if not re.search(r"(scientist|advt|recruit|intern)", txt, re.I):
            continue
        if re.search(r"faq|direct recruitment$|^recruitment$", txt, re.I):
            continue
        url = urllib.parse.urljoin("https://rac.gov.in/", href)
        if url in seen:
            continue
        seen.add(url)
        out.append({
            "key": _gov_key("drdo", url + "|" + txt[:60]),
            "company": "DRDO RAC",
            "title": txt[:160],
            "location": "India",
            "url": url,
            "posted": _parse_in_date(txt),
            "desc": txt,
        })
    return out


def _parse_long_date(text):
    clean = re.sub(r"(\d+)(?:st|nd|rd|th)\b", r"\1", text or "", flags=re.I)
    m = re.search(
        r"\b(\d{1,2})\s+(January|February|March|April|May|June|July|August|"
        r"September|October|November|December)\s+(20\d{2})\b", clean, re.I)
    if m:
        try:
            return datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)}", "%d %B %Y").date()
        except ValueError:
            pass
    iso = _parse_in_date(text)
    if iso:
        try:
            return date.fromisoformat(iso)
        except ValueError:
            pass
    return None


def fetch_sets():
    """SETS Chennai (Taramani) cybersecurity & software research jobs + STARS internship."""
    out = []
    html = fetch("https://setsindia.in/careers/", timeout=12, retries=1).decode("utf-8", "replace")
    today_d = today_ist()
    for card in html.split('<div class="career_box row">')[1:]:
        h4 = re.search(r"<h4>(.*?)</h4>", card, re.S | re.I)
        if not h4:
            continue
        title = _clean_text(h4.group(1))
        if not title or re.search(r"selection result|result\b|corrigendum", title, re.I):
            continue
        h6 = re.search(r"<h6>(.*?)</h6>", card, re.S | re.I)
        last_txt = _clean_text(re.sub(r"<sup>(.*?)</sup>", r"\1 ", h6.group(1))) if h6 else ""
        last_d = _parse_long_date(last_txt)
        if last_d and last_d < today_d:
            continue
        pdf = re.search(r'href=["\']([^"\']+\.pdf)["\']', card, re.I)
        form = re.search(r'href=["\']\s*(https?://forms\.gle/[^"\']+)["\']', card, re.I)
        url = form.group(1).strip() if form else (pdf.group(1).strip() if pdf else "https://setsindia.in/careers/")
        details_url = pdf.group(1).strip() if pdf else "https://setsindia.in/careers/"
        out.append({
            "key": _gov_key("sets", title + "|" + details_url),
            "company": "SETS Chennai",
            "title": title[:160],
            "location": "Chennai, Tamil Nadu, India",
            "url": url,
            "posted": "",
            "desc": f"{title} at SETS Chennai (Society for Electronic Transactions and Security, Taramani, Chennai — Cyber Security, Cryptology & Software R&D). Last date: {last_txt or 'open'}. Notification PDF: {details_url}",
        })
    try:
        ih = fetch("https://setsindia.in/internships/", timeout=12, retries=1).decode("utf-8", "replace")
        if re.search(r"STARS|Security Technology Advancement", ih, re.I):
            out.append({
                "key": "sets:stars-internship",
                "company": "SETS Chennai",
                "title": "SETS STARS Internship (Cyber Security / Cryptology / Network & Hardware Security)",
                "location": "Chennai, Tamil Nadu, India",
                "url": "https://setsindia.in/internships/",
                "posted": "",
                "desc": "SETS Chennai STARS internship & final-year project programme for B.E./B.Tech/M.E./M.Tech (CSE, IT, Cyber Security) in Cryptology, Network Security, Hardware Security, and Quantum Security.",
            })
    except Exception:
        pass
    return out


def fetch_tnega():
    """Tamil Nadu e-Governance Agency (TNeGA, Chennai) careers & announcements."""
    out = []
    html = fetch("https://tnega.tn.gov.in/about/careers", timeout=12, retries=1).decode("utf-8", "replace")
    if not re.search(r"no active job openings currently", html, re.I):
        for href, raw_txt in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.S | re.I):
            txt = _clean_text(raw_txt)
            if not txt or not re.search(r"(developer|engineer|security|cyber|analyst|intern|architect)", txt, re.I):
                continue
            url = urllib.parse.urljoin("https://tnega.tn.gov.in/", href)
            out.append({
                "key": _gov_key("tnega", url + "|" + txt[:60]),
                "company": "TNeGA (TN e-Gov)",
                "title": txt[:160],
                "location": "Chennai, Tamil Nadu, India",
                "url": url,
                "posted": _parse_in_date(txt),
                "desc": f"Tamil Nadu e-Governance Agency (TNeGA) opening: {txt}",
            })
    return out


def fetch_elcot():
    """Electronics Corporation of Tamil Nadu (ELCOT) career notifications."""
    out = []
    html = fetch("https://elcot.in/careers/", timeout=12, retries=1).decode("utf-8", "replace")
    for href, raw_txt in re.findall(r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', html, re.S | re.I):
        txt = _clean_text(raw_txt)
        if not txt or len(txt) < 8:
            continue
        if not re.search(r"(recruit|consultant|developer|engineer|security|cyber|analyst|intern|advt|notification)", txt, re.I):
            continue
        if re.search(r"^careers$|^notifications$", txt, re.I):
            continue
        url = urllib.parse.urljoin("https://elcot.in/", href)
        out.append({
            "key": _gov_key("elcot", url + "|" + txt[:60]),
            "company": "ELCOT (TN Govt)",
            "title": txt[:160],
            "location": "Chennai, Tamil Nadu, India",
            "url": url,
            "posted": _parse_in_date(txt),
            "desc": txt,
        })
    return out


def fetch_cmrl():
    """Chennai Metro Rail Limited (CMRL) job notifications."""
    out, seen = [], set()
    html = fetch("https://chennaimetrorail.org/job-notifications/", timeout=12, retries=1).decode("utf-8", "replace")
    today_d = today_ist()
    for href in re.findall(r'href=["\']([^"\']*(?:Employment|Notification)[^"\']*\.pdf)["\']', html, re.I):
        if re.search(r"cancellation|addendum|final|result|selected", href, re.I):
            continue
        url = urllib.parse.urljoin("https://chennaimetrorail.org/", href)
        if url in seen:
            continue
        seen.add(url)
        slug = href.rsplit("/", 1)[-1].replace(".pdf", "").replace("-", " ")
        yrs = [int(y) for y in re.findall(r"\b(20\d{2})\b", slug)]
        if yrs and max(yrs) < today_d.year:
            continue
        m_last = re.search(r"Last[- ]date[- ]for[- ]submission[- ]is[- ](\d{2})[- ](\d{2})[- ](20\d{2})", slug, re.I)
        if m_last:
            try:
                if date(int(m_last.group(3)), int(m_last.group(2)), int(m_last.group(1))) < today_d:
                    continue
            except ValueError:
                pass
        if re.search(r"\b(GM|DGM|JGM|COO|CVO|Chief\s+Vigilance|Chief\s+Operating)\b", slug, re.I):
            continue
        out.append({
            "key": _gov_key("cmrl", url),
            "company": "CMRL (Chennai Metro)",
            "title": slug[:160],
            "location": "Chennai, Tamil Nadu, India",
            "url": url,
            "posted": _parse_in_date(slug),
            "desc": slug,
        })
    return out


GOV_FETCHERS = {
    "SETS Chennai": fetch_sets,
    "TNeGA (TN e-Gov)": fetch_tnega,
    "ELCOT (TN Govt)": fetch_elcot,
    "CMRL (Chennai Metro)": fetch_cmrl,
    "DIC / Digital India": fetch_dic,
    "C-DAC": fetch_cdac,
    "NIC / NICSI": fetch_nicsi,
    "BECIL": fetch_becil,
    "ISRO": fetch_isro,
    "CERT-In": fetch_certin,
    "DRDO RAC": fetch_drdo,
}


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


_DEGREE_OR_TIME = re.compile(
    r"\b(bachelor|master|degree|diploma|b\.?\s*tech|b\.?\s*e\.?|m\.?\s*tech|"
    r"m\.?\s*s\.?|phd|graduate|university|college|school|course|program|"
    r"last|past|previous|recent|founded|established|history|ago|next|"
    r"within\s+(?:the\s+)?(?:last|past)|less\s+than|under)\b", re.I)
_EXP_HINT = re.compile(
    r"(experien|\bexp\b|background|track\s+record|hands[- ]on|professional|"
    r"industry|relevant|minimum|at\s+least|qualifications|required|"
    r"\bin\s+(?:sre|software|security|cyber|engineering|development|backend|"
    r"frontend|devops|cloud|platform|infrastructure|testing|qa|data|ml|ai)|"
    r"\b(?:building|developing|designing|architecting|managing|leading|working|coding|programming|deploying)\b)", re.I)


def wants_experience(job):
    """True when the JD asks for more than MAX_YEARS of experience. A range is
    read by its bounds: '0-2 years' is entry-level, '1-3 years' is not."""
    desc = (job.get("desc") or "")[:12000]
    for m in YEARS_SPAN.finditer(desc):
        raw_before = desc[max(0, m.start() - 100):m.start()]
        raw_after = desc[m.end():m.end() + 140]
        context = (re.split(r"[.;\n]", raw_after)[0] + " " +
                   re.split(r"[.;\n]", raw_before)[-1])
        if _DEGREE_OR_TIME.search(context) or NOT_A_REQUIREMENT.search(raw_before):
            continue
        low, high = m.group(1), m.group(2)
        low = int(low) if low.isdigit() else _NUM_WORDS[low.lower()]
        high = (int(high) if high.isdigit() else _NUM_WORDS[high.lower()]) if high else low
        standalone = (m.group(2) is not None
                      or bool(re.fullmatch(r"[\s\W\d]*(?:years?|yrs?)[\s\W]*", context, re.I)))
        if not _EXP_HINT.search(context) and not standalone:
            continue
        if high > MAX_YEARS and low > 0:
            return True
    return False


def is_recent(job, max_age_days=MAX_POST_AGE_DAYS):
    """True when the role was posted within max_age_days."""
    posted = (job.get("posted") or "")[:10]
    if not posted:
        return True
    try:
        return (today_ist() - date.fromisoformat(posted)).days <= max_age_days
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


def gov_classify(job):
    hay = (job.get("title") or "") + " " + (job.get("desc") or "")[:1500]
    if CYBER.search(hay):
        return "cyber"
    if SWE.search(hay) or re.search(r"\b(software|developer|computer\s+science|devops|cloud|project\s+engineer|scientist)\b", hay, re.I):
        return "swe"
    return "other"


def gov_base_match(job):
    t = job.get("title") or ""
    hay = t + " " + (job.get("desc") or "")[:3000]
    return (len(t) > 3
            and is_recent(job, GOV_MAX_POST_AGE_DAYS)
            and GOV_TECH.search(hay)
            and not GOV_EXCLUDE.search(t))


def is_gov_match(job):
    if not gov_base_match(job) or wants_experience(job):
        return False
    t = job.get("title") or ""
    if SENIOR.search(t):
        return False
    desc = job.get("desc") or ""
    return (is_fresher(job)
            or bool(EXP_0_1.search(desc[:6000]))
            or bool(re.search(
                r"\b(project\s+engineer|project\s+associate|project\s+scientist|"
                r"junior\s+research\s+fellow|\bjrf\b|scientist\s*[-'\"]?\s*b|"
                r"executive[- ]it|internship)\b", t, re.I)))


def build_manual_agent_email(query, new_jobs, existing_count=0):
    e = lambda s: htmllib.escape(str(s or ""), quote=True)
    n = len(new_jobs)
    subject = f"HirePulse Manual Agent: {n} new role{'s' if n != 1 else ''} for \"{query}\""
    lines = [
        f"HirePulse Manual Job Agent found {n} new role(s) not on the dashboard",
        f"Search query: {query}",
    ]
    if existing_count:
        lines.append(f"Already on page (skipped): {existing_count}")
    lines.append("")
    cards = []
    for j in new_jobs:
        comp = j.get("company", "")
        title = j.get("title", "")
        loc = j.get("location") or "Location n/a"
        posted = j.get("posted") or "recent"
        url = j.get("url", "")
        lines.append(f"- [{comp}] {title} | {loc} | posted {posted}\n  {url}")
        cards.append(
            f'<div style="padding:12px 14px;border:1px solid #1e293b;border-radius:10px;background:#0f172a;margin-bottom:10px">'
            f'<div style="font-size:12px;color:#f5b73b;font-weight:700">{e(comp)}</div>'
            f'<div style="font-size:15px;color:#f8fafc;font-weight:600;margin:4px 0">{e(title)}</div>'
            f'<div style="font-size:12px;color:#94a3b8;margin-bottom:8px">{e(loc)} · posted {e(posted)}</div>'
            f'<a href="{e(url)}" style="display:inline-block;padding:6px 12px;background:#3b82f6;color:#fff;text-decoration:none;border-radius:6px;font-size:12px;font-weight:600">Apply →</a>'
            f'</div>'
        )
    html_body = (
        '<html><body style="background:#070b14;color:#f1f5f9;font-family:Segoe UI,Arial,sans-serif;padding:20px">'
        f'<h2 style="margin:0 0 6px;color:#f8fafc">HirePulse Manual Agent — {n} New Role(s)</h2>'
        f'<p style="color:#94a3b8;margin:0 0 16px">Query: <b>{e(query)}</b>'
        + (f' · {existing_count} already existed on the page' if existing_count else '')
        + '</p>'
        + "".join(cards)
        + '</body></html>'
    )
    return subject, "\n".join(lines), html_body


def _filter_agent_records(records, *, query="", trk="all", role_type="all", loc="india"):
    terms = [w for w in (query or "").strip().lower().split() if w]
    loc_patterns = {
        "india": INDIA,
        "tn": re.compile(r"\b(tamil\s*nadu|chennai|coimbatore|madurai|trichy|salem)\b", re.I),
        "bengaluru": re.compile(r"\b(bengaluru|bangalore)\b", re.I),
        "hyderabad": re.compile(r"\bhyderabad\b", re.I),
        "pune": re.compile(r"\bpune\b", re.I),
        "ncr": re.compile(r"\b(delhi|ncr|gurugram|gurgaon|noida)\b", re.I),
        "remote": re.compile(r"\bremote\b", re.I),
    }
    loc_re = loc_patterns.get(loc, INDIA)
    out = []
    for r in records:
        t = r.get("title", "")
        l = r.get("location", "")
        reqs = r.get("reqs", "")
        if trk in ("swe", "cyber") and r.get("track") != trk:
            continue
        if role_type == "intern" and not INTERN.search(t):
            continue
        if role_type == "job" and INTERN.search(t):
            continue
        if not loc_re.search(f"{l} {t}"):
            continue
        if terms:
            hay = f"{t} {r.get('company', '')} {l} {reqs}".lower()
            if not all(w in hay for w in terms):
                continue
        out.append(r)
    return out


class ScanCancelled(Exception):
    pass


def serve_site(port=8000):
    import threading
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

    class _HTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True

    scan_lock = threading.Lock()
    cancel_lock = threading.Lock()
    active_cancel = {"ev": None}

    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(DOCS), **kwargs)

        def _send_json(self, code, payload):
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            if self.path == "/api/agent-cancel":
                with cancel_lock:
                    if active_cancel["ev"] is not None:
                        active_cancel["ev"].set()
                self._send_json(200, {"ok": True})
                return

            if self.path == "/api/agent-scan":
                if not scan_lock.acquire(blocking=False):
                    self._send_json(409, {
                        "ok": False,
                        "error": "A backend scan is already running — please wait a moment and try again.",
                    })
                    return
                cancel_ev = threading.Event()
                with cancel_lock:
                    active_cancel["ev"] = cancel_ev
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                    sector = data.get("sector") or "priv"
                    email_new = bool(data.get("email_new", True))
                    query = data.get("query") or ""
                    trk = data.get("trk") or "all"
                    role_type = data.get("type") or "all"
                    loc = data.get("loc") or "india"

                    state_before = {}
                    if STATE_FILE.exists():
                        try:
                            state_before = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                        except Exception:
                            state_before = {}
                    prev_mailed = state_before.get("mailed") if isinstance(state_before.get("mailed"), dict) else {}
                    prev_mailed_sigs = state_before.get("mailed_sigs") if isinstance(state_before.get("mailed_sigs"), dict) else {}

                    res = run_screener(
                        send_mail=False,
                        push_site_flag=False,
                        force_manual=True,
                        cancel_event=cancel_ev,
                    )
                    if sector == "gov":
                        records = list(res["gov_db"].get("jobs", []))
                        prev_keys = res["prev_gov_keys"]
                        prev_sigs = res["prev_gov_sigs"]
                    else:
                        records = list(res["db"].get("jobs", []))
                        prev_keys = res["prev_priv_keys"]
                        prev_sigs = res["prev_priv_sigs"]

                    annotated = []
                    for r in records:
                        sig = _role_sig(r.get("company", ""), r.get("title", ""), r.get("location", ""))
                        on_page = (r.get("key") in prev_keys) or (sig in prev_sigs)
                        item = dict(r)
                        item["alreadyOnPage"] = on_page
                        item["emailed"] = False
                        item["isNewMailCandidate"] = (
                            not on_page
                            and r.get("tier") != "watch"
                            and r.get("key") not in prev_mailed
                            and sig not in prev_mailed_sigs
                        )
                        annotated.append(item)

                    filtered = _filter_agent_records(
                        annotated,
                        query=query,
                        trk=trk,
                        role_type=role_type,
                        loc=loc,
                    )
                    existing_count = sum(1 for r in filtered if r.get("alreadyOnPage"))
                    to_email = [r for r in filtered if r.get("isNewMailCandidate")]
                    mail_status = "no new roles (all matching roles already exist on the page)"
                    if email_new and to_email:
                        subject, body, html_body = build_manual_agent_email(
                            query or "(all)", to_email, existing_count
                        )
                        try:
                            mail_status = send_email(subject, body, html_body=html_body)
                        except Exception as exc:
                            mail_status = f"email failed: {exc}"
                        if mail_status.startswith("email: sent"):
                            today_str = today_ist().isoformat()
                            state_now = {}
                            if STATE_FILE.exists():
                                try:
                                    state_now = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                                except Exception:
                                    state_now = {}
                            m_dict = state_now.get("mailed") if isinstance(state_now.get("mailed"), dict) else {}
                            ms_dict = state_now.get("mailed_sigs") if isinstance(state_now.get("mailed_sigs"), dict) else {}
                            emailed_set = set()
                            for j in to_email:
                                m_dict[j["key"]] = today_str
                                ms_dict[_role_sig(j.get("company", ""), j.get("title", ""), j.get("location", ""))] = today_str
                                emailed_set.add(j["key"])
                            state_now["mailed"] = m_dict
                            state_now["mailed_sigs"] = ms_dict
                            STATE_FILE.write_text(json.dumps(state_now, indent=1), encoding="utf-8")
                            for r in filtered:
                                if r.get("key") in emailed_set:
                                    r["emailed"] = True
                    elif to_email and not email_new:
                        mail_status = "mail skipped (auto-email unchecked)"

                    filtered.sort(key=lambda r: (
                        not r.get("emailed"),
                        bool(r.get("alreadyOnPage")),
                        r.get("tier") == "watch",
                        not r.get("priority"),
                        r.get("company", ""),
                    ))
                    new_emailed_count = sum(1 for r in filtered if r.get("emailed") or r.get("isNewMailCandidate"))
                    new_on_page_count = sum(
                        1 for r in filtered
                        if not r.get("alreadyOnPage") and not r.get("emailed") and not r.get("isNewMailCandidate")
                    )
                    existing_count = sum(
                        1 for r in filtered
                        if r.get("alreadyOnPage") and not r.get("emailed") and not r.get("isNewMailCandidate")
                    )
                    self._send_json(200, {
                        "ok": True,
                        "mode": "backend",
                        "scanned": res["scanned"],
                        "errors": res["errors_count"],
                        "mail_status": mail_status,
                        "new_emailed_count": new_emailed_count,
                        "new_on_page_count": new_on_page_count,
                        "existing_count": existing_count,
                        "results": filtered,
                        "page_jobs": records,
                    })
                except ScanCancelled:
                    self._send_json(200, {"ok": False, "cancelled": True, "error": "Backend scan stopped."})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                finally:
                    with cancel_lock:
                        if active_cancel["ev"] is cancel_ev:
                            active_cancel["ev"] = None
                    scan_lock.release()
                return

            if self.path != "/api/agent-notify":
                self._send_json(404, {"ok": False, "error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                data = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
                new_jobs = data.get("new_jobs") or []
                if not new_jobs:
                    self._send_json(200, {"ok": True, "status": "no new roles"})
                    return
                subject, body, html_body = build_manual_agent_email(
                    data.get("query") or "(all)",
                    new_jobs,
                    int(data.get("existing_count") or 0),
                )
                status = send_email(subject, body, html_body=html_body)
                ok = status.startswith("email: sent")
                self._send_json(200 if ok else 400, {"ok": ok, "status": status, "error": "" if ok else status})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})

    srv = _HTTPServer(("127.0.0.1", port), Handler)
    print(f"[screener] serving {DOCS} at http://localhost:{port}/index.html")
    srv.serve_forever()


def _keep_recent_dates(mapping, min_ord):
    out = {}
    for k, v in (mapping or {}).items():
        try:
            if date.fromisoformat(str(v)[:10]).toordinal() >= min_ord:
                out[k] = v
        except ValueError:
            pass
    return out


def _mail_action(all_new_mail, state, now_dt, *, send_mail=True, force_manual=False,
                 degraded_msg=""):
    """Decide whether to send digest/alert mail or skip cleanly."""
    if not send_mail:
        return "skip", "mail skipped (--no-mail)"
    if force_manual and not all_new_mail:
        return "skip", "no new roles (all matching roles already exist on the page)"
    if all_new_mail:
        return "send", ""
    if degraded_msg:
        return "skip", degraded_msg
    today = now_dt.date().isoformat()
    if state.get("last_mail") == today:
        return "skip", "email: sent earlier today (skipping duplicate)"
    if (now_dt.hour, now_dt.minute) < DAILY_HEARTBEAT_IST:
        return "skip", "email: deferred (before 05:50 IST morning digest window; no new jobs)"
    return "send", ""


def _check_cancel(cancel_event):
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled("Backend scan stopped.")


def run_screener(send_mail=True, push_site_flag=True, force_manual=False, cancel_event=None):
    now_dt = now_ist()
    today_d = now_dt.date()
    today = today_d.isoformat()
    now = now_dt.strftime("%Y-%m-%d %H:%M")
    all_jobs, errors, failed_companies = [], [], set()

    _check_cancel(cancel_event)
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

    _check_cancel(cancel_event)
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

    _check_cancel(cancel_event)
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

    _check_cancel(cancel_event)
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

    _check_cancel(cancel_event)
    for name, base in PHENOM_SITES.items():
        try:
            all_jobs += fetch_phenom(name, base)
        except Exception as e:
            errors.append(f"phenom/{name}: {e}")
            failed_companies.add(name.title())

    _check_cancel(cancel_event)
    try:
        all_jobs += fetch_pwc()
    except Exception as e:
        errors.append(f"pwc: {e}")
        failed_companies.add("PwC")

    _check_cancel(cancel_event)
    with ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(fn): company for company, fn in CUSTOM_FETCHERS.items()}
        for fu in as_completed(futs):
            company = futs[fu]
            try:
                all_jobs += fu.result()
            except Exception as e:
                errors.append(f"{company.lower()}: {e}")
                failed_companies.add(company)

    _check_cancel(cancel_event)
    db = load_db("jobs.json")
    gov_db = load_db("gov.json")
    cached_reqs = {
        j["key"]: j["reqs"]
        for j in db.get("jobs", [])
        if j.get("key") and j.get("reqs")
    }
    matched = [j for j in all_jobs if j.get("title") and is_match(j)]

    def _enrich_details(items):
        ms_op = _ms_opener() if any(j["key"].startswith("ms:") for j in items) else None
        tcs_op = _tcs_session()[0] if any(j["key"].startswith("tcs:") for j in items) else None
        detail_futs = []
        with ThreadPoolExecutor(max_workers=6) as ex:
            for j in items:
                k = j["key"]
                if k.startswith("gh:"):
                    board = next(b for b, c in GREENHOUSE_BOARDS.items() if c == j["company"])
                    detail_futs.append(ex.submit(greenhouse_detail, board, j))
                elif k.startswith("sr:"):
                    site = next(s for s, c in SMARTRECRUITERS_SITES.items() if c == j["company"])
                    detail_futs.append(ex.submit(smartrecruiters_detail, site, j))
                elif k.startswith("ms:") and ms_op:
                    detail_futs.append(ex.submit(microsoft_detail, j, ms_op))
                elif k.startswith("ps:"):
                    detail_futs.append(ex.submit(publicis_sapient_detail, j))
                elif k.startswith("tcs:") and tcs_op:
                    detail_futs.append(ex.submit(tcs_detail, j, tcs_op))
                elif k.startswith("cap:"):
                    detail_futs.append(ex.submit(capgemini_detail, j))
            for fu in as_completed(detail_futs):
                fu.result()
        for j in items:
            if j["key"].startswith("acc:"):
                _check_cancel(cancel_event)
                accenture_detail(j)

    _enrich_details(matched)

    # drop roles whose full JD is stale or asks for more than MAX_YEARS
    for j in matched:
        j.pop("_experienced", None)
    matched = [j for j in matched if is_recent(j) and not wants_experience(j)]

    # watch tier: India tech roles without an explicit fresher marker.
    # Logged in the UI (never mailed); the JD check drops roles asking for
    # more than MAX_YEARS and can promote genuinely entry-level JDs into the
    # fresher (mailed) tier.
    watch = [j for j in all_jobs
             if j.get("title") and base_match(j) and not is_fresher(j)
             and j["key"] not in {m["key"] for m in matched}]
    # Cap watch detail fetches per company so one large board doesn't starve others
    per_cmp, watch_to_enrich = {}, []
    for j in watch:
        if j["key"].startswith("acc:") and j["key"] in cached_reqs:
            j["desc"] = cached_reqs[j["key"]]
            continue
        if j["key"].startswith(("gh:", "sr:", "ms:", "ps:", "tcs:", "acc:", "cap:")):
            cnt = per_cmp.get(j["company"], 0)
            if cnt < 10:
                per_cmp[j["company"]] = cnt + 1
                watch_to_enrich.append(j)
        if len(watch_to_enrich) >= 80:
            break
    _check_cancel(cancel_event)
    _enrich_details(watch_to_enrich)
    promoted, kept = [], []
    for j in watch:
        exp_tagged = j.pop("_experienced", False)
        if not is_recent(j) or wants_experience(j):
            continue
        if is_fresher(j):
            promoted.append(j)
        elif not exp_tagged:
            kept.append(j)
    matched = _dedupe_jobs(matched + promoted)
    watch = _dedupe_jobs(kept, {_role_sig(j["company"], j["title"], j.get("location", ""))
                               for j in matched})
    near_miss = watch[:6]

    for j in matched + watch:
        j["track"] = classify(j)

    # ---- Government Sector (India: MeitY / C-DAC / CERT-In / NICSI / ISRO / DRDO / BECIL)
    _check_cancel(cancel_event)
    gov_raw, gov_errors, failed_gov = [], [], set()
    with ThreadPoolExecutor(max_workers=5) as ex:
        gfuts = {ex.submit(fn): agency for agency, fn in GOV_FETCHERS.items()}
        for fu in as_completed(gfuts):
            agency = gfuts[fu]
            try:
                gov_raw += fu.result()
            except Exception as e:
                gov_errors.append(f"gov/{agency.lower()}: {e}")
                failed_gov.add(agency)
    _check_cancel(cancel_event)

    total_priv_sources = (
        len(GREENHOUSE_BOARDS) + len(LEVER_SITES) + len(ASHBY_SITES)
        + len(SMARTRECRUITERS_SITES) + len(PHENOM_SITES) + 1 + len(CUSTOM_FETCHERS)
    )
    all_offline = (len(all_jobs) == 0 and len(gov_raw) == 0 and len(errors) >= total_priv_sources // 2)
    degraded_msg = ""
    if all_offline:
        degraded_msg = f"email: deferred (offline — {len(errors)}/{total_priv_sources} private sources failed)"
    elif len(errors) > max(8, total_priv_sources // 3):
        degraded_msg = f"email: deferred (degraded scan — {len(errors)}/{total_priv_sources} private sources failed)"

    if all_offline:
        print(f"[screener] offline ({len(errors)} errors, 0 postings) — preserving dashboard and state")
        print(f"[screener] {degraded_msg}")
        prev_priv_keys = {j.get("key") for j in db.get("jobs", []) if j.get("key")}
        prev_priv_sigs = {
            _role_sig(j.get("company", ""), j.get("title", ""), j.get("location", ""))
            for j in db.get("jobs", [])
        }
        prev_gov_keys = {j.get("key") for j in gov_db.get("jobs", []) if j.get("key")}
        prev_gov_sigs = {
            _role_sig(j.get("company", ""), j.get("title", ""), j.get("location", ""))
            for j in gov_db.get("jobs", [])
        }
        return {
            "scanned": 0, "errors_count": len(errors),
            "matched": [], "watch": [], "gov_matched": [], "gov_watch": [],
            "all_new_mail": [], "mail_status": degraded_msg,
            "db": db, "gov_db": gov_db,
            "prev_priv_keys": prev_priv_keys, "prev_priv_sigs": prev_priv_sigs,
            "prev_gov_keys": prev_gov_keys, "prev_gov_sigs": prev_gov_sigs,
        }

    gov_matched = _dedupe_jobs([j for j in gov_raw if j.get("title") and is_gov_match(j)])
    gov_m_sigs = {_role_sig(j["company"], j["title"], j.get("location", "")) for j in gov_matched}
    gov_watch = _dedupe_jobs(
        [j for j in gov_raw if j.get("title") and gov_base_match(j)
         and not is_gov_match(j) and not wants_experience(j)],
        gov_m_sigs)
    for j in gov_matched + gov_watch:
        j["track"] = gov_classify(j)

    # state / diff
    state = {}
    if STATE_FILE.exists():
        try:
            state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            state = {}
    for j in matched + gov_matched:
        k = j["key"]
        if k not in state:
            state[k] = {"first": today, "title": j["title"]}
            j["is_new"] = True
        else:
            j["is_new"] = False
        state[k]["last"] = today
    horizon = today_d.toordinal() - max(30, GOV_MAX_POST_AGE_DAYS)
    kept_state = {}
    for k, v in state.items():
        if not (isinstance(v, dict) and "last" in v):
            kept_state[k] = v
            continue
        try:
            if date.fromisoformat(str(v["last"])[:10]).toordinal() >= horizon:
                kept_state[k] = v
        except ValueError:
            pass
    state = kept_state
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

    rep = ["# 🎯 HirePulse — Daily Report",
           f"**Date:** {today}   |  **Generated:** {now}",
           f"**Sources:** {len(GREENHOUSE_BOARDS)} Greenhouse boards + "
           f"{len(PHENOM_SITES)} Phenom sites + {len(LEVER_SITES)} Lever boards + "
           f"{len(ASHBY_SITES)} Ashby boards + {len(SMARTRECRUITERS_SITES)} SmartRecruiters boards + "
           f"{len(CUSTOM_FETCHERS)} direct career boards  |  "
           f"**Total postings scanned:** {len(all_jobs)}  |  "
           f"**India fresher-tech matches:** {len(matched)} "
           f"({len(new_cyber)+len(new_swe)+len(new_other)} new)\n"]
    if errors or gov_errors:
        rep.append(f"> ⚠️ Source errors today: {'; '.join(errors + gov_errors)}\n")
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
    if gov_matched:
        rep.append("\n## 🏛️ Government Sector (SWE, Cyber & Internships)\n")
        rep += [f"- **{j['company']}** — {j['title']} ({j['posted'] or 'open'}) — {j['url']}"
                for j in gov_matched[:12]]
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

    # ---- UI: cumulative job logs (docs/index.html + docs/gov.html)
    prev_priv_keys = {j.get("key") for j in db.get("jobs", []) if j.get("key")}
    prev_priv_sigs = {
        _role_sig(j.get("company", ""), j.get("title", ""), j.get("location", ""))
        for j in db.get("jobs", [])
    }
    prev_gov_keys = {j.get("key") for j in gov_db.get("jobs", []) if j.get("key")}
    prev_gov_sigs = {
        _role_sig(j.get("company", ""), j.get("title", ""), j.get("location", ""))
        for j in gov_db.get("jobs", [])
    }
    try:
        active = set(monitored_companies()) - failed_companies
        db, db_changed = update_db(db, matched, watch, today, state, active)
        active_gov = set(monitored_gov_agencies()) - failed_gov
        gov_db, gov_changed = update_db(
            gov_db, gov_matched, gov_watch, today, state, active_gov,
            allowed_companies=monitored_gov_agencies(),
            max_age_days=GOV_MAX_POST_AGE_DAYS,
            tech_re=GOV_TECH, exclude_re=GOV_EXCLUDE,
            priority_set=GOV_PRIORITY, check_reqs=True,
        )
        if (db_changed or gov_changed
                or not (DOCS / "index.html").exists()
                or not (DOCS / "gov.html").exists()):
            idx = write_site(db, today, gov_db=gov_db)
            print(f"[screener] ui: {idx} + gov.html (fresher={len(matched)} watch={len(watch)} gov={len(gov_matched)}+{len(gov_watch)})")
        else:
            print(f"[screener] ui: unchanged (fresher={len(matched)} watch={len(watch)} gov={len(gov_matched)}+{len(gov_watch)})")
    except Exception as e:
        print(f"[screener] ui failed: {e}")

    # ---- deliver: NEW jobs only; explicit "no new jobs" mail otherwise
    mailed = state.get("mailed") if isinstance(state.get("mailed"), dict) else {}
    mailed_sigs = state.get("mailed_sigs") if isinstance(state.get("mailed_sigs"), dict) else {}
    db_mailed_sigs = {
        _role_sig(r["company"], r["title"], r.get("location", ""))
        for r in (db.get("jobs", []) + gov_db.get("jobs", []))
        if r.get("key") in mailed
    }
    # mail-worthy = never mailed (by key or role signature) AND first seen within 3 days
    _recent = today_d.toordinal() - 3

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
    gov_new = [j for j in gov_matched if _mailworthy(j)]
    all_new_mail = new_jobs + gov_new
    subject, body, html_body = build_digest_email(
        today, new_jobs, gov_new, len(matched), len(gov_matched))
    action, mail_status = _mail_action(
        all_new_mail, state, now_dt, send_mail=send_mail, force_manual=force_manual,
        degraded_msg=degraded_msg,
    )
    if action == "skip":
        print("[screener]", mail_status)
    else:
        try:
            result = send_email(subject, body, html_body=html_body)
            mail_status = result
            print("[screener]", result)
            if result.startswith("email: sent"):
                state["last_mail"] = today
                mail_horizon = today_d.toordinal() - max(30, GOV_MAX_POST_AGE_DAYS + 15)
                state["mailed"] = _keep_recent_dates(mailed, mail_horizon)
                state["mailed_sigs"] = _keep_recent_dates(mailed_sigs, mail_horizon)
                for j in all_new_mail:
                    state["mailed"][j["key"]] = today
                    state["mailed_sigs"][_role_sig(j["company"], j["title"], j.get("location", ""))] = today
                STATE_FILE.write_text(json.dumps(state, indent=1),
                                      encoding="utf-8")
        except Exception as e:
            mail_status = f"email failed: {e}"
            print(f"[screener] {mail_status}")
        try:
            print("[screener]", send_telegram(body))
        except Exception as e:
            print(f"[screener] telegram failed: {e}")
    if not push_site_flag:
        print("[screener] site push skipped (--no-push)")
    else:
        try:
            print("[screener]", push_site(today))
        except Exception as e:
            print(f"[screener] site push failed: {e}")

    print(f"[screener] scanned={len(all_jobs)} matched={len(matched)} "
          f"new={len(new_cyber)+len(new_swe)+len(new_other)} "
          f"mail_new={len(all_new_mail)} "
          f"errors={len(errors)} gov_errors={len(gov_errors)}")
    if errors or gov_errors:
        print("[screener] source_errors:", "; ".join(errors + gov_errors))
    print(f"[screener] report: {out}")
    for j in matched:
        mark = "*" if j["is_new"] else " "
        print(f" {mark} [{j['track']:5}] {j['company']:12} {j['title'][:60]} | {j['location'][:40]}")
    return {
        "scanned": len(all_jobs),
        "errors_count": len(errors),
        "matched": matched,
        "watch": watch,
        "gov_matched": gov_matched,
        "gov_watch": gov_watch,
        "all_new_mail": all_new_mail,
        "mail_status": mail_status,
        "db": db,
        "gov_db": gov_db,
        "prev_priv_keys": prev_priv_keys,
        "prev_priv_sigs": prev_priv_sigs,
        "prev_gov_keys": prev_gov_keys,
        "prev_gov_sigs": prev_gov_sigs,
    }


def _acquire_lock(lock_path):
    """Acquire an exclusive non-blocking lock file; return handle or None."""
    import os
    fh = open(lock_path, "a+b")
    try:
        fh.seek(0)
        if os.name == "nt":
            import msvcrt
            fh.write(b"1")
            fh.flush()
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        fh.close()
        return None


def _open_scheduler_log(log_path, max_bytes=250_000, keep_bytes=100_000):
    if log_path.exists() and log_path.stat().st_size > max_bytes:
        tail = log_path.read_bytes()[-keep_bytes:]
        nl = tail.find(b"\n")
        if nl != -1:
            tail = tail[nl + 1:]
        log_path.write_bytes(tail)
    return open(log_path, "a", encoding="utf-8", errors="replace", buffering=1)


def _wait_for_network(max_wait=45, interval=3):
    deadline = time.monotonic() + max_wait
    hosts = ("api.lever.co", "github.com")
    while True:
        for host in hosts:
            try:
                socket.getaddrinfo(host, 443)
                return True
            except OSError:
                pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(interval)


def run_scheduled():
    import os, traceback
    lock_fh = _acquire_lock(REPORTS / ".screener.lock")
    if lock_fh is None:
        return 0
    log_fh = _open_scheduler_log(REPORTS / "scheduler.log")
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout = sys.stderr = log_fh
    try:
        print(f"\n=== [{now_ist().strftime('%Y-%m-%d %H:%M:%S IST')}] scheduled run started (pid={os.getpid()}) ===")
        if not _wait_for_network():
            print("[scheduled] network/DNS unavailable after wait; running offline-safe check")
        print("[scheduled]", _sync_repo())
        run_screener(
            send_mail="--no-mail" not in sys.argv,
            push_site_flag="--no-push" not in sys.argv,
            force_manual=False,
        )
        print(f"=== [{now_ist().strftime('%Y-%m-%d %H:%M:%S IST')}] scheduled run finished ===")
        return 0
    except Exception:
        traceback.print_exc()
        return 1
    finally:
        sys.stdout, sys.stderr = old_out, old_err
        log_fh.close()
        lock_fh.close()


def main():
    if "--serve" in sys.argv:
        port = 8000
        if "--port" in sys.argv:
            idx = sys.argv.index("--port")
            if idx + 1 < len(sys.argv):
                port = int(sys.argv[idx + 1])
        serve_site(port=port)
        return 0
    if "--scheduled" in sys.argv:
        return run_scheduled()
    run_screener(
        send_mail="--no-mail" not in sys.argv,
        push_site_flag="--no-push" not in sys.argv,
        force_manual=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
