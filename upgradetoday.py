#!/usr/bin/env python3
"""upgradetoday — latest WordPress, Drupal & PHP versions, plus the critical fixes each release addresses.

Two ways to run:

    # 1. Build a static page (what the hourly GitHub Action does)
    WORDFENCE_API_KEY="your-key" python3 upgradetoday.py --build site/index.html

    # 2. Run a local preview server at http://localhost:8000
    WORDFENCE_API_KEY="your-key" python3 upgradetoday.py

Data sources:
    WordPress ver.  endoflife.date (open API)
    Drupal versions drupal.org release feed and endoflife.date; the newer answer wins
    PHP versions    php.net and endoflife.date; the newer answer wins
    WordPress vulns Wordfence Intelligence v3 (free API key), cached 6 hours
    Drupal vulns    drupal.org core security advisories RSS (open)
    PHP vulns       php/php-src security advisories on GitHub (open; GITHUB_TOKEN avoids rate limits)
"""
import html
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

# --- Site settings (edit these) ---
SITE_URL = "https://upgradetoday.dev"
AUTHOR_NAME = "Ben"
TIP_JAR_URL = "https://ko-fi.com/vulnerablecoffeedrinker"
TIP_JAR_TEXT = "Patch my caffeine vulnerability"
SOURCE_URL = "https://github.com/upgradetoday/monitor"

# --- Settings ---
PORT = int(os.environ.get("PORT", 8000))
PAGE_REFRESH_SECONDS = 900
VULN_CACHE_SECONDS = 6 * 3600
WORDFENCE_URL = "https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production"
WORDFENCE_KEY = os.environ.get("WORDFENCE_API_KEY", "")
CORE_CACHE_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".wordpress_core_vulns.json")
DRUPAL_MAJORS = (10, 11, 12)  # one card each, in this order
DRUPAL_RELEASES_URL = "https://updates.drupal.org/release-history/drupal/current"
DRUPAL_RSS_URL = "https://www.drupal.org/security/rss.xml"
DRUPAL_CRITICAL_LEVELS = ("Highly critical", "Critical")
PHP_BRANCHES_SHOWN = 4  # newest branches, one card each; new branches appear on their own
PHP_RELEASES_URL = "https://www.php.net/releases/active.php"
PHP_ADVISORIES_URL = ("https://api.github.com/repos/php/php-src/security-advisories"
                      "?state=published&sort=published&direction=desc&per_page=100")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
USER_AGENT = f"upgradetoday/1.0 (+{SITE_URL})"

WORDPRESS_LINK = "https://wordpress.org/download/"
DRUPAL_LINK = "https://www.drupal.org/project/drupal/releases"
PHP_LINK = "https://www.php.net/downloads"

# Where a "2+" card sends people: the full advisory list behind each product, by slug prefix
ADVISORY_LISTS = {
    "wordpress": "https://www.wordfence.com/threat-intel/",
    "drupal": "https://www.drupal.org/security",
    "php": "https://github.com/php/php-src/security/advisories",
}


# ---------- fetching ----------

def fetch(url, headers=None, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def fetch_json(url, headers=None, timeout=15):
    return json.loads(fetch(url, headers, timeout))


def latest_for(slug):
    """Return (version, date). Tries endoflife.date API v1, falls back to v0."""
    try:
        res = fetch_json(f"https://endoflife.date/api/v1/products/{slug}/releases/latest")["result"]
        return res["latest"]["name"], res["latest"].get("date", "")
    except Exception:
        cycles = fetch_json(f"https://endoflife.date/api/{slug}.json")
        return cycles[0]["latest"], cycles[0].get("latestReleaseDate", "")


# ---------- WordPress (Wordfence) ----------

def _read_core_cache():
    try:
        with open(CORE_CACHE_FILE) as f:
            return json.load(f)  # {"fetched": epoch, "records": [...]}
    except (OSError, ValueError):
        return None


def wordpress_core_vulns():
    """WordPress core records from the Wordfence feed.

    The full feed is large, so only core records are kept and saved to disk.
    The saved copy is reused for 6 hours, and is also the fallback if a refresh fails.
    """
    cache = _read_core_cache()
    if cache and time.time() - cache.get("fetched", 0) < VULN_CACHE_SECONDS:
        return cache["records"]

    try:
        if not WORDFENCE_KEY:
            raise RuntimeError("WORDFENCE_API_KEY is not set")
        feed = fetch_json(WORDFENCE_URL, {"Authorization": f"Bearer {WORDFENCE_KEY}"}, timeout=180)
    except Exception:
        if cache:
            return cache["records"]
        raise

    records = feed.values() if isinstance(feed, dict) else feed
    core = [
        r for r in records
        if any(s.get("type") == "core" or s.get("slug") == "wordpress" for s in r.get("software", []))
    ]
    with open(CORE_CACHE_FILE, "w") as f:
        json.dump({"fetched": time.time(), "records": core}, f)
    return core


def short_title(title):
    """'WordPress Core 4.3.0 - 7.1.4 - Privilege Escalation' -> 'Privilege Escalation'"""
    ver = r"[<>=]*\s*\d+(?:\.\d+)*"
    return re.sub(rf"^WordPress(?: Core)?\s+{ver}(?:\s*-\s*{ver})?\s+-\s+", "", title).strip()


def wordpress_critical_fixes_in(version, core_records):
    """Critical-rated core vulnerabilities whose patched versions include `version`."""
    hits = []
    for r in core_records:
        cvss = r.get("cvss") or {}
        score = cvss.get("score") or 0
        if cvss.get("rating") != "Critical" and score < 9.0:
            continue
        patched = {v for s in r.get("software", []) for v in s.get("patched_versions", [])}
        if version in patched:
            hits.append({
                "title": short_title(r.get("title", "Untitled")),
                "score": score,
                "cve": r.get("cve") or "",
                "link": (r.get("references") or ["https://www.wordfence.com/threat-intel/"])[0],
            })
    return sorted(hits, key=lambda h: -float(h["score"]))


# ---------- Drupal and PHP versions ----------
# A "line" is what one card tracks: (11,) for Drupal 11, (8, 4) for PHP 8.4.
# Each source returns ({line: (version, date)}, {lines still supported}).

def version_key(version):
    """'11.4.15' -> (11, 4, 15), or None for anything that isn't a stable x.y.z release."""
    return tuple(map(int, version.split("."))) if re.fullmatch(r"\d+\.\d+\.\d+", version or "") else None


def newest_per_line(releases, depth):
    """[(version, date), ...] -> {line: (version, date)}, stable releases only."""
    newest = {}
    for version, date in releases:
        key = version_key(version)
        if key and (key[:depth] not in newest or key > version_key(newest[key[:depth]][0])):
            newest[key[:depth]] = (version, date)
    return newest


def endoflife_releases(slug, depth):
    cycles = fetch_json(f"https://endoflife.date/api/v1/products/{slug}")["result"]["releases"]
    newest = newest_per_line(
        ((c["latest"]["name"], c["latest"].get("date") or "") for c in cycles if c.get("latest")), depth)
    supported = {tuple(map(int, c["name"].split(".")[:depth])) for c in cycles if not c["isEol"]}
    return newest, supported


def merge_sources(label, sources):
    """{line: {"version", "date", "eol"}}, using the newest release any source knows about.

    One source being down or behind doesn't matter, as long as another is current.
    """
    found = []
    for name, source in sources:
        try:
            found.append(source())
        except Exception as e:
            print(f"[{label}] {name} failed: {e}", file=sys.stderr)
    result = {}
    for line in {line for newest, _ in found for line in newest}:
        options = [newest[line] for newest, _ in found if line in newest]
        version, date = max(options, key=lambda o: version_key(o[0]))  # ties go to the first source
        # End of life if any source dropped it. A line newer than everything a source
        # supports is one that source hasn't heard of yet, so it gets no say.
        eol = any(line not in supported and line < max(supported) for _, supported in found if supported)
        result[line] = {"version": version, "date": date, "eol": eol}
    return result


def drupal_org_releases():
    """drupal.org's own release feed."""
    root = ET.fromstring(fetch(DRUPAL_RELEASES_URL))
    releases = []
    for rel in root.iter("release"):
        if (rel.findtext("status") or "published") != "published":
            continue
        stamp = rel.findtext("date") or ""
        date = f"{datetime.fromtimestamp(int(stamp), timezone.utc):%Y-%m-%d}" if stamp.isdigit() else ""
        releases.append((rel.findtext("version") or "", date))
    newest = newest_per_line(releases, 1)
    if not newest:
        raise ValueError("no stable releases in the drupal.org feed")
    # "10.6.,11.5.,12.0." -> {(10,), (11,), (12,)}
    branches = root.findtext("supported_branches") or ""
    return newest, {(int(m),) for m in re.findall(r"(?:^|,)\s*(\d+)\.", branches)}


def php_net_releases():
    """php.net's list of supported branches: {"8": {"8.4": {"version": "8.4.28", "date": "19 Nov 2026"}}}."""
    releases = [
        (b["version"], f"{datetime.strptime(b['date'], '%d %b %Y'):%Y-%m-%d}")
        for branches in fetch_json(PHP_RELEASES_URL).values() for b in branches.values()
    ]
    newest = newest_per_line(releases, 2)
    if not newest:
        raise ValueError("no stable releases in the php.net feed")
    return newest, set(newest)  # php.net only lists branches it still supports


# ---------- Drupal (drupal.org advisories) ----------

def drupal_critical_fixes_in(version, rss_text=None):
    """Critical / Highly critical core advisories whose text names `version` as the fix."""
    if rss_text is None:
        rss_text = fetch(DRUPAL_RSS_URL)

    # Match "11.3.2" or "11.3.2." (end of sentence) but not "11.3.21" or "111.3.2"
    version_re = re.compile(rf"(?<![\d.]){re.escape(version)}(?!\.?\d)")
    hits = []
    for item in ET.fromstring(rss_text).iter("item"):
        title = (item.findtext("title") or "").strip()
        body = item.findtext("description") or ""
        # Title format: "Drupal core - Critical - Access bypass - SA-CORE-2026-001"
        parts = [p.strip() for p in title.split(" - ")]
        level = next((p for p in parts if p in DRUPAL_CRITICAL_LEVELS), None)
        if not level or not version_re.search(body):
            continue
        i = parts.index(level)
        kind = parts[i + 1] if i + 1 < len(parts) else title
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", body)))
        hits.append({
            "title": kind,
            "score": level,
            "cve": ", ".join(cves),
            "link": (item.findtext("link") or DRUPAL_RSS_URL).strip(),
        })
    return sorted(hits, key=lambda h: h["score"] != "Highly critical")


# ---------- PHP (php-src advisories on GitHub) ----------

def php_advisories():
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        try:
            return fetch_json(PHP_ADVISORIES_URL, {**headers, "Authorization": f"Bearer {GITHUB_TOKEN}"}, timeout=30)
        except Exception as e:
            print(f"[php] advisories with token failed, retrying without: {e}", file=sys.stderr)
    return fetch_json(PHP_ADVISORIES_URL, headers, timeout=30)


def php_critical_fixes_in(version, advisories):
    """Advisories rated critical whose patched versions include `version`."""
    hits = []
    for a in advisories:
        patched = {v for x in a.get("vulnerabilities") or []
                   for v in re.findall(r"\d+\.\d+\.\d+", x.get("patched_versions") or "")}
        if a.get("severity") == "critical" and version in patched:
            hits.append({
                "title": a.get("summary") or "Untitled",
                "score": "Critical",
                "cve": a.get("cve_id") or "",
                "link": a.get("html_url") or ADVISORY_LISTS["php"],
            })
    return hits


# ---------- assembling ----------

def new_item(slug, name, link, version=None, date="", eol=False):
    return {"slug": slug, "name": name, "link": link, "version": version, "date": date, "eol": eol, "vulns": None}


def add_fixes(item, lookup):
    """Fill in item["vulns"], or an error message if the lookup fails."""
    if not item["version"]:
        return
    try:
        item["vulns"] = lookup(item["version"])
    except Exception as e:
        print(f"[{item['slug']}] vulnerability lookup failed: {e}", file=sys.stderr)
        item["vuln_error"] = "Vulnerability data unavailable"


def get_data():
    wordpress = new_item("wordpress", "WordPress", WORDPRESS_LINK)
    try:
        wordpress["version"], wordpress["date"] = latest_for("wordpress")
    except Exception as e:
        print(f"[wordpress] version lookup failed: {e}", file=sys.stderr)
    add_fixes(wordpress, lambda v: wordpress_critical_fixes_in(v, wordpress_core_vulns()))

    try:
        rss = fetch(DRUPAL_RSS_URL)  # fetched once, shared by every Drupal card
    except Exception as e:
        print(f"[drupal] advisory feed failed: {e}", file=sys.stderr)
        rss = ""  # unparseable, so each card reports the data as unavailable
    versions = merge_sources("drupal", [("drupal.org", drupal_org_releases),
                                        ("endoflife.date", lambda: endoflife_releases("drupal", 1))])
    data = [wordpress]
    for major in DRUPAL_MAJORS:
        found = versions.get((major,), {})
        link = f"{DRUPAL_LINK}/{found['version']}" if found else DRUPAL_LINK
        item = new_item(f"drupal-{major}", f"Drupal {major}", link, **found)
        add_fixes(item, lambda v: drupal_critical_fixes_in(v, rss))
        data.append(item)

    try:
        advisories = php_advisories()
    except Exception as e:
        print(f"[php] advisory feed failed: {e}", file=sys.stderr)
        advisories = None  # not iterable, so each card reports the data as unavailable
    versions = merge_sources("php", [("php.net", php_net_releases),
                                     ("endoflife.date", lambda: endoflife_releases("php", 2))])
    for line in sorted(versions)[-PHP_BRANCHES_SHOWN:]:
        found, branch = versions[line], ".".join(map(str, line))
        link = f"https://www.php.net/ChangeLog-{line[0]}.php#{found['version']}"
        item = new_item(f"php-{branch}", f"PHP {branch}", link, **found)
        add_fixes(item, lambda v: php_critical_fixes_in(v, advisories))
        data.append(item)
    if not versions:
        data.append(new_item("php", "PHP", PHP_LINK))
    return data


# ---------- rendering ----------

# A little CRT monitor with a blinking cursor. B=bezel, S=screen, G=glyph, C=cursor, R=power light
PIXEL_MONITOR = """
.BBBBBBBBBBBBBB.
.BSSSSSSSSSSSSB.
.BSGSSSSSSSSSSB.
.BSSGSSSSSSSSSB.
.BSGSSCCCSSSSSB.
.BSSSSSSSSSSSSB.
.BBBBBBBBBBBBBB.
.BBBBBBBBBBBRBB.
.....BBBBBB.....
...BBBBBBBBBB...
"""


def pixel_art_svg(art, px=6):
    rows = [r for r in art.strip().splitlines()]
    w, h = len(rows[0]), len(rows)
    rects = "".join(
        f'<rect class="p{ch}" x="{x}" y="{y}" width="1" height="1"/>'
        for y, row in enumerate(rows) for x, ch in enumerate(row) if ch != "."
    )
    return (f'<svg class="pixel" viewBox="0 0 {w} {h}" width="{w * px}" height="{h * px}" '
            f'shape-rendering="crispEdges" aria-hidden="true">{rects}</svg>')


def favicon_svg(art):
    """Same pixel monitor as a standalone favicon (inline colors, no CSS)."""
    colors = {"B": "#8b919c", "S": "#0b0f0c", "G": "#4ade80", "C": "#4ade80", "R": "#f87171"}
    rows = [r for r in art.strip().splitlines()]
    w, h = len(rows[0]), len(rows)
    rects = "".join(
        f'<rect fill="{colors[ch]}" x="{x}" y="{y}" width="1" height="1"/>'
        for y, row in enumerate(rows) for x, ch in enumerate(row) if ch != "."
    )
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 -{(w - h) // 2} {w} {w}" '
            f'shape-rendering="crispEdges">{rects}</svg>')


# ---------- SEO / machine-readable text ----------

def nice_date(iso_date):
    try:
        d = datetime.strptime(iso_date[:10], "%Y-%m-%d")
        return f"{d:%b} {d.day}, {d.year}"
    except (ValueError, TypeError):
        return ""


def fix_count_phrase(item):
    if item.get("vuln_error") or item["vulns"] is None:
        return ""
    n = len(item["vulns"])
    if n == 0:
        return "no critical vulnerabilities"
    return f"{n} critical vulnerabilit{'ies' if n != 1 else 'y'}"


def item_sentence(item):
    """Plain-English answer for one product: the text search engines and AI assistants quote."""
    if not item["version"]:
        return ""
    when = nice_date(item["date"])
    s = f"The latest {item['name']} release is {item['version']}"
    s += f", released {when}" if when else ""
    fixes = fix_count_phrase(item)
    s += f". It fixes {fixes}." if fixes else "."
    return s + (f" {item['name']} is end of life." if item["eol"] else "")


def summary_sentences(data):
    return " ".join(s for s in (item_sentence(i) for i in data) if s)


def page_title(data):
    # Newest of each: "WordPress 7.2, Drupal 12.0.1, PHP 8.6.0"
    newest = {i["name"].split()[0]: i["version"] for i in data if i["version"]}
    parts = [f"{name} {version}" for name, version in newest.items()]
    lead = ", ".join(parts) if parts else "Latest WordPress, Drupal & PHP releases"
    return f"{lead}: Critical Security Fixes | Upgrade Today"


def latest_json(data, checked_at):
    products = {
        i["slug"]: {
            "name": i["name"],
            "latest_version": i["version"],
            "released": i["date"] or None,
            "end_of_life": i["eol"],
            "critical_fixes": i["vulns"],
        }
        for i in data
    }
    # "drupal" stays as the newest major, so anything already reading this file keeps working
    newest = next((i for i in reversed(data) if i["slug"].startswith("drupal-") and i["version"]), None)
    if newest:
        products["drupal"] = {**products[newest["slug"]], "name": "Drupal"}
    return {
        "checked": checked_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": SITE_URL,
        "products": products,
    }


def json_ld(data, checked_at):
    return {
        "@context": "https://schema.org",
        "@type": "WebPage",
        "name": "Upgrade Today",
        "url": SITE_URL + "/",
        "description": summary_sentences(data),
        "dateModified": checked_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mainEntity": {
            "@type": "ItemList",
            "itemListElement": [
                {
                    "@type": "ListItem",
                    "position": n,
                    "item": {
                        "@type": "SoftwareApplication",
                        "name": i["name"],
                        "softwareVersion": i["version"],
                        **({"datePublished": i["date"]} if i["date"] else {}),
                        "applicationCategory": "WebApplication",
                        "operatingSystem": "Cross-platform",
                        "url": i["link"],
                    },
                }
                for n, i in enumerate((i for i in data if i["version"]), start=1)
            ],
        },
    }


def robots_txt():
    bots = ["GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-User",
            "PerplexityBot", "Google-Extended", "Applebot-Extended", "Bingbot", "Googlebot"]
    rules = "\n".join(f"User-agent: {b}\nAllow: /\n" for b in bots)
    return f"# AI assistants and search engines are welcome here.\n{rules}\nUser-agent: *\nAllow: /\n\nSitemap: {SITE_URL}/sitemap.xml\n"


def sitemap_xml(data, checked_at):
    dates = [i["date"][:10] for i in data if i["date"]]
    lastmod = max(dates) if dates else checked_at.strftime("%Y-%m-%d")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>{SITE_URL}/</loc><lastmod>{lastmod}</lastmod><changefreq>hourly</changefreq></url>
</urlset>
"""


def llms_txt(data, checked_at):
    lines = [
        "# Upgrade Today",
        "",
        "> Do I need to upgrade WordPress, Drupal or PHP today? This page shows the latest stable release "
        "of WordPress and of each recent Drupal and PHP version, and only the critical security vulnerabilities that release fixes. Updated hourly.",
        "",
        f"Last checked: {checked_at:%Y-%m-%d %H:%M} UTC",
        "",
        "## Current answer",
        "",
    ]
    for item in data:
        if not item["version"]:
            continue
        when = nice_date(item["date"])
        lines.append(f"- {item['name']}: {item['version']}" + (f" (released {when})" if when else "")
                     + (" — end of life, no longer supported" if item["eol"] else ""))
        for v in item["vulns"] or []:
            cve = f", {v['cve']}" if v["cve"] else ""
            lines.append(f"  - Critical fix: {v['title']} (severity {v['score']}{cve}) — {v['link']}")
        if item["vulns"] == []:
            lines.append("  - No critical fixes in this release")
    lines += [
        "",
        "## Data",
        "",
        f"- [latest.json]({SITE_URL}/latest.json): the same information as JSON",
        "- WordPress and Drupal versions: drupal.org and endoflife.date. WordPress vulnerabilities: Wordfence Intelligence (core entries rated Critical "
        "whose patched versions include the latest release). Drupal: drupal.org core advisories rated "
        "Critical or Highly critical that name the latest release as the fix. PHP versions: php.net and "
        "endoflife.date. PHP vulnerabilities: php-src advisories on GitHub rated critical whose patched versions "
        "include the latest release.",
        "",
    ]
    return "\n".join(lines)


def vuln_section(item):
    if item.get("vuln_error"):
        return f'<div class="vulns"><p class="none">{html.escape(item["vuln_error"])}</p></div>'
    if item["vulns"] is None:
        return ""
    if not item["vulns"]:
        return '<div class="vulns"><p class="none">No critical fixes in this release</p></div>'
    if len(item["vulns"]) > 1:
        link = html.escape(ADVISORY_LISTS[item["slug"].split("-")[0]])
        return f'''<div class="vulns">
        <p class="vhead">Critical fixes</p>
        <ul><li><a class="many" href="{link}" target="_blank" rel="noopener"
                   aria-label="2 or more critical fixes in {html.escape(item["name"])}: see all advisories">
            <span class="count">2+</span>
            <span class="vtitle">See all advisories</span>
          </a></li></ul>
      </div>'''
    rows = ""
    for v in item["vulns"]:
        numeric = isinstance(v["score"], (int, float))
        cve = f' <span class="cve">{html.escape(v["cve"])}</span>' if v["cve"] else ""
        rows += f'''
          <li><a href="{html.escape(v["link"])}" target="_blank" rel="noopener">
            <span class="score{"" if numeric else " level"}">{html.escape(str(v["score"]))}</span>
            <span class="vtitle">{html.escape(v["title"])}{cve}</span>
          </a></li>'''
    return f'''<div class="vulns">
        <p class="vhead">1 critical fix</p>
        <ul>{rows}</ul>
      </div>'''


def card(item):
    name = html.escape(item["name"])
    if item["version"]:
        version = html.escape(item["version"])
        when = nice_date(item["date"])
        meta = (f'Released <time datetime="{html.escape(item["date"][:10])}">{when}</time>'
                if when else "&nbsp;")
        cls = " is-eol" if item["eol"] else ""
    else:
        version, meta, cls = "—", "Couldn't reach the data source", " error"
    tag = ' <span class="eol">End of life</span>' if item["eol"] else ""
    return f"""
      <section class="card{cls}">
        <a class="top" href="{html.escape(item['link'])}" target="_blank" rel="noopener">
          <span class="label">{name}{tag}</span>
          <span class="version">{version}</span>
          <span class="meta">{meta}</span>
        </a>
        {vuln_section(item)}
      </section>"""


def render(data, checked_at):
    cards = "".join(card(i) for i in data)
    iso = checked_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    fallback = checked_at.strftime("%b %d, %Y · %H:%M UTC")
    tip = (f'<a class="tip" href="{html.escape(TIP_JAR_URL)}" target="_blank" rel="noopener">'
           f'<span class="heart" aria-hidden="true">♥</span> {html.escape(TIP_JAR_TEXT)}</a>' if TIP_JAR_URL else "")
    title = html.escape(page_title(data))
    summary = summary_sentences(data)
    description = html.escape(summary or "The latest WordPress, Drupal and PHP releases, and only the critical "
                                         "security vulnerabilities each one fixes. Updated hourly.")
    ld = json.dumps(json_ld(data, checked_at), indent=1).replace("</", "<\\/")
    favicon = "data:image/svg+xml," + urllib.parse.quote(favicon_svg(PIXEL_MONITOR))
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="{PAGE_REFRESH_SECONDS}">
<title>{title}</title>
<meta name="description" content="{description}">
<link rel="canonical" href="{SITE_URL}/">
<link rel="icon" href="{favicon}">
<link rel="alternate" type="application/json" href="{SITE_URL}/latest.json" title="Latest versions as JSON">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Upgrade Today">
<meta property="og:title" content="{title}">
<meta property="og:description" content="{description}">
<meta property="og:url" content="{SITE_URL}/">
<meta name="twitter:card" content="summary">
<script type="application/ld+json">
{ld}
</script>
<style>
  :root {{
    --bg: #0b0d11; --panel: #14171d; --surface: #1b1f27; --border: #2a2f39;
    --text: #e8eaed; --muted: #8b919c; --accent: #4ade80;
    --critical: #f87171; --critical-bg: rgba(248,113,113,.10);
    --tip: #7fb0e8;
  }}
  @media (prefers-color-scheme: light) {{
    :root {{ --bg: #ffffff; --panel: #f1f2f4; --surface: #fff; --border: #e3e5e9;
            --text: #14161a; --muted: #6b7280; --accent: #15803d;
            --critical: #b91c1c; --critical-bg: rgba(185,28,28,.07);
            --tip: #2f6aa8; }}
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    width: 100%; min-height: 100vh;
    display: flex; flex-direction: column; align-items: center; justify-content: safe center;
    gap: 2rem; padding: 1.5rem;
    background: var(--bg); color: var(--text);
    font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
  }}
  .panel {{
    width: 100%; max-width: 1120px;
    display: flex; flex-direction: column; align-items: center; gap: 2.5rem;
    padding: clamp(2rem, 5vw, 3.5rem) clamp(1rem, 4vw, 3rem);
    background: var(--panel); border-radius: 28px;
  }}
  .tip {{ color: var(--tip); text-decoration: none; font-weight: 600; font-size: .95rem; }}
  .tip .heart {{ font-size: 1.05em; }}
  .tip:hover {{ text-decoration: underline; }}
  .hero {{ display: flex; flex-direction: column; align-items: center; gap: 1.25rem; text-align: center; max-width: 820px; }}
  .headline {{
    font-family: "Inter", "Helvetica Neue", Arial, system-ui, sans-serif;
    font-size: clamp(2rem, 6vw, 3rem); font-weight: 800; line-height: 1.1;
    letter-spacing: -.015em; text-wrap: balance; color: var(--text);
  }}
  .pixel .pB {{ fill: var(--muted); }}
  .pixel .pS {{ fill: #0b0f0c; }}
  .pixel .pG {{ fill: #4ade80; }}
  .pixel .pC {{ fill: #4ade80; animation: blink 1.1s steps(1) infinite; }}
  .pixel .pR {{ fill: var(--critical); }}
  @keyframes blink {{ 50% {{ opacity: 0; }} }}
  @media (prefers-reduced-motion: reduce) {{ .pixel .pC {{ animation: none; }} }}
  .eyebrow {{ font-size: .8rem; font-weight: 600; letter-spacing: .18em; text-transform: uppercase; color: var(--muted); }}
  .grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1rem; width: 100%; }}
  .card {{
    display: flex; flex-direction: column;
    border-radius: 16px; background: var(--surface); border: 1px solid var(--border);
    overflow: hidden; transition: border-color .15s ease;
  }}
  .card .vulns {{ flex: 1; }}
  .card:hover {{ border-color: var(--accent); }}
  .top {{
    display: flex; flex-direction: column; align-items: center; gap: .5rem;
    padding: 1.5rem .75rem 1.25rem; color: inherit; text-decoration: none;
  }}
  .top:focus-visible {{ outline: 2px solid var(--accent); outline-offset: -2px; }}
  .label {{ font-size: .9rem; font-weight: 500; color: var(--muted); white-space: nowrap; }}
  .eol {{
    margin-left: .25rem; padding: .1rem .4rem; border: 1px solid; border-radius: 99px;
    color: var(--critical); font-size: .62rem; font-weight: 600; vertical-align: .1em;
  }}
  .version {{
    font: 700 2.1rem/1 ui-monospace, "SF Mono", Menlo, monospace;
    color: var(--accent); letter-spacing: -.02em;
  }}
  .meta {{ font-size: .78rem; color: var(--muted); text-align: center; text-wrap: balance; }}
  .is-eol .version {{ color: var(--muted); }}
  .error .version {{ color: var(--critical); }}
  .vulns {{ border-top: 1px solid var(--border); padding: .85rem; }}
  .vhead {{
    font-size: .7rem; font-weight: 600; letter-spacing: .14em; text-transform: uppercase;
    color: var(--critical); margin-bottom: .6rem;
  }}
  .none {{ font-size: .8rem; color: var(--muted); text-align: center; }}
  .vulns ul {{ list-style: none; display: flex; flex-direction: column; gap: .5rem; }}
  .vulns li a {{
    display: flex; flex-direction: column; gap: .15rem;
    padding: .65rem .75rem; border-radius: 10px;
    background: var(--critical-bg); color: inherit; text-decoration: none;
    font-size: .82rem; line-height: 1.4;
  }}
  .vulns li a:hover .vtitle {{ text-decoration: underline; }}
  .score {{
    font: 700 .8rem/1.4 ui-monospace, Menlo, monospace; color: var(--critical);
  }}
  .score.level {{ font: 600 .65rem/1.9 system-ui, sans-serif; letter-spacing: .08em; text-transform: uppercase; }}
  .count {{ font: 700 1.6rem/1.2 ui-monospace, "SF Mono", Menlo, monospace; color: var(--critical); }}
  .cve {{ display: block; color: var(--muted); font-size: .75rem; white-space: nowrap; }}
  footer {{
    display: flex; flex-direction: column; gap: .4rem; padding-bottom: .5rem;
    font-size: .75rem; line-height: 1.5; color: var(--muted); text-align: center; max-width: 1120px;
  }}
  footer a {{ color: inherit; }}
  @media (max-width: 860px) {{ .grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} }}
  @media (max-width: 600px) {{
    .grid {{ grid-template-columns: minmax(0, 1fr); }}
    .version {{ font-size: 2.5rem; }}
    .vulns {{ padding: 1rem; }}
  }}
</style>
</head>
<body>
  <main class="panel">
    <header class="hero">
      {pixel_art_svg(PIXEL_MONITOR)}
      <p class="headline">For all the humans still running security the old way…</p>
      <h1 class="eyebrow">Latest WordPress, Drupal &amp; PHP Releases</h1>
    </header>
    <div class="grid">{cards}
    </div>
    {tip}
  </main>
  <footer>
    <p>Checked <time id="checked" datetime="{iso}">{fallback}</time> · Versions from <a href="https://www.drupal.org/project/drupal/releases">drupal.org</a>,
      <a href="https://www.php.net/downloads">php.net</a>
      and <a href="https://endoflife.date">endoflife.date</a>
      · Vulnerabilities from <a href="https://www.wordfence.com/threat-intel/">Wordfence Intelligence</a>,
      <a href="https://www.drupal.org/security">Drupal Security</a>
      and <a href="https://github.com/php/php-src/security/advisories">PHP Security</a>
      · <a href="latest.json">JSON</a></p>
    <p>Idea &amp; conceptual design by {html.escape(AUTHOR_NAME)} - Code &amp; UI written by Claude
      · <a href="{html.escape(SOURCE_URL)}">Source</a></p>
  </footer>
  <script>
    // Show the check time in the visitor's own time zone
    const t = document.getElementById("checked");
    t.textContent = new Date(t.dateTime).toLocaleString([], {{dateStyle: "medium", timeStyle: "short"}});
  </script>
</body>
</html>"""


def build_site(data=None, checked_at=None):
    """Every file the site publishes: {filename: (content, content_type)}."""
    data = data if data is not None else get_data()
    checked_at = checked_at or datetime.now(timezone.utc)
    return {
        "index.html": (render(data, checked_at), "text/html; charset=utf-8"),
        "latest.json": (json.dumps(latest_json(data, checked_at), indent=2) + "\n", "application/json"),
        "llms.txt": (llms_txt(data, checked_at), "text/plain; charset=utf-8"),
        "robots.txt": (robots_txt(), "text/plain; charset=utf-8"),
        "sitemap.xml": (sitemap_xml(data, checked_at), "application/xml"),
    }


# ---------- entry points ----------

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.split("?")[0].lstrip("/") or "index.html"
        site = build_site()
        if name not in site:
            self.send_error(404)
            return
        content, ctype = site[name]
        body = content.encode()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    if not WORDFENCE_KEY:
        print("Note: WORDFENCE_API_KEY not set — WordPress vulnerabilities will be skipped.", file=sys.stderr)

    if len(sys.argv) == 3 and sys.argv[1] == "--build":
        # Writes index.html plus latest.json, llms.txt, robots.txt and sitemap.xml beside it
        out_dir = os.path.dirname(sys.argv[2]) or "."
        os.makedirs(out_dir, exist_ok=True)
        for name, (content, _) in build_site().items():
            with open(os.path.join(out_dir, name), "w") as f:
                f.write(content)
            print(f"Wrote {os.path.join(out_dir, name)}")
    else:
        print(f"Serving on http://localhost:{PORT}  (Ctrl+C to stop)")
        HTTPServer(("", PORT), Handler).serve_forever()
