#!/usr/bin/env python3
"""Stage 1b of the release-notes pipeline: EXTRACT from status.n-able.com.

Some N-central hotfix release notes are only published as posts on N-able's
status blog (e.g. the 2026.4 hotfixes), not on documentation.n-able.com.
This script discovers "N-central … Release Notes" posts in the blog's
N-central category and extracts the same verbatim facts as
scripts/extract_releases.py into data/extracted/<id>.json.

documentation.n-able.com stays authoritative: a release that already has an
extracted file sourced from the documentation site is never overwritten by a
blog post (the doc extractor runs first in the workflow).

Usage:
    python3 scripts/extract_status_releases.py [--pages N] [--only ID]
        [--report PATH]

Requires: beautifulsoup4
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
from datetime import datetime
from pathlib import Path

from bs4 import BeautifulSoup, Tag

sys.path.insert(0, str(Path(__file__).resolve().parent))
from extract_releases import (  # noqa: E402
    CVE_RE,
    EXTRACTED_DIR,
    clean,
    fetch,
    first_paragraph_after,
    parse_fixes,
    section_text,
    version_to_id,
)

BLOG_BASE = "https://status.n-able.com"
CATEGORY = f"{BLOG_BASE}/category/n-central/"
# "N-central 2026.4 HF4 Release Notes", "N-central 2026.4 Hotfix 1 – CVE-…"
TITLE_RE = re.compile(r"N-central\s+(\d{4}\.\d+(?:\.\d+)*)\s+(?:HF|Hotfix)\s*(\d+)", re.I)


def discover(pages: int) -> list[dict]:
    """Return [{version, id, url, title}] from the blog's N-central category."""
    posts, seen = [], set()
    for page in range(1, pages + 1):
        url = CATEGORY if page == 1 else f"{CATEGORY}page/{page}/"
        try:
            html = fetch(url)
        except urllib.error.HTTPError as e:
            if e.code == 404:  # ran out of pages
                break
            raise
        soup = BeautifulSoup(html, "html.parser")
        found = False
        for h in soup.find_all(class_="entry-title"):
            a = h.find("a")
            if not a or not a.get("href"):
                continue
            found = True
            title = clean(a.get_text())
            m = TITLE_RE.search(title)
            if not m:
                continue
            version = f"{m.group(1)} HF{m.group(2)}"
            rid = version_to_id(version)
            if rid in seen:  # listing is newest-first; keep the newest post
                continue
            seen.add(rid)
            posts.append({"version": version, "id": rid, "url": a["href"], "title": title})
        if not found:
            break
    return posts


def normalize_tables(main: Tag) -> None:
    """WordPress tables mark their header row as <td><strong>…</strong></td>;
    convert that first row to <th> so the shared parse_fixes() recognises it."""
    for table in main.find_all("table"):
        tr = table.find("tr")
        if not tr:
            continue
        tds = tr.find_all("td")
        if tds and all(td.find("strong") for td in tds):
            for td in tds:
                td.name = "th"


def parse_date(text: str, url: str) -> tuple[str, str]:
    m = re.search(r"Last Updated\s*:?\s*([A-Z][a-z]+ \d{1,2})(?:st|nd|rd|th)?(,? \d{4})", text)
    if m:
        raw = (m.group(1) + m.group(2)).replace(",", "")
        try:
            iso = datetime.strptime(raw, "%B %d %Y").strftime("%Y-%m-%d")
            return iso, f"Last updated {m.group(1)}{m.group(2)}"
        except ValueError:
            pass
    um = re.search(r"/(\d{4})/(\d{2})/(\d{2})/", url)
    if um:
        iso = "-".join(um.groups())
        return iso, f"Posted {iso}"
    return "", ""


def parse_post(html: str, url: str, version: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    main = soup.find("div", class_="entry-content")
    if main is None:
        raise RuntimeError(f"No entry-content found at {url}")
    normalize_tables(main)
    text = section_text(main)

    build = ""
    bm = re.search(r"Build Number\s*:\s*([\d.]+)", text)
    if bm:
        build = bm.group(1)

    date_iso, date_note = parse_date(text, url)

    # CVE table(s): header "CVE" + "Description".
    security, seen_cves = [], set()
    for table in main.find_all("table"):
        headers = [section_text(th).lower() for th in table.find_all("th")]
        if not (any(h == "cve" for h in headers) and any("description" in h for h in headers)):
            continue
        for tr in table.find_all("tr"):
            tds = tr.find_all("td")
            if len(tds) < 2:
                continue
            cve_m = CVE_RE.search(section_text(tds[0]))
            if not cve_m:
                continue
            cve = cve_m.group(0)
            seen_cves.add(cve)
            security.append({
                "cve": cve,
                "severity": "Not stated",
                "title": section_text(tds[1]) or f"Fix for {cve}",
                "body": "",
                "link": f"https://www.cve.org/CVERecord?id={cve}",
            })
    # CVEs listed as bullets or inline text: "CVE-2026-125883 – Multiple XXE…".
    for el in main.find_all(["li", "p"]):
        for m in re.finditer(rf"({CVE_RE.pattern})\s*[–—-]\s*([^.;]*[^\s.;])", section_text(el)):
            cve, desc = m.group(1), clean(m.group(2))
            if cve in seen_cves or not desc or desc.startswith("CVE-"):
                continue
            seen_cves.add(cve)
            security.append({
                "cve": cve,
                "severity": "Not stated",
                "title": desc,
                "body": "",
                "link": f"https://www.cve.org/CVERecord?id={cve}",
            })
    # Any remaining CVE mentions (e.g. only in the intro or title).
    for cve in CVE_RE.findall(text):
        if cve not in seen_cves:
            seen_cves.add(cve)
            security.append({
                "cve": cve,
                "severity": "Not stated",
                "title": f"Fix for {cve}",
                "body": "",
                "link": f"https://www.cve.org/CVERecord?id={cve}",
            })

    # Upgrade paths come in three shapes: one <ul>, a run of single-item
    # <ul>s (Gutenberg), or an "Upgrading From | Supported" yes/no table.
    upgrade_paths = []
    for h in main.find_all(re.compile(r"^h[1-4]$")):
        if "supported upgrade paths" not in section_text(h).lower():
            continue
        for sib in h.find_next_siblings():
            if sib.name and re.match(r"h[1-6]$", sib.name):
                break
            if sib.name == "ul" or (sib.name == "figure" and sib.find("ul")):
                ul = sib if sib.name == "ul" else sib.find("ul")
                upgrade_paths.extend(section_text(li) for li in ul.find_all("li"))
            elif sib.name and sib.find("table"):
                for tr in sib.find("table").find_all("tr"):
                    tds = tr.find_all("td")
                    if len(tds) >= 2 and section_text(tds[1]).lower().startswith("yes"):
                        upgrade_paths.append(section_text(tds[0]))
            elif sib.name == "p" and upgrade_paths:
                break  # prose after the list ends the section
        break
    if not upgrade_paths:
        # Some posts put the "Upgrading From | Supported" table under a bold
        # paragraph rather than a heading — find it anywhere.
        for table in main.find_all("table"):
            headers = [section_text(th).lower() for th in table.find_all("th")]
            if not (any("upgrading from" in h for h in headers) and any("supported" in h for h in headers)):
                continue
            for tr in table.find_all("tr"):
                tds = tr.find_all("td")
                if len(tds) >= 2 and section_text(tds[1]).lower().startswith("yes"):
                    upgrade_paths.append(section_text(tds[0]))
            break

    notices = []
    for h in main.find_all(re.compile(r"^h[2-4]$")):
        title = section_text(h)
        low = title.lower()
        if low.startswith("known issue"):
            body = first_paragraph_after(h)
            if not body:  # known issues are often a <ul> rather than a <p>
                for sib in h.find_next_siblings():
                    if sib.name and re.match(r"h[1-6]$", sib.name):
                        break
                    if sib.name == "ul":
                        body = section_text(sib)
                        break
            notices.append({"type": "known", "title": title.rstrip(" :"), "body": body})
        elif low.startswith("hosted n-central"):
            body = first_paragraph_after(h)
            if body:
                notices.append({"type": "info", "title": title, "body": body})
    # Known-issue tables: header "Issue" + "Details".
    for table in main.find_all("table"):
        headers = [section_text(th).lower() for th in table.find_all("th")]
        if not (any(h == "issue" for h in headers) and any("details" in h for h in headers)):
            continue
        for tr in table.find_all("tr"):
            tds = tr.find_all("td")
            if len(tds) >= 2 and section_text(tds[0]):
                notices.append({"type": "known", "title": section_text(tds[0]),
                                "body": section_text(tds[1])})

    fixes = parse_fixes(main)
    kind = "security" if security else "hotfix"

    return {
        "id": version_to_id(version),
        "version": version,
        "name": f"N-central {version}",
        "kind": kind,
        "build": build,
        "buildNote": "",
        "date": date_iso,
        "dateNote": date_note,
        "url": url,
        "security": security,
        "notices": notices,
        "upgradePaths": upgrade_paths,
        "features": [],
        "fixes": fixes,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pages", type=int, default=3, help="Category pages to scan (default 3)")
    ap.add_argument("--only", help="Extract a single release id (e.g. 2026-4-hf4)")
    ap.add_argument("--report", help="Append a markdown summary to this file")
    args = ap.parse_args()

    posts = discover(args.pages)
    print(f"Discovered {len(posts)} release-notes posts on {BLOG_BASE}")
    EXTRACTED_DIR.mkdir(parents=True, exist_ok=True)

    new, updated, skipped, lines = [], [], [], []
    for post in posts:
        if args.only and post["id"] != args.only:
            continue
        out = EXTRACTED_DIR / f"{post['id']}.json"
        if out.is_file():
            existing = json.loads(out.read_text(encoding="utf-8"))
            if "documentation.n-able.com" in existing.get("url", ""):
                skipped.append(post["version"])  # docs are authoritative
                continue
        rec = parse_post(fetch(post["url"]), post["url"], post["version"])
        serialized = json.dumps(rec, indent=1, ensure_ascii=False) + "\n"
        if not out.is_file():
            new.append(post["version"])
        elif out.read_text(encoding="utf-8") != serialized:
            updated.append(post["version"])
        else:
            continue
        out.write_text(serialized, encoding="utf-8")
        print(f"  wrote {out.name} ({rec['kind']}, build {rec['build'] or '?'}, "
              f"{len(rec['security'])} CVEs, "
              f"{sum(len(g['items']) for g in rec['fixes'])} fixes)")

    if new:
        lines.append(f"- New from status.n-able.com: {', '.join(new)}")
    if updated:
        lines.append(f"- Updated from status.n-able.com: {', '.join(updated)}")
    if skipped:
        print(f"Skipped (documentation site is authoritative): {', '.join(skipped)}")
    if not new and not updated:
        print("No new or changed status-blog releases.")
    if args.report and lines:
        with open(args.report, "a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
    for line in lines:
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
