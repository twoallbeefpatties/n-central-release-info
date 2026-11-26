#!/usr/bin/env python3
"""Stage 1 of the release-notes pipeline: EXTRACT.

Discovers every N-central release notes page from the documentation site's
own table of contents (Data/Tocs/N_central_Release_Notes_TOC_Chunk0.js) and
parses each page's facts *verbatim* into one JSON file per release under
data/extracted/.

Nothing here is editorial: build numbers, dates, CVEs, upgrade paths,
feature section text and the full bug-fix table are captured exactly as
published. Stage 2 (AI/human enrichment, see scripts/ENRICHMENT.md) turns
extracted files into data/curated/ overlays; stage 3
(scripts/build_releases.py) merges both into data/releases.json.

Usage:
    python3 scripts/extract_releases.py [--base URL] [--only ID]
        [--report PATH]

Requires: beautifulsoup4
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

from bs4 import BeautifulSoup, Tag

DEFAULT_BASE = "https://documentation.n-able.com/N-central/Release_Notes/RC"
REPO_ROOT = Path(__file__).resolve().parent.parent
EXTRACTED_DIR = REPO_ROOT / "data" / "extracted"
TOC_CHUNK = "Data/Tocs/N_central_Release_Notes_TOC_Chunk0.js"
RELEASE_TITLE_RE = re.compile(r"^N-central (\d{4}\.\d[\w. ]*?)(?: Release(?: Notes)?)?$")
ISSUE_KEY_RE = re.compile(r"\b[A-Z][A-Z0-9]+-\d+\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d+\b")
BOILERPLATE_H2 = re.compile(
    r"what'?s new|bug fixes|additional information|supported upgrade paths"
    r"|security update|for more information|known issue|upgrade",
    re.I,
)


def fetch(url: str) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "n-central-release-info-sync/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
        if data[:2] == b"\x1f\x8b":  # some servers gzip regardless of Accept-Encoding
            import gzip
            data = gzip.decompress(data)
        return data.decode("utf-8", "replace")


def clean(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("\u00a0", " ")).strip()


def version_to_id(version: str) -> str:
    return version.lower().replace(".", "-").replace(" ", "-")


# ---------------------------------------------------------------- discovery

def discover(base: str) -> list[dict]:
    """Return [{version, id, url, shared}] from the site's TOC chunk."""
    js = fetch(f"{base}/{TOC_CHUNK}")
    # Entries look like: '/Content/Page.htm':{i:[3],t:['N-central 2026.4 Release'],b:['']}
    entry_re = re.compile(
        r"'(/Content/(?:[^'\\]|\\.)*)':\{i:\[[^\]]*\],t:\[((?:[^\]'\\]|'(?:[^'\\]|\\.)*')*)\]"
    )
    title_re = re.compile(r"'((?:[^'\\]|\\.)*)'")

    releases = []
    for pm in entry_re.finditer(js):
        path = pm.group(1).replace("\\'", "'")
        titles = [t.replace("\\'", "'") for t in title_re.findall(pm.group(2))]
        shared = len(titles) > 1
        for title in titles:
            tm = RELEASE_TITLE_RE.match(clean(title))
            if not tm:
                continue
            version = tm.group(1).strip()
            releases.append(
                {
                    "version": version,
                    "id": version_to_id(version),
                    "url": base + urllib.request.quote(path, safe="/.~_-"),
                    "shared": shared,
                }
            )
    if not releases:
        raise RuntimeError("TOC parsed but no release pages recognised — site layout changed?")
    return releases


# ------------------------------------------------------------------ parsing

def section_text(node: Tag) -> str:
    return clean(node.get_text(" "))


def first_paragraph_after(heading: Tag) -> str:
    for sib in heading.find_next_siblings():
        if sib.name and re.match(r"h[1-6]$", sib.name):
            break
        if sib.name == "p":
            txt = section_text(sib)
            if txt:
                return txt
    return ""


def parse_fixes(main: Tag) -> list[dict]:
    """Parse bug-fix tables into [{group, items: [[cat, key, summary, issue, resolution]]}].

    A fix table has "Category" and "Issue Key" headers; pages may contain
    several (and also unrelated "Issue Type / Issue key" rollup-history
    tables, which are skipped).
    """
    tables = []
    for t in main.find_all("table"):
        headers = [section_text(th).lower() for th in t.find_all("th")]
        if any("issue key" in h for h in headers) and any("category" in h for h in headers):
            tables.append(t)
    if not tables:
        return []

    groups: list[dict] = []
    current_group = None
    current_item = None

    LABEL_SPLIT = re.compile(r"\b(Summary|Issue|Problem|Resolution|Solution|Fix)\s*:\s*")
    # tuple slots: 2 = summary, 3 = issue, 4 = resolution
    LABEL_SLOT = {"Summary": 2, "Issue": 3, "Problem": 3, "Resolution": 4, "Solution": 4, "Fix": 4}

    def segments(text: str) -> list[tuple[str, str]]:
        """Split a cell into (label, text) pairs; leading unlabeled text gets ''."""
        parts = LABEL_SPLIT.split(text)
        out = []
        if clean(parts[0]):
            out.append(("", clean(parts[0])))
        for i in range(1, len(parts), 2):
            seg = clean(parts[i + 1]) if i + 1 < len(parts) else ""
            if seg:
                out.append((parts[i], seg))
        return out

    def apply_segments(item: list, text: str, default_slot: int) -> None:
        for label, seg in segments(text):
            slot = LABEL_SLOT.get(label, default_slot)
            item[slot] = (item[slot] + " " + seg).strip()

    for t in tables:
        current_group = None
        current_item = None
        for tr in t.find_all("tr"):
            tds = tr.find_all("td")
            if not tds:
                continue
            if len(tds) == 1 or tds[0].get("colspan"):
                name = section_text(tds[0])
                if name:
                    current_group = {"group": name, "items": []}
                    groups.append(current_group)
                    current_item = None
                continue
            if len(tds) < 3:
                continue
            cat, mid, key = (section_text(td) for td in tds[:3])
            keys_found = ISSUE_KEY_RE.findall(key)
            if keys_found:
                if current_group is None:
                    current_group = {"group": "Bug fixes", "items": []}
                    groups.append(current_group)
                current_item = [cat, ", ".join(keys_found), "", "", ""]
                current_group["items"].append(current_item)
                apply_segments(current_item, mid, 2)
            elif current_item is not None and clean(mid):
                # Continuation row: unlabeled text goes to the furthest filled slot.
                default = 4 if current_item[4] else (3 if current_item[3] else 2)
                apply_segments(current_item, mid, default)
    return [g for g in groups if g["items"]]


def parse_release(html: str, url: str, version: str) -> dict:
    soup = BeautifulSoup(html, "html.parser")
    main = soup.find(id="mc-main-content")
    if main is None:
        raise RuntimeError(f"No main content found at {url}")
    text = section_text(main)

    build, build_note = "", ""
    bm = re.search(r"Build Number\s*:\s*([\d.]+)\s*(?:\[\s*([^\]]+?)\s*\])?", text)
    if not bm:
        bm = re.search(r"\(build ([\d.]+)()\)", text, re.I)
    if bm:
        build, build_note = bm.group(1), clean(bm.group(2) or "")

    date_iso, date_note = "", ""
    dm = re.search(r"Last updated\s*:\s*(\d{1,2}[-/]\w{3,9}[-/]\d{4}|\d{1,2}/\d{1,2}/\d{4})", text)
    if dm:
        raw = dm.group(1)
        for fmt in ("%d-%b-%Y", "%d-%B-%Y", "%d/%m/%Y"):
            try:
                date_iso = datetime.strptime(raw, fmt).strftime("%Y-%m-%d")
                break
            except ValueError:
                continue
        date_note = f"Last updated {raw}"
    if not date_iso:
        meta = soup.find("meta", attrs={"name": "lastModified"})
        if meta and meta.get("content"):
            date_iso = meta["content"][:10]
            date_note = f"Page lastModified {meta['content'][:10]}"

    # Security: CVE mentions with their heading/paragraph context.
    security = []
    seen_cves = set()
    for cve in CVE_RE.findall(text):
        if cve in seen_cves:
            continue
        seen_cves.add(cve)
        title, body = "", ""
        for h in main.find_all(re.compile(r"^h[1-3]$")):
            if cve in section_text(h):
                title = section_text(h)
                body = first_paragraph_after(h)
                break
        security.append(
            {
                "cve": cve,
                "severity": "Not stated",
                "title": title or f"Fix for {cve}",
                "body": body,
                "link": f"https://www.cve.org/CVERecord?id={cve}",
            }
        )

    # Upgrade paths.
    upgrade_paths = []
    for h in main.find_all(re.compile(r"^h[1-4]$")):
        if "supported upgrade paths" in section_text(h).lower():
            for sib in h.find_next_siblings():
                if sib.name and re.match(r"h[1-6]$", sib.name):
                    break
                if sib.name == "ul":
                    upgrade_paths = [section_text(li) for li in sib.find_all("li")]
                    break
            break

    # Features: h2 sections between "What's New" and "Bug Fixes".
    features = []
    h2s = main.find_all("h2")
    in_features = not any("what's new" in section_text(h).lower() for h in h2s)
    for h in h2s:
        title = section_text(h)
        low = title.lower()
        if "what's new" in low:
            in_features = True
            continue
        if re.match(r"bug fixes", low):
            break
        if not in_features or BOILERPLATE_H2.search(low):
            continue
        body = first_paragraph_after(h)
        bullets = []
        for sib in h.find_next_siblings():
            if sib.name and re.match(r"h[12]$", sib.name):
                break
            if sib.name == "ul" and not bullets:
                bullets = [section_text(li) for li in sib.find_all("li", recursive=False)][:8]
        if body or bullets:
            features.append({"title": title, "body": body, "bullets": bullets})

    # Known issues become notices.
    notices = []
    for h in main.find_all(re.compile(r"^h[2-4]$")):
        title = section_text(h)
        if title.lower().startswith("known issue"):
            notices.append({"type": "known", "title": title, "body": first_paragraph_after(h)})

    fixes = parse_fixes(main)

    is_hf = bool(re.search(r"\bHF\d*\b|hotfix", version, re.I))
    kind = "security" if (is_hf and security) else ("hotfix" if is_hf else "feature")

    return {
        "id": version_to_id(version),
        "version": version,
        "name": f"N-central {version}",
        "kind": kind,
        "build": build,
        "buildNote": build_note,
        "date": date_iso,
        "dateNote": date_note,
        "url": url,
        "security": security,
        "notices": notices,
        "upgradePaths": upgrade_paths,
        "features": features,
        "fixes": fixes,
    }


# -------------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base", default=DEFAULT_BASE, help="Release notes channel base URL")
    ap.add_argument("--only", help="Extract a single release id (e.g. 2026-4)")
    ap.add_argument("--report", help="Write a markdown change report to this path")
    args = ap.parse_args()

    EXTRACTED_DIR.mkdir(parents=True, exist_ok=True)

    new, changed, unchanged = [], [], []
    warnings: list[str] = []

    discovered = discover(args.base)
    print(f"Discovered {len(discovered)} release pages from TOC")

    for entry in sorted(discovered, key=lambda e: e["version"]):
        rid, version, url = entry["id"], entry["version"], entry["url"]
        if args.only and rid != args.only:
            continue
        out_path = EXTRACTED_DIR / f"{rid}.json"
        if entry["shared"]:
            if not out_path.exists():
                warnings.append(
                    f"- {version}: shares a page with another release ({url}); "
                    f"extract/curate it manually."
                )
            continue
        try:
            parsed = parse_release(fetch(url), url, version)
        except Exception as exc:  # noqa: BLE001 - report and continue
            warnings.append(f"- {version}: failed to fetch/parse {url}: {exc}")
            continue
        if not parsed["build"] and not parsed["fixes"] and not parsed["features"]:
            warnings.append(f"- {version}: page parsed but looks empty, skipping write ({url})")
            continue

        serialized = json.dumps(parsed, indent=1, ensure_ascii=False) + "\n"
        if out_path.exists():
            if out_path.read_text(encoding="utf-8") == serialized:
                unchanged.append(version)
                continue
            changed.append(version)
        else:
            new.append(version)
        out_path.write_text(serialized, encoding="utf-8")

    lines = []
    if new:
        lines.append("## New releases (need enrichment — see scripts/ENRICHMENT.md)")
        lines += [f"- {v} → data/extracted/{version_to_id(v)}.json" for v in new]
        lines.append("")
    if changed:
        lines.append("## Updated extractions (facts changed at the source)")
        lines += [f"- {v}" for v in changed]
        lines.append("")
    if warnings:
        lines += ["## Warnings", *warnings, ""]
    lines.append(f"{len(unchanged)} release(s) unchanged.")
    report_md = "\n".join(lines)
    print(report_md)
    if args.report:
        Path(args.report).write_text(report_md + "\n", encoding="utf-8")

    return 0


if __name__ == "__main__":
    sys.exit(main())
