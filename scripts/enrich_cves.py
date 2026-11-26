#!/usr/bin/env python3
"""Stage 2b of the release-notes pipeline: CVE ENRICHMENT.

Collects every CVE id referenced by the merged release data and looks up
CVSS score, vector, severity, description and published date from the NVD
API, caching one JSON file per CVE in data/cve/. Cached CVEs are never
re-fetched (CVE records are effectively immutable once analyzed) unless
--refresh is given, so a normal run only hits the network for new CVEs.

The site works fine without enrichment — data/releases.json simply omits
the CVSS block for that CVE and the page falls back to the curated
severity — so network failures are warnings, not errors (exit code 0).
NVD rate limits unauthenticated clients to ~5 requests/30s; set the
NVD_API_KEY environment variable to raise that (free key from
https://nvd.nist.gov/developers/request-an-api-key).

Usage:
    python3 scripts/enrich_cves.py [--refresh] [--offline]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXTRACTED_DIR = REPO_ROOT / "data" / "extracted"
CURATED_DIR = REPO_ROOT / "data" / "curated"
CVE_DIR = REPO_ROOT / "data" / "cve"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Unauthenticated: 5 req / 30 s. With an API key: 50 req / 30 s.
DELAY_NO_KEY = 6.5
DELAY_WITH_KEY = 0.7


def referenced_cves() -> set[str]:
    out: set[str] = set()
    for d in (EXTRACTED_DIR, CURATED_DIR):
        if not d.is_dir():
            continue
        for f in d.glob("*.json"):
            rec = json.loads(f.read_text(encoding="utf-8"))
            out.update(s["cve"] for s in rec.get("security", []) if s.get("cve"))
    return out


def trim_vector(vector: str) -> str:
    """Drop undefined (X) metrics from a CVSS vector — NVD pads v4.0 vectors
    with every optional metric, which is noise for display."""
    parts = vector.split("/")
    return "/".join([parts[0]] + [p for p in parts[1:] if not p.endswith(":X")])


def pick_cvss(metrics: dict) -> tuple[float, str, str, str] | None:
    """Prefer the newest CVSS version present; return (score, severity, vector, version)."""
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if not entries:
            continue
        # Prefer the Primary (NVD) assessment when both Primary and Secondary exist.
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entry.get("baseSeverity") or ""
        vector = trim_vector(data.get("vectorString", ""))
        if score is not None:
            return float(score), severity.capitalize(), vector, ver
    return None


def fetch_cve(cve_id: str, api_key: str | None) -> dict:
    url = f"{NVD_API}?cveId={urllib.parse.quote(cve_id)}"
    req = urllib.request.Request(url, headers={"User-Agent": "n-central-release-info"})
    if api_key:
        req.add_header("apiKey", api_key)
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = json.loads(resp.read().decode("utf-8"))

    vulns = body.get("vulnerabilities") or []
    if not vulns:
        return {"id": cve_id, "notFound": True, "fetchedAt": date.today().isoformat()}

    cve = vulns[0]["cve"]
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    rec: dict = {
        "id": cve_id,
        "description": desc,
        "published": (cve.get("published") or "")[:10] or None,
        "fetchedAt": date.today().isoformat(),
        "source": "nvd",
    }
    cvss = pick_cvss(cve.get("metrics", {}))
    if cvss:
        rec["score"], rec["severity"], rec["vector"], rec["cvssVersion"] = cvss
    return rec


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--refresh", action="store_true",
                    help="Re-fetch CVEs that are already cached (including notFound stubs)")
    ap.add_argument("--offline", action="store_true",
                    help="Only report what would be fetched; touch nothing")
    args = ap.parse_args()

    cves = sorted(referenced_cves())
    if not cves:
        print("No CVEs referenced by the release data.")
        return 0

    CVE_DIR.mkdir(parents=True, exist_ok=True)
    cached = {f.stem for f in CVE_DIR.glob("CVE-*.json")}
    todo = cves if args.refresh else [c for c in cves if c not in cached]
    print(f"{len(cves)} CVEs referenced, {len(cached)} cached, {len(todo)} to fetch.")
    if args.offline or not todo:
        return 0

    api_key = os.environ.get("NVD_API_KEY") or None
    delay = DELAY_WITH_KEY if api_key else DELAY_NO_KEY
    failures = 0
    for i, cve_id in enumerate(todo):
        if i:
            time.sleep(delay)
        try:
            rec = fetch_cve(cve_id, api_key)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as e:
            print(f"  WARN {cve_id}: {e} (will retry next run)", file=sys.stderr)
            failures += 1
            continue
        (CVE_DIR / f"{cve_id}.json").write_text(
            json.dumps(rec, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        note = "not found in NVD" if rec.get("notFound") else \
            f"CVSS {rec.get('score', '—')} {rec.get('severity', '')}".rstrip()
        print(f"  {cve_id}: {note}")

    if failures:
        print(f"{failures} lookup(s) failed; cached CVEs are unaffected.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
