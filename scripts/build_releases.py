#!/usr/bin/env python3
"""Stage 3 of the release-notes pipeline: BUILD.

Merges data/extracted/ (verbatim facts from stage 1) with data/curated/
(AI/human-enriched overlays from stage 2) and writes data/releases.json,
which index.html fetches at load time. CVE enrichment from data/cve/
(stage 2b, scripts/enrich_cves.py) is bundled into the same file.

Merge rules, per release id:
  * A curated file wins for every field it defines (headline, features,
    notices, dates, kind, status, ...).
  * Facts still flow forward: bug fixes with issue keys that the curated
    file doesn't know about are appended, as are new CVEs.
  * Releases that exist only in data/extracted/ (not yet curated) are
    published verbatim with an auto-generated headline, so the site is
    never missing a release while enrichment is pending.
  * status/supersededBy are taken from curated files when pinned there;
    otherwise they are computed (newest release of a version family is
    "current", everything before it in the chain is "superseded").

Usage:
    python3 scripts/build_releases.py [--out PATH] [--check]

--check verifies data/releases.json is already up to date (exit 1 if not)
without writing — useful in CI.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXTRACTED_DIR = REPO_ROOT / "data" / "extracted"
CURATED_DIR = REPO_ROOT / "data" / "curated"
CVE_DIR = REPO_ROOT / "data" / "cve"
DEFAULT_OUT = REPO_ROOT / "data" / "releases.json"

FIELD_ORDER = [
    "id", "version", "name", "kind", "status", "build", "buildNote",
    "date", "dateNote", "headline", "url", "supersededBy",
    "security", "notices", "upgradePaths", "features", "fixes",
]


def load_dir(path: Path) -> dict[str, dict]:
    out = {}
    if path.is_dir():
        for f in sorted(path.glob("*.json")):
            rec = json.loads(f.read_text(encoding="utf-8"))
            out[rec.get("id", f.stem)] = rec
    return out


def version_sort_key(version: str) -> tuple:
    nums = tuple(int(p) for p in re.findall(r"\d+", version))
    return nums + (0,) * (4 - len(nums))


def base_family(version: str) -> str:
    return version.split(" ")[0]


def auto_headline(rec: dict) -> str:
    if rec.get("kind") == "security" and rec.get("security"):
        return "Security hotfix for " + ", ".join(s["cve"] for s in rec["security"])
    if rec.get("kind") == "hotfix":
        n = sum(len(g["items"]) for g in rec.get("fixes", []))
        return f"Hotfix with {n} bug fix{'es' if n != 1 else ''}"
    titles = [f["title"] for f in rec.get("features", [])][:5]
    return ", ".join(titles) if titles else "Feature release"


def merge_release(extracted: dict | None, curated: dict | None) -> dict:
    """Curated overlay wins for every field it defines; extracted fills the rest."""
    base = dict(extracted or {})
    overlay = dict(curated or {})
    rec = {**base, **overlay}
    rec.pop("driftIgnore", None)  # curation metadata, not site data

    rec.setdefault("headline", auto_headline(rec))
    for key, default in (
        ("security", []), ("notices", []), ("upgradePaths", []),
        ("features", []), ("fixes", []), ("buildNote", ""), ("dateNote", ""),
    ):
        rec.setdefault(key, default)
    ordered = {k: rec[k] for k in FIELD_ORDER if k in rec} | {
        k: v for k, v in rec.items() if k not in FIELD_ORDER and k != "driftIgnore"
    }
    return ordered


def fix_keys(rec: dict) -> set[str]:
    return {
        k for g in rec.get("fixes", []) for it in g.get("items", [])
        for k in re.split(r"[,\s]+", it[1]) if k
    }


def compute_drift(extracted: dict, curated: dict, curated_all: dict[str, dict]) -> list[str]:
    """Facts are never force-merged into curated records — drift notes let the
    enrichment step (scripts/ENRICHMENT.md) decide.

    Suppressed as non-drift:
      * fix keys that another curated release of the same family already has
        (hotfix pages roll up their parent's whole table);
      * CVEs / keys listed in the curated file's "driftIgnore" field
        (e.g. a CVE that only appears as example text on the source page).
    """
    drift: list[str] = []
    version = curated.get("version") or extracted.get("version", "?")
    ignore = curated.get("driftIgnore", {})
    family = base_family(version)
    family_keys: set[str] = set()
    for other in curated_all.values():
        if base_family(other.get("version", "")) == family:
            family_keys |= fix_keys(other)

    new_keys = (fix_keys(extracted) - fix_keys(curated) - family_keys
                - set(ignore.get("keys", [])))
    if new_keys:
        drift.append(f"{version}: source page has fix keys not in curated data: "
                     + ", ".join(sorted(new_keys)))

    curated_cves = {s["cve"] for s in curated.get("security", [])}
    new_cves = ({s["cve"] for s in extracted.get("security", [])} - curated_cves
                - set(ignore.get("cves", [])))
    if new_cves:
        drift.append(f"{version}: source page mentions CVEs not in curated data: "
                     + ", ".join(sorted(new_cves)))

    if extracted.get("build") and curated.get("build") and \
            extracted["build"] != curated["build"] and \
            extracted["build"] != ignore.get("build"):
        drift.append(f"{version}: build differs (source {extracted['build']} "
                     f"vs curated {curated['build']})")
    return drift


def compute_status(releases: list[dict], pinned: set[str]) -> None:
    """Fill status/supersededBy for releases not pinned by a curated file.

    Chain rule: within a version family (e.g. all of 2026.3 and its HFs) each
    release is superseded by the next one; a family's base release chain runs
    through to the next feature release. Family-latest hotfix lines and the
    newest feature release stay "current".
    """
    ordered = sorted(releases, key=lambda r: (r.get("date") or "", version_sort_key(r["version"])))
    features = [r for r in ordered if r.get("kind") == "feature"]

    for rec in releases:
        is_pinned = rec["id"] in pinned and rec.get("status")
        # Pins are respected, except a pinned-"current" release still flips to
        # superseded when a newer (not yet curated) release arrives in its chain.
        if is_pinned and rec.get("status") != "current":
            continue
        family = base_family(rec["version"])
        family_members = sorted(
            (r for r in releases if base_family(r["version"]) == family),
            key=lambda r: version_sort_key(r["version"]),
        )
        idx = family_members.index(rec)
        if idx + 1 < len(family_members):
            rec["status"] = "superseded"
            rec["supersededBy"] = family_members[idx + 1]["version"]
            continue
        # Latest in its family: superseded by the next newer feature release
        # (which rolls the family's fixes forward); the newest family's tip
        # stays "current".
        newer_features = [
            f for f in features
            if version_sort_key(base_family(f["version"])) > version_sort_key(family)
        ]
        if newer_features:
            nxt = min(newer_features, key=lambda r: version_sort_key(r["version"]))
            rec["status"] = "superseded"
            rec["supersededBy"] = nxt["version"]
        elif not is_pinned:
            rec["status"] = "current"
            rec["supersededBy"] = None


def load_cves(releases: list[dict]) -> dict[str, dict]:
    """Bundle enrichment for every CVE referenced by a release.

    data/cve/<id>.json files are written by scripts/enrich_cves.py; only the
    fields the site needs are copied through. CVEs without a cache entry (or
    whose lookup found nothing) are simply omitted — the site falls back to
    the curated severity/body.
    """
    referenced = {s["cve"] for r in releases for s in r.get("security", [])}
    out: dict[str, dict] = {}
    for cve_id in sorted(referenced):
        f = CVE_DIR / f"{cve_id}.json"
        if not f.is_file():
            continue
        rec = json.loads(f.read_text(encoding="utf-8"))
        if rec.get("notFound"):
            continue
        out[cve_id] = {
            k: rec[k]
            for k in ("score", "severity", "vector", "cvssVersion", "description", "published")
            if rec.get(k) is not None
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(DEFAULT_OUT))
    ap.add_argument("--check", action="store_true",
                    help="Verify data/releases.json is current; don't write")
    args = ap.parse_args()

    extracted = load_dir(EXTRACTED_DIR)
    curated = load_dir(CURATED_DIR)
    if not extracted and not curated:
        print("ERROR: no data found in data/extracted/ or data/curated/", file=sys.stderr)
        return 1

    ids = sorted(set(extracted) | set(curated))
    releases, drift = [], []
    for i in ids:
        releases.append(merge_release(extracted.get(i), curated.get(i)))
        if i in extracted and i in curated:
            drift.extend(compute_drift(extracted[i], curated[i], curated))
    pinned = {i for i in curated if curated[i].get("status")}
    compute_status(releases, pinned)
    releases.sort(key=lambda r: (r.get("date") or "", version_sort_key(r["version"])), reverse=True)

    uncurated = [r["version"] for r in releases if r["id"] not in curated]
    if uncurated:
        print(f"Note: published verbatim (no curated overlay yet): {', '.join(uncurated)}")
    if drift:
        print("Drift between source pages and curated data (review during enrichment):")
        for d in drift:
            print(f"  - {d}")

    doc = {
        "generated": date.today().isoformat(),
        "releases": releases,
        "cves": load_cves(releases),
    }

    out_path = Path(args.out)
    serialized = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    old = out_path.read_text(encoding="utf-8") if out_path.is_file() else ""

    def content(s: str) -> str:
        # ignore the volatile "generated" stamp when comparing
        return re.sub(r'"generated": "[^"]*"', '"generated": ""', s)

    if content(old) == content(serialized):
        print(f"{out_path} already up to date.")
        return 0
    if args.check:
        print(f"{out_path} is OUT OF DATE — run scripts/build_releases.py", file=sys.stderr)
        return 1
    out_path.write_text(serialized, encoding="utf-8")
    print(f"Wrote {out_path} ({len(releases)} releases, {len(doc['cves'])} enriched CVEs).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
