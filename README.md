# N-central Release Timeline

A single-page, searchable changelog of every N-central GA release: features, CVEs with CVSS lookups, bug fixes with issue keys, notices and upgrade paths, transcribed from N-able's release notes at documentation.n-able.com and status.n-able.com.

## Publish with GitHub Pages

1. Push this folder to a GitHub repository (the files sit at the repo root).
2. In the repo go to **Settings → Pages**.
3. Under **Build and deployment**, set **Source** to *Deploy from a branch*, choose `main` and `/ (root)`, then **Save**.
4. The site appears at `https://<your-user>.github.io/<repo-name>/` within a minute or two.

`index.html` is a static app shell that fetches `data/releases.json` at load; the only other external request is Google Fonts, with system-font fallbacks. `.nojekyll` tells Pages to serve the files as-is.

To preview locally, serve the folder (`fetch` does not work from `file://`):

    python3 -m http.server    # then open http://localhost:8000/

## Updating the data

The release data lives in `data/` and flows through this pipeline:

1. **Extract** — `python3 scripts/extract_releases.py` (requires `beautifulsoup4`)
   discovers every release notes page from N-able's documentation TOC and
   writes verbatim facts (builds, dates, CVEs, upgrade paths, full bug-fix
   tables) to `data/extracted/<id>.json`. 100% deterministic.
   `python3 scripts/extract_status_releases.py` does the same for hotfix
   release notes that are only published as posts on status.n-able.com
   (e.g. the 2026.4 hotfixes); the documentation site stays authoritative
   when both cover a release.
2. **Enrich** — a human (with AI help) turns `data/extracted/<id>.json` into
   `data/curated/<id>.json`: polished headline, condensed feature summaries,
   CVE severities. See `scripts/ENRICHMENT.md` for the field rules.
   `python3 scripts/enrich_cves.py` separately looks up CVSS score, vector,
   severity and description for every referenced CVE from the NVD API,
   cached one file per CVE in `data/cve/` (set `NVD_API_KEY` for higher
   rate limits; failures are warnings — the site falls back to curated
   severities).
3. **Build** — `python3 scripts/build_releases.py` merges everything into
   `data/releases.json`, which the page fetches at load. Curated files
   always win; releases without a curated overlay are published verbatim so
   the site is never missing a release, and any drift between source pages
   and curated data is reported for review.

A scheduled GitHub Action (`.github/workflows/update-release-notes.yml`) runs
the extract, CVE-enrichment and build stages twice a week and opens a PR when
N-able publishes or changes a release, listing anything that still needs
enrichment.

## Notes

- Dates for 2026.3 onward are each page's "Last updated" value; older releases use GA dates from status.n-able.com because their pages were bulk-updated later.
- The 2026.4 HF1 notes were removed from status.n-able.com; its facts were recovered from the Wayback Machine snapshot linked in `data/extracted/2026-4-hf1.json`.
- Older summaries and feature text are condensed from the source pages; issue keys are exact. Check the linked source page when exact wording matters.
