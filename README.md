# N-central Release Timeline

A single-page, searchable changelog of every N-central release from 2024.1 to 2026.4: features, CVEs, bug fixes with issue keys, notices and upgrade paths, transcribed from N-able's release notes at documentation.n-able.com.

## Publish with GitHub Pages

1. Push this folder to a GitHub repository (the files sit at the repo root).
2. In the repo go to **Settings → Pages**.
3. Under **Build and deployment**, set **Source** to *Deploy from a branch*, choose `main` and `/ (root)`, then **Save**.
4. The site appears at `https://<your-user>.github.io/<repo-name>/` within a minute or two.

`index.html` is fully self-contained (data, styles and script inline); the only external request is Google Fonts, with system-font fallbacks. `.nojekyll` tells Pages to serve the files as-is.

## Updating the data

The release data lives in `data/` and flows through a three-stage pipeline:

1. **Extract** — `python3 scripts/extract_releases.py` (requires `beautifulsoup4`)
   discovers every release notes page from N-able's own table of contents and
   writes verbatim facts (builds, dates, CVEs, upgrade paths, full bug-fix
   tables) to `data/extracted/<id>.json`. 100% deterministic.
2. **Enrich** — a human (with AI help) turns `data/extracted/<id>.json` into
   `data/curated/<id>.json`: polished headline, condensed feature summaries,
   CVE severities. See `scripts/ENRICHMENT.md` for the field rules.
3. **Inject** — `python3 scripts/inject_releases.py` merges both into the
   `const RELEASES` blob in `index.html`. Curated files always win; releases
   without a curated overlay are published verbatim so the site is never
   missing a release, and any drift between source pages and curated data is
   reported for review.

A scheduled GitHub Action (`.github/workflows/update-release-notes.yml`) runs
stages 1 and 3 twice a week and opens a PR when N-able publishes or changes a
release, listing anything that still needs enrichment.

## Notes

- Dates for 2026.3 onward are each page's "Last updated" value; older releases use GA dates from status.n-able.com because their pages were bulk-updated later.
- Older summaries and feature text are condensed from the source pages; issue keys are exact. Check the linked source page when exact wording matters.
- Snapshot taken 21 Oct 2026.
