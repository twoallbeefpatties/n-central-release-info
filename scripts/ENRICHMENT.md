# Stage 2: AI/Human enrichment guide

The pipeline is:

1. **Extract** — `python3 scripts/extract_releases.py` writes verbatim facts to
   `data/extracted/<id>.json` and reports which releases are new or changed.
2. **Enrich (this step)** — turn `data/extracted/<id>.json` into
   `data/curated/<id>.json`. This is where AI/human judgement is applied.
3. **Build** — `python3 scripts/build_releases.py` merges everything into
   `data/releases.json`. Curated files win wherever they exist; uncurated releases are
   published verbatim until you enrich them.

## How to enrich a new release

Copy the extracted file as a starting point, then edit:

```sh
cp data/extracted/2026-5.json data/curated/2026-5.json
```

Or ask Copilot:

> Enrich data/extracted/2026-5.json into data/curated/2026-5.json following
> scripts/ENRICHMENT.md. Keep all facts exactly as extracted.

## Field rules

**Never change (facts, keep verbatim from extracted):**
- `id`, `version`, `name`, `build`, `url`, `upgradePaths`
- Fix **issue keys** (`fixes[].items[][1]`) must stay exact
- CVE ids and links

**Enrich (editorial):**
- `headline` — one line, 5–10 words, comma-separated list of the marquee
  items. Examples from existing data:
  - `"Dark mode and themes, Ecoverse navigation, BUI to Cove migration, upgrade pre-checks, PowerShell 7"`
  - `"Autotask ticket throttling and a Take Control configuration decryption fix"`
- `features[].body` — condense the verbatim paragraph to 1–3 plain-language
  sentences. `features[].bullets` — the key specifics, max ~6, trimmed.
- `fixes[].items[]` — tuples of `[category, issueKey, summary, issue,
  resolution]`. Summaries may be lightly condensed; keys must stay exact.
  Drop rolled-up fixes that belong to a parent release (hotfix pages often
  repeat the parent's whole table — keep only the fixes new in this release).
- `security[]` — set `severity` (`Critical` / `High` / `Not stated`), write a
  short `title` and 1–2 sentence `body`.
- `notices[]` — `type` is one of `known` (known issue), `info`,
  `postga` (post-GA update), `eol` (end of life/support). Write concise bodies.
- `date` / `dateNote` — prefer the GA date when the page's "Last updated" is
  clearly a later bulk edit; explain the provenance in `dateNote`.
- `kind` — `feature`, `hotfix`, or `security` (hotfix whose reason is a CVE).

**Optional pins:**
- `status` / `supersededBy` — inject computes these automatically (newest of
  a family is `current`, older ones point at their successor). Only set them
  in a curated file to override the computed chain; a pinned `current` still
  flips to `superseded` automatically when a newer release appears.

## Handling drift

`build_releases.py` prints drift notes when a source page gains fix keys or
CVEs that a curated file doesn't have, or when build numbers differ. Review
each note, update the curated file if the change is real, and re-run the
build. Fix keys that another curated release of the same version family
already has (hotfix pages roll up the parent's table) are filtered out
automatically.

For drift that is *known to be wrong at the source*, record it in the curated
file's `driftIgnore` field so the report stays clean:

```json
"driftIgnore": {
  "cves": ["CVE-2026-2760"],
  "keys": ["NCCF-000000"],
  "build": "25.4.0.16"
}
```

Real examples: the 2025.4 page lists its build as `25.4.0.16` — a typo at the
source that curation corrects to `2025.4.0.16` — and the 2026.2 pages mention
`CVE-2026-2760` (a Firefox CVE) only as example text inside the N-zo feature
description, not as an N-central fix. `driftIgnore` is curation metadata and
is stripped from `data/releases.json`.

## Checklist for each enriched release

- [ ] Headline reads like the existing ones (short, specific, no marketing)
- [ ] All issue keys and CVE ids identical to the extracted file
- [ ] Hotfix pages: parent-release rollup fixes removed
- [ ] `python3 scripts/build_releases.py` runs clean and the drift report
      has no unexplained entries
