# Issues table (0.3.0)

Approved in conversation on 2026-12-17.

## Goal

One table at the top of every report, one row per issue:

issue detected → where it is found → type → suggested fix and recommendation → risk

The AI never edits code. A suggested fix is text in the report.

## Rows

- **Security**: one row per vulnerability (finding).
- **Out of support**: one row per runtime or framework whose support has ended, or ends within
  6 months (the scan window grows from 90 days to 6 months).
- **Deprecated**: one row per package version its maintainers deprecated.

Outdated packages are not rows. The "Newer versions" list stays at the bottom, cut to the 5
biggest changes (major, then minor, then patch) with "and N more"; `--all` and JSON keep every one.

## Columns

| Column | Security | Out of support | Deprecated |
| --- | --- | --- | --- |
| Issue | advisory summary and ids | label and version | package and version |
| Declared in | package files | file that sets the version | package files |
| Used at | lines the AI cited, each checked; "not analysed" otherwise | none | none |
| Fix | the checked target version of the package update; for an indirect package, the parent updates; "no fixed version yet" | newest supported release from endoflife.date | newest version, or "replace it" |
| AI suggestion | text from the AI, labelled "review before applying" | none | none |
| Risk | rules below, with a short reason | rules below | Medium |

## Risk rules

Four levels: Critical, High, Medium, Low.

- Security: start from severity (unknown counts as medium). A malicious package is always
  Critical. The AI judging it likely not reachable lowers it one step, never a critical one.
  Development only lowers it one step. Never below Low.
- Out of support: support ended → High; ends within 6 months → Medium.
- Deprecated: Medium.

Rows are sorted by risk, then security before the others, then score.

## Layout

Header → Issues table → Fix first / Fix soon / Later (unchanged) → End of life → Newer versions
(top 5) → Not checked. Terminal shows each row as a short block; Markdown and HTML as a table;
JSON gets an `issues` list.

## AI changes

- `record_analysis` takes `suggested_fix` (text). The AI is told to cite every place that uses
  the vulnerable part (at most 20, each checked) and to describe the fix without editing files.
- Rules for every AI route: never edit, create or delete files.
- Same for the plugin (SKILL.md, regenerated) and `vulntracer analyze`.

## Not in scope

AI analysis of code affected by end of life. Any automatic fixes.
