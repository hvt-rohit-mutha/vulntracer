# Contributing

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"      # Windows: .venv\Scripts\pip
pytest -m "not live"                   # fast, no internet
pytest -m live                         # uses the real osv-scanner
ruff check . && ruff format --check . && mypy
node --test "service/test/*.test.mjs" # the email service, if you change service/
```

Write a failing test first, then the change.

## Rules that must not break

- Facts come only from databases. An AI answer can add an explanation, never a fact.
- Nothing from the scanned project is run, and its settings cannot hide findings.
- Nothing is dropped silently. If something is not checked or not shown, say so.
- Text from advisories and projects is untrusted. Escape it in every output format.

## Where things are

[The architecture diagram](docs/Vulntracer_Architecture.pdf) shows how a scan flows, what
`vulntracer analyze` does for each finding, and what leaves the computer. All paths are under
`src/vulntracer/` unless they start with `plugins/`.

| File | What it does |
| --- | --- |
| `pipeline.py` | One scan, from a folder to a report. Start here. |
| `cli.py` | The `vulntracer` command |
| `models.py`, `report.py` | The data every part shares, and the result of one scan |
| `branch_diff.py` | Compares with a branch or commit, for `--base` |
| `scanner/osv_scanner.py` | Downloads, verifies and runs osv-scanner |
| `scanner/osv_results.py`, `scanner/coverage.py` | Reads the results, and finds gaps |
| `dependencies/direct.py`, `dependencies/lockfile_graph.py` | Direct packages, and what brings in the others |
| `dependencies/versions.py`, `dependencies/version_ranges.py` | Comparing versions, and ranges such as `^1.2` |
| `advice/updates.py`, `advice/target_check.py` | Groups findings into updates, and checks the proposed versions |
| `advice/parent_updates.py` | Finds which version of a parent package to update to |
| `lookups/newer_versions.py`, `lookups/end_of_life.py`, `lookups/http_cache.py` | Newer versions and end-of-life dates |
| `ai/evidence.py` | Checks what an AI cites |
| `ai/assistant_server.py` | The server that AI coding assistants connect to |
| `ai/instructions/` | Everything the AI is told, shared by the plugin and `analyze`. Tune the AI here |
| `ai/finding_brief.py` | What the AI is shown about one finding |
| `ai/connectors/` | Claude, and OpenAI-compatible services, for `vulntracer analyze` |
| `ai/harness/` | The built-in agent: which findings to ask about, the conversation, read-only tools |
| `config/` | `vulntracer config`: the user's own settings and API keys |
| `reports/` | Terminal, Markdown, HTML, JSON and the branded PDF (`reports/pdf.py`) |
| `mail.py` | Emails a report through the Vulntracer email service, for `--email` |
| `service/` (top level) | The email service itself, a Google Apps Script web app. See its README |
| `plugins/vulntracer/` | One plugin folder for all the AI tools |

`plugins/vulntracer/skills/vulntracer/SKILL.md` is generated. Edit the files in `ai/instructions/`,
then run `python scripts/build_skill.py`. A test fails if the two disagree.

The architecture diagram is drawn by `scripts/build_architecture.py`, with reportlab.
Rebuild it when you change something it shows.

To update osv-scanner, change the version and every checksum in `scanner/osv_scanner.py`, then run the live tests.

## Releasing

1. Set the new version in `pyproject.toml`, `src/vulntracer/__init__.py` and the four
   `plugins/vulntracer/**/plugin.json` files, and give it a section in `CHANGELOG.md`.
2. Merge that to `main`, then tag the merge and push the tag, for example
   `git tag -a v0.3.1 -m "vulntracer 0.3.1"` and `git push origin v0.3.1`.
3. `.github/workflows/release.yml` checks that the tag matches `pyproject.toml`, runs the tests
   and builds. The publish step then waits for a maintainer to approve it on the run's page in the
   Actions tab (the `pypi` environment requires it, and accepts only `v*` tags). Once approved, it
   publishes to PyPI through Trusted Publishing. No token is needed.
4. Create a GitHub Release from the tag with that version's changelog notes.

A version number can be published to PyPI only once.
