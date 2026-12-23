# Changelog

Versions follow [semantic versioning](https://semver.org): while the first number is 0, a new
middle number can add features and change how things work; the last number is for fixes.

## Unreleased

### Changed

- The PyPI page links to the changelog and the project's home page, and the README shows PyPI
  badges.
- Releases are published to PyPI by a GitHub Actions workflow when a version tag is pushed, through
  Trusted Publishing, after a maintainer approves it. See "Releasing" in CONTRIBUTING.md.
- Every pull request and push to `main` runs ruff, mypy, the tests on Linux and Windows with
  Python 3.11 and 3.13, and the email service's tests.

## 0.3.0

Reports start with an issues table, can be saved as a PDF, and can be emailed. Everything in 0.2.0
still works as before.

### Added

- An **Issues** table at the top of every report: one row for each vulnerability, end-of-life
  item and deprecated version, with where it was found, its type (security, out of support or
  deprecated), the fix and a risk with the reason for it. Rows are sorted by risk. The JSON report
  has the same rows under `issues`.
- Risk rules: a security issue starts from its severity (unknown counts as medium); a malicious
  package is always critical; an AI conclusion that the vulnerable part is likely not used, or a
  development-only package, lowers it one step, never below low and never for a critical one.
  Support that has ended is high; support that ends within six months is medium; a deprecated
  version is medium.
- The AI now lists every place that uses the vulnerable part, up to 20, and suggests a fix in
  words (`suggested_fix`). Reports label it "AI suggestion (review before applying)".
- For an end-of-life item, reports name the release to move to.
- `--email` for `vulntracer scan` and `vulntracer analyze` emails the report to up to 5 addresses:
  a short summary, with the full report attached as a PDF. `--email-only-if-findings` sends it only
  when there is at least one issue. Addresses are checked before the scan starts.
- An `email_report` tool, so an AI tool can email the report when asked.
- A PDF report with Vulntracer's branding: `--format pdf` writes `vulntracer-report.pdf`, and the
  plugin's `write_report` can save one. It has a summary of the risks, the issues table and every
  finding, with numbered pages. Text in scripts that the PDF's built-in font does not cover is
  shown as "?"; the HTML and JSON reports keep it. Vulntracer now needs `reportlab`.
- The Vulntracer email service (`service/`), a Google Apps Script web app that sends the emails.
  Users need no account or key. It sends at most 20 emails an hour and 100 recipients a day.

### Changed

- End of support is reported six months ahead instead of three.
- The newer-versions list in Markdown, HTML and the short terminal report shows the five biggest
  changes and how many more there are. `--all` and the JSON report keep the whole list.
- The short terminal report shows the five riskiest issues; `--all` shows every one.
- The AI is told never to edit, create or delete the project's files.
- When the AI judges that the vulnerable part is likely not used, the issue row lists what was
  searched and how many matches Vulntracer found, instead of "No use cited".
- The plugin's summary must use the report's words ("likely", never "confirmed"), keep the
  report's risk, and name the findings it did not investigate.
- These rules, and "never edit", also come with every `scan_repository` result and the
  plugin's own instructions, so an assistant sees them even if it does not load the skill.
  The skill's description now matches plain requests such as "check this project for
  security issues".

## 0.2.0

Adds a way to run the AI check without an AI coding tool. Everything in 0.1.0 still works as
before.

### Added

- `vulntracer analyze`: scans a project, then asks an AI model whether the most urgent findings
  affect the code. The model can only read the project, through search, read and list tools that
  never show secret files, installed packages or binaries. Its conclusions go through the same
  evidence check as before. Options: `--provider`, `--model`, `--base-url`, `--effort`,
  `--max-findings`, `--env-file`, `--dry-run`.
- Connectors for Claude (through Anthropic's SDK, with server-side fallback on refusal for the
  models that support it) and for OpenAI and any service that speaks its format, such as
  OpenRouter, Gemini or a local model through Ollama. They are an optional extra:
  `pip install "vulntracer[ai]"`.
- `vulntracer config`: saves settings in the user's own folder and API keys in the computer's
  password store. Settings are never read from the scanned project.
- Reports name the model that judged reachability.
- Documentation: [Ways to run Vulntracer](docs/ai-modes.md) and
  [Analysing with your own AI key](docs/ai-analysis.md).

### Changed

- Source files are grouped into folders with clearer names (`scanner/`, `dependencies/`,
  `advice/`, `lookups/`, `ai/`). The command and the plugins work as before.
- Everything the AI is told now lives in one place, `src/vulntracer/ai/instructions/`, shared by
  the plugin and `vulntracer analyze`. The plugin's `SKILL.md` is generated from it; its steps are
  reordered, with the same meaning.

## 0.1.0

The first version.

- `vulntracer scan`: vulnerabilities in direct and indirect packages through osv-scanner, grouped
  into the updates that fix them, with each proposed version checked; end of life for runtimes and
  frameworks; newer versions; gaps in what could be checked. Terminal, Markdown, HTML and JSON
  reports, `--base` to report only a branch's changes, and `--fail-on` for CI.
- Plugins for AI coding tools (Claude Code, Codex, Antigravity, Cursor) through `vulntracer mcp`:
  the assistant reads the code to judge each finding, and Vulntracer checks what it cites.
