# Changelog

Versions follow [semantic versioning](https://semver.org): while the first number is 0, a new
middle number can add features and change how things work; the last number is for fixes.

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
  `pip install 'vulntracer[ai]'`.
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
