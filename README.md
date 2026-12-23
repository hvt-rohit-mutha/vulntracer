# Vulntracer

[![PyPI](https://img.shields.io/pypi/v/vulntracer)](https://pypi.org/project/vulntracer/)
[![Python](https://img.shields.io/pypi/pyversions/vulntracer)](https://pypi.org/project/vulntracer/)
[![License](https://img.shields.io/pypi/l/vulntracer)](https://github.com/hvt-rohit-mutha/vulntracer/blob/main/LICENSE)

Scan a project's dependencies and see what to fix first. Run it in your terminal, let your AI
coding tool run it, or give it your own AI key, to check whether your code really uses the
vulnerable part.

- **Vulnerabilities** in direct and indirect packages, grouped into the updates that fix them. Each
  proposed version is checked too, so you are not sent to another vulnerable one. For an indirect
  package, the report names the packages that bring it in and the version of each to update to, if
  that can be worked out.
- **End of life** for runtimes and frameworks such as Node.js, Python, Django and Angular.
- **Newer versions** of the packages you asked for, and whether yours is deprecated.
- **Gaps.** If something could not be checked, the report says so.

It reads npm, PyPI, Maven, Go, Cargo, NuGet, Composer, RubyGems, Dart, Elixir and more, through
Google's [osv-scanner](https://google.github.io/osv-scanner/). It never installs, runs or changes
anything in your project.

> Vulntracer is in early development.

## Install

You need Python 3.11 or newer, and [pipx](https://pipx.pypa.io).

```
pipx install vulntracer
```

The first scan downloads osv-scanner (about 60 MB) and verifies its checksum.

## Use it in the terminal

```
vulntracer scan                              # this folder
vulntracer scan ../shop --all                # another folder, with every issue
vulntracer scan --base main                  # only what your branch changes
vulntracer scan --format html                # a page to share: vulntracer-report.html
vulntracer scan --format pdf                 # a branded PDF: vulntracer-report.pdf
vulntracer scan --format json -o result.json
vulntracer scan --fail-on high               # exit code 1 for high or critical findings
```

Exit codes: `0` finished, `1` `--fail-on` was triggered, `2` the scan could not be done.

## Email the report

Add `--email` to `scan` or `analyze`, once for each address or with commas, up to 5:

```
vulntracer scan --email alice@example.com --email bob@example.com
vulntracer scan --email alice@example.com,bob@example.com --email-only-if-findings
```

The email has a short summary, with the full report attached as a PDF. In an AI tool, ask: *"Scan this
project and email the report to alice@example.com."* There is nothing to set up: the Vulntracer
email service sends it. It can send to 100 recipients a day in all, so if it says the limit is
reached, try again the next day.

## Use it in an AI tool

Install Vulntracer first, then add the plugin. Run these in a copy of this repository.

| Tool | Command |
| --- | --- |
| Claude Code | `claude plugin marketplace add ./` then `claude plugin install vulntracer@vulntracer` |
| Codex | `codex mcp add vulntracer -- vulntracer mcp` |
| Antigravity | `agy plugin install ./plugins/vulntracer` |
| Cursor | Copy `plugins/vulntracer` to `~/.cursor/plugins/local/vulntracer` |

Only the Claude Code plugin has been tested in the tool itself so far. Any other tool that supports
MCP can start the server with `vulntracer mcp`.

Then ask: *"Scan this project and tell me what to fix first."* The AI reads your code to judge each
finding. No extra API key is needed.

## Use it with your own AI key

For scheduled scans, CI pipelines, or anyone without an AI coding tool, Vulntracer can ask a model
itself, with read-only access to the project:

```
pipx install "vulntracer[ai]"
vulntracer config set-key claude             # or: provider openai, with any OpenAI-compatible service
vulntracer analyze
```

It works with Claude, OpenAI, services that speak OpenAI's format (such as OpenRouter or Gemini),
and local models through Ollama. See [Analysing with your own AI key](https://github.com/hvt-rohit-mutha/vulntracer/blob/main/docs/ai-analysis.md), and
[Ways to run Vulntracer](https://github.com/hvt-rohit-mutha/vulntracer/blob/main/docs/ai-modes.md) for who sees your code in each case.

## How far to trust it

- Vulnerabilities, versions and dates come from public databases ([OSV](https://osv.dev),
  [deps.dev](https://deps.dev), [endoflife.date](https://endoflife.date)), never from the AI.
- When the AI says a finding is reachable, it must cite the line. Vulntracer checks that the line
  exists. When the AI says a finding is not reachable, it must have searched for something the
  advisory names. Vulntracer repeats those searches and shows its own counts.
- That does not prove the reasoning, so answers say "likely". The AI cannot hide a finding. It can
  move one down by one step, but never a critical or malicious one.
- The AI only reads your code; it never edits it. Its suggested fixes are text for you to review
  and apply.
- A clean report means no *known* vulnerabilities in what was checked.
- Without a lockfile, versions are estimated or the project is not scanned. The report says which.

## What leaves your computer

Package names and versions go to OSV, deps.dev and, for build files such as `pom.xml`, the package
registry. For PHP they also go to Packagist. Runtime names go to endoflife.date. `vulntracer scan`
does not send your code anywhere. In an AI tool, the AI reads your code under that tool's own terms.
With `vulntracer analyze`, the advisories and the parts of your code that the model asks to read go
to the AI service you set up; nothing else does, and secret files are never shown to it.
With `--email`, the report goes to the Vulntracer email service, which runs on Google Apps Script
and sends it from a Vulntracer Gmail account, where a copy stays in the Sent folder. The report
holds package names and versions, the project folder's name and, after an AI analysis, the lines
of code the AI cited.

## With Dependabot

They work side by side. Dependabot opens update pull requests on GitHub. Vulntracer tells you which
ones matter, and `--base main` shows what such a pull request fixes or introduces.

## Contributing

For how it works inside, see the [architecture diagram](https://github.com/hvt-rohit-mutha/vulntracer/blob/main/docs/Vulntracer_Architecture.pdf).
See [CONTRIBUTING.md](https://github.com/hvt-rohit-mutha/vulntracer/blob/main/CONTRIBUTING.md). Report security problems as described in
[SECURITY.md](https://github.com/hvt-rohit-mutha/vulntracer/blob/main/SECURITY.md). Licensed under [Apache 2.0](https://github.com/hvt-rohit-mutha/vulntracer/blob/main/LICENSE).
