# Ways to run Vulntracer, and what each one sends

Vulntracer can run with no AI at all, or ask an AI model to judge whether your code really uses
each vulnerable package. Where that model runs decides two things: how good and how fast the
answers are, and who can see your code. This page compares the five ways.

The vulnerabilities themselves never come from the AI. They come from public databases (OSV,
deps.dev, endoflife.date), in every mode. The AI only judges reachability, and Vulntracer checks
what it cites.

## The five modes

| | Mode | How to run it | Who sees parts of your code | Answer quality | Setup |
| --- | --- | --- | --- | --- | --- |
| 1 | **Scan only** | `vulntracer scan` | Nobody | No reachability answers | None |
| 2 | **Inside your AI coding tool** | The plugin, then ask your assistant | The company behind your coding tool, under its terms | High | The plugin, and the tool you already use |
| 3 | **Your organisation's key, direct to the AI company** | `vulntracer analyze` with `provider` claude or openai | Anthropic or OpenAI, under your organisation's agreement with them | High | An API key from your organisation |
| 4 | **Your organisation's own cloud** | `vulntracer analyze` with `base_url` (see below) | Your cloud account (AWS, Google Cloud or Azure), under its terms | High | A model set up in that cloud, and an address for it |
| 5 | **A model on your own computer** | `vulntracer analyze` with Ollama | Nobody: it stays on your computer | Lower, and slower without a strong GPU | Ollama and a model that supports tools |

In every mode, package names and versions still go to the public databases, as described in
[What leaves your computer](../README.md#what-leaves-your-computer).

## The trade-off

Read the table from top to bottom as a slider:

- **Modes 1 and 5** keep your code on your computer. Mode 1 gives no reachability answers;
  mode 5 gives answers, but a model small enough to run locally misses more.
- **Modes 2, 3 and 4** use large hosted models and give the best answers. Your code is read by a
  company outside your computer. What changes between them is *which* company, and under *which*
  agreement.

An organisation key (mode 3) does **not** keep your code inside your organisation. It means the
code is sent under your organisation's contract with the AI company, which usually covers how
long data is kept and whether it may be used for training. Check that agreement before you scan
code that must not leave your organisation. Mode 4 is the one to choose when code may leave your
computer but must stay in your organisation's own cloud account.

## What is sent to the AI

In modes 2 to 5, for each finding the AI investigates:

- the advisory: its ids, summary, details (cut after 6,000 characters), severity and fix version;
- the package name, version and where it is declared;
- the lines of code the AI asks for, through search and read tools.

With `vulntracer analyze` (modes 3 to 5) the AI can only *read* the project, and only inside it.
It never sees files that may hold secrets (such as `.env`, `.npmrc` and private keys), installed
packages (such as `node_modules`), binary files or Vulntracer's own reports. Nothing is run. Only
the most urgent findings are sent: ten by default, which you can change with `max_findings`.

Use `vulntracer analyze --dry-run` to see which findings would be sent, and to where, without
sending anything.

## Which mode to use

- **A developer at their desk who already uses an AI coding tool**: mode 2. It needs no key, and
  you can ask follow-up questions.
- **Scheduled scans, CI pipelines, or people without an AI coding tool**: mode 3 or 4. The
  command runs on its own, gives the same kind of answer every time, and the AI can only read.
- **Code that must not leave your computer**: mode 1, or mode 5 if you have a capable machine.

## Mode 4 in practice

There is no separate connector for AWS Bedrock, Google Vertex AI or Azure yet. Many of these
services offer an address that speaks OpenAI's format, and organisations often put a gateway in
front of them that does. Set that address as `base_url` with `provider` openai. This has not been
tested with each cloud yet, so try it with `--max-findings 1` first.

How to set up modes 3 to 5 is in [Analysing with your own AI key](ai-analysis.md).
