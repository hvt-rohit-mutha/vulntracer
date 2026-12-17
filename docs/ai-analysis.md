# Analysing with your own AI key

`vulntracer analyze` scans a project like `vulntracer scan`, then asks an AI model whether the most
urgent findings really affect your code. It is for running Vulntracer on its own: in a terminal,
on a schedule, or in a CI pipeline. If you already use an AI coding tool, the plugin
([README](../README.md#use-it-in-an-ai-tool)) needs no key and is usually easier.

Before you choose a provider, read [Ways to run Vulntracer](ai-modes.md): it explains who sees
your code in each case.

## Install

The AI connectors are an optional extra:

```
pipx install "vulntracer[ai]"
```

or, if Vulntracer is already installed: `pipx inject vulntracer anthropic openai keyring`.

## Set it up once

Settings and keys belong to you, not to the project you scan. They are saved in your own user
folder (`vulntracer config path` shows where). Vulntracer never reads them from the project or from
the folder you run it in, so a project cannot send its code, or yours, to a server of its choosing.

### Claude

```
vulntracer config set-key claude          # asks for the key; it is not shown or kept in history
vulntracer analyze
```

Claude uses `claude-opus-5-5` unless you choose another model:
`vulntracer config set model claude-sonnet-5-5`. Instead of a key you can also sign in with
`ant auth login`, or set `ANTHROPIC_API_KEY`.

For the models that support it (Claude Fable 5.2 and 5.1, Opus 5.5 and 5, Sonnet 5.5), Vulntracer
turns on Anthropic's server-side fallback: if the model declines to answer, Anthropic runs the
request again on another Claude model in the same call. The report then names the model that
answered.

### OpenAI

There is no default model: use the one your organisation has chosen.

```
vulntracer config set provider openai
vulntracer config set model <model name>
vulntracer config set-key openai
```

### Other services that speak OpenAI's format

OpenRouter, Google Gemini, xAI Grok, DeepSeek and others offer an address that speaks OpenAI's
format. Use `provider` openai, and set the address and that service's key:

```
vulntracer config set provider openai
vulntracer config set base_url https://openrouter.ai/api/v1
vulntracer config set model <model name from that service>
vulntracer config set-key openai          # the key for that service
```

### A model on your own computer (Ollama)

```
ollama pull <a model that supports tools>
vulntracer config set provider openai
vulntracer config set base_url http://localhost:11434/v1
vulntracer config set model <that model>
```

No key is needed. Small models give weaker answers; the evidence check still refuses citations
that are not in the code.

## Settings

| Setting | What it does | Default |
| --- | --- | --- |
| `provider` | `claude`, or `openai` for OpenAI and every service that speaks its format | `claude` |
| `model` | The model to use | `claude-opus-5-5` for Claude; none for openai |
| `base_url` | The service's address, for anything other than Anthropic or OpenAI themselves | none |
| `effort` | Claude only: `low`, `medium`, `high`, `xhigh` or `max`. Higher is more careful and costs more | `high` |
| `max_findings` | How many findings to investigate in one run, the most urgent first | `10` |

Change one with `vulntracer config set <name> <value>`, remove it with `vulntracer config unset
<name>`, and see them all, with where each comes from, with `vulntracer config show`. Keys are
partly hidden there.

Each setting can also come from somewhere else. The first one found wins:

1. a command option, such as `--model` or `--max-findings 3`;
2. a file you name with `--env-file`;
3. an environment variable: `VULNTRACER_PROVIDER`, `VULNTRACER_MODEL`, `VULNTRACER_BASE_URL`,
   `VULNTRACER_EFFORT`, `VULNTRACER_MAX_FINDINGS`;
4. your saved settings.

An `--env-file` holds `NAME=value` lines. Only the names above and `ANTHROPIC_API_KEY` and
`OPENAI_API_KEY` are read from it; anything else is ignored.

## Keys

`vulntracer config set-key` saves a key in your computer's password store: Windows Credential
Manager, the macOS Keychain, or the Secret Service on Linux. Where there is none, the key goes in
`keys.toml` in your settings folder, readable only by you, and Vulntracer warns you. Remove a key
with `vulntracer config remove-key claude` (or `openai`).

`ANTHROPIC_API_KEY` and `OPENAI_API_KEY`, from the environment or an `--env-file`, are used before
a saved key. That is the usual way to pass a key in CI.

## Running it

```
vulntracer analyze                           # this folder
vulntracer analyze ../shop --format html     # a page to share
vulntracer analyze --dry-run                 # which findings would be sent, and where; sends nothing
vulntracer analyze --max-findings 3 --model claude-sonnet-5-5
vulntracer analyze --fail-on high            # for CI, as with scan
```

Before anything is sent, Vulntracer prints the model and the address it is sending to.

For each finding, the AI gets the advisory and the places that mention the package. It can then
search the code, read files and list folders, and finally records one conclusion: likely
reachable, likely unreachable, or unsure, with up to 20 places in the code that use the
vulnerable part and a suggested fix in words. The AI has no tool that changes files, so the fix is
left for you to review and apply. That conclusion goes through the same check as in an AI
coding tool: cited lines must exist, and "unreachable" needs a search for something the advisory
names. If a citation is refused, the AI is told why and may try again, up to three times.

A finding is left without an answer, and the report says why, if the AI declines, runs out of
turns, or never concludes. Only fix-first and fix-soon findings are sent, the most severe first,
up to `max_findings`; the report says how many were left out.

## Exit codes

`0` finished, `1` `--fail-on` was triggered, `2` the scan or the AI service failed. If the AI
service fails part way, for example because the key is wrong, the report is still written with
the answers so far, and the exit code is `2`.

## For CI

Keep the key in your CI system's secrets, never in the repository, and pass it to the job as the
`ANTHROPIC_API_KEY` (or `OPENAI_API_KEY`) environment variable. Then:

```
pipx install "vulntracer[ai]"
vulntracer analyze --format html --fail-on critical
```
