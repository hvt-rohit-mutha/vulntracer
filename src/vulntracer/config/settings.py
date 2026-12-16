"""Settings for AI analysis.

They come from the person running Vulntracer, never from the project being scanned: a project
could otherwise send its code, or the code it reads, to a server of its choosing. In order, the
first that sets a value wins:

1. options on the command line
2. a file named with --env-file
3. environment variables
4. the user's config file, written by `vulntracer config`
"""

import json
import os
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Literal

import platformdirs
from pydantic import BaseModel, ValidationError

Provider = Literal["claude", "openai"]
PROVIDERS: tuple[Provider, ...] = ("claude", "openai")
EFFORTS = ("low", "medium", "high", "xhigh", "max")

DEFAULT_MODELS: dict[str, str] = {"claude": "claude-opus-5-5"}
"""Only Claude has a default. For OpenAI-compatible services the user picks the model."""

ENV_NAMES = {
    "provider": "VULNTRACER_PROVIDER",
    "model": "VULNTRACER_MODEL",
    "base_url": "VULNTRACER_BASE_URL",
    "effort": "VULNTRACER_EFFORT",
    "max_findings": "VULNTRACER_MAX_FINDINGS",
}
KEY_NAMES: dict[str, str] = {"claude": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"}
"""The usual environment variable for each provider's key."""

KNOWN_NAMES = frozenset(ENV_NAMES.values()) | frozenset(KEY_NAMES.values())
"""The only names read from an --env-file. Anything else in it is ignored."""


class SettingsError(Exception):
    """A setting is missing or wrong. The message says how to fix it."""


class Settings(BaseModel):
    provider: Provider = "claude"
    model: str | None = None
    base_url: str | None = None
    """For OpenAI-compatible services other than OpenAI itself, such as OpenRouter or Ollama."""
    effort: str | None = None
    """Claude only: how hard the model thinks. Unset means high."""
    max_findings: int = 10
    """How many findings to investigate in one run, the most urgent first."""

    def chosen_model(self) -> str:
        model = self.model or DEFAULT_MODELS.get(self.provider)
        if not model:
            raise SettingsError(
                f"Choose a model for {self.provider}: vulntracer config set model <name>"
                " (or --model). There is no default, because each organisation uses its own."
            )
        return model


def config_dir() -> Path:
    return Path(platformdirs.user_config_dir("vulntracer", appauthor=False))


def config_file() -> Path:
    return config_dir() / "config.toml"


def read_file_settings(path: Path | None = None) -> dict[str, object]:
    path = path or config_file()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise SettingsError(f"Could not read {path}: {error}") from error
    return {k: v for k, v in data.items() if k in Settings.model_fields}


def write_file_settings(values: Mapping[str, object], path: Path | None = None) -> Path:
    """Save the settings, one per line. Keys are never saved here (see keys.py)."""
    path = path or config_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Vulntracer settings. Change them with: vulntracer config set <name> <value>"]
    for name in Settings.model_fields:
        value = values.get(name)
        if value is not None:
            lines.append(f"{name} = {json.dumps(value)}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def read_env_file(path: Path) -> dict[str, str]:
    """Read NAME=value lines. Only Vulntracer's own names and the two API key names are used."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise SettingsError(f"Could not read the env file {path}: {error}") from error
    values: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.removeprefix("export ").split("=", 1)
        name, value = name.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if name in KNOWN_NAMES:
            values[name] = value
    return values


def check_value(name: str, value: object) -> object:
    """Turn a value given as text into the right type, or explain what is wrong."""
    if name not in Settings.model_fields:
        names = ", ".join(Settings.model_fields)
        raise SettingsError(f"Unknown setting {name!r}. Settings: {names}.")
    if name == "effort" and value not in EFFORTS:
        raise SettingsError(f"effort must be one of: {', '.join(EFFORTS)}.")
    try:
        checked = Settings.model_validate({name: value})
    except ValidationError as error:
        problem = error.errors()[0]["msg"]
        raise SettingsError(f"{name}: {problem}") from error
    result: object = getattr(checked, name)
    if name == "max_findings" and isinstance(result, int) and result < 1:
        raise SettingsError("max_findings must be 1 or more.")
    return result


def load_settings(
    options: Mapping[str, object | None] | None = None,
    *,
    env_file: Path | None = None,
    environ: Mapping[str, str] | None = None,
    file_values: Mapping[str, object] | None = None,
) -> tuple[Settings, dict[str, str]]:
    """Combine every source. Also returns the variables that may hold API keys."""
    environ = os.environ if environ is None else environ
    from_file = dict(read_file_settings() if file_values is None else file_values)
    extra = read_env_file(env_file) if env_file else {}
    variables = {**{k: v for k, v in environ.items() if k in KNOWN_NAMES}, **extra}

    values: dict[str, object] = dict(from_file)
    for name, variable in ENV_NAMES.items():
        if variables.get(variable):
            values[name] = variables[variable]
    for name, value in (options or {}).items():
        if value is not None:
            values[name] = value
    checked = {name: check_value(name, value) for name, value in values.items()}
    return Settings.model_validate(checked), variables
