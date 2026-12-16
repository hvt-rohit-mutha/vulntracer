"""API keys: saved in the computer's password store, or in a private file where there is none.

Keys are looked up in this order:

1. the provider's usual environment variable, also from --env-file
   (ANTHROPIC_API_KEY, OPENAI_API_KEY)
2. the password store: Windows Credential Manager, macOS Keychain, or the Linux Secret Service
3. keys.toml in the user's config folder, readable only by that user

For Claude, if none of these has a key, the Anthropic SDK still looks for its own sign-in
(ANTHROPIC_AUTH_TOKEN, or `ant auth login`).
"""

import json
import os
import stat
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .settings import KEY_NAMES, PROVIDERS, SettingsError, config_dir

SERVICE = "vulntracer"


def keys_file() -> Path:
    return config_dir() / "keys.toml"


def _keyring() -> Any:
    """The keyring module with a working password store, or None."""
    try:
        import keyring
        from keyring.backends import fail
    except ImportError:
        return None
    if isinstance(keyring.get_keyring(), fail.Keyring):
        return None
    return keyring


def _check(provider: str) -> None:
    if provider not in PROVIDERS:
        raise SettingsError(f"Unknown provider {provider!r}. Providers: {', '.join(PROVIDERS)}.")


def _read_file(path: Path) -> dict[str, str]:
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise SettingsError(f"Could not read {path}: {error}") from error
    return {k: str(v) for k, v in data.items() if k in PROVIDERS}


def _write_file(path: Path, keys: Mapping[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["# Vulntracer API keys. Keep this file private."]
    lines += [f"{name} = {json.dumps(value)}" for name, value in sorted(keys.items())]
    if path.exists():
        path.unlink()
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def find_key(provider: str, variables: Mapping[str, str]) -> tuple[str | None, str]:
    """The key and where it came from, or (None, "") if there is none."""
    _check(provider)
    variable = KEY_NAMES[provider]
    if variables.get(variable):
        return variables[variable], variable
    store = _keyring()
    if store is not None:
        saved = store.get_password(SERVICE, provider)
        if saved:
            return saved, "the password store"
    saved_in_file = _read_file(keys_file()).get(provider)
    if saved_in_file:
        return saved_in_file, str(keys_file())
    return None, ""


def save_key(provider: str, key: str) -> tuple[str, bool]:
    """Save a key. Returns where it went, and whether that is the secure password store."""
    _check(provider)
    key = key.strip()
    if not key:
        raise SettingsError("The key is empty.")
    store = _keyring()
    if store is not None:
        store.set_password(SERVICE, provider, key)
        return "the password store", True
    path = keys_file()
    keys = _read_file(path)
    keys[provider] = key
    _write_file(path, keys)
    return str(path), False


def remove_key(provider: str) -> list[str]:
    """Delete a saved key everywhere Vulntracer saves keys. Returns where it was found."""
    _check(provider)
    removed: list[str] = []
    store = _keyring()
    if store is not None and store.get_password(SERVICE, provider):
        store.delete_password(SERVICE, provider)
        removed.append("the password store")
    path = keys_file()
    keys = _read_file(path)
    if provider in keys:
        del keys[provider]
        _write_file(path, keys)
        removed.append(str(path))
    return removed


def mask(key: str) -> str:
    return "****" + key[-4:] if len(key) > 8 else "****"
