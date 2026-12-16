"""`vulntracer config`: save AI settings and API keys for the person running Vulntracer."""

from typing import Annotated

import typer

from . import keys
from .settings import (
    DEFAULT_MODELS,
    ENV_NAMES,
    PROVIDERS,
    Settings,
    SettingsError,
    check_value,
    config_file,
    load_settings,
    read_file_settings,
    write_file_settings,
)

app = typer.Typer(
    help="Save settings and API keys for `vulntracer analyze`. Nothing is read from projects.",
    no_args_is_help=True,
)
_NAMES = ", ".join(Settings.model_fields)


def _fail(error: SettingsError) -> typer.Exit:
    typer.echo(f"Error: {error}", err=True)
    return typer.Exit(2)


@app.command("set")
def set_value(
    name: Annotated[str, typer.Argument(help=f"One of: {_NAMES}.")],
    value: Annotated[str, typer.Argument(help="The new value.")],
) -> None:
    """Save a setting, such as: vulntracer config set provider openai"""
    try:
        values = read_file_settings()
        values[name] = check_value(name, value)
        path = write_file_settings(values)
    except SettingsError as error:
        raise _fail(error) from error
    typer.echo(f"Saved {name} = {values[name]} in {path}")


@app.command()
def unset(name: Annotated[str, typer.Argument(help=f"One of: {_NAMES}.")]) -> None:
    """Remove a saved setting, so its default is used again."""
    if name not in Settings.model_fields:
        raise _fail(SettingsError(f"Unknown setting {name!r}. Settings: {_NAMES}."))
    try:
        values = read_file_settings()
        values.pop(name, None)
        write_file_settings(values)
    except SettingsError as error:
        raise _fail(error) from error
    typer.echo(f"Removed {name}.")


@app.command()
def show() -> None:
    """Show the settings in use and where each API key comes from. Keys are partly hidden."""
    try:
        saved = read_file_settings()
        settings, variables = load_settings()
    except SettingsError as error:
        raise _fail(error) from error
    typer.echo(f"Config file: {config_file()}")
    for name in Settings.model_fields:
        value = getattr(settings, name)
        if name == "model" and value is None:
            default = DEFAULT_MODELS.get(settings.provider)
            value = f"{default} (default)" if default else "not set - choose one"
        source = (
            "environment"
            if variables.get(ENV_NAMES[name])
            else "config file"
            if name in saved
            else "default"
        )
        typer.echo(f"  {name:<13} {value if value is not None else '-'}  [{source}]")
    for provider in PROVIDERS:
        try:
            key, where = keys.find_key(provider, variables)
        except SettingsError as error:
            raise _fail(error) from error
        shown = f"{keys.mask(key)} from {where}" if key else "none saved"
        typer.echo(f"  {provider} key{'':<{9 - len(provider)}} {shown}")


@app.command("set-key")
def set_key(
    provider: Annotated[str, typer.Argument(help=f"One of: {', '.join(PROVIDERS)}.")],
) -> None:
    """Save an API key. You are asked for it, so it is not kept in your shell history."""
    key = typer.prompt(f"{provider} API key", hide_input=True)
    try:
        where, secure = keys.save_key(provider, key)
    except SettingsError as error:
        raise _fail(error) from error
    typer.echo(f"Saved the {provider} key in {where}.")
    if not secure:
        typer.echo(
            "Warning: no password store was found, so the key is in a file only you can read."
            " Install one (or the keyring package) to keep it safer.",
            err=True,
        )


@app.command("remove-key")
def remove_key(
    provider: Annotated[str, typer.Argument(help=f"One of: {', '.join(PROVIDERS)}.")],
) -> None:
    """Delete a saved API key."""
    try:
        removed = keys.remove_key(provider)
    except SettingsError as error:
        raise _fail(error) from error
    typer.echo(
        f"Removed the {provider} key from {' and '.join(removed)}."
        if removed
        else f"No saved {provider} key was found."
    )


@app.command()
def path() -> None:
    """Print the folder where settings are saved."""
    typer.echo(str(config_file().parent))
