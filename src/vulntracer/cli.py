"""The vulntracer command."""

import io
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from . import __version__
from .advice.updates import SEVERITY_ORDER
from .ai.connectors import ConnectorError, make_connector
from .ai.harness import analyze as analyze_report
from .ai.harness import choose
from .config import commands as config_commands
from .config.settings import SettingsError, load_settings
from .mail import EmailError, check_addresses, send_report
from .models import Finding, Severity
from .pipeline import scan as scan_project
from .report import REPORT_NAME, Report
from .reports import Format, render, render_file
from .reports.terminal import render_terminal
from .scanner.osv_scanner import EngineError

app = typer.Typer(
    help="Find risky dependencies and see what to fix first.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
_PROBLEMS_FOUND, _COULD_NOT_SCAN = 1, 2


app.add_typer(config_commands.app, name="config")


class FailOn(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


Email = Annotated[
    list[str] | None,
    typer.Option(
        "--email",
        metavar="ADDRESS",
        help="Email the report to this address. Repeat it, or separate addresses with commas.",
    ),
]
EmailOnlyIfFindings = Annotated[
    bool,
    typer.Option(
        "--email-only-if-findings", help="With --email: send it only if there is an issue."
    ),
]


def _show_version(wanted: bool) -> None:
    if wanted:
        typer.echo(f"vulntracer {__version__}")
        raise typer.Exit


@app.callback()
def _options(
    version: Annotated[
        bool, typer.Option("--version", callback=_show_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    pass


@app.command()
def scan(
    project: Annotated[Path, typer.Argument(help="Folder to scan.")] = Path("."),
    base: Annotated[
        str | None,
        typer.Option(help="Report only what changed since this branch or commit, such as main."),
    ] = None,
    format: Annotated[Format, typer.Option(help="How to show the result.")] = Format.TERMINAL,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result to this file.")
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(help="Exit with code 1 if there is a finding this severe, or worse."),
    ] = None,
    everything: Annotated[
        bool, typer.Option("--all", help="Show every issue in the terminal, however many.")
    ] = False,
    email: Email = None,
    email_only_if_findings: EmailOnlyIfFindings = False,
) -> None:
    """Scan a project for vulnerable, outdated and end-of-life dependencies.

    Nothing in the project is installed, run or changed.
    """
    recipients = _recipients(email, email_only_if_findings)
    status = Console(stderr=True)
    try:
        with status.status("Scanning... the first run also downloads osv-scanner (about 60 MB)."):
            report = scan_project(project, base=base)
    except EngineError as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(_COULD_NOT_SCAN) from error

    _show(report, format, output, everything)
    _send_email(report, recipients, email_only_if_findings)
    _check_fail_on(report, fail_on)


def _recipients(email: list[str] | None, only_if_findings: bool) -> list[str]:
    """Check the addresses before scanning, so that a mistake costs nothing."""
    if not email:
        if only_if_findings:
            typer.echo("Error: --email-only-if-findings needs --email.", err=True)
            raise typer.Exit(_COULD_NOT_SCAN)
        return []
    try:
        return check_addresses(email)
    except EmailError as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(_COULD_NOT_SCAN) from error


def _send_email(report: Report, recipients: list[str], only_if_findings: bool) -> None:
    if not recipients:
        return
    if only_if_findings and not report.issues:
        typer.echo("No issues found, so the report was not emailed.", err=True)
        return
    try:
        with Console(stderr=True).status("Emailing the report..."):
            send_report(report, recipients)
    except EmailError as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(_COULD_NOT_SCAN) from error
    typer.echo(f"Report emailed to {', '.join(recipients)}.", err=True)


def _show(report: Report, format: Format, output: Path | None, everything: bool) -> None:
    if output is None and format in (Format.HTML, Format.PDF):
        output = Path(f"{REPORT_NAME}.{format.value}")
    if output is not None:
        if format is Format.PDF:
            output.write_bytes(render_file(report, format))
        else:
            output.write_text(render(report, format), encoding="utf-8")
        typer.echo(f"Report written to {output}", err=True)
    elif format is Format.TERMINAL:
        typer.echo(render_terminal(report, colour=sys.stdout.isatty(), full=everything))
    else:
        typer.echo(render(report, format))


def _check_fail_on(report: Report, fail_on: "FailOn | None") -> None:
    if fail_on is not None:
        limit = SEVERITY_ORDER[Severity(fail_on)]
        order = SEVERITY_ORDER | {Severity.UNKNOWN: SEVERITY_ORDER[Severity.MEDIUM]}
        if any(order[f.severity] <= limit for f in report.findings):
            raise typer.Exit(_PROBLEMS_FOUND)


@app.command()
def analyze(
    project: Annotated[Path, typer.Argument(help="Folder to scan.")] = Path("."),
    base: Annotated[
        str | None,
        typer.Option(help="Report only what changed since this branch or commit, such as main."),
    ] = None,
    format: Annotated[Format, typer.Option(help="How to show the result.")] = Format.TERMINAL,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result to this file.")
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(help="Exit with code 1 if there is a finding this severe, or worse."),
    ] = None,
    everything: Annotated[
        bool, typer.Option("--all", help="Show every issue in the terminal, however many.")
    ] = False,
    provider: Annotated[
        str | None, typer.Option(help="claude or openai (any OpenAI-compatible service).")
    ] = None,
    model: Annotated[str | None, typer.Option(help="The model to use.")] = None,
    base_url: Annotated[
        str | None, typer.Option(help="Address of an OpenAI-compatible service, or a proxy.")
    ] = None,
    effort: Annotated[
        str | None, typer.Option(help="Claude only: low, medium, high, xhigh or max.")
    ] = None,
    max_findings: Annotated[
        int | None, typer.Option(help="Most findings to investigate, the most urgent first.")
    ] = None,
    env_file: Annotated[
        Path | None,
        typer.Option(help="Read settings and keys from this file. Projects' own files never are."),
    ] = None,
    dry_run: Annotated[
        bool, typer.Option(help="Scan and show what would be sent to the AI, without sending.")
    ] = False,
    email: Email = None,
    email_only_if_findings: EmailOnlyIfFindings = False,
) -> None:
    """Scan a project, then ask an AI model whether the most urgent findings affect its code.

    The model reads the project through read-only tools, so parts of the code are sent to the
    AI service you choose. Set it up with: vulntracer config
    """
    recipients = _recipients(email, email_only_if_findings)
    options = {
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "effort": effort,
        "max_findings": max_findings,
    }
    try:
        settings, variables = load_settings(options, env_file=env_file)
        settings.chosen_model()
        connector = None if dry_run else make_connector(settings, variables)
    except (SettingsError, ConnectorError) as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(_COULD_NOT_SCAN) from error

    status = Console(stderr=True)
    try:
        with status.status("Scanning... the first run also downloads osv-scanner (about 60 MB)."):
            report = scan_project(project, base=base)
    except EngineError as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(_COULD_NOT_SCAN) from error

    if connector is None:
        chosen = choose(report, settings.max_findings)
        typer.echo(
            f"Dry run: {len(chosen)} findings would be sent to {settings.provider}"
            f" {settings.chosen_model()} at {settings.base_url or 'its usual address'}:"
        )
        for finding in chosen:
            typer.echo(f"  {finding.id}  {finding.package.name} {finding.package.version}")
        if recipients:
            typer.echo(f"The report would be emailed to {', '.join(recipients)}.")
        return

    typer.echo(
        f"AI analysis: {connector.description}. The vulnerability details and the parts of the"
        " code the model asks to read are sent there.",
        err=True,
    )
    failed: ConnectorError | None = None
    with status.status("Asking the AI...") as live:

        def progress(done: int, total: int, finding: Finding) -> None:
            live.update(f"Asking the AI about {finding.package.name} ({done + 1} of {total})...")

        try:
            analyze_report(
                report, project, connector, limit=settings.max_findings, progress=progress
            )
        except ConnectorError as error:
            failed = error

    _show(report, format, output, everything)
    if failed is not None:
        typer.echo(f"Error: {failed}", err=True)
        if recipients:
            typer.echo("The report was not emailed, because the AI analysis failed.", err=True)
        raise typer.Exit(_COULD_NOT_SCAN)
    _send_email(report, recipients, email_only_if_findings)
    _check_fail_on(report, fail_on)


@app.command()
def mcp() -> None:
    """Start the server that AI tools connect to. You do not need to run this yourself."""
    from .ai.assistant_server import create_server

    create_server().run("stdio")


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):  # older Windows terminals are not UTF-8
            stream.reconfigure(encoding="utf-8", errors="replace")
    app()
