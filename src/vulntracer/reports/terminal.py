"""Coloured text for the terminal. Outside text is added as plain text, never as styling."""

import io
import os
import shutil

from rich.console import Console
from rich.padding import Padding
from rich.text import Text

from ..models import Finding, Risk, Severity
from ..report import Report
from . import wording as w

_COLOURS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.UNKNOWN: "magenta",
}


_RISK_COLOURS = {
    Risk.CRITICAL: "bold red",
    Risk.HIGH: "red",
    Risk.MEDIUM: "yellow",
    Risk.LOW: "cyan",
}
_FINDINGS_SHOWN, _PACKAGES_SHOWN, _ISSUES_SHOWN = 3, 15, 5


def render_terminal(
    report: Report, *, colour: bool = False, width: int | None = None, full: bool = True
) -> str:
    """With full=False, long lists are cut, and the report says what was left out."""
    console = Console(
        file=io.StringIO(),
        force_terminal=colour,
        color_system="standard" if colour else None,
        no_color=bool(os.environ.get("NO_COLOR")),
        width=width or max(60, min(shutil.get_terminal_size((100, 24)).columns, 120)),
        highlight=False,
        legacy_windows=False,
    )

    def line(*parts: str | tuple[str, str], indent: int = 0) -> None:
        console.print(Padding(Text.assemble(*parts, overflow="fold"), (0, 0, 0, indent)))

    def heading(text: str) -> None:
        console.print()
        line((text, "bold underline"))

    line(("Vulntracer", "bold"), f"  {w.plain(report.project)}")
    line((w.headline(report), "bold red" if report.findings else "bold green"))
    line((w.scope(report), "dim"))

    if report.changes:
        heading("What changed")
        for change in report.changes:
            line((w.plain(change.name), "bold"), f"  {w.change(change)}", indent=2)
    if report.resolved:
        heading("Fixed by this change")
        for finding in report.resolved:
            line(*_summary(finding), indent=2)

    shortened = False
    if report.issues:
        heading("Issues")
        issues = report.issues if full else report.issues[:_ISSUES_SHOWN]
        for number, issue in enumerate(issues, 1):
            line(
                f"{number}. ", (w.RISKS[issue.risk], _RISK_COLOURS[issue.risk]),
                f"  {w.KINDS[issue.kind]}  ", (w.issue_name(issue), "bold"),
            )  # fmt: skip
            line((w.issue_declared(issue), "dim"), indent=3)
            for used in w.issue_used(issue):
                line(used, indent=3)
            line(("Fix: ", "bold"), "; ".join(w.issue_fix(issue)), indent=3)
            if issue.suggestion:
                line((f"{w.AI_SUGGESTION}: ", "bold"), w.plain(issue.suggestion), indent=3)
            line(("Risk: ", "bold"), w.issue_risk(issue), indent=3)
        if hidden := len(report.issues) - len(issues):
            shortened = True
            line((f"and {w.count(hidden, 'more issue')} (use --all)", "dim"), indent=3)

    number = 0
    for title, actions in w.by_priority(report):
        heading(title)
        shown = actions if full else actions[: max(0, _PACKAGES_SHOWN - number)]
        for action in shown:
            number += 1
            line(
                f"{number}. ", (w.plain(action.package.name), "bold"), f"  {w.update(action)}  ",
                (w.result(action), "green" if action.target_version else "yellow"),
            )  # fmt: skip
            where = ", ".join(map(w.plain, action.package.locations))
            line((f"{w.facts(action)} · {where}", "dim"), indent=3)
            for parent in w.parents(action):
                line(parent, indent=3)
            findings = action.findings if full else action.findings[:_FINDINGS_SHOWN]
            for finding in findings:
                line(*_summary(finding), indent=3)
                _analysis(finding, line)
            if hidden := len(action.findings) - len(findings):
                shortened = True
                line((f"and {w.count(hidden, 'more issue')}", "dim"), indent=3)
        if rest := actions[len(shown) :]:
            shortened = True
            names = ", ".join(w.plain(f"{a.package.name} {a.package.version}") for a in rest)
            line(f"{w.count(len(rest), 'more package')}: {names}", indent=3 if shown else 0)

    if report.eol:
        heading("End of life")
        for item in report.eol:
            name = f"{w.plain(item.label)} {w.plain(item.version)}"
            style = "red" if item.ended else "yellow"
            line((name, "bold"), "  ", (w.end_of_life(item), style),
                 (f"  {w.plain(item.location)}", "dim"), indent=2)  # fmt: skip
    if report.outdated:
        heading("Newer versions")
        newer, hidden = w.newer_versions(report, everything=full)
        for outdated in newer:
            line((w.plain(outdated.package.name), "bold"), f"  {w.outdated(outdated)}", indent=2)
        if hidden:
            shortened = True
            line((f"and {hidden} more", "dim"), indent=2)
    if report.notices:
        heading("Not checked")
        for notice in report.notices:
            line(w.plain(notice), indent=2)
    if report.analysed_by:
        console.print()
        line((f"Reachability judged by {w.plain(report.analysed_by)}. These are estimates.", "dim"))
    if shortened:
        console.print()
        line("This is the short report. Use --all to see everything, or --format html for a page.")

    assert isinstance(console.file, io.StringIO)  # noqa: S101
    return "\n".join(text.rstrip() for text in console.file.getvalue().splitlines()) + "\n"


def _summary(finding: Finding) -> list[str | tuple[str, str]]:
    ids = ", ".join(map(w.plain, finding.advisory_ids[:2]))
    fix = "" if finding.fixed_version else "  no fix yet"
    return [
        (w.severity(finding), _COLOURS[finding.severity]),
        f"  {w.plain(finding.summary)} ",
        (f"({ids})", "dim"),
        (fix, "yellow"),
    ]


def _analysis(finding: Finding, line) -> None:  # type: ignore[no-untyped-def]
    analysis = finding.analysis
    if not analysis:
        return
    line((f"{w.verdict(finding)}. ", "bold"), w.plain(analysis.explanation), indent=6)
    for item in analysis.evidence:
        line((f"{w.plain(item.file)}:{item.line}", "cyan"), f"  {w.plain(item.snippet)}", indent=6)
    for search in analysis.searches:
        line((f"searched for {w.search(search)}", "dim"), indent=6)
    if analysis.upgrade_notes:
        effort = f" ({w.EFFORT[analysis.effort]} effort)" if analysis.effort else ""
        line((f"Updating{effort}: ", "bold"), w.plain(analysis.upgrade_notes), indent=6)
