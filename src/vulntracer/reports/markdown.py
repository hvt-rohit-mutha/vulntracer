"""Markdown, for pull requests, issues and chat."""

import re

from ..models import Finding
from ..report import Report
from . import wording as w


def _text(value: str) -> str:
    """Escape anything that Markdown or HTML would act on."""
    value = w.plain(value).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]|#~])", r"\\\1", value).replace("@", "@​")


def _code(value: str) -> str:
    return "`" + w.plain(value).replace("`", "'") + "`"


def render_markdown(report: Report) -> str:
    lines = [f"# Vulntracer report: {_text(report.project)}", "", f"**{w.headline(report)}**", ""]
    lines += [_text(w.scope(report)), ""]

    if report.changes:
        lines += ["## What changed", ""]
        lines += [f"- {_code(c.name)}: {_text(w.change(c))}" for c in report.changes] + [""]
    if report.resolved:
        lines += ["## Fixed by this change", ""]
        lines += [f"- {_short(f)}" for f in report.resolved] + [""]

    for title, actions in w.by_priority(report):
        lines += [f"## {title}", ""]
        for action in actions:
            lines += [f"### {_code(action.package.name)} {_text(w.update(action))}", ""]
            lines += [f"{_text(w.result(action))} · {_text(w.facts(action))}", ""]
            for parent in w.parents(action):
                lines += [_text(parent), ""]
            lines += ["Found in: " + ", ".join(map(_code, action.package.locations)), ""]
            for finding in action.findings:
                lines += _finding(finding)
            lines.append("")

    if report.eol:
        lines += ["## End of life", ""]
        lines += [
            f"- **{_text(i.label)} {_text(i.version)}**: {w.end_of_life(i)} ({_code(i.location)})"
            for i in report.eol
        ] + [""]
    if report.outdated:
        lines += ["## Newer versions", ""]
        lines += [f"- {_code(o.package.name)}: {_text(w.outdated(o))}" for o in report.outdated]
        lines.append("")
    if report.notices:
        lines += ["## Not checked", ""] + [f"- {_text(n)}" for n in report.notices] + [""]
    if report.analysed_by:
        lines += [f"_Reachability judged by {_text(report.analysed_by)}. These are estimates._", ""]
    return "\n".join(lines)


def _short(finding: Finding) -> str:
    ids = ", ".join(finding.advisory_ids)
    name = _code(finding.package.name)
    return f"{name}: {_text(finding.summary)} ({w.severity(finding)}; {_text(ids)})"


def _finding(finding: Finding) -> list[str]:
    ids = _text(", ".join(finding.advisory_ids))
    fix = f"fixed in {_text(finding.fixed_version)}" if finding.fixed_version else "no fix yet"
    lines = [f"- **{w.severity(finding)}**: {_text(finding.summary)} ({ids}; {fix})"]
    if analysis := finding.analysis:
        lines.append(f"  - **{w.verdict(finding)}.** {_text(analysis.explanation)}")
        lines += [
            f"  - {_code(f'{e.file}:{e.line}')} {_code(e.snippet)}" for e in analysis.evidence
        ]
        lines += [f"  - Searched for {_text(w.search(s))}" for s in analysis.searches]
        if analysis.upgrade_notes:
            effort = f" ({w.EFFORT[analysis.effort]} effort)" if analysis.effort else ""
            lines.append(f"  - Updating{effort}: {_text(analysis.upgrade_notes)}")
    return lines
