"""Words shared by every format, so that they all say the same thing."""

import re

from ..dependencies.versions import change_size
from ..models import (
    Action,
    Change,
    EolItem,
    Finding,
    Issue,
    IssueKind,
    Outdated,
    ParentUpdate,
    Priority,
    Risk,
    Search,
    Verdict,
)
from ..report import Report
from ..scanner.coverage import short_list

PRIORITY_TITLES = {
    Priority.FIX_FIRST: "Fix first",
    Priority.FIX_SOON: "Fix soon",
    Priority.LATER: "Fix later",
}
VERDICTS = {
    Verdict.REACHABLE: "Likely reachable",
    Verdict.UNREACHABLE: "Likely not reachable",
    Verdict.UNSURE: "Not clear whether it is reachable",
}
EFFORT = {"S": "small", "M": "medium", "L": "large"}
RISKS = {Risk.CRITICAL: "Critical", Risk.HIGH: "High", Risk.MEDIUM: "Medium", Risk.LOW: "Low"}
KINDS = {
    IssueKind.SECURITY: "Security",
    IssueKind.OUT_OF_SUPPORT: "Out of support",
    IssueKind.DEPRECATED: "Deprecated",
}
AI_SUGGESTION = "AI suggestion (review before applying)"
NOT_ANALYSED = "Not analysed: no AI has looked at the code for this one"
NEWER_SHOWN = 5
"""Newer versions listed in a report, the biggest changes first, unless everything is asked for."""
_CHANGE_ORDER = {"major": 0, "minor": 1, "patch": 2}


def plain(text: str) -> str:
    """One line of text without control characters. Advisory text comes from outside."""
    return " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩]", " ", text).split())


def count(number: int, word: str, plural: str | None = None) -> str:
    return f"{number} {word if number == 1 else plural or word + 's'}"


def by_priority(report: Report) -> list[tuple[str, list[Action]]]:
    groups = [
        (t, [a for a in report.actions if a.priority is p]) for p, t in PRIORITY_TITLES.items()
    ]
    return [(title, actions) for title, actions in groups if actions]


def headline(report: Report) -> str:
    problems = len(report.findings)
    packages = len(report.actions)
    known = count(problems, "known vulnerability", "known vulnerabilities")
    if report.base is not None:
        if not problems:
            return "This change introduces no known vulnerabilities."
        return f"The changed packages have {known} in {count(packages, 'package')}."
    if not problems:
        return f"No known vulnerabilities in {count(report.package_count, 'package')}."
    return f"{known} in {count(packages, 'package')}, out of {report.package_count} checked."


def scope(report: Report) -> str:
    kinds = ", ".join(f"{name} ({number})" for name, number in report.ecosystems.items())
    text = f"Checked {count(report.package_count, 'package')}: {plain(kinds)}."
    if number := report.estimated_count:
        text += (
            f" {count(number, 'version is an estimate', 'versions are estimates')},"
            " because no lockfile gives the exact one."
        )
    if report.base is not None:
        text += f" Showing only what changed since {plain(report.base)}."
    return text


def update(action: Action) -> str:
    package = action.package
    if action.target_version:
        return f"{plain(package.version)} → {plain(action.target_version)}"
    return f"{plain(package.version)}, no fix available yet"


def result(action: Action) -> str:
    total, unfixed = len(action.findings), len(action.unfixed)
    if action.target_version is None:
        return count(total, "issue")
    text = f"fixes {count(total, 'issue')}"
    if unfixed:
        text = f"fixes {total - unfixed} of {count(total, 'issue')}; {unfixed} with no fix yet"
    if remaining := action.remaining:
        text += (
            f"; {plain(action.target_version)} itself has"
            f" {count(len(remaining), 'known issue')} with no fix: {plain(', '.join(remaining))}"
        )
    return text


def facts(action: Action) -> str:
    package = action.package
    parts = [plain(package.ecosystem)]
    if package.direct is not None:
        parts.append("direct" if package.direct else "indirect")
    if package.dev:
        parts.append("development only")
    if package.estimated:
        parts.append("version estimated")
    return ", ".join(parts)


def parents(action: Action) -> list[str]:
    """For an indirect package: what brings it in, and what to do there. Empty for a direct one."""
    package = action.package
    if package.brought_in_by:
        names = short_list([plain(p) for p in package.brought_in_by], 5)
        return [f"Brought in by {names}", *parent_updates(action)]
    return ["It is not known which package brings it in"] if package.direct is False else []


def parent_updates(action: Action) -> list[str]:
    return parent_update_lines(action.parent_updates)


def parent_update_lines(updates: list[ParentUpdate]) -> list[str]:
    def having(state: str) -> list[ParentUpdate]:
        return [u for u in updates if u.state == state]

    lines = []
    if found := having("update"):
        lines.append("Update " + short_list([_parent_update(u) for u in found], 5))
    for item in found:
        if item.remaining:
            lines.append(
                f"{plain(item.name)} {plain(item.target or '')} itself has"
                f" {count(len(item.remaining), 'known issue')} with no fix:"
                f" {plain(', '.join(item.remaining))}"
            )
    if found := having("refresh"):
        names = short_list([plain(f"{u.name} {u.version}") for u in found], 5)
        verb = "accepts" if len(found) == 1 else "accept"
        lines.append(f"Refresh the lockfile: {names} already {verb} a fixed version")
    if found := having("none"):
        names = short_list([plain(f"{u.name} (newest {u.newest})") for u in found], 5)
        lines.append(f"No version found that fixes it: {names}")
    if found := having("unknown"):
        names = short_list([plain(u.name) for u in found], 5)
        lines.append(f"Could not work out which version to update to: {names}")
    return lines


def _parent_update(item: ParentUpdate) -> str:
    target = item.target or ""
    size = change_size(item.version, target)
    return f"{plain(item.name)} {plain(item.version)} → {plain(target)} ({size})"


def severity(finding: Finding) -> str:
    if finding.malicious:
        return "malicious package"
    return finding.severity + (f" {finding.score:g}" if finding.score else "")


def verdict(finding: Finding) -> str:
    return VERDICTS[finding.analysis.verdict] if finding.analysis else ""


def search(item: Search) -> str:
    places = f" ({', '.join(map(plain, item.examples))})" if item.examples else ""
    return f"“{plain(item.text)}”: {count(item.matches, 'match', 'matches')}{places}"


def outdated(item: Outdated) -> str:
    current, latest = plain(item.package.version), plain(item.latest)
    if current == latest:
        return f"{current}, deprecated with no newer version"
    return f"{current} → {latest} ({item.change})" + (
        ", this version is deprecated" if item.deprecated else ""
    )


def end_of_life(item: EolItem) -> str:
    when = f" on {item.date}" if item.date else ""
    return f"support {'ended' if item.ended else 'ends'}{when}"


def change(item: Change) -> str:
    before, after = (plain(", ".join(v)) for v in (item.before, item.after))
    if not before:
        return f"added {after}"
    return f"{before} → {after}" if after else f"removed {before}"


def newer_versions(report: Report, *, everything: bool = False) -> tuple[list[Outdated], int]:
    """The newer versions to list, biggest change first, and how many were left out."""
    ranked = sorted(report.outdated, key=lambda o: _CHANGE_ORDER.get(o.change, len(_CHANGE_ORDER)))
    shown = ranked if everything else ranked[:NEWER_SHOWN]
    return shown, len(ranked) - len(shown)


def issue_name(issue: Issue) -> str:
    ids = f" ({plain(', '.join(issue.ids[:2]))})" if issue.ids else ""
    return f"{plain(issue.subject)}: {plain(issue.title)}{ids}"


def issue_declared(issue: Issue) -> str:
    return "Declared in " + (plain(", ".join(issue.declared_in)) or "an unknown file")


def issue_used(issue: Issue) -> list[str]:
    """Where the project's code uses it, as the AI found and Vulntracer checked. Empty if none."""
    if issue.kind is not IssueKind.SECURITY:
        return []
    if not issue.analysed or issue.verdict is None:
        return [NOT_ANALYSED]
    places = [f"{plain(e.file)}:{e.line}" for e in issue.used_at]
    searched = [
        f"“{plain(s.text)}” ({count(s.matches, 'match', 'matches')})" for s in issue.searches
    ]
    if places:
        used = f"Used at {', '.join(places)}"
    elif searched:
        used = "Searched for " + short_list(searched, 5)
    else:
        used = "No use cited"
    return [f"{VERDICTS[issue.verdict]}. {used}"]


def issue_fix(issue: Issue) -> list[str]:
    name, target = plain(issue.name), plain(issue.update_to or "")
    if issue.kind is IssueKind.OUT_OF_SUPPORT:
        lines = [f"Move to {name} {target}" if target else f"Move to a supported {name} release"]
    elif issue.kind is IssueKind.DEPRECATED:
        lines = [f"Update {name} to {target}, or replace it" if target else f"Replace {name}"]
    else:
        lines = [f"Update {name} to {target}" if target else "No fixed version yet"]
        if issue.brought_in_by:
            lines.append("Brought in by " + short_list([plain(p) for p in issue.brought_in_by], 5))
        lines += parent_update_lines(issue.parent_updates)
    return lines


def issue_risk(issue: Issue) -> str:
    return f"{RISKS[issue.risk]} ({plain(issue.risk_reason)})"
