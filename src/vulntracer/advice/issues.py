"""The issues table: one row for each vulnerability, end of life and deprecated version.

Every value comes from the scan, except the places in the code and the suggested fix, which an
AI gives and Vulntracer checks where it can. The risk follows fixed rules, so the same project
always gets the same answer.
"""

from collections.abc import Iterable

from ..models import (
    Action,
    EolItem,
    Finding,
    Issue,
    IssueKind,
    Outdated,
    Risk,
    Severity,
    Verdict,
)

RISK_ORDER = list(Risk)
_STARTING_RISK = {
    Severity.CRITICAL: Risk.CRITICAL,
    Severity.HIGH: Risk.HIGH,
    Severity.MEDIUM: Risk.MEDIUM,
    Severity.UNKNOWN: Risk.MEDIUM,
    Severity.LOW: Risk.LOW,
}
_KIND_ORDER = list(IssueKind)


def build_issues(
    actions: Iterable[Action], eol: Iterable[EolItem], outdated: Iterable[Outdated]
) -> list[Issue]:
    """Every issue, the riskiest first."""
    issues = [_security(action, f) for action in actions for f in action.findings]
    issues += [_out_of_support(item) for item in eol]
    issues += [_deprecated(item) for item in outdated if item.deprecated]
    scores = {f.id: f.score or 0 for action in actions for f in action.findings}
    return sorted(
        issues,
        key=lambda i: (
            RISK_ORDER.index(i.risk),
            _KIND_ORDER.index(i.kind),
            -scores.get(i.finding_id or "", 0),
        ),
    )


def security_risk(finding: Finding) -> tuple[Risk, str]:
    """Start from the severity; a likely unused part or development only lowers it a step each."""
    if finding.malicious:
        return Risk.CRITICAL, "malicious package"
    severity = "unknown severity" if finding.severity is Severity.UNKNOWN else finding.severity
    reasons = [f"{severity}" + (f" {finding.score:g}" if finding.score else "")]
    step = RISK_ORDER.index(_STARTING_RISK[finding.severity])
    analysis = finding.analysis
    if analysis and analysis.verdict is Verdict.REACHABLE and analysis.evidence:
        first = analysis.evidence[0]
        more = len(analysis.evidence) - 1
        reasons.append(
            f"likely used at {first.file}:{first.line}" + (f" and {more} more" if more else "")
        )
    elif analysis and analysis.verdict is Verdict.UNREACHABLE:
        if finding.severity is Severity.CRITICAL:
            reasons.append("the vulnerable part is likely not used, but it is critical")
        else:
            step += 1
            reasons.append("the vulnerable part is likely not used")
    if finding.package.dev:
        step += 1
        reasons.append("development only")
    return RISK_ORDER[min(step, len(RISK_ORDER) - 1)], "; ".join(reasons)


def _security(action: Action, finding: Finding) -> Issue:
    package = finding.package
    analysis = finding.analysis
    risk, reason = security_risk(finding)
    return Issue(
        kind=IssueKind.SECURITY,
        title=finding.summary,
        ids=finding.advisory_ids,
        name=package.name,
        subject=f"{package.name} {package.version}",
        declared_in=package.locations,
        update_to=action.target_version if finding.fixed_version else None,
        brought_in_by=package.brought_in_by,
        parent_updates=action.parent_updates,
        analysed=analysis is not None,
        verdict=analysis.verdict if analysis else None,
        used_at=analysis.evidence if analysis else [],
        searches=analysis.searches if analysis else [],
        suggestion=analysis.suggested_fix if analysis else "",
        risk=risk,
        risk_reason=reason,
        finding_id=finding.id,
    )


def _out_of_support(item: EolItem) -> Issue:
    when = f" on {item.date}" if item.date else ""
    return Issue(
        kind=IssueKind.OUT_OF_SUPPORT,
        title=f"Support {'ended' if item.ended else 'ends soon'}",
        name=item.label,
        subject=f"{item.label} {item.version}",
        declared_in=[item.location],
        update_to=item.supported,
        risk=Risk.HIGH if item.ended else Risk.MEDIUM,
        risk_reason=f"support {'ended' if item.ended else 'ends'}{when}",
    )


def _deprecated(item: Outdated) -> Issue:
    package = item.package
    newer = item.latest != package.version
    return Issue(
        kind=IssueKind.DEPRECATED,
        title="Deprecated by its maintainers",
        name=package.name,
        subject=f"{package.name} {package.version}",
        declared_in=package.locations,
        update_to=item.latest if newer else None,
        risk=Risk.MEDIUM,
        risk_reason="this version is deprecated"
        + ("" if newer else ", and there is no newer version"),
    )
