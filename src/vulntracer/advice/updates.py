"""Group findings into updates and decide the order to do them in."""

from collections.abc import Collection, Iterable
from functools import cmp_to_key

from ..dependencies.versions import compare, is_newer
from ..models import Action, Finding, ParentCheck, Priority, Severity, TargetCheck, Verdict

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.UNKNOWN: 3,
    Severity.LOW: 4,
}
_PRIORITY_ORDER = list(Priority)


def finding_priority(finding: Finding) -> Priority:
    if finding.malicious:
        return Priority.FIX_FIRST
    if finding.severity in (Severity.CRITICAL, Severity.HIGH):
        step = 0
    elif finding.severity is Severity.LOW:
        step = 2
    else:
        step = 1  # an unknown severity is treated like a medium one, not like a low one
    if finding.package.dev:
        step += 1
    unreachable = finding.analysis and finding.analysis.verdict is Verdict.UNREACHABLE
    if unreachable and finding.severity is not Severity.CRITICAL:
        step += 1  # an AI may lower a finding by one step, but never a critical one
    return _PRIORITY_ORDER[min(step, 2)]


def group_by_package(findings: Iterable[Finding]) -> dict[tuple[str, str, str], list[Finding]]:
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for finding in findings:
        groups.setdefault(finding.package.key, []).append(finding)
    return groups


def _doubt(finding: Finding) -> int:
    """Confirmed problems first, then those nobody looked at, then likely harmless ones."""
    if finding.analysis is None or finding.analysis.verdict is Verdict.UNSURE:
        return 1
    return 0 if finding.analysis.verdict is Verdict.REACHABLE else 2


def _order(finding: Finding) -> tuple[int, int, int, float, str]:
    severity = SEVERITY_ORDER[finding.severity]
    return (not finding.malicious, _doubt(finding), severity, -(finding.score or 0), finding.id)


def build_actions(
    findings: Iterable[Finding],
    checks: Iterable[TargetCheck] = (),
    parents: Iterable[ParentCheck] = (),
) -> list[Action]:
    """Without a check for a package, its target comes from the findings alone."""
    known = {check.package.key: check for check in checks}
    updates = {parent.package.key: parent.updates for parent in parents}
    actions = []
    for key, group in group_by_package(findings).items():
        group.sort(key=_order)
        check = known.get(key)
        actions.append(
            Action(
                package=group[0].package,
                findings=group,
                unfixed=[f for f in group if f.fixed_version is None],
                target_version=check.target if check else best_target(group, key[2]),
                remaining=check.remaining if check else [],
                parent_updates=updates.get(key, []),
                priority=min((finding_priority(f) for f in group), key=_PRIORITY_ORDER.index),
            )
        )
    return sorted(
        actions,
        key=lambda a: (
            _PRIORITY_ORDER.index(a.priority),
            *_order(a.findings[0])[:-1],
            a.package.name,
        ),
    )


def best_target(
    findings: list[Finding], current: str, excluded: Collection[str] = ()
) -> str | None:
    """The lowest published fix that none of these findings still affects."""
    fixes = {r.fixed for f in findings for r in f.affected if r.fixed}
    fixes |= {f.fixed_version for f in findings if f.fixed_version}
    fixable = [f for f in findings if f.fixed_version]
    for version in sorted((v for v in fixes if v not in excluded), key=cmp_to_key(compare)):
        if is_newer(version, than=current) and not any(affects(f, version) for f in fixable):
            return version
    return None


def affects(finding: Finding, version: str) -> bool:
    for item in finding.affected:
        started = item.introduced == "0" or compare(version, item.introduced) >= 0
        if item.fixed:
            ended = compare(version, item.fixed) >= 0
        else:
            ended = item.last_affected is not None and compare(version, item.last_affected) > 0
        if started and not ended:
            return True
    return False
