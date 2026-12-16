from vulntracer.advice.updates import build_actions
from vulntracer.models import (
    AffectedRange,
    Analysis,
    Finding,
    Package,
    Priority,
    Severity,
    Verdict,
)


def finding(advisory="GHSA-1", *, severity=Severity.HIGH, fixed="1.2.0", package=None, **extra):
    package = package or Package(name="a", version="1.0.0", ecosystem="npm")
    return Finding(
        id=f"{advisory}:{package.name}@{package.version}", package=package,
        advisory_ids=[advisory], summary="s", severity=severity, fixed_version=fixed,
        affected=[AffectedRange(fixed=fixed)], **extra,
    )  # fmt: skip


def dev(name="d"):
    return Package(name=name, version="1.0.0", ecosystem="npm", dev=True)


def test_one_update_can_fix_several_findings():
    actions = build_actions([finding("GHSA-1", fixed="1.2.0"), finding("GHSA-2", fixed="1.10.0")])

    assert len(actions) == 1
    assert actions[0].target_version == "1.10.0"
    assert len(actions[0].findings) == 2


def test_the_target_is_not_itself_affected():
    other_line = finding("GHSA-2", fixed="1.1.0")
    other_line.affected = [
        AffectedRange(fixed="1.1.0"),
        AffectedRange(introduced="1.2.0", fixed="1.3.5"),
    ]
    actions = build_actions([finding("GHSA-1", fixed="1.2.0"), other_line])

    assert actions[0].target_version == "1.3.5"


def test_findings_without_a_fix_are_counted_not_dropped():
    actions = build_actions([finding("GHSA-1"), finding("GHSA-2", fixed=None)])

    assert [f.id for f in actions[0].unfixed] == ["GHSA-2:a@1.0.0"]
    assert actions[0].target_version == "1.2.0"


def test_no_target_when_nothing_is_fixed():
    assert build_actions([finding(fixed=None)])[0].target_version is None


def test_priority_by_severity_and_use():
    def priority(**options):
        return build_actions([finding(**options)])[0].priority

    assert priority(severity=Severity.CRITICAL) is Priority.FIX_FIRST
    assert priority(severity=Severity.HIGH) is Priority.FIX_FIRST
    assert priority(severity=Severity.MEDIUM) is Priority.FIX_SOON
    assert priority(severity=Severity.UNKNOWN) is Priority.FIX_SOON
    assert priority(severity=Severity.LOW) is Priority.LATER
    assert priority(severity=Severity.HIGH, package=dev()) is Priority.FIX_SOON
    assert priority(severity=Severity.MEDIUM, package=dev()) is Priority.LATER


def test_a_malicious_package_is_first_even_in_development():
    action = build_actions([finding(severity=Severity.CRITICAL, package=dev(), malicious=True)])[0]

    assert action.priority is Priority.FIX_FIRST


def test_most_urgent_update_comes_first():
    low = finding(severity=Severity.LOW, package=Package(name="l", version="1", ecosystem="npm"))
    critical = finding(
        severity=Severity.CRITICAL, package=Package(name="c", version="1", ecosystem="npm")
    )

    assert [a.package.name for a in build_actions([low, finding(), critical])] == ["c", "a", "l"]


def analysed(verdict, **options):
    item = finding(**options)
    item.analysis = Analysis(verdict=verdict, explanation="e")
    return build_actions([item])[0].priority


def test_likely_unreachable_lowers_the_priority_by_one_step():
    assert analysed(Verdict.UNREACHABLE, severity=Severity.HIGH) is Priority.FIX_SOON


def test_the_ai_cannot_lower_a_critical_finding():
    assert analysed(Verdict.UNREACHABLE, severity=Severity.CRITICAL) is Priority.FIX_FIRST


def test_other_answers_do_not_change_the_priority():
    assert analysed(Verdict.REACHABLE, severity=Severity.MEDIUM) is Priority.FIX_SOON
    assert analysed(Verdict.UNSURE, severity=Severity.HIGH) is Priority.FIX_FIRST


def test_confirmed_problems_come_first():
    def with_verdict(advisory, name, verdict, severity):
        analysis = Analysis(verdict=verdict, explanation="x")
        package = Package(name=name, version="1.0.0", ecosystem="npm")
        return finding(advisory, severity=severity, package=package, analysis=analysis)

    actions = build_actions([
        with_verdict("GHSA-1", "unused", Verdict.UNREACHABLE, Severity.CRITICAL),
        finding("GHSA-2", severity=Severity.CRITICAL, package=package_named("not-analysed")),
        with_verdict("GHSA-3", "used", Verdict.UNSURE, Severity.CRITICAL),
        with_verdict("GHSA-4", "used", Verdict.REACHABLE, Severity.HIGH),
    ])  # fmt: skip

    assert [a.package.name for a in actions] == ["used", "not-analysed", "unused"]
    assert actions[0].findings[0].id.startswith("GHSA-4"), "also first within its package"


def package_named(name):
    return Package(name=name, version="1.0.0", ecosystem="npm")
