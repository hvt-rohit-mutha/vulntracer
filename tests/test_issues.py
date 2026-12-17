"""The issues table: one row per vulnerability, end of life or deprecation, with its risk."""

import datetime

import pytest

from vulntracer.advice.issues import build_issues
from vulntracer.advice.updates import build_actions
from vulntracer.models import (
    AffectedRange,
    Analysis,
    EolItem,
    Evidence,
    Finding,
    IssueKind,
    Outdated,
    Package,
    ParentCheck,
    ParentUpdate,
    Risk,
    Search,
    Severity,
    Verdict,
)


def package(name="lodash", *, dev=False, direct=True, **extra):
    return Package(
        name=name, version="4.17.15", ecosystem="npm", locations=["package-lock.json"],
        dev=dev, direct=direct, **extra,
    )  # fmt: skip


def finding(severity=Severity.HIGH, *, name="lodash", advisory="GHSA-1", fixed="4.17.21", **extra):
    return Finding(
        id=f"{advisory}:{name}@4.17.15", package=extra.pop("package", package(name)),
        advisory_ids=[advisory, "CVE-2021-1"], summary="Command injection", severity=severity,
        score=extra.pop("score", 7.2), fixed_version=fixed, affected=[AffectedRange(fixed=fixed)],
        **extra,
    )  # fmt: skip


def analysis(verdict, *, evidence=(), suggested_fix=""):
    return Analysis(
        verdict=verdict, explanation="Because.", evidence=list(evidence),
        suggested_fix=suggested_fix,
    )  # fmt: skip


def issues(*findings, eol=(), outdated=(), parents=()):
    actions = build_actions(findings, parents=parents)
    return build_issues(actions, list(eol), list(outdated))


def only(*args, **kwargs):
    (issue,) = issues(*args, **kwargs)
    return issue


# Risk of a vulnerability


@pytest.mark.parametrize(
    ("severity", "risk"),
    [
        (Severity.CRITICAL, Risk.CRITICAL),
        (Severity.HIGH, Risk.HIGH),
        (Severity.MEDIUM, Risk.MEDIUM),
        (Severity.UNKNOWN, Risk.MEDIUM),
        (Severity.LOW, Risk.LOW),
    ],
)
def test_a_vulnerability_starts_from_its_severity(severity, risk):
    assert only(finding(severity)).risk is risk


def test_a_malicious_package_is_always_critical():
    issue = only(finding(Severity.LOW, malicious=True, package=package(dev=True)))

    assert issue.risk is Risk.CRITICAL
    assert "malicious" in issue.risk_reason


def test_likely_unreachable_lowers_the_risk_one_step():
    issue = only(finding(Severity.HIGH, analysis=analysis(Verdict.UNREACHABLE)))

    assert issue.risk is Risk.MEDIUM
    assert "likely not used" in issue.risk_reason


def test_likely_unreachable_never_lowers_a_critical_one():
    assert only(finding(Severity.CRITICAL, analysis=analysis(Verdict.UNREACHABLE))).risk is (
        Risk.CRITICAL
    )


def test_development_only_lowers_the_risk_one_step():
    issue = only(finding(Severity.HIGH, package=package(dev=True)))

    assert issue.risk is Risk.MEDIUM
    assert "development only" in issue.risk_reason


def test_the_risk_never_goes_below_low():
    found = finding(Severity.LOW, package=package(dev=True), analysis=analysis(Verdict.UNREACHABLE))

    assert only(found).risk is Risk.LOW


def test_likely_reachable_keeps_the_risk_and_names_the_place():
    place = Evidence(file="src/server.js", line=10, snippet="_.template(x)")
    issue = only(finding(Severity.HIGH, analysis=analysis(Verdict.REACHABLE, evidence=[place])))

    assert issue.risk is Risk.HIGH
    assert "src/server.js:10" in issue.risk_reason


# What a vulnerability row says


def test_a_vulnerability_row_has_the_facts_and_the_checked_update():
    issue = only(finding(Severity.HIGH))

    assert issue.kind is IssueKind.SECURITY
    assert issue.title == "Command injection"
    assert issue.ids == ["GHSA-1", "CVE-2021-1"]
    assert issue.subject == "lodash 4.17.15"
    assert issue.declared_in == ["package-lock.json"]
    assert issue.update_to == "4.17.21"
    assert issue.finding_id == "GHSA-1:lodash@4.17.15"


def test_every_vulnerability_gets_its_own_row():
    rows = issues(finding(advisory="GHSA-1"), finding(advisory="GHSA-2", fixed="4.17.20"))

    assert [r.ids[0] for r in rows] == ["GHSA-1", "GHSA-2"]
    assert {r.update_to for r in rows} == {"4.17.21"}  # one update fixes both


def test_a_vulnerability_with_no_fix_has_no_update():
    assert only(finding(fixed=None)).update_to is None


def test_the_ai_places_and_suggestion_are_in_the_row():
    place = Evidence(file="src/server.js", line=10, snippet="_.template(x)")
    found = finding(
        analysis=analysis(Verdict.REACHABLE, evidence=[place], suggested_fix="Use a fixed name.")
    )
    issue = only(found)

    assert issue.analysed
    assert issue.used_at == [place]
    assert issue.suggestion == "Use a fixed name."


def test_a_row_says_when_no_ai_looked_at_it():
    issue = only(finding())

    assert not issue.analysed
    assert issue.used_at == []
    assert issue.suggestion == ""


def test_an_indirect_vulnerability_carries_its_parent_updates():
    indirect = package("minimist", direct=False, brought_in_by=["mkdirp 0.5.1"])
    parent = ParentUpdate(name="mkdirp", version="0.5.1", state="update", target="0.5.5")
    checks = [ParentCheck(package=indirect, updates=[parent])]

    issue = only(finding(name="minimist", package=indirect), parents=checks)

    assert issue.parent_updates == [parent]
    assert issue.brought_in_by == ["mkdirp 0.5.1"]


# End of life and deprecation


def eol_item(*, ended=True, supported="3.15"):
    return EolItem(
        label="Python", version="3.9", location="Dockerfile", ended=ended,
        date=datetime.date(2025, 10, 31), supported=supported,
    )  # fmt: skip


def test_support_that_has_ended_is_high_risk():
    issue = only(eol=[eol_item(ended=True)])

    assert (issue.kind, issue.risk) == (IssueKind.OUT_OF_SUPPORT, Risk.HIGH)
    assert issue.subject == "Python 3.9"
    assert issue.declared_in == ["Dockerfile"]
    assert issue.update_to == "3.15"
    assert "2025-10-31" in issue.risk_reason


def test_support_that_ends_soon_is_medium_risk():
    assert only(eol=[eol_item(ended=False)]).risk is Risk.MEDIUM


def outdated(*, deprecated, latest="5.0.0", change="major"):
    return Outdated(package=package("request"), latest=latest, change=change, deprecated=deprecated)


def test_a_deprecated_version_is_medium_risk():
    issue = only(outdated=[outdated(deprecated=True)])

    assert (issue.kind, issue.risk) == (IssueKind.DEPRECATED, Risk.MEDIUM)
    assert issue.subject == "request 4.17.15"
    assert issue.update_to == "5.0.0"


def test_a_deprecated_package_with_no_newer_version_has_no_update():
    assert only(outdated=[outdated(deprecated=True, latest="4.17.15")]).update_to is None


def test_a_package_that_is_only_outdated_is_not_an_issue():
    assert issues(outdated=[outdated(deprecated=False)]) == []


# Order


def test_issues_are_sorted_by_risk_then_security_first_then_score():
    rows = issues(
        finding(Severity.MEDIUM, name="a", advisory="GHSA-A", score=5.0),
        finding(Severity.CRITICAL, name="b", advisory="GHSA-B", score=9.8),
        finding(Severity.HIGH, name="c", advisory="GHSA-C", score=7.0),
        finding(Severity.HIGH, name="d", advisory="GHSA-D", score=8.1),
        eol=[eol_item(ended=True)],
        outdated=[outdated(deprecated=True)],
    )

    assert [(r.risk, r.subject.split()[0]) for r in rows] == [
        (Risk.CRITICAL, "b"),
        (Risk.HIGH, "d"),
        (Risk.HIGH, "c"),
        (Risk.HIGH, "Python"),
        (Risk.MEDIUM, "a"),
        (Risk.MEDIUM, "request"),
    ]


def test_a_row_keeps_the_searches_that_vulntracer_ran():
    searched = Analysis(
        verdict=Verdict.UNREACHABLE, explanation="Not used.",
        searches=[Search(text="template", matches=0)],
    )  # fmt: skip

    assert only(finding(analysis=searched)).searches == [Search(text="template", matches=0)]
