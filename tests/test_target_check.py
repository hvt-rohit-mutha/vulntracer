import pytest

from vulntracer.advice.target_check import check_targets
from vulntracer.advice.updates import build_actions
from vulntracer.models import AffectedRange, Finding, Package, Severity
from vulntracer.scanner.osv_scanner import EngineError


def package(version="1.0.0", name="a"):
    return Package(name=name, version=version, ecosystem="npm")


def finding(advisory, at, fixed, introduced="0", malicious=False):
    return Finding(
        id=f"{advisory}:{at.name}@{at.version}", package=at, advisory_ids=[advisory], summary="s",
        severity=Severity.HIGH, fixed_version=fixed, malicious=malicious,
        affected=[AffectedRange(introduced=introduced, fixed=fixed)],
    )  # fmt: skip


def scanner(problems):
    """A scanner that knows these problems: {version: [(advisory, introduced, fixed)]}."""
    asked = []

    def find(packages):
        asked.append([p.version for p in packages])
        return [
            finding(advisory, p, fixed, introduced, advisory.startswith("MAL"))
            for p in packages
            for advisory, introduced, fixed in problems.get(p.version, [])
        ]

    find.asked = asked
    return find


def action(problems):
    findings = [finding("GHSA-1", package(), "2.0.0")]
    return build_actions(findings, check_targets(findings, scanner(problems)))[0]


def test_a_clean_target_is_kept():
    assert (action({}).target_version, action({}).remaining) == ("2.0.0", [])


def test_a_target_with_its_own_problem_is_replaced_by_the_version_that_fixes_it():
    result = action({"2.0.0": [("GHSA-2", "2.0.0", "2.0.1")]})

    assert (result.target_version, result.remaining) == ("2.0.1", [])
    assert [f.id for f in result.findings] == ["GHSA-1:a@1.0.0"], "not a finding in this project"


def test_the_replacement_is_checked_as_well():
    result = action({
        "2.0.0": [("GHSA-2", "2.0.0", "2.0.1")], "2.0.1": [("GHSA-3", "2.0.1", "2.0.2")],
    })  # fmt: skip

    assert result.target_version == "2.0.2"


def test_a_problem_without_a_fix_is_reported_with_the_target():
    result = action({"2.0.0": [("GHSA-2", "2.0.0", None)]})

    assert (result.target_version, result.remaining) == ("2.0.0", ["GHSA-2"])


def test_a_problem_the_project_already_has_is_not_counted_twice():
    findings = [finding("GHSA-1", package(), "2.0.0"), finding("GHSA-2", package(), None)]
    find = scanner({"2.0.0": [("GHSA-2", "0", None)]})
    (result,) = build_actions(findings, check_targets(findings, find))

    assert [f.id for f in result.unfixed] == ["GHSA-2:a@1.0.0"]
    assert result.remaining == []


def test_a_malicious_version_is_never_recommended():
    assert action({"2.0.0": [("MAL-1", "2.0.0", None)]}).target_version is None


def test_all_packages_are_asked_about_together():
    findings = [finding("GHSA-1", package(name=n), "2.0.0") for n in "abc"]
    find = scanner({})
    check_targets(findings, find)

    assert find.asked == [["2.0.0"] * 3]


def test_nothing_to_update_asks_nothing():
    find = scanner({})
    check_targets([finding("GHSA-1", package(), None)], find)

    assert find.asked == []


def test_failures_are_not_hidden():
    def fail(packages):
        raise EngineError("down")

    with pytest.raises(EngineError):
        check_targets([finding("GHSA-1", package(), "2.0.0")], fail)


def test_a_problem_in_a_similarly_named_npm_package_does_not_count():
    dot, dash = package(name="object.assign"), package(name="object-assign")
    findings = [finding("GHSA-1", p, "2.0.0") for p in (dot, dash)]

    def find(packages):
        return [finding("GHSA-2", p, None) for p in packages if p.name == "object.assign"]

    checks = {c.package.name: c.remaining for c in check_targets(findings, find)}

    assert checks == {"object.assign": ["GHSA-2"], "object-assign": []}
