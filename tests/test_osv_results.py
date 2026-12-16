import pytest

from vulntracer.models import Severity
from vulntracer.scanner.osv_results import parse_osv_output


def vuln(vid, *, name="pkg", events=None, severity=None, aliases=()):
    entry = {
        "id": vid,
        "aliases": list(aliases),
        "summary": f"summary of {vid}",
        "affected": [
            {
                "package": {"name": name, "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": events or [{"introduced": "0"}]}],
            }
        ],
    }
    if severity:
        entry["database_specific"] = {"severity": severity}
    return entry


def output(
    *vulns, groups=None, version="1.0.0", path="/repo/package-lock.json", kind="lockfile", dev=False
):
    package = {
        "package": {"name": "pkg", "version": version, "ecosystem": "npm"},
        "vulnerabilities": list(vulns),
        "groups": groups or [{"ids": [v["id"]], "aliases": [], "max_severity": ""} for v in vulns],
    }
    if dev:
        package["dependency_groups"] = ["dev"]
    return {"results": [{"source": {"path": path, "type": kind}, "packages": [package]}]}


def test_no_advisory_from_the_scanner_is_lost(osv_sample):
    _, findings = parse_osv_output(osv_sample, root="/repo")

    reported = {i for f in findings for i in f.advisory_ids}
    scanned = {
        v["id"]
        for r in osv_sample["results"]
        for p in r["packages"]
        for v in p.get("vulnerabilities", [])
    }
    assert scanned <= reported


def test_reads_every_package_including_healthy_ones(osv_sample):
    packages, _ = parse_osv_output(osv_sample, root="/repo")

    assert {p.name for p in packages} == {
        "lodash",
        "minimist",
        "jinja2",
        "requests",
        "certifi",
        "chardet",
        "idna",
        "markupsafe",
        "urllib3",
    }


def test_locations_are_relative_to_the_project(osv_sample):
    packages, _ = parse_osv_output(osv_sample, root="/repo")

    lodash = next(p for p in packages if p.name == "lodash")
    assert lodash.locations == ["js/package-lock.json"]


def test_advisories_for_the_same_problem_become_one_finding():
    data = output(
        vuln("GHSA-1", aliases=["CVE-1"]),
        vuln("PYSEC-1", aliases=["CVE-1"]),
        groups=[{"ids": ["PYSEC-1", "GHSA-1"], "aliases": ["CVE-1"], "max_severity": "9.8"}],
    )
    _, findings = parse_osv_output(data, root="/repo")

    assert len(findings) == 1
    assert findings[0].id == "GHSA-1:pkg@1.0.0"
    assert set(findings[0].advisory_ids) == {"GHSA-1", "PYSEC-1", "CVE-1"}


def test_a_vulnerability_missing_from_every_group_is_still_reported():
    data = output(vuln("GHSA-1"), vuln("GHSA-2"))
    data["results"][0]["packages"][0]["groups"] = [
        {"ids": ["GHSA-1"], "aliases": [], "max_severity": "5.0"}
    ]
    _, findings = parse_osv_output(data, root="/repo")

    assert {f.advisory_ids[0] for f in findings} == {"GHSA-1", "GHSA-2"}


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        ("9.0", Severity.CRITICAL),
        ("8.9", Severity.HIGH),
        ("7.0", Severity.HIGH),
        ("6.9", Severity.MEDIUM),
        ("4.0", Severity.MEDIUM),
        ("3.9", Severity.LOW),
    ],
)
def test_severity_follows_the_cvss_bands(score, expected):
    data = output(vuln("GHSA-1"), groups=[{"ids": ["GHSA-1"], "max_severity": score}])
    _, findings = parse_osv_output(data, root="/repo")

    assert findings[0].severity is expected


def test_severity_falls_back_to_the_advisory_label():
    _, findings = parse_osv_output(output(vuln("GHSA-1", severity="MODERATE")), root="/repo")

    assert findings[0].severity is Severity.MEDIUM


def test_missing_severity_is_unknown_not_low():
    _, findings = parse_osv_output(output(vuln("GHSA-1")), root="/repo")

    assert findings[0].severity is Severity.UNKNOWN


def test_a_malicious_package_is_always_critical():
    _, findings = parse_osv_output(output(vuln("MAL-2025-1")), root="/repo")

    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].malicious


def test_fixed_version_comes_from_the_release_line_in_use():
    events = [
        {"introduced": "0"},
        {"fixed": "1.2.5"},
        {"introduced": "2.0.0"},
        {"fixed": "2.3.1"},
    ]
    _, findings = parse_osv_output(output(vuln("GHSA-1", events=events), version="2.1.0"), "/repo")

    assert findings[0].fixed_version == "2.3.1"


def test_fixed_version_ignores_other_packages_in_the_same_advisory():
    advisory = vuln("GHSA-1", events=[{"introduced": "0"}, {"fixed": "1.5.0"}])
    advisory["affected"].insert(
        0,
        {
            "package": {"name": "other", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
        },
    )
    _, findings = parse_osv_output(output(advisory), root="/repo")

    assert findings[0].fixed_version == "1.5.0"


def test_no_fixed_version_when_none_is_published():
    _, findings = parse_osv_output(output(vuln("GHSA-1")), root="/repo")

    assert findings[0].fixed_version is None


def test_versions_the_scanner_worked_out_are_marked_estimated(osv_sample):
    packages, _ = parse_osv_output(osv_sample, root="/repo")
    estimated = {p.name for p in packages if p.estimated}

    assert estimated == {"certifi", "chardet", "idna", "markupsafe", "urllib3"}


def test_development_only_packages_are_marked(osv_sample):
    packages, _ = parse_osv_output(osv_sample, root="/repo")

    assert {p.name for p in packages if p.dev} == {"minimist"}


def test_same_package_in_two_lockfiles_is_one_finding_with_both_locations():
    a = output(vuln("GHSA-1"), path="/repo/a/package-lock.json", dev=True)
    b = output(vuln("GHSA-1"), path="/repo/b/package-lock.json")
    packages, findings = parse_osv_output({"results": a["results"] + b["results"]}, root="/repo")

    assert len(packages) == len(findings) == 1
    assert packages[0].locations == ["a/package-lock.json", "b/package-lock.json"]
    assert not packages[0].dev, "used in production in one place means production"
