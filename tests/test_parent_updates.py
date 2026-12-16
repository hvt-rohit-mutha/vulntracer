import pytest

from vulntracer.advice.parent_updates import find_parent_updates
from vulntracer.lookups.http_cache import LookupFailed
from vulntracer.models import AffectedRange, Finding, Package, Severity, TargetCheck

BAD = AffectedRange(fixed="1.1.0")


def registry(packages, *, broken=(), bundled=None, deprecated=()):
    """A package registry: {"name": {"version": {"needs": "range"}}}, answering like deps.dev."""

    def fetch(url):
        rest = url.removeprefix("https://api.deps.dev/v3/systems/npm/packages/")
        name, _, version = rest.removesuffix(":requirements").partition("/versions/")
        if name in broken:
            raise LookupFailed("down")
        if name not in packages:
            return None
        if not version:
            return {
                "versions": [
                    {"versionKey": {"version": v}, "isDeprecated": f"{name} {v}" in deprecated}
                    for v in packages[name]
                ]
            }
        needs = [{"name": n, "requirement": r} for n, r in packages[name][version].items()]
        inside = (bundled or {}).get(f"{name} {version}", [])
        return {
            "npm": {
                "dependencies": {"dependencies": needs, "devDependencies": [{"name": "bad"}]},
                "bundled": [{"name": n, "version": v} for n, v in inside],
            }
        }

    return fetch


def bad(*parents, ranges=(BAD,)):
    package = Package(
        name="bad", version="1.0.0", ecosystem="npm", direct=False, brought_in_by=list(parents)
    )
    return Finding(
        id="GHSA-1:bad@1.0.0", package=package, advisory_ids=["GHSA-1"], summary="s",
        severity=Severity.HIGH, fixed_version="1.1.0", affected=list(ranges),
    )  # fmt: skip


def problem(name, version, fixed, advisory="GHSA-9"):
    return Finding(
        id=f"{advisory}:{name}@{version}", advisory_ids=[advisory], summary="s",
        package=Package(name=name, version=version, ecosystem="npm"), severity=Severity.HIGH,
        fixed_version=fixed, affected=[AffectedRange(fixed=fixed)],
    )  # fmt: skip


def update(packages, *, find=lambda packages: [], findings=None, targets=(), **options):
    findings = findings or [bad("top 1.0.0")]
    found = find_parent_updates(findings, targets, registry(packages, **options), find)
    return found[0].updates[0]


VERSIONS = {"1.0.0": {}, "1.1.0": {}}


def test_finds_the_lowest_version_of_the_parent_that_avoids_the_problem():
    result = update({
        "bad": VERSIONS,
        "top": {"1.0.0": {"bad": "1.0.0"}, "1.5.0": {"bad": "1.0.0"}, "2.0.0": {"bad": "^1.0.0"},
                "2.1.0": {"bad": "^1.0.0"}, "3.0.0": {}},
    })  # fmt: skip

    assert (result.name, result.version) == ("top", "1.0.0")
    assert (result.state, result.target) == ("update", "2.0.0")


def test_follows_the_packages_in_between():
    result = update({
        "bad": VERSIONS,
        "middle": {"1.0.0": {"bad": "1.0.0"}, "2.0.0": {"bad": "1.1.0"}},
        "top": {"1.0.0": {"middle": "^1"}, "1.1.0": {"middle": "^2"}},
    })  # fmt: skip

    assert (result.state, result.target) == ("update", "1.1.0")


def test_says_when_the_parent_already_accepts_a_fixed_version():
    result = update({"bad": VERSIONS, "top": {"1.0.0": {"bad": "^1.0.0"}, "2.0.0": {}}})

    assert (result.state, result.target) == ("refresh", None)


def test_says_when_no_version_of_the_parent_helps():
    result = update({"bad": VERSIONS, "top": {"1.0.0": {"bad": "1.0.0"}, "2.0.0": {"bad": "1.0"}}})

    assert (result.state, result.target, result.newest) == ("none", None, "2.0.0")


def test_a_copy_inside_the_parent_counts():
    result = update(
        {"bad": VERSIONS, "top": {"1.0.0": {"bad": "^1"}, "2.0.0": {"bad": "^1"}}},
        bundled={"top 1.0.0": [("bad", "1.0.0")]},
    )

    assert (result.state, result.target) == ("update", "2.0.0")


def test_another_name_for_the_package_is_followed():
    result = update({
        "bad": VERSIONS, "top": {"1.0.0": {"x": "npm:bad@1.0.0"}, "2.0.0": {"x": "npm:bad@1.1.0"}},
    })  # fmt: skip

    assert (result.state, result.target) == ("update", "2.0.0")


@pytest.mark.parametrize("extra", [{"gone": "^1"}, {"lost": "^1"}, {"git": "github:a/b"}])
def test_never_claims_a_fix_when_part_of_the_tree_is_unknown(extra):
    result = update(
        {"bad": VERSIONS, "top": {"1.0.0": {"bad": "1.0.0"}, "2.0.0": extra}}, broken=["lost"]
    )

    assert (result.state, result.target) == ("unknown", None)


def test_unknown_when_the_advisory_has_no_version_ranges():
    packages = {"bad": VERSIONS, "top": {"1.0.0": {"bad": "1.0.0"}, "2.0.0": {"bad": "1.1.0"}}}

    assert update(packages, findings=[bad("top 1.0.0", ranges=())]).state == "unknown"


def test_does_not_propose_previews_or_deprecated_versions():
    result = update(
        {"bad": VERSIONS, "top": {"1.0.0": {"bad": "1.0.0"}, "2.0.0-rc.1": {}, "2.0.0": {},
                                  "2.0.1": {}}},
        deprecated=["top 2.0.0"],
    )  # fmt: skip

    assert result.target == "2.0.1"


TOP = {"1.0.0": {"bad": "1.0.0"}, "2.0.0": {}, "2.1.0": {}, "2.2.0": {}}


def test_a_parent_version_with_its_own_problem_is_skipped():
    def find(packages):
        return [problem("top", p.version, "2.1.0") for p in packages if p.version == "2.0.0"]

    assert update({"bad": VERSIONS, "top": TOP}, find=find).target == "2.1.0"


def test_problems_of_the_parent_that_no_version_fixes_are_told():
    def find(packages):
        return [problem("top", p.version, None) for p in packages]

    result = update({"bad": VERSIONS, "top": TOP}, find=find)

    assert (result.target, result.remaining) == ("2.0.0", ["GHSA-9"])


def test_one_update_also_fixes_the_parents_own_problems():
    top = Package(name="top", version="1.0.0", ecosystem="npm", direct=True)
    result = update(
        {"bad": VERSIONS, "top": TOP}, targets=[TargetCheck(package=top, target="2.2.0")]
    )

    assert result.target == "2.2.0"


def test_every_parent_gets_an_answer_and_direct_packages_get_none():
    direct = problem("top", "1.0.0", "2.0.0")
    direct.package.direct = True
    packages = {"bad": VERSIONS, "top": TOP, "other": {"1.0.0": {"bad": "^1"}}}
    found = find_parent_updates(
        [bad("other 1.0.0", "top 1.0.0"), direct], [], registry(packages), lambda p: []
    )

    assert [(u.name, u.state) for f in found for u in f.updates] == [
        ("other", "refresh"), ("top", "update"),
    ]  # fmt: skip


def test_when_time_runs_out_the_answer_is_unknown():
    packages = {"bad": VERSIONS, "top": TOP}
    found = find_parent_updates(
        [bad("top 1.0.0")], [], registry(packages), lambda p: [], seconds=-1
    )

    assert found[0].updates[0].state == "unknown"


def test_php_packages_use_packagist():
    releases = {
        "v/bad": [{"version": "1.1.0", "require": {"php": ">=8"}}, {"version": "1.0.0"}],
        "v/top": [
            {"version": "v2.0.0", "require": {"php": ">=8", "v/bad": "^1.1"}},
            {"version": "v1.1.0", "require": {"v/bad": "1.0.0"}},
            {"version": "v1.0.0"},  # the same as the one above: only differences are listed
        ],
    }

    def fetch(url):
        name = url.removeprefix("https://repo.packagist.org/p2/").removesuffix(".json")
        if name not in releases:
            return None
        return {"minified": "composer/2.0", "packages": {name: releases[name]}}

    finding = bad("v/top v1.0.0")
    finding.package.name, finding.package.ecosystem = "v/bad", "Packagist"
    result = find_parent_updates([finding], [], fetch, lambda p: [])[0].updates[0]

    assert (result.state, result.target) == ("update", "v2.0.0")


def test_python_extras_are_followed_only_when_asked_for():
    def needs(name, specifier="", extras="", marker=""):
        return {
            "projectName": name, "versionSpecifier": specifier, "extras": extras,
            "environmentMarker": marker,
        }  # fmt: skip

    data = {
        "bad": {"1.0.0": [], "1.1.0": []},
        "lib": {"1.0.0": [needs("bad", "==1.0.0", marker="extra == 'fast'")]},
        "top": {"1.0.0": [needs("lib", extras="fast")], "2.0.0": [needs("lib")]},
    }

    def fetch(url):
        rest = url.removeprefix("https://api.deps.dev/v3/systems/pypi/packages/")
        name, _, version = rest.removesuffix(":requirements").partition("/versions/")
        if version:
            return {"pypi": {"dependencies": data[name][version]}}
        return {"versions": [{"versionKey": {"version": v}} for v in data[name]]}

    finding = bad("top 1.0.0")
    finding.package.ecosystem = "PyPI"
    result = find_parent_updates([finding], [], fetch, lambda p: [])[0].updates[0]

    assert (result.state, result.target) == ("update", "2.0.0")


def test_optional_peers_are_not_installed_so_they_do_not_count():
    packages = {"bad": VERSIONS, "top": {"1.0.0": {"bad": "1.0.0"}, "2.0.0": {}}}
    plain = registry(packages)

    def fetch(url):
        answer = plain(url)
        if url.endswith("/top/versions/2.0.0:requirements"):
            answer["npm"]["dependencies"] |= {
                "peerDependencies": [{"name": "bad", "requirement": "1.0.0"}],
                "peerDependencyMetadata": [{"name": "bad", "optional": True}],
            }
        return answer

    result = find_parent_updates([bad("top 1.0.0")], [], fetch, lambda p: [])[0].updates[0]

    assert (result.state, result.target) == ("update", "2.0.0")


def test_a_release_too_new_to_be_known_does_not_hide_an_older_one_that_works():
    result = update({
        "bad": VERSIONS,
        "top": {"1.0.0": {"bad": "1.0.0"}, "2.0.0": {"bad": "1.1.0"}, "3.0.0": {"gone": "^1"}},
    })  # fmt: skip

    assert (result.state, result.target) == ("update", "2.0.0")


def test_unknown_when_only_a_release_that_cannot_be_judged_might_help():
    result = update({
        "bad": VERSIONS,
        "top": {"1.0.0": {"bad": "1.0.0"}, "2.0.0": {"bad": "1.0.0"}, "3.0.0": {"gone": "^1"}},
    })  # fmt: skip

    assert (result.state, result.target) == ("unknown", None)
