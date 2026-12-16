from vulntracer.lookups.http_cache import LookupFailed
from vulntracer.lookups.newer_versions import find_outdated
from vulntracer.models import Package


def package(name="a", version="1.0.0", ecosystem="npm", **extra):
    return Package(name=name, version=version, ecosystem=ecosystem, **({"direct": True} | extra))


def answer(*versions, default=None, deprecated=()):
    return {
        "versions": [
            {
                "versionKey": {"version": v},
                "isDefault": v == default,
                "isDeprecated": v in deprecated,
            }
            for v in versions
        ]
    }


def test_reports_a_newer_release():
    result = find_outdated([package()], lambda url: answer("1.0.0", "2.1.0", default="2.1.0"))

    assert [(o.package.name, o.latest, o.change) for o in result.outdated] == [
        ("a", "2.1.0", "major")
    ]


def test_up_to_date_packages_are_not_reported():
    result = find_outdated([package()], lambda url: answer("1.0.0", default="1.0.0"))

    assert result.outdated == []


def test_never_recommends_a_pre_release():
    result = find_outdated([package()], lambda url: answer("1.0.0", "1.1.0", "2.0.0-rc.1"))

    assert result.outdated[0].latest == "1.1.0"


def test_a_deprecated_version_is_reported_even_if_it_is_the_latest():
    result = find_outdated(
        [package()], lambda url: answer("1.0.0", default="1.0.0", deprecated=["1.0.0"])
    )

    assert result.outdated[0].deprecated


def test_only_direct_packages_are_looked_up():
    asked = []

    def fetch(url):
        asked.append(url)
        return answer("1.0.0")

    find_outdated([package("a"), package("b", direct=False), package("c", direct=None)], fetch)

    assert len(asked) == 1


def test_scoped_names_are_escaped():
    asked = []
    find_outdated([package("@s/n")], lambda url: asked.append(url))

    assert asked == ["https://api.deps.dev/v3/systems/npm/packages/%40s%2Fn"]


def test_packages_that_could_not_be_checked_are_named():
    def fetch(url):
        if url.endswith("/down"):
            raise LookupFailed("timeout")
        return None

    result = find_outdated(
        [package("down"), package("private"), package("x", ecosystem="Packagist")], fetch
    )

    assert sorted(p.name for p in result.unchecked) == ["down", "private", "x"]
