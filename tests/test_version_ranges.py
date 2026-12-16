import pytest

from vulntracer.dependencies.version_ranges import BadRange, allows, choose


@pytest.mark.parametrize(
    ("ecosystem", "requirement", "yes", "no"),
    [
        ("npm", "^1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0", "2.0.0-beta.1"]),
        ("npm", "^0.2.3", ["0.2.9"], ["0.3.0"]),
        ("npm", "^0.0.3", ["0.0.3"], ["0.0.4"]),
        ("npm", "^0", ["0.9.0"], ["1.0.0"]),
        ("npm", "~1.2.3", ["1.2.9"], ["1.3.0"]),
        ("npm", "~1", ["1.9.0"], ["2.0.0"]),
        ("npm", "1.2.3", ["1.2.3"], ["1.2.4"]),
        ("npm", "1.2", ["1.2.9"], ["1.3.0"]),
        ("npm", "1.x", ["1.9.0"], ["2.0.0"]),
        ("npm", "2 || ^4.1", ["2.5.0", "4.2.0"], ["3.0.0", "4.0.0"]),
        ("npm", ">=1.2 <2", ["1.2.0"], ["1.1.0", "2.0.0"]),
        ("npm", ">= 1.2.0, < 2", ["1.5.0"], ["2.0.0"]),
        ("npm", "1.2.3 - 2.3", ["1.2.3", "2.3.9"], ["2.4.0"]),
        ("npm", ">1.2", ["1.3.0"], ["1.2.5"]),
        ("npm", "<=1.2", ["1.2.5"], ["1.3.0"]),
        ("npm", "*", ["9.0.0"], ["9.0.0-rc.1"]),
        ("npm", "", ["9.0.0"], []),
        ("npm", "^1.0.0-rc.1", ["1.0.0-rc.2", "1.1.0"], ["1.1.0-rc.1"]),
        ("crates.io", "1.2", ["1.9.0"], ["2.0.0", "1.1.0"]),
        ("crates.io", "=1.2.3", ["1.2.3"], ["1.2.4"]),
        ("crates.io", ">=0.5, <0.7", ["0.6.1"], ["0.7.0"]),
        ("RubyGems", "~> 1.2.3", ["1.2.9"], ["1.3.0"]),
        ("RubyGems", "~> 1.2", ["1.9"], ["2.0"]),
        ("RubyGems", ">= 1.3.0, != 1.4.0", ["1.5"], ["1.4.0", "1.2"]),
        ("RubyGems", "= 6.0.0", ["6.0.0"], ["6.0.1"]),
        ("Packagist", "~1.2", ["1.9.0"], ["2.0.0"]),
        ("Packagist", "^2.5|^3", ["v2.6.0", "v3.1.0"], ["v2.4.0", "v4.0.0"]),
        ("Packagist", ">=2.2,<2.3-dev", ["2.2.9"], ["2.3.0"]),
        ("Packagist", "2.1.*", ["2.1.7"], ["2.2.0"]),
        ("PyPI", "<1.24,>=1.21.1", ["1.23"], ["1.24", "1.21"]),
        ("PyPI", "", ["5.0"], []),
        ("NuGet", "2.0.0", ["2.0.0", "3.0.0"], ["1.9.0"]),
        ("NuGet", "[1.0.0, 2.0.0)", ["1.5.0"], ["2.0.0"]),
        ("NuGet", "(1.0.0, ]", ["1.5.0"], ["1.0.0"]),
        ("NuGet", "[1.0.0]", ["1.0.0"], ["1.0.1"]),
    ],
)
def test_ranges(ecosystem, requirement, yes, no):
    assert [v for v in yes + no if allows(requirement, v, ecosystem)] == yes


@pytest.mark.parametrize(
    "requirement", ["git+https://x/y.git", "next", "file:../x", "github:a/b", ">=", "^"]
)
def test_what_is_not_a_range_is_refused_rather_than_guessed(requirement):
    with pytest.raises(BadRange):
        allows(requirement, "1.0.0", "npm")


def test_package_managers_take_the_newest_and_nuget_the_oldest():
    versions = ["1.10.0", "1.2.0", "2.0.0", "1.9.0"]

    assert choose(versions, "^1.2", "npm") == "1.10.0"
    assert choose(versions, "1.2.0", "NuGet") == "1.2.0"
    assert choose(versions, "^3", "npm") is None
