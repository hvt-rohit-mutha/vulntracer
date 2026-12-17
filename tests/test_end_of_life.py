from datetime import date, timedelta

import pytest

from vulntracer.lookups.end_of_life import check_eol, discover_runtimes
from vulntracer.lookups.http_cache import LookupFailed
from vulntracer.models import Package

TODAY = date(2026, 12, 16)


@pytest.mark.parametrize(
    ("path", "content", "product", "version"),
    [
        (".nvmrc", "v18.2.0\n", "nodejs", "18.2.0"),
        (".node-version", "20", "nodejs", "20"),
        (".python-version", "3.8.10\n", "python", "3.8.10"),
        ("runtime.txt", "python-3.9.1", "python", "3.9.1"),
        (".ruby-version", "ruby-2.7.1", "ruby", "2.7.1"),
        (".tool-versions", "nodejs 16.1.0\njava temurin-17\n", "nodejs", "16.1.0"),
        ("Dockerfile", "FROM --platform=linux/amd64 node:16-alpine AS x", "nodejs", "16"),
        ("docker/Dockerfile.dev", "from docker.io/library/python:3.8.1-slim", "python", "3.8.1"),
        ("Dockerfile", "FROM mcr.microsoft.com/dotnet/sdk:6.0", "dotnet", "6.0"),
        ("src/App.csproj", "<TargetFramework>net6.0</TargetFramework>", "dotnet", "6.0"),
        ("global.json", '{"sdk": {"version": "8.0.100"}}', "dotnet", "8.0.100"),
    ],
)
def test_finds_the_runtime_version(tmp_path, path, content, product, version):
    file = tmp_path / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(content)

    assert [(r.product, r.version, r.location) for r in discover_runtimes(tmp_path)] == [
        (product, version, path)
    ]


@pytest.mark.parametrize("content", ["lts/*", "", "node", "system"])
def test_ignores_versions_that_are_not_numbers(tmp_path, content):
    (tmp_path / ".nvmrc").write_text(content)

    assert discover_runtimes(tmp_path) == []


def test_does_not_look_inside_installed_packages(tmp_path):
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / ".nvmrc").write_text("10")

    assert discover_runtimes(tmp_path) == []


def product(*releases):
    return {
        "result": {
            "label": "Node.js",
            "releases": [{"name": n, "isEol": e, "eolFrom": d} for n, e, d in releases],
        }
    }


NODE = product(("24", False, "2028-04-30"), ("20", False, "2027-01-30"), ("18", True, "2025-04-30"))


def check(tmp_path, version, data=NODE):
    (tmp_path / ".nvmrc").write_text(version)
    return check_eol(discover_runtimes(tmp_path), [], lambda url: data, today=TODAY)


def test_reports_an_end_of_life_runtime(tmp_path):
    item = check(tmp_path, "18.2.0").items[0]

    assert (item.label, item.version, item.ended, str(item.date)) == (
        "Node.js", "18.2.0", True, "2025-04-30",
    )  # fmt: skip


def test_warns_when_support_ends_within_90_days(tmp_path):
    item = check(tmp_path, "20").items[0]

    assert not item.ended
    assert str(item.date) == "2027-01-30"


def test_warns_when_support_ends_within_6_months(tmp_path):
    data = product(("24", False, "2028-04-30"), ("22", False, str(TODAY + timedelta(days=170))))

    assert not check(tmp_path, "22", data).items[0].ended


def test_support_ending_after_6_months_is_not_reported(tmp_path):
    data = product(("24", False, "2028-04-30"), ("22", False, str(TODAY + timedelta(days=200))))

    assert check(tmp_path, "22", data).items == []


def test_names_the_newest_supported_release_to_move_to(tmp_path):
    assert check(tmp_path, "18").items[0].supported == "24"


def test_prefers_the_newest_long_term_release_when_there_are_some(tmp_path):
    data = product(
        ("25", False, "2026-06-01"), ("24", False, "2028-04-30"), ("18", True, "2025-04-30")
    )
    data["result"]["releases"][1]["isLts"] = True
    data["result"]["releases"][0]["isLts"] = False

    assert check(tmp_path, "18", data).items[0].supported == "24"


def test_no_supported_release_is_named_when_every_one_has_ended(tmp_path):
    data = product(("18", True, "2025-04-30"))

    assert check(tmp_path, "18", data).items[0].supported is None


def test_a_supported_runtime_is_not_reported(tmp_path):
    assert check(tmp_path, "24").items == []


def test_version_1_does_not_match_release_18(tmp_path):
    assert check(tmp_path, "1").items == []


def test_the_most_specific_release_wins(tmp_path):
    data = product(("3", True, "2020-01-01"), ("3.13", False, "2029-10-31"))

    assert check(tmp_path, "3.13.1", data).items == []


def test_checks_frameworks_among_the_packages():
    django = Package(name="Django", version="3.2.1", ecosystem="PyPI", locations=["a/uv.lock"])
    data = product(("3.2", True, "2024-04-01"))
    result = check_eol([], [django], lambda url: data, today=TODAY)

    assert result.items[0].location == "a/uv.lock"


def test_a_failed_lookup_is_named_not_hidden(tmp_path):
    (tmp_path / ".nvmrc").write_text("18")

    def fetch(url):
        raise LookupFailed("down")

    assert check_eol(discover_runtimes(tmp_path), [], fetch, today=TODAY).unchecked == ["nodejs"]
