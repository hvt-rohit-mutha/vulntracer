"""Find newer releases through deps.dev, one service for several ecosystems."""

from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from functools import cmp_to_key
from typing import Any, NamedTuple
from urllib.parse import quote

from ..dependencies.versions import change_size, compare, is_newer, is_pre_release
from ..models import Outdated, Package
from .http_cache import Fetch, LookupFailed

SYSTEMS = {
    "npm": "npm",
    "PyPI": "pypi",
    "Maven": "maven",
    "Go": "go",
    "crates.io": "cargo",
    "NuGet": "nuget",
    "RubyGems": "rubygems",
}


class OutdatedResult(NamedTuple):
    outdated: list[Outdated]
    unchecked: list[Package]


def find_outdated(packages: Iterable[Package], fetch: Fetch) -> OutdatedResult:
    """Check the packages the project asked for itself. Others follow when those are updated."""
    direct = [p for p in packages if p.direct]

    def check(package: Package) -> Outdated | None | LookupFailed:
        try:
            return _check(package, fetch)
        except LookupFailed as error:
            return error

    with ThreadPoolExecutor(max_workers=12) as pool:
        answers = list(pool.map(check, direct))
    return OutdatedResult(
        outdated=[a for a in answers if isinstance(a, Outdated)],
        unchecked=[p for p, a in zip(direct, answers, strict=True) if isinstance(a, LookupFailed)],
    )


def _check(package: Package, fetch: Fetch) -> Outdated | None:
    system = SYSTEMS.get(package.ecosystem)
    if system is None:
        raise LookupFailed(f"no version service for {package.ecosystem}")
    data = fetch(
        f"https://api.deps.dev/v3/systems/{system}/packages/{quote(package.name, safe='')}"
    )
    if not data or not data.get("versions"):
        raise LookupFailed("unknown package")

    versions: list[dict[str, Any]] = data["versions"]
    latest = _latest(versions)
    deprecated = any(
        v.get("isDeprecated") and compare(v["versionKey"]["version"], package.version) == 0
        for v in versions
    )
    newer = latest is not None and is_newer(latest, than=package.version)
    if not newer and not deprecated:
        return None
    latest = latest or package.version
    return Outdated(
        package=package,
        latest=latest,
        change=change_size(package.version, latest),
        deprecated=deprecated,
    )


def _latest(versions: list[dict[str, Any]]) -> str | None:
    default = next((v["versionKey"]["version"] for v in versions if v.get("isDefault")), None)
    if default and not is_pre_release(default):
        return str(default)
    names = [v["versionKey"]["version"] for v in versions if not v.get("isDeprecated")]
    stable = [n for n in names if not is_pre_release(n)]
    return max(stable, key=cmp_to_key(compare)) if stable else None
