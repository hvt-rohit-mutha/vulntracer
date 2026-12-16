"""Find which version of a parent package stops bringing in a vulnerable one.

No service answers this for every ecosystem, so it is worked out: start at a version of the
parent, take for each range the version a fresh install would take, and look whether a vulnerable
version turns up anywhere below. If a part that matters is unknown, so is the answer.
"""

import re
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from functools import cmp_to_key
from typing import Any, NamedTuple
from urllib.parse import quote

from ..dependencies.lockfile_graph import normal
from ..dependencies.version_ranges import BadRange, choose
from ..dependencies.versions import compare, is_newer, is_pre_release
from ..lookups.http_cache import Fetch, LookupFailed
from ..lookups.newer_versions import SYSTEMS
from ..models import Finding, Package, ParentCheck, ParentUpdate, TargetCheck
from .updates import affects, best_target, group_by_package

Find = Callable[[list[Package]], list[Finding]]
"""Returns the known problems of these package versions."""

_Key = tuple[str, str, str]
_MAX_TREE = 3000
_LATEST = 5
"""How many of the latest versions to try before giving up."""


class _Need(NamedTuple):
    name: str
    requirement: str
    extras: frozenset[str] = frozenset()
    """Python: the optional parts asked for, as in name[extra]."""
    only_for: str = ""
    """Python: needed only when this optional part of the package was asked for."""


class _Release(NamedTuple):
    needs: list[_Need]
    inside: list[tuple[str, str]]
    """Copies of other packages shipped inside this one, as name and version."""


class _Registry:
    """What each version of a package needs. Remembers every answer, also the failed ones."""

    def __init__(self, ecosystem: str, fetch: Fetch, used: set[str], deadline: float) -> None:
        self._ecosystem = ecosystem
        self._fetch = fetch
        self._used = used
        self._deadline = deadline
        self._memory: dict[tuple[str, ...], Any] = {}

    def _remember(self, key: tuple[str, ...], work: Callable[[], Any]) -> Any:
        if key not in self._memory:
            if time.monotonic() > self._deadline:
                raise LookupFailed("out of time")
            try:
                self._memory[key] = work()
            except (LookupFailed, BadRange) as error:
                self._memory[key] = LookupFailed(str(error))
            except (LookupError, TypeError, AttributeError, ValueError) as error:
                self._memory[key] = LookupFailed(f"unexpected answer: {error}")
        answer = self._memory[key]
        if isinstance(answer, LookupFailed):
            raise answer
        return answer

    def versions(self, name: str) -> dict[str, bool]:
        """Every published version, and whether it is deprecated."""
        answer: dict[str, bool] = self._remember(("versions", name), lambda: self._versions(name))
        return answer

    def release(self, name: str, version: str) -> _Release:
        key = ("release", name, version)
        answer: _Release = self._remember(key, lambda: self._release(name, version))
        return answer

    def pick(self, name: str, requirement: str) -> str:
        """The version a fresh install would take. Deprecated ones only if nothing else fits."""

        def work() -> str:
            versions = self.versions(name)
            current = [v for v, deprecated in versions.items() if not deprecated]
            for options in (current, list(versions)):
                if found := choose(options, requirement, self._ecosystem):
                    return found
            raise LookupFailed(f"no version of {name} fits {requirement}")

        answer: str = self._remember(("pick", name, requirement), work)
        return answer

    def _ask(self, name: str, suffix: str = "") -> Any:
        names = [name]
        if self._ecosystem == "crates.io":  # a_b and a-b are one crate, with one right spelling
            names += [n for n in (name.replace("_", "-"), name.replace("-", "_")) if n != name]
        for spelling in names:
            if (data := self._fetch(self._url(spelling) + suffix)) is not None:
                return data
        raise LookupFailed(f"{name} is not known")

    def _url(self, name: str) -> str:
        if self._ecosystem == "Packagist":
            return f"https://repo.packagist.org/p2/{quote(name.lower(), safe='/')}.json"
        system = SYSTEMS.get(self._ecosystem)
        if system is None:
            raise LookupFailed(f"no version service for {self._ecosystem}")
        if self._ecosystem in ("PyPI", "NuGet"):
            name = normal(name, self._ecosystem)
        return f"https://api.deps.dev/v3/systems/{system}/packages/{quote(name, safe='')}"

    def _versions(self, name: str) -> dict[str, bool]:
        if self._ecosystem == "Packagist":
            return dict.fromkeys(self._php(name), False)
        found = self._ask(name).get("versions")
        if not found:
            raise LookupFailed(f"{name} has no versions")
        return {v["versionKey"]["version"]: bool(v.get("isDeprecated")) for v in found}

    def _release(self, name: str, version: str) -> _Release:
        if self._ecosystem == "Packagist":
            return _Release(self._php(name)[version], [])
        suffix = f"/versions/{quote(version, safe='')}:requirements"
        data = self._ask(name, suffix)[SYSTEMS[self._ecosystem]]
        return _READERS[self._ecosystem](data, self._used)

    def _php(self, name: str) -> dict[str, list[_Need]]:
        answer: dict[str, list[_Need]] = self._remember(("php", name), lambda: self._php_all(name))
        return answer

    def _php_all(self, name: str) -> dict[str, list[_Need]]:
        data = self._ask(name)
        releases: dict[str, list[_Need]] = {}
        full: dict[str, Any] = {}
        for entry in data["packages"][name.lower()]:
            full = full | entry if data.get("minified") else entry  # only what differs is listed
            needs = full.get("require")
            if not isinstance(needs, dict):
                needs = {}
            # Names without a vendor are PHP itself and its extensions.
            releases[full["version"]] = [_Need(n, r) for n, r in needs.items() if "/" in n]
        return releases


def _npm(data: dict[str, Any], _: set[str]) -> _Release:
    inside = [(copy["name"], copy["version"]) for copy in data.get("bundled") or []]
    left_out = {name for name, _ in inside}
    listed = data["dependencies"]
    optional = {m["name"] for m in listed.get("peerDependencyMetadata") or [] if m.get("optional")}
    needs = []
    for kind in ("dependencies", "optionalDependencies", "peerDependencies"):
        for item in listed.get(kind) or []:
            name, requirement = item["name"], item["requirement"]
            if name in left_out or (kind == "peerDependencies" and name in optional):
                continue
            if match := re.fullmatch(r"npm:(@?[^@]+)(?:@(.*))?", requirement):
                name, requirement = match[1], match[2] or ""
            needs.append(_Need(name, requirement))
    return _Release(needs, inside)


def _pypi(data: dict[str, Any], _: set[str]) -> _Release:
    """Conditions on the platform or Python version are ignored, so nothing is missed."""
    needs = []
    for item in data.get("dependencies") or []:
        extras = frozenset(e.strip() for e in (item.get("extras") or "").split(",") if e.strip())
        marker = item.get("environmentMarker") or ""
        for only_for in re.findall(r"extra\s*==\s*['\"]([^'\"]+)", marker) or [""]:
            specifier = item.get("versionSpecifier") or ""
            needs.append(_Need(item["projectName"], specifier, extras, only_for))
    return _Release(needs, [])


def _cargo(data: dict[str, Any], used: set[str]) -> _Release:
    """Features are not followed: an optional crate counts if the project has it today."""
    needs = [
        _Need(item["name"], item["requirement"])
        for item in data.get("dependencies") or []
        if item.get("kind") != "dev"
        and (not item.get("optional") or normal(item["name"], "crates.io") in used)
    ]
    return _Release(needs, [])


def _ruby(data: dict[str, Any], _: set[str]) -> _Release:
    items = data.get("runtimeDependencies") or []
    return _Release([_Need(item["name"], item["requirement"]) for item in items], [])


def _nuget(data: dict[str, Any], _: set[str]) -> _Release:
    """All target frameworks count, so nothing is missed."""
    needs = {
        _Need(item["name"], item.get("requirement") or "")
        for group in data.get("dependencyGroups") or []
        for item in group.get("dependencies") or []
    }
    return _Release(sorted(needs, key=lambda need: need[:2]), [])


_READERS: dict[str, Callable[[dict[str, Any], set[str]], _Release]] = {
    "npm": _npm,
    "PyPI": _pypi,
    "crates.io": _cargo,
    "RubyGems": _ruby,
    "NuGet": _nuget,
}


class _Search:
    """One parent of one vulnerable package."""

    def __init__(self, registry: _Registry, findings: list[Finding], parent: str) -> None:
        self.name, self.version = parent.rsplit(" ", 1)
        self.package = findings[0].package
        self._registry = registry
        self._findings = findings
        self._clean: dict[str, bool | None] = {}

    def run(self, floor: str | None) -> ParentUpdate:
        """The lowest version, not older than the floor, that no longer brings in the problem."""
        answer = ParentUpdate(name=self.name, version=self.version, state="unknown")
        if not all(f.affected for f in self._findings):
            return answer  # the advisory lists single versions, so others cannot be judged
        try:
            versions = self._registry.versions(self.name)
        except LookupFailed:
            return answer
        current = next((v for v in versions if compare(v, self.version) == 0), self.version)
        if floor is None and self._is_clean(current):
            answer.state = "refresh"
            return answer

        newer = sorted(
            (v for v, deprecated in versions.items() if not deprecated and self._fits(v, floor)),
            key=cmp_to_key(compare),
        )
        answer.newest = newer[-1] if newer else self.version
        if not newer:
            answer.state = "none" if self._is_clean(current) is False else "unknown"
            return answer
        # The newest release can need something so new that the data service lacks it.
        latest = newer[: -_LATEST - 1 : -1]
        known = next((v for v in latest if self._is_clean(v) is not None), None)
        if known is None or not self._is_clean(known):
            answer.state = "none" if known == newer[-1] else "unknown"
            return answer

        low, high = 0, newer.index(known)  # newer[high] always works
        while low < high:
            middle = (low + high) // 2
            if self._is_clean(newer[middle]):
                high = middle
            else:
                low = middle + 1
        answer.state, answer.target = "update", newer[high]
        return answer

    def _fits(self, version: str, floor: str | None) -> bool:
        if is_pre_release(version) or not is_newer(version, than=self.version):
            return False
        return floor is None or compare(version, floor) >= 0

    def _is_clean(self, version: str) -> bool | None:
        """Whether nothing below this version is vulnerable. None if that cannot be told."""
        if version not in self._clean:
            self._clean[version] = self._walk(version)
        return self._clean[version]

    def _walk(self, version: str) -> bool | None:
        start: tuple[str, str, frozenset[str]] = (self.name, version, frozenset())
        seen, todo = {start}, [start]
        complete = True
        while todo:
            name, at, extras = todo.pop()
            try:
                release = self._registry.release(name, at)
            except LookupFailed:
                complete = False
                continue
            if any(self._is_bad(*copy) for copy in release.inside):
                return False
            for need in release.needs:
                if need.only_for and need.only_for not in extras:
                    continue
                try:
                    picked = self._registry.pick(need.name, need.requirement)
                except LookupFailed:
                    complete = False
                    continue
                if self._is_bad(need.name, picked):
                    return False
                node = (need.name, picked, need.extras)
                if node not in seen:
                    seen.add(node)
                    todo.append(node)
            if len(seen) > _MAX_TREE:
                return None
        return True if complete else None

    def _is_bad(self, name: str, version: str) -> bool:
        ecosystem = self.package.ecosystem
        if normal(name, ecosystem) != normal(self.package.name, ecosystem):
            return False
        return any(affects(finding, version) for finding in self._findings)


def find_parent_updates(
    findings: Iterable[Finding],
    targets: Iterable[TargetCheck],
    fetch: Fetch,
    find: Find,
    *,
    used: Iterable[Package] = (),
    seconds: float = 180,
) -> list[ParentCheck]:
    """Answer for every indirect package with a known parent. Proposed versions are checked too."""
    findings = list(findings)
    searches = _searches(findings, fetch, used, time.monotonic() + seconds)
    own = {t.package.key: t.target for t in targets}
    floors = [own.get((s.package.ecosystem, s.name, s.version)) for s in searches]

    with ThreadPoolExecutor(max_workers=16) as pool:
        updates = list(pool.map(_Search.run, searches, floors))
        pending = [i for i, update in enumerate(updates) if update.target]
        while pending:
            problems = _problems([(searches[i], updates[i]) for i in pending], find)
            again = []
            for i in pending:
                found = problems.get(_key(searches[i], updates[i]), [])
                updates[i].remaining = _new_problems(found, searches[i], findings)
                if better := best_target(found, updates[i].target or ""):
                    floors[i] = better
                    again.append(i)
            # If nothing better works, the earlier answer stays, with its problems named.
            retried = list(pool.map(lambda i: searches[i].run(floors[i]), again))
            pending = [i for i, update in zip(again, retried, strict=True) if update.target]
            for i, update in zip(again, retried, strict=True):
                if update.target:
                    updates[i] = update

    answers: dict[_Key, ParentCheck] = {}
    for search, update in zip(searches, updates, strict=True):
        answer = ParentCheck(package=search.package, updates=[])
        answers.setdefault(search.package.key, answer).updates.append(update)
    return list(answers.values())


def _searches(
    findings: list[Finding], fetch: Fetch, used: Iterable[Package], deadline: float
) -> list[_Search]:
    names: dict[str, set[str]] = {}
    for package in used:
        names.setdefault(package.ecosystem, set()).add(normal(package.name, package.ecosystem))
    registries: dict[str, _Registry] = {}
    searches = []
    for group in group_by_package(findings).values():
        kind = group[0].package.ecosystem
        if kind not in registries:
            registries[kind] = _Registry(kind, fetch, names.get(kind, set()), deadline)
        parents = group[0].package.brought_in_by
        searches += [_Search(registries[kind], group, parent) for parent in parents]
    return searches


def _key(search: _Search, update: ParentUpdate) -> _Key:
    ecosystem = search.package.ecosystem
    return ecosystem, normal(search.name, ecosystem), update.target or ""


def _problems(
    proposed: list[tuple[_Search, ParentUpdate]], find: Find
) -> dict[_Key, list[Finding]]:
    packages = {
        _key(s, u): Package(name=s.name, version=u.target or "", ecosystem=s.package.ecosystem)
        for s, u in proposed
    }
    problems: dict[_Key, list[Finding]] = {}
    for finding in find(list(packages.values())):
        ecosystem, name, version = finding.package.key
        for key in packages:
            same = key[:2] == (ecosystem, normal(name, ecosystem))
            if same and compare(key[2], version) == 0:
                problems.setdefault(key, []).append(finding)
    return problems


def _new_problems(problems: list[Finding], search: _Search, findings: list[Finding]) -> list[str]:
    """Problems of the proposed version that the project does not have today."""
    parent = (search.package.ecosystem, search.name)
    today = {
        advisory
        for f in findings
        if (f.package.ecosystem, f.package.name) == parent
        for advisory in f.advisory_ids
    }
    return [p.advisory_ids[0] for p in problems if today.isdisjoint(p.advisory_ids)]
