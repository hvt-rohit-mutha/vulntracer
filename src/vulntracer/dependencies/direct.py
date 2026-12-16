"""Work out which packages the project asked for itself, and what brought in the others."""

import json
import re
import tomllib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from ..models import Package
from .lockfile_graph import Graph, Names, Unknown, normal, read_graph, read_text


def mark_direct(packages: Iterable[Package], root: Path) -> None:
    known: dict[str, tuple[Names | None, Graph | None]] = {}
    for package in packages:
        key = (normal(package.name, package.ecosystem), package.version)
        answers: list[bool | None] = []
        parents: set[str] = set()
        for location in package.locations:
            if location not in known:
                names = _direct_names(root / location, package.ecosystem)
                graph = read_graph(root / location, names, package.ecosystem)
                known[location] = names, graph
            names, graph = known[location]
            if graph and key in graph.parents:
                answers.append(key in graph.direct)
                parents |= graph.parents[key]
            else:
                answers.append(_is_direct(package, names))
        if True in answers:
            package.direct = True
        else:
            package.brought_in_by = sorted(parents)
            if answers and None not in answers:
                package.direct = False


def _is_direct(package: Package, names: Names | None) -> bool | None:
    if package.estimated:
        return False
    if names is None:
        return None
    if ("*", None) in names:
        return True
    name = normal(package.name, package.ecosystem)
    return (name, None) in names or (name, package.version) in names


def _direct_names(lockfile: Path, ecosystem: str) -> Names | None:
    name = lockfile.name
    reader = _READERS.get(name)
    if reader is None and re.fullmatch(r".*requirements.*\.txt", name):
        reader = _requirements
    if reader is None:
        return None
    try:
        found = [n if isinstance(n, tuple) else (n, None) for n in reader(lockfile)]
        return {(normal(name, ecosystem), version) for name, version in found}
    except (Unknown, OSError, ValueError, AttributeError, TypeError):
        return None


def _npm(lockfile: Path) -> Iterable[str | tuple[str, str | None]]:
    if (lockfile.parent / "pnpm-workspace.yaml").exists():
        raise Unknown
    data = json.loads(read_text(lockfile.parent / "package.json"))
    if "workspaces" in data:
        raise Unknown
    keys = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
    names = [name for key in keys for name in data.get(key, {})]
    if lockfile.suffix != ".json" or not lockfile.exists():
        return names
    installed = json.loads(read_text(lockfile)).get("packages", {})
    entries = [(name, installed.get(f"node_modules/{name}", {})) for name in names]
    return [(entry.get("name", name), entry.get("version")) for name, entry in entries]


def _requirement_name(text: str) -> str:
    match = re.match(r"\s*([A-Za-z0-9][\w.-]*)", text)
    if not match:
        raise Unknown
    return match[1]


def _pyproject(lockfile: Path) -> Iterable[str]:
    data = tomllib.loads(read_text(lockfile.parent / "pyproject.toml"))
    tool: dict[str, Any] = data.get("tool", {})
    if "workspace" in tool.get("uv", {}):
        raise Unknown
    project: dict[str, Any] = data.get("project", {})
    lists = [
        project.get("dependencies", []),
        *project.get("optional-dependencies", {}).values(),
        *data.get("dependency-groups", {}).values(),
        tool.get("uv", {}).get("dev-dependencies", []),
    ]
    names = [_requirement_name(r) for items in lists for r in items if isinstance(r, str)]
    poetry = tool.get("poetry", {})
    tables = [poetry.get("dependencies", {}), poetry.get("dev-dependencies", {})]
    tables += [g.get("dependencies", {}) for g in poetry.get("group", {}).values()]
    return names + [name for table in tables for name in table]


def _pipfile(lockfile: Path) -> Iterable[str]:
    data = tomllib.loads(read_text(lockfile.parent / "Pipfile"))
    return [*data.get("packages", {}), *data.get("dev-packages", {})]


def _requirements(lockfile: Path) -> Iterable[str]:
    if re.search(r"#\s+via\b", read_text(lockfile)):  # written by pip-compile: lists everything
        raise Unknown
    return ["*"]


def _go(lockfile: Path) -> Iterable[str]:
    lines = [
        line for line in read_text(lockfile).splitlines() if not line.rstrip().endswith("indirect")
    ]
    pattern = re.compile(r"^\s*(?:require\s+)?([^\s()]+\.[^\s()]+)\s+v\d")
    return [m[1] for line in lines if (m := pattern.match(line))]


def _cargo(lockfile: Path) -> Iterable[str]:
    data = tomllib.loads(read_text(lockfile.parent / "Cargo.toml"))
    if "workspace" in data:
        raise Unknown
    tables = [data, *data.get("target", {}).values()]
    keys = ("dependencies", "dev-dependencies", "build-dependencies")
    names = []
    for table in tables:
        for key in keys:
            for name, spec in table.get(key, {}).items():
                names.append(spec.get("package", name) if isinstance(spec, dict) else name)
    return names


def _composer(lockfile: Path) -> Iterable[str]:
    data = json.loads(read_text(lockfile.parent / "composer.json"))
    return [*data.get("require", {}), *data.get("require-dev", {})]


def _gemfile(lockfile: Path) -> Iterable[str]:
    section = re.search(r"^DEPENDENCIES\n((?:[ \t]+.*\n?)+)", read_text(lockfile), re.MULTILINE)
    if not section:
        raise Unknown
    return [line.split()[0].rstrip("!") for line in section[1].splitlines() if line.strip()]


_READERS: dict[str, Callable[[Path], Iterable[str | tuple[str, str | None]]]] = {
    "package-lock.json": _npm,
    "npm-shrinkwrap.json": _npm,
    "yarn.lock": _npm,
    "pnpm-lock.yaml": _npm,
    "bun.lock": _npm,
    "uv.lock": _pyproject,
    "poetry.lock": _pyproject,
    "pdm.lock": _pyproject,
    "pylock.toml": _pyproject,
    "Pipfile.lock": _pipfile,
    "pom.xml": lambda _: ["*"],
    "go.mod": _go,
    "Cargo.lock": _cargo,
    "composer.lock": _composer,
    "Gemfile.lock": _gemfile,
    "gems.locked": _gemfile,
}
