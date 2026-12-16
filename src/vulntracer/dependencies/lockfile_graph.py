"""Read from lockfiles which package needs which, to name what brings in an indirect package."""

import json
import re
import tomllib
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any, NamedTuple

_MAX_BYTES = 5_000_000

# A name, and the exact version when the lockfile tells which of several is the direct one.
Names = set[tuple[str, str | None]]
Json = dict[str, Any]


class Unknown(Exception):
    """The files do not say, so do not guess."""


class Graph(NamedTuple):
    direct: set[tuple[str, str]]
    """Name and version of each package that the project asks for itself."""
    parents: dict[tuple[str, str], set[str]]
    """For every package in the lockfile: the direct packages that bring it in."""


class _Node(NamedTuple):
    name: str
    version: str
    needs: list[str]


class _Entry(NamedTuple):
    """A package in a lockfile that refers to other packages by name."""

    name: str
    version: str
    needs: list[tuple[str, str | None]]
    own: bool = False
    """Part of the project itself, so what it needs is direct."""


def normal(name: str, ecosystem: str) -> str:
    """The form to compare names in. On npm, object.assign and object-assign are two packages."""
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    if ecosystem == "crates.io":
        return name.lower().replace("_", "-")
    return name.lower() if ecosystem in ("NuGet", "Packagist") else name


def read_text(path: Path) -> str:
    if path.stat().st_size > _MAX_BYTES:
        raise Unknown
    return path.read_text(encoding="utf-8", errors="replace")


def read_graph(lockfile: Path, direct: Names | None, ecosystem: str) -> Graph | None:
    """Return None if this kind of lockfile does not hold the links, or cannot be read."""
    reader = _READERS.get(lockfile.name)
    if reader is None:
        return None
    try:
        nodes, roots = reader(lockfile, direct or set())
        return _follow(nodes, roots, ecosystem) if roots else None
    except (Unknown, OSError, ValueError, LookupError, AttributeError, TypeError, RecursionError):
        return None


def _follow(nodes: dict[str, _Node], roots: set[str], ecosystem: str) -> Graph:
    """Walk down from each direct package, stopping at others: those are nearer to what follows."""
    ids = {key: (normal(node.name, ecosystem), node.version) for key, node in nodes.items()}
    parents: dict[tuple[str, str], set[str]] = {i: set() for i in ids.values()}
    for root in roots:
        seen, todo = {root}, [root]
        while todo:
            for key in nodes[todo.pop()].needs:
                if key not in seen and key not in roots:
                    seen.add(key)
                    todo.append(key)
                    parents[ids[key]].add(f"{nodes[root].name} {nodes[root].version}")
    return Graph({ids[root] for root in roots}, parents)


_Nodes = tuple[dict[str, _Node], set[str]]


def _link(entries: Iterable[_Entry], direct: Names, ecosystem: str) -> _Nodes:
    """Turn references by name into links. Own packages decide what is direct, if there are any."""
    entries = list(entries)
    by_name: dict[str, list[str]] = {}
    for number, entry in enumerate(entries):
        if not entry.own:
            by_name.setdefault(normal(entry.name, ecosystem), []).append(str(number))

    def find(name: str, version: str | None) -> list[str]:
        keys = by_name.get(normal(name, ecosystem), [])
        return [k for k in keys if version is None or entries[int(k)].version == version]

    nodes = {
        str(number): _Node(e.name, e.version, [k for need in e.needs for k in find(*need)])
        for number, e in enumerate(entries)
        if not e.own
    }
    own = [need for e in entries if e.own for need in e.needs]
    return nodes, {key for need in own or direct for key in find(*need)}


_NPM_KEYS = ("dependencies", "optionalDependencies", "peerDependencies")


def _npm(lockfile: Path, _: Names) -> _Nodes:
    data = json.loads(read_text(lockfile))
    entries: dict[str, Json] = data.get("packages") or _old_npm(data["dependencies"])
    own = {path for path in entries if "node_modules/" not in path}
    wanted = {path: entries[path] for path in own}
    if not any(entry.get(key) for entry in wanted.values() for key in _NPM_KEYS):
        wanted[""] = json.loads(read_text(lockfile.parent / "package.json"))

    def needs(path: str, entry: Json, keys: Iterable[str] = _NPM_KEYS) -> list[str]:
        found = (_npm_find(entries, path, name) for key in keys for name in entry.get(key) or {})
        return [f for f in found if f is not None and not entries[f].get("link")]

    nodes = {
        path: _Node(
            entry.get("name") or path.rpartition("node_modules/")[2],
            entry["version"],
            needs(path, entry),
        )
        for path, entry in entries.items()
        if path not in own and not entry.get("link") and "version" in entry
    }
    keys = (*_NPM_KEYS, "devDependencies")
    roots = {key for path, entry in wanted.items() for key in needs(path, entry, keys)}
    for node in nodes.values():
        node.needs[:] = [key for key in node.needs if key in nodes]
    return nodes, roots & nodes.keys()


def _npm_find(entries: dict[str, Json], folder: str, name: str) -> str | None:
    """Look where Node.js would: in this package's folder, then in each one above it."""
    while True:
        path = f"{folder}/node_modules/{name}".lstrip("/")
        if path in entries:
            return path
        if not folder:
            return None
        folder = folder.rpartition("node_modules/")[0].rstrip("/")


def _old_npm(packages: Json, folder: str = "") -> dict[str, Json]:
    """Bring a lockfile from npm 6 or older into the newer form."""
    entries: dict[str, Json] = {}
    for name, entry in packages.items():
        path = f"{folder}node_modules/{name}"
        entries[path] = {"version": entry["version"], "dependencies": entry.get("requires") or {}}
        entries |= _old_npm(entry.get("dependencies") or {}, f"{path}/")
    return entries


def _yarn(lockfile: Path, _: Names) -> _Nodes:
    blocks: list[tuple[list[str], str, list[tuple[str, str]]]] = []
    section = ""
    for line in read_text(lockfile).splitlines():
        if match := re.match(r"(\S.*@.*):$", line):
            blocks.append((match[1].replace('"', "").split(", "), "", []))
        elif blocks and (match := re.match(r'  version:? "?([^"]+)"?$', line)):
            blocks[-1] = (blocks[-1][0], match[1], blocks[-1][2])
        elif match := re.match(r"  (\w+):", line):
            section = match[1]
        elif match := re.match(r'    "?([^"\s:]+)"?:? "?([^"]*)"?$', line):
            if blocks and section in (*_NPM_KEYS, "devDependencies"):
                blocks[-1][2].append((match[1], match[2]))

    by_key = {key: str(number) for number, block in enumerate(blocks) for key in block[0]}
    by_name: dict[str, list[str]] = {}
    for key, number in by_key.items():
        by_name.setdefault(key[: key.index("@", 1)], []).append(number)
    own = {str(n) for n, block in enumerate(blocks) if any("@workspace:" in k for k in block[0])}

    def find(name: str, wanted: str) -> list[str]:
        exact = by_key.get(f"{name}@{wanted}") or by_key.get(f"{name}@npm:{wanted}")
        return [k for k in ([exact] if exact else by_name.get(name, [])) if k not in own]

    nodes = {
        str(number): _Node(
            keys[0][: keys[0].index("@", 1)], version, [k for need in needs for k in find(*need)]
        )
        for number, (keys, version, needs) in enumerate(blocks)
        if str(number) not in own
    }
    asked = [need for number in own for need in blocks[int(number)][2]]
    if not own:
        manifest = json.loads(read_text(lockfile.parent / "package.json"))
        if "workspaces" in manifest:  # this version of Yarn does not list them in the lockfile
            raise Unknown
        keys = (*_NPM_KEYS, "devDependencies")
        asked = [need for key in keys for need in manifest.get(key, {}).items()]
    return nodes, {key for need in asked for key in find(*need)}


def _poetry(lockfile: Path, direct: Names) -> _Nodes:
    packages = tomllib.loads(read_text(lockfile))["package"]
    return _link(
        [
            _Entry(p["name"], p["version"], [(name, None) for name in p.get("dependencies", {})])
            for p in packages
        ],
        direct,
        "PyPI",
    )


def _uv(lockfile: Path, direct: Names) -> _Nodes:
    entries = []
    for package in tomllib.loads(read_text(lockfile))["package"]:
        lists = [
            package.get("dependencies", []),
            *package.get("optional-dependencies", {}).values(),
            *package.get("dev-dependencies", {}).values(),
        ]
        needs = [(need["name"], need.get("version")) for items in lists for need in items]
        own = not package["source"].keys().isdisjoint({"editable", "virtual"})
        entries.append(_Entry(package["name"], package.get("version", ""), needs, own))
    return _link(entries, direct, "PyPI")


def _cargo(lockfile: Path, direct: Names) -> _Nodes:
    entries = []
    for package in tomllib.loads(read_text(lockfile))["package"]:
        words = [need.split() for need in package.get("dependencies", [])]
        needs = [(w[0], w[1] if len(w) > 1 else None) for w in words]
        entries.append(_Entry(package["name"], package["version"], needs, "source" not in package))
    return _link(entries, direct, "crates.io")


def _composer(lockfile: Path, direct: Names) -> _Nodes:
    data = json.loads(read_text(lockfile))
    packages = [*data["packages"], *(data.get("packages-dev") or [])]
    return _link(
        [
            _Entry(p["name"], p["version"], [(name, None) for name in p.get("require") or {}])
            for p in packages
        ],
        direct,
        "Packagist",
    )


def _gemfile(lockfile: Path, direct: Names) -> _Nodes:
    entries: list[_Entry] = []
    for line in read_text(lockfile).splitlines():
        if match := re.match(r"    (\S+) \((.+)\)$", line):
            entries.append(_Entry(match[1], match[2], []))
        elif entries and (match := re.match(r"      (\S+)", line)):
            entries[-1].needs.append((match[1], None))
    return _link(entries, direct, "RubyGems")


def _nuget(lockfile: Path, _: Names) -> _Nodes:
    nodes: dict[str, _Node] = {}
    roots: set[str] = set()
    for framework, packages in json.loads(read_text(lockfile))["dependencies"].items():
        listed = {f"{framework} {normal(name, 'NuGet')}" for name in packages}
        for name, package in packages.items():
            key = f"{framework} {normal(name, 'NuGet')}"
            wanted = package.get("dependencies") or {}
            needs = [f"{framework} {normal(need, 'NuGet')}" for need in wanted]
            needs = [need for need in needs if need in listed]
            nodes[key] = _Node(name, package.get("resolved", ""), needs)
            if package["type"] == "Direct":
                roots.add(key)
    return nodes, roots


_READERS: dict[str, Callable[[Path, Names], _Nodes]] = {
    "package-lock.json": _npm,
    "npm-shrinkwrap.json": _npm,
    "yarn.lock": _yarn,
    "poetry.lock": _poetry,
    "uv.lock": _uv,
    "Cargo.lock": _cargo,
    "composer.lock": _composer,
    "Gemfile.lock": _gemfile,
    "gems.locked": _gemfile,
    "packages.lock.json": _nuget,
}
