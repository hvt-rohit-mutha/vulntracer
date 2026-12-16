"""Find package files the scan could not use, so that a gap never looks like a clean result."""

import re
from collections.abc import Iterable
from fnmatch import fnmatch
from pathlib import Path
from typing import NamedTuple

from ..lookups.end_of_life import walk_files

_MAX_BYTES = 5_000_000
_LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
    "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "Pipfile.lock", "requirements.txt",
    "go.mod", "Cargo.lock", "pom.xml", "composer.lock", "Gemfile.lock", "pubspec.lock",
    "mix.lock", "packages.lock.json", "gradle.lockfile", "renv.lock", "conan.lock",
    "stack.yaml.lock", "Package.resolved",
}  # fmt: skip


class _Manifest(NamedTuple):
    file: str
    asks_for_packages: str
    lockfiles: tuple[str, ...]


_NODE_LOCKS = (
    "package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
)
_PYTHON_LOCKS = ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml")
_MANIFESTS = [
    _Manifest("package.json", r'"(?:dev|optional)?[dD]ependencies"\s*:\s*\{\s*"', _NODE_LOCKS),
    _Manifest(
        "pyproject.toml",
        r"(?m)^\s*dependencies\s*=\s*\[\s*[\"']|^\[tool\.poetry\..*dependencies\]",
        _PYTHON_LOCKS,
    ),
    _Manifest("setup.py", r"install_requires", _PYTHON_LOCKS),
    _Manifest("Pipfile", r"(?m)^\[(?:dev-)?packages\]\s*\n\s*[\w\"']", ("Pipfile.lock",)),
    _Manifest("Cargo.toml", r"(?m)^\[.*dependencies.*\]", ("Cargo.lock",)),
    _Manifest("composer.json", r'"require(?:-dev)?"\s*:\s*\{\s*"', ("composer.lock",)),
    _Manifest("Gemfile", r"(?m)^\s*gem\s", ("Gemfile.lock",)),
    _Manifest("pubspec.yaml", r"(?m)^dependencies:", ("pubspec.lock",)),
    _Manifest("mix.exs", r"\bdeps\b", ("mix.lock",)),
    _Manifest("Package.swift", r"\.package\(", ("Package.resolved",)),
    _Manifest("*.csproj", r"<PackageReference", ("packages.lock.json",)),
    _Manifest("*.fsproj", r"<PackageReference", ("packages.lock.json",)),
    _Manifest("*.vbproj", r"<PackageReference", ("packages.lock.json",)),
    _Manifest("build.gradle", r"(?i)implementation|\bapi\b|compile", ("gradle.lockfile",)),
    _Manifest("build.gradle.kts", r"(?i)implementation|\bapi\b|compile", ("gradle.lockfile",)),
]


def find_gaps(project: Path, read: Iterable[str]) -> list[str]:
    """Sentences about files that list packages but gave the scan nothing to check."""
    used = set(read)
    unread: list[str] = []
    unlocked: list[str] = []
    for path in walk_files(project):
        name = path.relative_to(project).as_posix()
        if name in used:
            continue
        if path.name in _LOCKFILES:
            unread.append(name)
        elif any(fnmatch(path.name, m.file) and _is_unlocked(path, m, project) for m in _MANIFESTS):
            unlocked.append(name)

    sentences = []
    if unlocked:
        sentences.append(
            f"Not scanned, because there is no lockfile for: {short_list(unlocked)}."
            " Create the lockfile with your package manager and scan again."
        )
    if unread:
        sentences.append(
            f"No packages were read from: {short_list(unread)}."
            " The file may be empty, unsupported, or listed in .gitignore."
        )
    return sentences


def short_list(names: list[str], limit: int = 10) -> str:
    extra = len(names) - limit
    return ", ".join(names[:limit]) + (f" and {extra} more" if extra > 0 else "")


def _is_unlocked(path: Path, manifest: _Manifest, project: Path) -> bool:
    if not re.search(manifest.asks_for_packages, _read(path)):
        return False
    for folder in [path.parent, *path.parent.parents]:
        locked = any((folder / lock).exists() for lock in manifest.lockfiles)
        if locked and (folder == path.parent or _is_workspace(folder, manifest)):
            return False
        if folder == project:
            break
    return True


def _is_workspace(folder: Path, manifest: _Manifest) -> bool:
    """Only in a workspace does one lockfile cover the folders below it."""
    if (folder / "pnpm-workspace.yaml").exists():
        return True
    return "workspace" in _read(folder / manifest.file)


def _read(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
