"""Compare the project with an earlier revision, so only what changed is reported."""

import io
import os
import subprocess
import tarfile
from collections.abc import Iterable
from pathlib import Path

from .models import Change, Package
from .scanner.osv_scanner import EngineError


def find_git(project: Path) -> Path:
    """Find git on the PATH, but never in the project: Windows would look there first."""
    name = "git.exe" if os.name == "nt" else "git"
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        program = Path(entry) / name
        if not program.is_absolute() or program.is_relative_to(project.resolve()):
            continue
        if program.is_file() and os.access(program, os.X_OK):
            return program
    raise EngineError("Comparing with a branch needs git, which was not found.")


def _git(folder: Path, *args: str) -> bytes:
    command = [str(find_git(folder)), "-c", "core.fsmonitor=false", *args]
    try:
        process = subprocess.run(command, cwd=folder, capture_output=True, stdin=subprocess.DEVNULL)
    except OSError as error:
        raise EngineError(f"Could not start git: {error}") from error
    if process.returncode != 0:
        message = process.stderr.decode("utf-8", "replace").strip()
        raise EngineError(f"git failed: {message}")
    return process.stdout


def export_revision(project: Path, revision: str, target: Path) -> None:
    """Copy the project's files as they were at a branch or commit into an empty folder."""
    _git(project, "rev-parse", "--show-toplevel")
    try:
        commit = (
            _git(project, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}")
            .decode()
            .strip()
        )
    except EngineError as error:
        raise EngineError(f"There is no branch or commit called {revision!r} here.") from error

    target.mkdir(parents=True, exist_ok=True)
    archive = _git(project, "archive", "--format=tar", commit)
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        files = (m for m in tar if m.isfile() or m.isdir())
        tar.extractall(target, members=files, filter="data")


def compare_packages(before: Iterable[Package], after: Iterable[Package]) -> list[Change]:
    old, new = _versions(before), _versions(after)
    return [
        Change(
            ecosystem=key[0],
            name=key[1],
            before=sorted(old.get(key, set())),
            after=sorted(new.get(key, set())),
        )
        for key in sorted(old.keys() | new.keys())
        if old.get(key) != new.get(key)
    ]


def _versions(packages: Iterable[Package]) -> dict[tuple[str, str], set[str]]:
    versions: dict[tuple[str, str], set[str]] = {}
    for package in packages:
        versions.setdefault((package.ecosystem, package.name), set()).add(package.version)
    return versions
