"""Check an AI's conclusion against the real files before accepting it.

This proves that the cited lines exist and what the searches return. It cannot prove that the
reasoning is right, so answers are always shown as likely, never as certain.
"""

import re
from collections.abc import Iterable
from pathlib import Path, PurePath
from typing import Any

from ..lookups.end_of_life import walk_files
from ..models import Analysis, Evidence, Finding, Search, Verdict
from ..report import REPORT_NAME
from .instructions import tool_text as text

_MAX_BYTES = 2_000_000
_MIN_SNIPPET = 3
_PACKAGE_FILES = {
    "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lock", "pyproject.toml", "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml", "Pipfile",
    "Pipfile.lock", "requirements.txt", "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "pom.xml",
    "composer.json", "composer.lock", "Gemfile", "Gemfile.lock", "gems.locked", "pubspec.yaml",
    "pubspec.lock", "mix.exs", "mix.lock", "packages.lock.json", "packages.config",
    "gradle.lockfile", "renv.lock",
}  # fmt: skip
_SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}
_SECRET_PREFIXES = (".env", "id_rsa", "id_ed25519", "id_ecdsa", ".npmrc", ".pypirc", ".netrc")


class EvidenceError(Exception):
    """The conclusion was not accepted. The message says what to correct."""


def check_analysis(
    project: Path,
    finding: Finding,
    *,
    verdict: Verdict,
    explanation: str,
    evidence: list[dict[str, Any]],
    searches: list[str],
    upgrade_notes: str = "",
    effort: str | None = None,
    suggested_fix: str = "",
) -> Analysis:
    problems: list[str] = []
    if not explanation.strip():
        problems.append("An explanation is required.")
    if len(evidence) > text.MAX_EVIDENCE:
        problems.append(f"Cite at most {text.MAX_EVIDENCE} places: the ones that matter most.")

    checked: list[Evidence] = []
    for item in evidence:
        try:
            checked.append(_check_citation(project, item, verdict))
        except EvidenceError as error:
            problems.append(str(error))

    wanted = [s.strip() for s in searches if len(s.strip()) >= _MIN_SNIPPET]
    if verdict is Verdict.REACHABLE and not evidence:
        problems.append("likely_reachable needs evidence: cite the file and line that uses it.")
    if verdict is Verdict.UNREACHABLE and not wanted:
        problems.append("likely_unreachable needs at least one search that you ran.")
    elif verdict is Verdict.UNREACHABLE and not any(_is_relevant(s, finding) for s in wanted):
        problems.append(
            "likely_unreachable needs a search for something the advisory names, such as the"
            " vulnerable function. The package name alone is not enough. If the advisory does not"
            " name the vulnerable part, use unsure."
        )
    if verdict is Verdict.UNREACHABLE and finding.package.direct is not True:
        problems.append(
            f"{finding.package.name} is not known to be a package the project asks for itself."
            " Another installed package may call the vulnerable part, and those are not searched."
            " Use unsure."
        )
    if problems:
        raise EvidenceError(" ".join(problems))

    if verdict is Verdict.UNREACHABLE:
        wanted.append(finding.package.name)
    return Analysis(
        verdict=verdict,
        explanation=explanation.strip(),
        evidence=checked,
        searches=count_matches(project, dict.fromkeys(wanted), skip=finding.package.locations),
        upgrade_notes=upgrade_notes.strip(),
        effort=effort,
        suggested_fix=suggested_fix.strip(),
    )


def _words(text: str) -> set[str]:
    return set(re.findall(r"[^\W\d]\w{2,}", text))


def _is_relevant(search: str, finding: Finding) -> bool:
    """Whether a search has a word from the advisory. It cannot tell if it is the right word."""
    package = {word.lower() for word in _words(finding.package.name)}
    shared = _words(search) & _words(f"{finding.summary} {finding.details}")
    return any(word.lower() not in package for word in shared)


def _is_own_report(path: PurePath) -> bool:
    return path.stem == REPORT_NAME and path.suffix in {".html", ".md", ".json"}


def is_secret_file(path: PurePath) -> bool:
    name = path.name.lower()
    return name.startswith(_SECRET_PREFIXES) or path.suffix.lower() in _SECRET_SUFFIXES


def _squash(text: str) -> str:
    return " ".join(text.split())


def _check_citation(project: Path, item: dict[str, Any], verdict: Verdict) -> Evidence:
    root = project.resolve()
    name, line, snippet = str(item["file"]), int(item["line"]), _squash(str(item["snippet"]))
    path = (root / name).resolve()
    if not path.is_relative_to(root):
        raise EvidenceError(f"{name} is outside the project.")
    if is_secret_file(path):
        raise EvidenceError(f"{name} may hold a secret, so it cannot be quoted.")
    if _is_own_report(path):
        raise EvidenceError(f"{name} is a Vulntracer report. Cite the project's code.")
    if path.name in _PACKAGE_FILES and verdict is Verdict.REACHABLE:
        raise EvidenceError(f"{name} is a package file. Cite the code that uses the package.")
    if len(snippet) < _MIN_SNIPPET:
        raise EvidenceError(f"{name}:{line} needs a longer snippet.")
    try:
        if path.stat().st_size > _MAX_BYTES:
            raise EvidenceError(f"{name} is too large to check.")
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as error:
        raise EvidenceError(f"{name} does not exist or cannot be read.") from error
    if not 1 <= line <= len(lines) or snippet not in _squash(lines[line - 1]):
        raise EvidenceError(f"{name}:{line} does not contain {snippet!r}.")
    return Evidence(
        file=path.relative_to(root).as_posix(), line=line, snippet=_squash(lines[line - 1])[:300]
    )


def count_matches(project: Path, texts: Iterable[str], *, skip: Iterable[str] = ()) -> list[Search]:
    """Count the lines that contain each text.

    Package files, installed packages and earlier reports are left out. Folders such as bin and
    build are searched: a project can keep its own code there, and missing it would be worse than
    counting a copy twice.
    """
    searches = [Search(text=t) for t in texts]
    skipped = set(skip)
    if not searches:
        return searches
    for path in walk_files(project, include_generated=True):
        relative = path.relative_to(project).as_posix()
        if path.name in _PACKAGE_FILES or relative in skipped:
            continue
        if is_secret_file(path) or _is_own_report(path):
            continue
        try:
            if path.stat().st_size > _MAX_BYTES:
                continue
            content = path.read_bytes()
        except OSError:
            continue
        if b"\0" in content[:1024]:
            continue
        for number, line in enumerate(content.decode("utf-8", "replace").splitlines(), 1):
            for search in searches:
                if search.text in line:
                    search.matches += 1
                    if len(search.examples) < 5:
                        search.examples.append(f"{relative}:{number}")
    return searches
