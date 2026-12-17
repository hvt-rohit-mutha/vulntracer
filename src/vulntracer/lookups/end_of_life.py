"""Find runtimes and frameworks whose support has ended, using endoflife.date."""

import os
import re
from collections.abc import Iterable, Iterator
from datetime import date, timedelta
from pathlib import Path
from typing import Any, NamedTuple

from ..models import EolItem, Package
from .http_cache import Fetch, LookupFailed

INSTALLED_FOLDERS = {
    ".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", ".venv", "venv",
    "site-packages", "__pycache__", ".tox",
}  # fmt: skip
"""Never the project's own code: history, caches and installed packages."""
_OFTEN_GENERATED = {"env", "dist", "build", "target", "bin", "obj"}
_SOON = timedelta(days=183)
"""Support that ends within about 6 months is reported too."""
_MAX_BYTES = 1_000_000
_NUMBER = r"(\d+(?:\.\d+)*)"

_FRAMEWORKS = {
    ("PyPI", "django"): "django",
    ("npm", "react"): "react",
    ("npm", "@angular/core"): "angular",
    ("npm", "vue"): "vue",
    ("npm", "next"): "nextjs",
    ("npm", "express"): "express",
    ("npm", "electron"): "electron",
    ("npm", "jquery"): "jquery",
    ("Packagist", "laravel/framework"): "laravel",
    ("Packagist", "symfony/symfony"): "symfony",
    ("Packagist", "symfony/http-kernel"): "symfony",
    ("RubyGems", "rails"): "rails",
    ("Maven", "org.springframework.boot:spring-boot"): "spring-boot",
}
_IMAGES = {
    "node": "nodejs", "python": "python", "ruby": "ruby", "golang": "go", "php": "php",
    "sdk": "dotnet", "aspnet": "dotnet", "runtime": "dotnet",
}  # fmt: skip
_TOOLS = {"nodejs": "nodejs", "node": "nodejs", "python": "python", "ruby": "ruby", "golang": "go"}


class Runtime(NamedTuple):
    product: str
    version: str
    location: str


class EolResult(NamedTuple):
    items: list[EolItem]
    unchecked: list[str]


def walk_files(root: Path, *, include_generated: bool = False) -> Iterator[Path]:
    """Every file of the project. Folders that often hold build output are optional, and last."""
    skipped = INSTALLED_FOLDERS if include_generated else INSTALLED_FOLDERS | _OFTEN_GENERATED
    for folder, folders, files in os.walk(root):
        kept = (f for f in folders if f not in skipped)
        folders[:] = sorted(kept, key=lambda f: (f in _OFTEN_GENERATED, f))
        for file in sorted(files):
            yield Path(folder) / file


def discover_runtimes(root: Path) -> list[Runtime]:
    found: dict[Runtime, None] = {}
    for path in walk_files(root):
        patterns = _patterns(path.name)
        if not patterns:
            continue
        try:
            if path.stat().st_size > _MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        location = path.relative_to(root).as_posix()
        for product, version in _match(patterns, text):
            found[Runtime(product, version, location)] = None
    return list(found)


_SIMPLE = {
    ".nvmrc": ("nodejs", rf"\A\s*v?{_NUMBER}"),
    ".node-version": ("nodejs", rf"\A\s*v?{_NUMBER}"),
    ".python-version": ("python", rf"\A\s*{_NUMBER}"),
    "runtime.txt": ("python", rf"\A\s*python-{_NUMBER}"),
    ".ruby-version": ("ruby", rf"\A\s*(?:ruby-)?{_NUMBER}"),
    "global.json": ("dotnet", rf'"version"\s*:\s*"{_NUMBER}'),
}
_PROJECT = r"<TargetFrameworks?>([^<]+)</TargetFrameworks?>"
_FROM = r"(?im)^\s*FROM\s+(?:--\S+\s+)*(?:[\w.:-]+/)*([a-z]+):v?" + _NUMBER
_TOOL = rf"(?m)^\s*(\w+)\s+v?{_NUMBER}"


def _patterns(name: str) -> str | None:
    if name in _SIMPLE:
        return name
    if name == ".tool-versions":
        return "tools"
    if re.fullmatch(r"(?i)dockerfile(\..+)?|.+\.dockerfile", name):
        return "docker"
    return "dotnet" if re.fullmatch(r".+\.(cs|fs|vb)proj", name) else None


def _match(kind: str, text: str) -> Iterator[tuple[str, str]]:
    if kind in _SIMPLE:
        product, pattern = _SIMPLE[kind]
        if match := re.search(pattern, text):
            yield product, match[1]
    elif kind == "dotnet":
        for frameworks in re.findall(_PROJECT, text):
            for version in re.findall(r"net(?:coreapp)?(\d+\.\d+)", frameworks):
                yield "dotnet", version
    else:
        names, pattern = (_TOOLS, _TOOL) if kind == "tools" else (_IMAGES, _FROM)
        for name, version in re.findall(pattern, text):
            if known := names.get(name.lower()):
                yield known, version


def check_eol(
    runtimes: Iterable[Runtime],
    packages: Iterable[Package],
    fetch: Fetch,
    *,
    today: date | None = None,
) -> EolResult:
    today = today or date.today()
    wanted = list(runtimes)
    for package in packages:
        name = package.name.lower() if package.ecosystem == "PyPI" else package.name
        if product := _FRAMEWORKS.get((package.ecosystem, name)):
            wanted.append(Runtime(product, package.version, ", ".join(package.locations)))

    items: list[EolItem] = []
    unchecked: list[str] = []
    for product in dict.fromkeys(r.product for r in wanted):
        try:
            data = fetch(f"https://endoflife.date/api/v1/products/{product}/")
        except LookupFailed:
            data = None
        if not data:
            unchecked.append(product)
            continue
        for runtime in (r for r in wanted if r.product == product):
            if item := _judge(runtime, data["result"], today):
                items.append(item)
    return EolResult(items, unchecked)


def _judge(runtime: Runtime, product: dict[str, Any], today: date) -> EolItem | None:
    release = _release(runtime.version, product.get("releases", []))
    if release is None:
        return None
    end = date.fromisoformat(release["eolFrom"]) if release.get("eolFrom") else None
    ended = bool(release.get("isEol")) or (end is not None and end <= today)
    if not ended and (end is None or end - today > _SOON):
        return None
    return EolItem(
        label=product.get("label", runtime.product),
        version=runtime.version,
        location=runtime.location,
        ended=ended,
        date=end,
        supported=_supported(product.get("releases", []), today),
    )


def _supported(releases: list[dict[str, Any]], today: date) -> str | None:
    """The newest release still supported, preferring long-term releases where there are any."""
    alive = [
        r
        for r in releases
        if not r.get("isEol")
        and not (r.get("eolFrom") and date.fromisoformat(r["eolFrom"]) <= today)
    ]
    lasting = [r for r in alive if r.get("isLts")]
    chosen = (lasting or alive)[:1]
    return str(chosen[0]["name"]) if chosen else None


def _release(version: str, releases: list[dict[str, Any]]) -> dict[str, Any] | None:
    parts = version.split(".")
    matches = []
    for release in releases:
        name = str(release["name"]).split(".")
        padded = parts + ["0"] * (len(name) - len(parts)) if len(parts) > 1 else parts
        if padded[: len(name)] == name:
            matches.append((len(name), release))
    return max(matches, key=lambda m: m[0])[1] if matches else None
