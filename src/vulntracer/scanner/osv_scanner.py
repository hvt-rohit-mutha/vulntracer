"""Get a trusted copy of osv-scanner and run it safely."""

import hashlib
import json
import os
import platform
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

import httpx
import platformdirs

from ..models import Package

SCANNER_VERSION = "2.7.1"
_RELEASE = "https://github.com/google/osv-scanner/releases/download/v{version}/{name}"
# Published by GitHub for release v2.7.1. Update together with SCANNER_VERSION.
_SHA256 = {
    "osv-scanner_darwin_amd64": "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
    "osv-scanner_darwin_arm64": "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
    "osv-scanner_linux_amd64": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
    "osv-scanner_linux_arm64": "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
    "osv-scanner_windows_amd64.exe": (
        "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800"
    ),
    "osv-scanner_windows_arm64.exe": (
        "5f3998b55c9268f8468502bbcb60645038fd5b145ee5e685e6ae2a32e923afc7"
    ),
}
_NO_PACKAGES = 128

Download = Callable[[str, Path], None]


class EngineError(Exception):
    """The scan could not be completed. The message is meant for the user."""


def cache_dir() -> Path:
    return Path(platformdirs.user_cache_dir("vulntracer", appauthor=False))


def _asset() -> tuple[str, str]:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(machine)
    name = f"osv-scanner_{system}_{arch}" + (".exe" if system == "windows" else "")
    if name not in _SHA256:
        raise EngineError(
            f"There is no ready-made osv-scanner for {system} {machine}. Install it yourself and "
            "set VULNTRACER_OSV_SCANNER to its path."
        )
    return name, _SHA256[name]


def _download(url: str, target: Path) -> None:
    try:
        with httpx.stream("GET", url, follow_redirects=True, timeout=60) as response:
            response.raise_for_status()
            with target.open("wb") as file:
                for chunk in response.iter_bytes():
                    file.write(chunk)
    except httpx.HTTPError as error:
        raise EngineError(f"Could not download osv-scanner: {error}") from error


def _sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def ensure_scanner(cache: Path | None = None, *, download: Download = _download) -> Path:
    """Return a scanner that is either the user's own choice or matches the pinned checksum.

    It is never looked up on PATH: on Windows that includes the current folder, so a project
    could supply its own "osv-scanner".
    """
    if chosen := os.environ.get("VULNTRACER_OSV_SCANNER"):
        if not Path(chosen).is_file():
            raise EngineError(f"VULNTRACER_OSV_SCANNER points to a missing file: {chosen}")
        return Path(chosen).resolve()

    name, expected = _asset()
    folder = (cache or cache_dir()) / f"osv-scanner-{SCANNER_VERSION}"
    path = folder / name
    if path.is_file() and _sha256(path) == expected:
        return path

    folder.mkdir(parents=True, exist_ok=True)
    handle, temporary_name = tempfile.mkstemp(dir=folder, suffix=".download")
    os.close(handle)
    temporary = Path(temporary_name)
    try:
        download(_RELEASE.format(version=SCANNER_VERSION, name=name), temporary)
        if _sha256(temporary) != expected:
            raise EngineError("The downloaded osv-scanner has the wrong checksum; not using it.")
        temporary.chmod(0o755)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    return path


def run_scanner(
    scanner: Path,
    project: Path,
    *,
    timeout: float = 900,
) -> dict[str, Any] | None:
    """Scan a folder. Returns osv-scanner's JSON, or None if it has no package files."""
    source = ["--all-packages", "--recursive", str(project.resolve())]
    return _run(scanner, source, timeout=timeout)


def check_versions(
    scanner: Path, packages: Iterable[Package], *, timeout: float = 300
) -> dict[str, Any] | None:
    """Look up package versions that are not in the project. Returns osv-scanner's JSON."""
    entries = [
        {"package": {"name": p.name, "version": p.version, "ecosystem": p.ecosystem}}
        for p in packages
    ]
    with tempfile.TemporaryDirectory(prefix="vulntracer-") as temporary:
        path = Path(temporary) / "osv-scanner.json"
        path.write_text(json.dumps({"results": [{"packages": entries}]}), encoding="utf-8")
        source = ["--lockfile", f"osv-scanner:{path}"]
        return _run(scanner, source, timeout=timeout)


def _run(scanner: Path, source: list[str], *, timeout: float) -> dict[str, Any] | None:
    with tempfile.TemporaryDirectory(prefix="vulntracer-") as temporary:
        output = Path(temporary) / "osv.json"
        config = Path(temporary) / "config.toml"
        config.write_text("", encoding="utf-8")  # replaces any osv-scanner.toml in the project
        command = [
            str(scanner), "scan", "source",
            "--format", "json",
            "--output-file", str(output),
            "--config", str(config),
            "--all-vulns",
            "--no-call-analysis=go", "--no-call-analysis=rust",
        ]  # fmt: skip
        command += source
        try:
            process = subprocess.run(
                command, cwd=temporary, capture_output=True, text=True, encoding="utf-8",
                errors="replace", timeout=timeout, stdin=subprocess.DEVNULL,
            )  # fmt: skip
        except subprocess.TimeoutExpired as error:
            raise EngineError(
                f"osv-scanner did not finish within {timeout:.0f} seconds."
            ) from error
        except OSError as error:
            raise EngineError(f"Could not start osv-scanner: {error}") from error

        if process.returncode == _NO_PACKAGES:
            return None
        if process.returncode not in (0, 1) or not output.is_file():
            lines = [line for line in process.stderr.splitlines() if line.strip()]
            raise EngineError(
                f"osv-scanner failed (exit code {process.returncode}): " + "\n".join(lines[-5:])
            )
        result: dict[str, Any] = json.loads(output.read_text(encoding="utf-8"))
        return result
