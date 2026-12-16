import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

from vulntracer.models import Package
from vulntracer.scanner import osv_scanner
from vulntracer.scanner.osv_results import parse_osv_output
from vulntracer.scanner.osv_scanner import EngineError, check_versions, ensure_scanner, run_scanner

FAKE = """
import json, pathlib, sys
args = sys.argv[1:]
out = pathlib.Path(args[args.index("--output-file") + 1])
config = pathlib.Path(args[args.index("--config") + 1])
code = int(pathlib.Path(__file__).with_name("code").read_text())
if code in (0, 1):
    out.write_text(json.dumps({"results": [], "args": args, "config": config.read_text()}))
else:
    print("boom", file=sys.stderr)
sys.exit(code)
"""


@pytest.fixture
def fake_scanner(tmp_path):
    """A stand-in executable that records how it was called and exits with a chosen code."""
    script = tmp_path / "fake.py"
    script.write_text(FAKE)

    def make(code: int) -> Path:
        (tmp_path / "code").write_text(str(code))
        if os.name == "nt":
            exe = tmp_path / "fake.cmd"
            exe.write_text(f'@"{sys.executable}" "{script}" %*\n@exit /b %errorlevel%\n')
        else:
            exe = tmp_path / "fake.sh"
            exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n')
            exe.chmod(0o755)
        return exe

    return make


@pytest.mark.parametrize("code", [0, 1])
def test_vulnerabilities_found_is_not_an_error(fake_scanner, tmp_path, code):
    assert run_scanner(fake_scanner(code), tmp_path)["results"] == []


def test_settings_inside_the_project_cannot_hide_findings(fake_scanner, tmp_path):
    result = run_scanner(fake_scanner(0), tmp_path)

    assert "--config" in result["args"]
    assert result["config"].strip() == ""


def test_never_turns_on_analysis_that_runs_project_code(fake_scanner, tmp_path):
    args = run_scanner(fake_scanner(0), tmp_path)["args"]

    assert "--no-call-analysis=go" in args
    assert "--no-call-analysis=rust" in args


def test_asks_for_every_package_and_every_vulnerability(fake_scanner, tmp_path):
    args = run_scanner(fake_scanner(0), tmp_path)["args"]

    assert {"--all-packages", "--all-vulns", "--recursive"} <= set(args)


def test_no_package_files_gives_none(fake_scanner, tmp_path):
    assert run_scanner(fake_scanner(128), tmp_path) is None


def test_a_crash_is_reported_with_the_scanner_message(fake_scanner, tmp_path):
    with pytest.raises(EngineError, match="boom"):
        run_scanner(fake_scanner(127), tmp_path)


def pin(monkeypatch, content: bytes) -> None:
    monkeypatch.setattr(
        osv_scanner, "_asset", lambda: ("scanner", hashlib.sha256(content).hexdigest())
    )


def test_downloads_once_then_reuses(monkeypatch, tmp_path):
    calls = []
    pin(monkeypatch, b"good")

    def download(url, target):
        calls.append(url)
        target.write_bytes(b"good")

    first = ensure_scanner(tmp_path, download=download)
    second = ensure_scanner(tmp_path, download=download)

    assert first == second
    assert first.read_bytes() == b"good"
    assert len(calls) == 1


def test_a_download_with_the_wrong_checksum_is_refused(monkeypatch, tmp_path):
    pin(monkeypatch, b"good")

    with pytest.raises(EngineError, match="checksum"):
        ensure_scanner(tmp_path, download=lambda url, target: target.write_bytes(b"evil"))

    assert not [p for p in tmp_path.rglob("*") if p.is_file()]


def test_a_tampered_cached_copy_is_replaced(monkeypatch, tmp_path):
    pin(monkeypatch, b"good")
    path = ensure_scanner(tmp_path, download=lambda url, target: target.write_bytes(b"good"))
    path.write_bytes(b"evil")

    again = ensure_scanner(tmp_path, download=lambda url, target: target.write_bytes(b"good"))

    assert again.read_bytes() == b"good"


def test_uses_the_scanner_the_user_points_to(monkeypatch, tmp_path):
    mine = tmp_path / "mine"
    mine.write_bytes(b"x")
    monkeypatch.setenv("VULNTRACER_OSV_SCANNER", str(mine))

    assert ensure_scanner(tmp_path / "cache") == mine


def test_a_wrong_user_path_is_an_error_not_a_silent_download(monkeypatch, tmp_path):
    monkeypatch.setenv("VULNTRACER_OSV_SCANNER", str(tmp_path / "missing"))

    with pytest.raises(EngineError, match="VULNTRACER_OSV_SCANNER"):
        ensure_scanner(tmp_path)


@pytest.mark.live
def test_real_scanner_ignores_the_projects_own_ignore_file(tmp_path):
    lock = {
        "name": "s",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "s", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
            "node_modules/lodash": {"version": "4.17.15"},
        },
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    (tmp_path / "osv-scanner.toml").write_text("[[PackageOverrides]]\nignore = true\n")

    result = run_scanner(ensure_scanner(), tmp_path)

    assert result["results"][0]["packages"][0]["vulnerabilities"]


@pytest.mark.live
def test_live_version_check():
    versions = [Package(name="lodash", version=v, ecosystem="npm") for v in ("4.18.0", "4.17.15")]
    _, findings = parse_osv_output(check_versions(ensure_scanner(), versions) or {}, "/")

    assert {f.package.version for f in findings} == {"4.18.0", "4.17.15"}
