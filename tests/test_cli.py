import json

import pytest
from test_reports import make_finding, make_report
from typer.testing import CliRunner

from vulntracer import __version__, cli
from vulntracer.models import Severity
from vulntracer.scanner.osv_scanner import EngineError


@pytest.fixture
def run(monkeypatch, tmp_path):
    """Run the command with a ready-made result, and record how the scan was asked for."""
    monkeypatch.chdir(tmp_path)
    calls = []

    def invoke(result, *args):
        def fake_scan(project, **options):
            calls.append((project, options))
            if isinstance(result, Exception):
                raise result
            return result

        monkeypatch.setattr(cli, "scan_project", fake_scan)
        outcome = CliRunner().invoke(cli.app, list(args))
        outcome.calls = calls
        return outcome

    return invoke


def test_version():
    assert __version__ in CliRunner().invoke(cli.app, ["--version"]).output


def test_scan_prints_a_report_and_succeeds(run, tmp_path):
    result = run(make_report(make_finding()), "scan", str(tmp_path))

    assert result.exit_code == 0
    assert "lodash" in result.output


def test_scans_the_current_folder_by_default(run):
    assert str(run(make_report(), "scan").calls[0][0]) == "."


def test_options_are_passed_on(run):
    result = run(make_report(), "scan", ".", "--base", "main")

    assert result.calls[0][1] == {"base": "main"}


@pytest.mark.parametrize(
    ("severity", "limit", "code"),
    [
        (Severity.HIGH, "high", 1),
        (Severity.CRITICAL, "high", 1),
        (Severity.MEDIUM, "high", 0),
        (Severity.LOW, "low", 1),
        (Severity.UNKNOWN, "high", 0),
        (Severity.UNKNOWN, "medium", 1),
    ],
)
def test_fail_on_sets_the_exit_code(run, severity, limit, code):
    report = make_report(make_finding(severity=severity))

    assert run(report, "scan", "--fail-on", limit).exit_code == code


def test_errors_are_short_and_use_their_own_exit_code(run):
    result = run(EngineError("no such branch"), "scan")

    assert result.exit_code == 2
    assert "no such branch" in result.output
    assert "Traceback" not in result.output


def test_json_output_is_only_json(run):
    assert json.loads(run(make_report(), "scan", "--format", "json").stdout)["project"] == "demo"


def test_writes_to_a_file(run, tmp_path):
    result = run(make_report(make_finding()), "scan", "--format", "markdown", "--output", "r.md")

    assert "lodash" in (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "r.md" in result.output


def test_html_goes_to_a_file_by_default(run, tmp_path):
    run(make_report(make_finding()), "scan", "--format", "html")

    assert (tmp_path / "vulntracer-report.html").exists()


def test_all_shows_everything(run):
    report = make_report(*(make_finding("big", f"GHSA-{i}") for i in range(10)))

    assert "GHSA-9" not in run(report, "scan").output
    assert "GHSA-9" in run(report, "scan", "--all").output


def test_text_written_to_a_file_is_complete(run, tmp_path):
    run(make_report(*(make_finding("big", f"GHSA-{i}") for i in range(10))), "scan", "-o", "r.txt")

    assert "GHSA-9" in (tmp_path / "r.txt").read_text(encoding="utf-8")


@pytest.fixture
def emails(monkeypatch):
    """Record what would be emailed, without sending anything."""
    sent = []

    def fake_send(report, recipients):
        sent.append(recipients)
        return len(recipients)

    monkeypatch.setattr(cli, "send_report", fake_send)
    return sent


def test_the_report_is_emailed_to_every_address(run, emails):
    result = run(
        make_report(make_finding()), "scan", "--email", "a@x.com, b@y.org", "--email", "c@z.io"
    )

    assert result.exit_code == 0
    assert emails == [["a@x.com", "b@y.org", "c@z.io"]]
    assert "Report emailed to a@x.com, b@y.org, c@z.io" in result.output


def test_a_bad_address_stops_before_the_scan(run, emails):
    result = run(make_report(), "scan", "--email", "not-an-address")

    assert result.exit_code == 2
    assert "not an email address" in result.output
    assert result.calls == [], "nothing is scanned"
    assert emails == []


def test_a_clean_report_can_be_left_unsent(run, emails):
    result = run(make_report(), "scan", "--email", "a@x.com", "--email-only-if-findings")

    assert result.exit_code == 0
    assert emails == []
    assert "not emailed" in result.output


def test_only_if_findings_needs_an_address(run):
    result = run(make_report(), "scan", "--email-only-if-findings")

    assert result.exit_code == 2
    assert "needs --email" in result.output


def test_a_failed_email_has_its_own_exit_code(run, monkeypatch):
    def fail(report, recipients):
        raise cli.EmailError("The email was not sent: the daily email limit is reached.")

    monkeypatch.setattr(cli, "send_report", fail)
    result = run(make_report(make_finding()), "scan", "--email", "a@x.com")

    assert result.exit_code == 2
    assert "daily email limit" in result.output
    assert "lodash" in result.output, "the report is still shown"


def test_pdf_goes_to_a_file_by_default(run, tmp_path):
    result = run(make_report(make_finding()), "scan", "--format", "pdf")

    assert result.exit_code == 0
    assert (tmp_path / "vulntracer-report.pdf").read_bytes().startswith(b"%PDF-")
