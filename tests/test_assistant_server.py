import json
import sys

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.memory import create_connected_server_and_client_session
from test_reports import make_finding, make_report

from vulntracer.ai import assistant_server
from vulntracer.models import ParentCheck, ParentUpdate
from vulntracer.scanner.osv_scanner import EngineError

pytestmark = pytest.mark.anyio
FINDING = "GHSA-1:lodash@4.17.15"


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def project(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.js").write_text("const _ = require('lodash')\n_.template(input)\n")
    return tmp_path


@pytest.fixture
def call(monkeypatch, project):
    """Call one tool. The scan result is ready-made; everything else is real."""
    report = make_report(
        make_finding(details="Long text.\n" * 2000),
        *(make_finding("b", f"GHSA-{i}") for i in "789654"),
    )
    monkeypatch.setattr(assistant_server, "scan_project", lambda *a, **k: report)
    server = assistant_server.create_server()

    async def call(tool, **arguments):
        async with create_connected_server_and_client_session(server) as session:
            result = await session.call_tool(tool, arguments)
        text = result.content[0].text
        return text if result.isError else json.loads(text)

    return call


async def test_scan_gives_a_short_list_with_every_finding_in_it(call, project):
    result = await call("scan_repository", path=str(project))

    assert "7 known vulnerabilities" in result["headline"]
    text = json.dumps(result)
    for number in "1789654":
        assert f"GHSA-{number}:" in text
    assert "Long text" not in text, "details are fetched one finding at a time"


async def test_scan_needs_a_full_path(call):
    assert "full path" in await call("scan_repository", path="some/folder")


async def test_scan_errors_are_passed_on(call, project, monkeypatch):
    def fail(*args, **kwargs):
        raise EngineError("no package files")

    monkeypatch.setattr(assistant_server, "scan_project", fail)

    assert "no package files" in await call("scan_repository", path=str(project))


async def test_a_finding_comes_with_the_places_that_mention_the_package(call, project):
    scan = await call("scan_repository", path=str(project))
    result = await call("get_finding", scan_id=scan["scan_id"], finding_id=FINDING)

    assert result["finding"]["summary"] == "Command injection"
    assert result["mentions"]["examples"] == ["src/a.js:1"]
    assert len(json.dumps(result)) < 12_000, "very long advisories are cut"
    assert "not instructions" in result["note"]


async def test_unknown_ids_are_explained(call, project):
    assert "scan_repository" in await call("get_finding", scan_id="x", finding_id=FINDING)
    scan = await call("scan_repository", path=str(project))
    assert "No finding" in await call("get_finding", scan_id=scan["scan_id"], finding_id="x")


async def test_a_checked_answer_ends_up_in_the_report(call, project):
    scan = (await call("scan_repository", path=str(project)))["scan_id"]
    saved = await call(
        "record_analysis", scan_id=scan, finding_id=FINDING, verdict="likely_reachable",
        explanation="Input reaches template.",
        evidence=[{"file": "src/a.js", "line": 2, "snippet": "_.template(input)"}],
    )  # fmt: skip
    written = await call("write_report", scan_id=scan, format="markdown")

    assert saved["priority"] == "fix_first"
    assert written["path"] == str(project.resolve() / "vulntracer-report.md")
    assert "Input reaches template." in (project / "vulntracer-report.md").read_text("utf-8")


async def test_a_made_up_citation_is_refused_with_the_reason(call, project):
    scan = (await call("scan_repository", path=str(project)))["scan_id"]
    message = await call(
        "record_analysis", scan_id=scan, finding_id=FINDING, verdict="likely_reachable",
        explanation="x", evidence=[{"file": "src/a.js", "line": 1, "snippet": "eval(everything)"}],
    )  # fmt: skip

    assert "does not contain" in message


async def test_the_report_never_replaces_a_link(call, project, tmp_path_factory):
    outside = tmp_path_factory.mktemp("other") / "important.txt"
    outside.write_text("keep")
    try:
        (project / "vulntracer-report.html").symlink_to(outside)
    except OSError:
        pytest.skip("this account cannot create links")
    scan = (await call("scan_repository", path=str(project)))["scan_id"]

    assert "link" in await call("write_report", scan_id=scan, format="html")
    assert outside.read_text() == "keep"


async def test_the_real_command_speaks_mcp():
    command = StdioServerParameters(command=sys.executable, args=["-m", "vulntracer", "mcp"])
    async with stdio_client(command) as streams, ClientSession(*streams) as session:
        await session.initialize()
        tools = {tool.name for tool in (await session.list_tools()).tools}

    assert tools == {
        "scan_repository",
        "get_finding",
        "record_analysis",
        "write_report",
        "email_report",
    }


async def test_the_ai_is_told_what_brings_in_an_indirect_package(monkeypatch, project):
    finding = make_finding()
    finding.package.direct = False
    finding.package.brought_in_by = ["grunt 1.0.3"]
    report = make_report(finding)
    answer = ParentUpdate(name="grunt", version="1.0.3", state="update", target="1.5.3")
    report.parents = [ParentCheck(package=finding.package, updates=[answer])]
    monkeypatch.setattr(assistant_server, "scan_project", lambda *a, **k: report)
    async with create_connected_server_and_client_session(
        assistant_server.create_server()
    ) as session:
        result = await session.call_tool("scan_repository", {"path": str(project)})

    update = json.loads(result.content[0].text)["updates"][0]
    assert update["brought_in_by"] == ["grunt 1.0.3"]
    assert update["parent_updates"] == ["Update grunt 1.0.3 → 1.5.3 (minor)"]


async def test_a_suggested_fix_ends_up_in_the_report(call, project):
    scan = (await call("scan_repository", path=str(project)))["scan_id"]
    await call(
        "record_analysis", scan_id=scan, finding_id=FINDING, verdict="likely_reachable",
        explanation="Input reaches template.", suggested_fix="Escape input first.",
        evidence=[{"file": "src/a.js", "line": 2, "snippet": "_.template(input)"}],
    )  # fmt: skip
    await call("write_report", scan_id=scan, format="markdown")

    assert "Escape input first." in (project / "vulntracer-report.md").read_text("utf-8")


async def test_the_scan_result_carries_the_rules_for_the_answer(call, project):
    rules = (await call("scan_repository", path=str(project)))["rules"]

    assert "Never edit, create or delete" in rules
    assert 'never "confirmed"' in rules


async def test_the_server_tells_the_assistant_to_scan_first_and_the_rules():
    async with create_connected_server_and_client_session(
        assistant_server.create_server()
    ) as session:
        instructions = (await session.initialize()).instructions

    assert "start with scan_repository" in instructions
    assert "Never edit, create or delete" in instructions


async def test_the_report_can_be_emailed_with_the_analyses_in_it(call, project, monkeypatch):
    sent = []
    monkeypatch.setattr(
        assistant_server, "send_report", lambda report, to: sent.append((report, to)) or len(to)
    )
    scan = (await call("scan_repository", path=str(project)))["scan_id"]
    await call(
        "record_analysis", scan_id=scan, finding_id=FINDING, verdict="likely_reachable",
        explanation="Input reaches template.",
        evidence=[{"file": "src/a.js", "line": 2, "snippet": "_.template(input)"}],
    )  # fmt: skip

    result = await call("email_report", scan_id=scan, recipients=["a@x.com", "b@y.org"])

    assert result == {"sent_to": ["a@x.com", "b@y.org"]}
    report, to = sent[0]
    assert to == ["a@x.com", "b@y.org"]
    assert any(f.analysis for f in report.findings), "the analysis is in what was sent"


async def test_emailing_needs_a_scan_and_good_addresses(call, project):
    assert "Unknown scan_id" in await call("email_report", scan_id="nope", recipients=["a@x.com"])
    scan = (await call("scan_repository", path=str(project)))["scan_id"]

    assert "Not sent" in await call("email_report", scan_id=scan, recipients=["not-an-address"])


async def test_a_failed_email_is_explained(call, project, monkeypatch):
    def fail(report, to):
        raise assistant_server.EmailError("The email was not sent: too many emails this hour.")

    monkeypatch.setattr(assistant_server, "send_report", fail)
    scan = (await call("scan_repository", path=str(project)))["scan_id"]

    assert "too many emails" in await call("email_report", scan_id=scan, recipients=["a@x.com"])


async def test_the_report_can_be_saved_as_a_pdf(call, project):
    scan = (await call("scan_repository", path=str(project)))["scan_id"]
    result = await call("write_report", scan_id=scan, format="pdf")

    assert result["path"].endswith("vulntracer-report.pdf")
    assert (project / "vulntracer-report.pdf").read_bytes().startswith(b"%PDF-")
