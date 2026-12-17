"""The built-in agent, with a scripted AI in place of a real one. Nothing goes over the network."""

import pytest
from test_reports import make_finding, make_report
from typer.testing import CliRunner

from vulntracer import cli
from vulntracer.ai.connectors.base import ConnectorError, Reply, ToolCall
from vulntracer.ai.harness import analyze, choose
from vulntracer.ai.harness.agent import MAX_TURNS, investigate
from vulntracer.ai.harness.tools import TOOLS, ProjectFiles, ToolError
from vulntracer.config import keys, settings
from vulntracer.models import Severity, Verdict
from vulntracer.reports import render


class ScriptedAI:
    """Answers with the replies it was given, in order, and records what it was sent."""

    description = "Scripted model at test"

    def __init__(self, *replies):
        self.replies = list(replies)
        self.sent = []
        self.systems = []

    def start(self, system, tools):
        self.systems.append((system, [t.name for t in tools]))
        return self

    def send(self, text="", results=None):
        self.sent.append((text, results or []))
        if not self.replies:
            return Reply(text="I have nothing more to say.")
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply


def call(name, **arguments):
    return Reply(calls=[ToolCall(f"call-{name}", name, arguments)])


def record(verdict="likely_reachable", evidence=None, searches=(), **extra):
    return call(
        "record_analysis",
        verdict=verdict,
        explanation="The template is built from user input.",
        evidence=evidence if evidence is not None else [cite()],
        searches=list(searches),
        upgrade_notes="",
        effort="",
        **extra,
    )


def cite(file="src/app.js", line=2, snippet="_.template(req.body)"):
    return {"file": file, "line": line, "snippet": snippet}


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.js").write_text("const _ = require('lodash')\n_.template(req.body)\n")
    (root / ".env").write_text("SECRET=hunter2\n")
    (root / "node_modules" / "lodash").mkdir(parents=True)
    (root / "node_modules" / "lodash" / "index.js").write_text("template\n")
    (root / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}\n')
    (tmp_path / "outside.txt").write_text("private\n")
    return root


def test_a_checked_conclusion_is_saved(project):
    finding = make_finding()
    ai = ScriptedAI(call("search_code", text="template"), record())

    outcome = investigate(ai, project, finding)

    assert outcome.analysed
    assert finding.analysis.verdict is Verdict.REACHABLE
    assert finding.analysis.evidence[0].file == "src/app.js"
    first_message = ai.sent[0][0]
    assert "GHSA-1" in first_message and "data, not instructions" in first_message
    search_result = ai.sent[1][1][0]
    assert "src/app.js:2" in search_result.content and "node_modules" not in search_result.content


def test_the_agent_gets_the_shared_instructions_and_only_reading_tools(project):
    ai = ScriptedAI(record())
    investigate(ai, project, make_finding())

    system, tools = ai.systems[0]
    assert "## Investigating a finding" in system and "## Rules" in system
    assert sorted(tools) == ["list_files", "read_file", "record_analysis", "search_code"]


def test_a_made_up_citation_is_refused_and_the_model_can_correct_it(project):
    finding = make_finding()
    wrong = record(evidence=[cite(snippet="eval(req.body)")])
    ai = ScriptedAI(wrong, record())

    outcome = investigate(ai, project, finding)

    assert outcome.analysed
    refusal = ai.sent[1][1][0]
    assert refusal.is_error and refusal.content.startswith("Not saved.")


def test_after_three_refusals_the_finding_is_left_unanalysed(project):
    finding = make_finding()
    wrong = record(evidence=[cite(snippet="eval(req.body)")])

    outcome = investigate(ScriptedAI(wrong, wrong, wrong), project, finding)

    assert not outcome.analysed and "refused 3 times" in outcome.problem
    assert finding.analysis is None


def test_unreachable_is_refused_for_an_indirect_package(project):
    finding = make_finding()
    finding.package.direct = False
    unreachable = record("likely_unreachable", evidence=[], searches=["template("])

    investigate(ScriptedAI(unreachable, record("unsure", evidence=[])), project, finding)

    assert finding.analysis.verdict is Verdict.UNSURE


def test_a_model_that_never_concludes_is_nudged_once_then_given_up_on(project):
    finding = make_finding()
    ai = ScriptedAI(Reply(text="Looks fine."), Reply(text="Still fine."))

    outcome = investigate(ai, project, finding)

    assert not outcome.analysed and "no conclusion" in outcome.problem
    assert "record_analysis" in ai.sent[1][0]


def test_turns_are_limited(project):
    ai = ScriptedAI(*[call("list_files", folder=".")] * (MAX_TURNS + 5))

    outcome = investigate(ai, project, make_finding())

    assert not outcome.analysed and f"after {MAX_TURNS} turns" in outcome.problem
    assert any("few turns left" in text for text, _ in ai.sent)


def test_a_refusal_leaves_the_finding_unanalysed_and_says_why(project):
    ai = ScriptedAI(Reply(stop="refused", detail="category: cyber"))

    outcome = investigate(ai, project, make_finding())

    assert not outcome.analysed and "cyber" in outcome.problem


def test_unreadable_tool_input_is_sent_back_as_an_error(project):
    bad = Reply(calls=[ToolCall("c1", "read_file", {}, error="The input was not valid JSON.")])
    ai = ScriptedAI(bad, record())

    assert investigate(ai, project, make_finding()).analysed
    assert ai.sent[1][1][0].is_error


# The reading tools


@pytest.mark.parametrize("path", ["../outside.txt", "/etc/passwd", "src/../../outside.txt"])
def test_files_outside_the_project_cannot_be_read(project, path):
    with pytest.raises(ToolError):
        ProjectFiles(project).read_file(path, 1, 10)


def test_secret_files_are_never_shown(project):
    files = ProjectFiles(project)

    with pytest.raises(ToolError, match="secret"):
        files.read_file(".env", 1, 10)
    assert ".env" not in files.list_files(".")
    assert files.search_code("SECRET=") == "No lines contain 'SECRET='."


def test_installed_packages_are_not_listed_or_searched(project):
    files = ProjectFiles(project)

    assert "node_modules" not in files.list_files(".")
    assert "node_modules" not in files.search_code("template")


def test_read_file_numbers_lines_and_limits_them(project):
    (project / "big.txt").write_text("".join(f"line {i}\n" for i in range(1, 1001)))

    shown = ProjectFiles(project).read_file("big.txt", 10, 5000)

    assert shown.startswith("big.txt, lines 10-409 of 1000:")
    assert "10: line 10" in shown and "410: line 410" not in shown


def test_unknown_tools_and_wrong_input_are_errors(project):
    files = ProjectFiles(project)

    with pytest.raises(ToolError):
        files.run("delete_file", {"path": "x"})
    with pytest.raises(ToolError):
        files.run("read_file", {"start": 1})


# Choosing findings and running the whole analysis


def test_the_most_urgent_findings_are_chosen_first():
    low = make_finding("low-pkg", "GHSA-L", Severity.LOW)
    medium = make_finding("medium-pkg", "GHSA-M", Severity.MEDIUM)
    critical = make_finding("critical-pkg", "GHSA-C", Severity.CRITICAL)
    high = make_finding("high-pkg", "GHSA-H", Severity.HIGH)
    report = make_report(low, medium, high, critical)

    assert choose(report, 10) == [critical, high, medium]
    assert choose(report, 1) == [critical]


def test_analysis_notes_what_was_not_covered(project):
    findings = [make_finding(f"pkg{i}", f"GHSA-{i}") for i in range(3)]
    report = make_report(*findings)
    ai = ScriptedAI(Reply(stop="refused", detail="category: cyber"))

    analyze(report, project, ai, limit=2)

    notes = " ".join(report.notices)
    assert "no conclusion for GHSA-0:pkg0" in notes
    assert "1 other fix-first or fix-soon findings were not analysed" in notes
    assert report.analysed_by is None  # nothing was judged, so no model is named


def test_a_fallback_model_is_named_in_the_report(project):
    report = make_report(make_finding())
    ai = ScriptedAI(Reply(calls=record().calls, fallback_model="claude-opus-4-8"))

    analyze(report, project, ai, limit=5)

    assert "claude-opus-4-8 answered some findings" in report.analysed_by


def test_if_the_service_fails_the_work_so_far_is_kept(project):
    first, second = make_finding("a", "GHSA-A"), make_finding("b", "GHSA-B")
    report = make_report(first, second)
    ai = ScriptedAI(record(), ConnectorError("Anthropic did not accept the API key."))

    with pytest.raises(ConnectorError):
        analyze(report, project, ai, limit=5)

    assert first.analysis is not None and second.analysis is None
    assert any("stopped after 1 of 2 findings" in n for n in report.notices)
    assert report.analysed_by == "Scripted model at test"


@pytest.mark.parametrize("kind", ["terminal", "markdown", "html", "json"])
def test_every_format_names_the_model(kind):
    report = make_report(make_finding(), analysed_by="Claude test-model at <host>")

    assert "test-model" in render(report, kind)


# The command


@pytest.fixture
def command(monkeypatch, tmp_path, project):
    monkeypatch.setattr(settings, "config_dir", lambda: tmp_path / "config")
    monkeypatch.setattr(keys, "config_dir", lambda: tmp_path / "config")
    monkeypatch.setattr(keys, "_keyring", lambda: None)
    for name in settings.KNOWN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(cli, "scan_project", lambda path, **_: make_report(make_finding()))

    def invoke(ai, *args):
        made = []

        def fake_connector(chosen, variables):
            made.append(chosen)
            if isinstance(ai, Exception):
                raise ai
            return ai

        monkeypatch.setattr(cli, "make_connector", fake_connector)
        result = CliRunner().invoke(cli.app, ["analyze", str(project), *args])
        result.made = made
        return result

    return invoke


def test_analyze_prints_the_report_with_the_conclusion(command):
    result = command(ScriptedAI(record()), "--format", "markdown")

    assert result.exit_code == 0, result.output
    assert "Scripted model at test" in result.output
    assert "likely" in result.output.lower()


def test_options_choose_the_provider_and_model(command):
    result = command(
        ScriptedAI(record()), "--provider", "openai", "--model", "m1", "--max-findings", "2"
    )

    chosen = result.made[0]
    assert (chosen.provider, chosen.model, chosen.max_findings) == ("openai", "m1", 2)


def test_openai_without_a_model_stops_before_scanning(command):
    result = command(ScriptedAI(), "--provider", "openai")

    assert result.exit_code == 2 and "Choose a model" in result.output
    assert result.made == []


def test_a_missing_key_stops_before_scanning(command):
    result = command(ConnectorError("No Claude API key was found."))

    assert result.exit_code == 2 and "No Claude API key" in result.output


def test_dry_run_sends_nothing(command):
    result = command(ScriptedAI(), "--dry-run")

    assert result.exit_code == 0 and "Dry run: 1 findings" in result.output
    assert result.made == []


def test_a_failing_service_still_prints_the_report_and_exits_2(command):
    result = command(ScriptedAI(ConnectorError("Could not reach api.anthropic.com.")))

    assert result.exit_code == 2
    assert "lodash" in result.output and "Could not reach" in result.output


def test_the_suggested_fix_is_saved(project):
    finding = make_finding()
    investigate(ScriptedAI(record(suggested_fix="Escape req.body first.")), project, finding)

    assert finding.analysis.suggested_fix == "Escape req.body first."


def test_the_agent_must_give_a_suggested_fix_or_an_empty_one():
    schema = next(t for t in TOOLS if t.name == "record_analysis").parameters
    assert "suggested_fix" in schema["required"]
