"""The issues table in every report format, and the shortened list of newer versions."""

import datetime
import json

import pytest
from test_reports import HOSTILE, make_finding, make_report

from vulntracer.models import (
    Analysis,
    EolItem,
    Evidence,
    Outdated,
    Package,
    ParentCheck,
    ParentUpdate,
    Search,
    Verdict,
)
from vulntracer.reports import render
from vulntracer.reports.terminal import render_terminal

FORMATS = ["terminal", "markdown", "html"]
HEADINGS = {"terminal": "\nIssues\n", "markdown": "## Issues", "html": "<h2>Issues"}
FIX_FIRST = {"terminal": "\nFix first\n", "markdown": "## Fix first", "html": "<h2>Fix first"}


def flat(text):
    return " ".join(text.split())


def analysed(**extra):
    place = Evidence(file="src/server.js", line=10, snippet="_.template(input)")
    return make_finding(
        analysis=Analysis(
            verdict=Verdict.REACHABLE, explanation="Input reaches it.", evidence=[place],
            suggested_fix=extra.pop("suggested_fix", "Use a fixed variable name."),
        ),
        **extra,
    )  # fmt: skip


def python_eol():
    return EolItem(
        label="Python", version="3.9", location="Dockerfile", ended=True,
        date=datetime.date(2025, 10, 31), supported="3.15",
    )  # fmt: skip


@pytest.mark.parametrize("kind", FORMATS)
def test_the_issues_table_comes_before_the_fix_first_list(kind):
    text = render(make_report(make_finding()), kind)

    assert text.index(HEADINGS[kind]) < text.index(FIX_FIRST[kind])


@pytest.mark.parametrize("kind", FORMATS)
def test_a_vulnerability_row_has_every_column(kind):
    text = flat(render(make_report(make_finding()), kind))

    for expected in ["Security", "lodash 4.17.15", "web/package-lock.json", "High"]:
        assert expected in text
    assert "Update lodash to 4.17.21" in text
    assert "high 7.2" in text, "the risk says why"


@pytest.mark.parametrize("kind", FORMATS)
def test_the_ai_places_and_suggestion_are_shown_and_labelled(kind):
    text = flat(render(make_report(analysed()), kind))

    assert "src/server.js:10" in text
    assert "AI suggestion (review before applying)" in text
    assert "Use a fixed variable name." in text


@pytest.mark.parametrize("kind", FORMATS)
def test_a_row_says_when_no_ai_looked_at_the_code(kind):
    assert "Not analysed" in flat(render(make_report(make_finding()), kind))


@pytest.mark.parametrize("kind", FORMATS)
def test_an_out_of_support_row(kind):
    text = flat(render(make_report(eol=[python_eol()]), kind))

    for expected in ["Out of support", "Python 3.9", "Dockerfile", "Move to Python 3.15"]:
        assert expected in text


@pytest.mark.parametrize("kind", FORMATS)
def test_a_deprecated_row(kind):
    package = Package(name="request", version="2.88.2", ecosystem="npm", locations=["x/lock"])
    item = Outdated(package=package, latest="3.0.0", change="major", deprecated=True)
    text = flat(render(make_report(outdated=[item]), kind))

    assert "Deprecated" in text
    assert "Update request to 3.0.0, or replace it" in text


@pytest.mark.parametrize("kind", FORMATS)
def test_an_indirect_row_says_which_parent_to_update(kind):
    finding = make_finding()
    finding.package.direct = False
    finding.package.brought_in_by = ["mkdirp 0.5.1"]
    parent = ParentUpdate(name="mkdirp", version="0.5.1", state="update", target="0.5.5")
    check = ParentCheck(package=finding.package, updates=[parent])
    text = render(make_report(finding, parents=[check]), kind)
    table = text[text.index(HEADINGS[kind]) : text.index(FIX_FIRST[kind])]

    assert "Update mkdirp 0.5.1 → 0.5.5 (patch)" in flat(table)


@pytest.mark.parametrize("kind", FORMATS)
def test_hostile_ai_suggestions_are_only_text(kind):
    text = render(make_report(analysed(suggested_fix=HOSTILE)), kind)

    assert "\x07" not in text
    assert "\x1b[31m" not in text
    if kind != "terminal":  # in a terminal, tags are harmless text
        assert "<script>alert" not in text


def test_json_has_the_issues():
    data = json.loads(render(make_report(analysed(), eol=[python_eol()]), "json"))

    assert [(i["kind"], i["risk"]) for i in data["issues"]] == [
        ("security", "high"),
        ("out_of_support", "high"),
    ]
    assert data["issues"][0]["suggestion"] == "Use a fixed variable name."


# Newer versions: only the five biggest changes, unless everything is asked for


def outdated_list():
    changes = ["patch", "major", "minor", "patch", "major", "minor", "patch", "major"]
    return [
        Outdated(
            package=Package(name=f"pkg{i}", version="1.0.0", ecosystem="npm"),
            latest="9.9.9",
            change=change,
        )
        for i, change in enumerate(changes)
    ]


@pytest.mark.parametrize("kind", ["markdown", "html"])
def test_newer_versions_show_the_five_biggest_changes(kind):
    text = flat(render(make_report(outdated=outdated_list()), kind))

    for shown in ["pkg1", "pkg4", "pkg7", "pkg2", "pkg5"]:
        assert shown in text
    for hidden in ["pkg0", "pkg3", "pkg6"]:
        assert hidden not in text
    assert "and 3 more" in text


def test_the_short_terminal_report_shows_five_newer_versions():
    text = flat(render_terminal(make_report(outdated=outdated_list()), full=False))

    assert "pkg0" not in text
    assert "and 3 more" in text


def test_the_full_terminal_report_shows_every_newer_version():
    text = flat(render_terminal(make_report(outdated=outdated_list()), full=True))

    assert all(f"pkg{i}" in text for i in range(8))


def test_json_keeps_every_newer_version():
    data = json.loads(render(make_report(outdated=outdated_list()), "json"))

    assert len(data["outdated"]) == 8


@pytest.mark.parametrize("kind", FORMATS)
def test_a_likely_unreachable_row_says_what_was_searched(kind):
    searched = Analysis(
        verdict=Verdict.UNREACHABLE, explanation="Not used.",
        searches=[Search(text="toFormData", matches=0), Search(text="lodash", matches=4)],
    )  # fmt: skip
    text = flat(render(make_report(make_finding(analysis=searched)), kind))

    searched_for = "Searched for “toFormData” (0 matches), “lodash” (4 matches)"
    assert f"Likely not reachable. {searched_for}" in text
    assert "No use cited" not in text
