import pytest
from test_reports import HOSTILE, make_finding, make_report

from vulntracer.models import Analysis, EolItem, Evidence, Verdict
from vulntracer.reports import Format, render, render_file
from vulntracer.reports.pdf import render_pdf


def text_of(report) -> str:
    """The PDF's page content, uncompressed so that the text can be searched."""
    return render_pdf(report, compress=False).decode("latin-1")


def test_it_is_a_pdf():
    data = render_file(make_report(make_finding()), Format.PDF)

    assert data.startswith(b"%PDF-")
    assert data.rstrip().endswith(b"%%EOF")


def test_render_says_to_use_render_file_for_a_pdf():
    with pytest.raises(ValueError, match="render_file"):
        render(make_report(), "pdf")


def test_every_finding_is_in_the_pdf():
    findings = [make_finding(f"pkg{i}", f"GHSA-{i}") for i in range(30)]
    text = text_of(make_report(*findings))

    for i in range(30):
        assert f"pkg{i}" in text
        assert f"GHSA-{i}" in text
    assert "Page 1 of" in text, "a long report runs over several numbered pages"


def test_every_page_carries_the_vulntracer_brand():
    text = text_of(make_report(*[make_finding(f"pkg{i}", f"GHSA-{i}") for i in range(30)]))

    pages = text.count("Dependency risk report")
    assert pages > 1
    assert text.count("(Vulntracer) Tj") == pages


def test_shows_the_update_the_risks_and_the_ai_answer():
    analysis = Analysis(
        verdict=Verdict.REACHABLE, explanation="Request data reaches template.",
        evidence=[Evidence(file="src/a.js", line=42, snippet="_.template(x)")],
        upgrade_notes="No breaking changes found.", effort="S",
    )  # fmt: skip
    text = text_of(make_report(make_finding(analysis=analysis)))

    for part in ("4.17.15", "4.17.21", "web/package-lock.json", "Command injection",
                 "Packages checked", "Likely reachable", "Request data reaches template.",
                 "src/a.js:42", "No breaking changes found."):  # fmt: skip
        assert part in text


def test_a_clean_report_says_what_was_checked():
    text = text_of(make_report())

    assert "No known vulnerabilities in 12 packages." in text
    assert "Checked 12 packages: npm" in text


def test_end_of_life_and_notices_are_shown():
    eol = EolItem(
        product="nodejs", label="Node.js", version="16", ended=True, date="2023-09-11",
        location="package.json",
    )  # fmt: skip
    text = text_of(make_report(eol=[eol], notices=["No lockfile for pyproject.toml"]))

    assert "End of life" in text
    assert "2023-09-11" in text
    assert "No lockfile for pyproject.toml" in text


def test_hostile_text_is_shown_as_text_not_markup():
    text = text_of(make_report(make_finding(summary=HOSTILE)))

    assert "alert" in text
    assert "<) Tj (script) Tj (>)" in text, "drawn as written, not read as markup"


def test_text_the_font_cannot_show_becomes_a_question_mark():
    text = text_of(make_report(make_finding(summary="Fehler 漏洞 in parser")))

    assert "Fehler ?? in parser" in text
