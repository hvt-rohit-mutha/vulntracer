import pytest

from vulntracer.ai.evidence import EvidenceError, check_analysis, count_matches
from vulntracer.models import Finding, Package, Severity, Verdict


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "app.js").write_text(
        "const _ = require('lodash');\n\nexport const f = (x) =>\n    _.template(x)();\n"
    )
    (root / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}')
    (root / ".env").write_text("SECRET=abc123\n")
    (tmp_path / "outside.js").write_text("_.template(x)\n")
    return root


@pytest.fixture
def finding():
    package = Package(
        name="lodash", version="4.17.15", ecosystem="npm", locations=["package-lock.json"],
        direct=True,
    )  # fmt: skip
    return Finding(
        id="GHSA-1:lodash@4.17.15", package=package, advisory_ids=["GHSA-1"],
        summary="Code injection in lodash", details="Input reaches `_.template` unescaped.",
        severity=Severity.HIGH,
    )  # fmt: skip


def check(project, finding, *, verdict=Verdict.REACHABLE, evidence=(), searches=(), why="because"):
    return check_analysis(
        project, finding, verdict=verdict, explanation=why, evidence=list(evidence),
        searches=list(searches),
    )  # fmt: skip


def cite(file="src/app.js", line=4, snippet="_.template(x)"):
    return {"file": file, "line": line, "snippet": snippet}


def test_accepts_a_real_citation(project, finding):
    analysis = check(project, finding, evidence=[cite()])

    assert analysis.verdict is Verdict.REACHABLE
    assert analysis.evidence[0].snippet == "_.template(x)();"


def test_spacing_differences_do_not_matter(project, finding):
    assert check(project, finding, evidence=[cite(snippet="  _.template(x)(); ")])


@pytest.mark.parametrize(
    "bad",
    [
        cite(snippet="_.merge(x)"),
        cite(line=3),
        cite(line=99),
        cite(line=0),
        cite(file="src/missing.js"),
        cite(snippet=""),
        cite(snippet="x"),
    ],
)
def test_refuses_evidence_that_is_not_in_the_file(project, finding, bad):
    with pytest.raises(EvidenceError):
        check(project, finding, evidence=[bad])


def test_one_bad_citation_refuses_the_whole_answer(project, finding):
    with pytest.raises(EvidenceError):
        check(project, finding, evidence=[cite(), cite(line=99)])


@pytest.mark.parametrize("path", ["../outside.js", "src/../../outside.js"])
def test_refuses_files_outside_the_project(project, finding, path):
    with pytest.raises(EvidenceError, match="outside"):
        check(project, finding, evidence=[cite(file=path, line=1)])


def test_refuses_an_absolute_path_outside_the_project(project, finding):
    path = str(project.parent / "outside.js")
    with pytest.raises(EvidenceError, match="outside"):
        check(project, finding, evidence=[cite(file=path, line=1)])


def test_never_copies_secrets_into_a_report(project, finding):
    with pytest.raises(EvidenceError, match="secret"):
        check(project, finding, evidence=[cite(file=".env", line=1, snippet="SECRET=abc123")])


def test_reachable_needs_evidence(project, finding):
    with pytest.raises(EvidenceError, match="evidence"):
        check(project, finding)


def test_listing_the_package_is_not_evidence_of_using_it(project, finding):
    with pytest.raises(EvidenceError, match="package file"):
        check(project, finding, evidence=[cite("package.json", 1, '"lodash": "4.17.15"')])


def test_unreachable_needs_a_search(project, finding):
    with pytest.raises(EvidenceError, match="search"):
        check(project, finding, verdict=Verdict.UNREACHABLE)


def test_searches_are_run_again_and_counted(project, finding):
    analysis = check(
        project, finding, verdict=Verdict.UNREACHABLE, searches=["_.template", "_.zipObjectDeep"]
    )
    counts = {s.text: s.matches for s in analysis.searches}

    assert counts["_.template"] == 1
    assert counts["_.zipObjectDeep"] == 0


def test_the_package_name_is_always_searched_outside_package_files(project, finding):
    analysis = check(project, finding, verdict=Verdict.UNREACHABLE, searches=["_.template"])

    assert {s.text: s.matches for s in analysis.searches} == {"_.template": 1, "lodash": 1}


@pytest.mark.parametrize("text", ["zzz_not_there", "lodash", "LODASH", "_._"])
def test_unreachable_needs_a_search_for_something_the_advisory_names(project, finding, text):
    with pytest.raises(EvidenceError, match="advisory names"):
        check(project, finding, verdict=Verdict.UNREACHABLE, searches=[text])


def test_one_search_from_the_advisory_is_enough(project, finding):
    searches = ["zzz_not_there", "template("]

    assert check(project, finding, verdict=Verdict.UNREACHABLE, searches=searches)


@pytest.mark.parametrize("folder", ["bin", "build", "dist", "env", "obj", "target"])
def test_searches_folders_that_can_hold_the_projects_own_code(project, folder):
    (project / folder).mkdir()
    (project / folder / "cli.js").write_text("_.template(argv)\n")

    assert f"{folder}/cli.js:1" in count_matches(project, ["_.template"])[0].examples


@pytest.mark.parametrize("folder", ["node_modules", "vendor", ".venv", "venv", ".git"])
def test_does_not_search_installed_packages(project, folder):
    (project / folder).mkdir()
    (project / folder / "lib.js").write_text("_.template(argv)\n")

    assert count_matches(project, ["_.template"])[0].examples == ["src/app.js:4"]


def test_examples_show_source_code_before_possible_build_output(project):
    (project / "dist").mkdir()
    (project / "dist" / "bundle.js").write_text("_.template(x)\n" * 10)

    assert count_matches(project, ["_.template"])[0].examples[0] == "src/app.js:4"


@pytest.mark.parametrize("kind", ["html", "md", "json"])
def test_an_earlier_report_is_not_counted_as_code(project, kind):
    (project / f"vulntracer-report.{kind}").write_text("_.template\n")

    assert count_matches(project, ["_.template"])[0].matches == 1


def test_an_earlier_report_is_not_evidence(project, finding):
    (project / "vulntracer-report.md").write_text("_.template(x)\n")

    with pytest.raises(EvidenceError, match="report"):
        check(project, finding, evidence=[cite("vulntracer-report.md", 1)])


def test_unsure_is_always_allowed(project, finding):
    assert check(project, finding, verdict=Verdict.UNSURE).verdict is Verdict.UNSURE


def test_an_explanation_is_required(project, finding):
    with pytest.raises(EvidenceError, match="explanation"):
        check(project, finding, verdict=Verdict.UNSURE, why="  ")


@pytest.mark.parametrize("direct", [False, None])
def test_only_a_direct_package_can_be_called_unreachable(project, finding, direct):
    finding.package.direct = direct

    with pytest.raises(EvidenceError, match="unsure"):
        check(project, finding, verdict=Verdict.UNREACHABLE, searches=["_.template"])
    assert check(project, finding, verdict=Verdict.UNSURE, searches=["_.template"])
    assert check(project, finding, evidence=[cite()])


def test_a_suggested_fix_is_kept_as_written(project, finding):
    analysis = check_analysis(
        project, finding, verdict=Verdict.REACHABLE, explanation="because",
        evidence=[cite()], searches=[], suggested_fix="  Escape x before the template.  ",
    )  # fmt: skip

    assert analysis.suggested_fix == "Escape x before the template."


def test_at_most_twenty_places_can_be_cited(project, finding):
    (project / "src" / "many.js").write_text("_.template(x)\n" * 21)
    places = [cite("src/many.js", n, "_.template(x)") for n in range(1, 22)]

    with pytest.raises(EvidenceError, match="20"):
        check(project, finding, evidence=places)
    assert len(check(project, finding, evidence=places[:20]).evidence) == 20
