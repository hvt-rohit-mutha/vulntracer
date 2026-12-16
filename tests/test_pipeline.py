import copy
import json
import subprocess

import pytest

from vulntracer.lookups.http_cache import LookupFailed
from vulntracer.pipeline import scan
from vulntracer.scanner.osv_scanner import EngineError


def at(output, root):
    """The sample output as if it had been scanned in this folder."""
    return json.loads(json.dumps(output).replace("/repo/", root.resolve().as_posix() + "/"))


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "demo"
    (root / "js").mkdir(parents=True)
    (root / "py").mkdir()
    (root / "js" / "package-lock.json").write_text("{}")
    (root / "js" / "package.json").write_text('{"dependencies": {"lodash": "4.17.15"}}')
    (root / "py" / "requirements.txt").write_text("requests==2.19.0\njinja2==2.10\n")
    return root


def no_data(url):
    return None


def test_a_full_scan(project, osv_sample):
    report = scan(project, run=lambda folder: at(osv_sample, folder), fetch=no_data)

    assert report.project == "demo"
    assert report.package_count == 9
    assert report.ecosystems == {"npm": 2, "PyPI": 7}
    assert {a.package.name for a in report.actions} == {
        "lodash", "minimist", "jinja2", "requests", "certifi", "idna", "urllib3",
    }  # fmt: skip
    assert sum(len(a.findings) for a in report.actions) == len(report.findings)


def test_lookups_that_fail_are_mentioned(project, osv_sample):
    def down(url):
        raise LookupFailed("down")

    report = scan(project, run=lambda folder: at(osv_sample, folder), fetch=down)

    assert any("latest version" in n and "lodash" in n for n in report.notices)


def test_package_files_that_were_not_read_are_mentioned(project, osv_sample):
    (project / "go.mod").write_text("module x")
    report = scan(project, run=lambda folder: at(osv_sample, folder), fetch=no_data)

    assert any("go.mod" in n for n in report.notices)
    assert not any("requirements.txt" in n for n in report.notices)


def test_no_package_files_is_an_error_not_a_clean_result(project):
    with pytest.raises(EngineError, match="No supported package files"):
        scan(project, run=lambda folder: None, fetch=no_data)


def test_a_missing_folder_is_a_clear_error(tmp_path):
    with pytest.raises(EngineError, match="not a folder"):
        scan(tmp_path / "nope", run=lambda folder: None, fetch=no_data)


def test_base_reports_only_what_changed(project, osv_sample):
    def git(*args):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
            cwd=project, check=True, capture_output=True,
        )  # fmt: skip

    git("init", "-b", "main")
    git("add", ".")
    git("commit", "-m", "one")

    updated = copy.deepcopy(osv_sample)
    lodash = updated["results"][0]["packages"][0]
    lodash["package"]["version"] = "4.17.21"
    lodash["vulnerabilities"] = lodash["vulnerabilities"][-1:]
    last = lodash["vulnerabilities"][0]["id"]
    lodash["groups"] = [{"ids": [last], "max_severity": "5.0"}]

    def run(folder):
        is_new = folder.resolve() == project.resolve()
        return at(updated if is_new else osv_sample, folder)

    report = scan(project, run=run, fetch=no_data, base="main")

    assert [(c.name, c.before, c.after) for c in report.changes] == [
        ("lodash", ["4.17.15"], ["4.17.21"])
    ]
    assert {f.package.name for f in report.findings} == {"lodash"}
    assert len(report.findings) == 1
    assert len(report.resolved) == 4
    assert last not in {i for f in report.resolved for i in f.advisory_ids}


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("package.json", '{"dependencies": {"lodash": "4.17.15"}}'),
        ("pyproject.toml", '[project]\ndependencies = ["requests"]'),
        ("Cargo.toml", '[dependencies]\na = "1"'),
        ("composer.json", '{"require": {"a/b": "1"}}'),
        ("Gemfile", 'gem "rails"'),
        ("App.csproj", '<PackageReference Include="A" Version="1" />'),
        ("build.gradle.kts", 'implementation("a:b:1")'),
    ],
)
def test_projects_without_a_lockfile_are_mentioned(project, osv_sample, name, content):
    (project / "web").mkdir()
    (project / "web" / name).write_text(content)
    report = scan(project, run=lambda folder: at(osv_sample, folder), fetch=no_data)

    assert any("no lockfile" in n and f"web/{name}" in n for n in report.notices)


def test_projects_that_need_no_lockfile_are_not_mentioned(project, osv_sample):
    (project / "tools").mkdir()
    (project / "tools" / "package.json").write_text('{"type": "module"}')
    (project / "tools" / "pyproject.toml").write_text("[tool.ruff]\nline-length = 100")
    report = scan(project, run=lambda folder: at(osv_sample, folder), fetch=no_data)

    assert not any("no lockfile" in n for n in report.notices)


@pytest.mark.parametrize(("workspaces", "mentioned"), [(["packages/*"], False), (None, True)])
def test_a_lockfile_higher_up_counts_only_for_workspaces(
    project, osv_sample, workspaces, mentioned
):
    root = {"dependencies": {"lodash": "4.17.15"}}
    (project / "js" / "package.json").write_text(
        json.dumps(root | ({"workspaces": workspaces} if workspaces else {}))
    )
    (project / "js" / "packages" / "a").mkdir(parents=True)
    (project / "js" / "packages" / "a" / "package.json").write_text('{"dependencies": {"b": "1"}}')
    report = scan(project, run=lambda folder: at(osv_sample, folder), fetch=no_data)

    assert any("no lockfile" in n for n in report.notices) is mentioned


def test_the_error_for_nothing_found_explains_a_missing_lockfile(project):
    (project / "package.json").write_text('{"dependencies": {"b": "1"}}')

    with pytest.raises(EngineError, match=r"no lockfile.*package\.json"):
        scan(project, run=lambda folder: None, fetch=no_data)


def test_proposed_versions_are_checked(project, osv_sample):
    def check(packages):
        bad = next(p for p in packages if p.name == "lodash")
        return {
            "results": [{
                "source": {"path": "/x", "type": "lockfile"},
                "packages": [{
                    "package": {"name": "lodash", "version": bad.version, "ecosystem": "npm"},
                    "vulnerabilities": [{
                        "id": "GHSA-new", "affected": [{
                            "package": {"name": "lodash", "ecosystem": "npm"},
                            "ranges": [{"type": "SEMVER", "events": [
                                {"introduced": bad.version}, {"fixed": "99.0.0"}]}],
                        }],
                    }],
                    "groups": [{"ids": ["GHSA-new"], "max_severity": "5.0"}],
                }],
            }]
        } if bad.version != "99.0.0" else {}  # fmt: skip

    report = scan(project, run=lambda f: at(osv_sample, f), check=check, fetch=no_data)

    assert {a.package.name: a.target_version for a in report.actions}["lodash"] == "99.0.0"
    assert "GHSA-new" not in report.model_dump_json(include={"findings"})


def test_a_failed_version_check_is_mentioned(project, osv_sample):
    def check(packages):
        raise EngineError("down")

    report = scan(project, run=lambda f: at(osv_sample, f), check=check, fetch=no_data)

    assert any("proposed versions" in n for n in report.notices)
    assert report.actions
