import os
import subprocess

import pytest

from vulntracer.branch_diff import compare_packages, export_revision, find_git
from vulntracer.models import Package
from vulntracer.scanner.osv_scanner import EngineError


def git(folder, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=folder, check=True, capture_output=True,
    )  # fmt: skip


@pytest.fixture
def repo(tmp_path):
    folder = tmp_path / "repo"
    (folder / "app").mkdir(parents=True)
    git(folder, "init", "-b", "main")
    (folder / "app" / "lock").write_text("old")
    (folder / "top").write_text("top")
    git(folder, "add", ".")
    git(folder, "commit", "-m", "one")
    (folder / "app" / "lock").write_text("new")
    return folder


def test_exports_the_old_files_without_touching_the_working_copy(repo, tmp_path):
    target = tmp_path / "out"
    export_revision(repo, "main", target)

    assert (target / "app" / "lock").read_text() == "old"
    assert (repo / "app" / "lock").read_text() == "new"


def test_exports_only_the_scanned_folder(repo, tmp_path):
    target = tmp_path / "out"
    export_revision(repo / "app", "main", target)

    assert [p.name for p in target.iterdir()] == ["lock"]


@pytest.mark.parametrize("revision", ["nope", "--output=x"])
def test_an_unknown_branch_is_a_clear_error(repo, tmp_path, revision):
    with pytest.raises(EngineError, match="branch or commit"):
        export_revision(repo, revision, tmp_path / "out")


def test_a_folder_without_git_is_a_clear_error(tmp_path):
    with pytest.raises(EngineError):
        export_revision(tmp_path, "main", tmp_path / "out")


def test_lists_what_changed():
    def p(name, version):
        return Package(name=name, version=version, ecosystem="npm")

    changes = compare_packages(
        before=[p("same", "1"), p("up", "1"), p("gone", "1")],
        after=[p("same", "1"), p("up", "2"), p("new", "1")],
    )

    assert [(c.name, c.before, c.after) for c in changes] == [
        ("gone", ["1"], []), ("new", [], ["1"]), ("up", ["1"], ["2"]),
    ]  # fmt: skip


def test_a_git_program_inside_the_project_is_never_used(tmp_path, monkeypatch):
    name = "git.exe" if os.name == "nt" else "git"
    real, project = tmp_path / "real", tmp_path / "project"
    for folder in (real, project):
        folder.mkdir()
        (folder / name).write_text("")
        (folder / name).chmod(0o755)
    monkeypatch.chdir(project)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(project), str(real)]))

    assert find_git(project) == real / name


def test_missing_git_is_a_clear_error(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", "")

    with pytest.raises(EngineError, match="needs git"):
        find_git(tmp_path)
