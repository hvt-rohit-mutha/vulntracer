import json

import pytest

from vulntracer.dependencies.direct import mark_direct
from vulntracer.models import Package


def package(name, location, ecosystem="npm", estimated=False):
    return Package(
        name=name, version="1.0.0", ecosystem=ecosystem, locations=[location], estimated=estimated
    )


@pytest.mark.parametrize(
    ("manifest", "content", "lockfile", "ecosystem", "direct", "indirect"),
    [
        ("package.json", json.dumps({"dependencies": {"a": "1"}, "devDependencies": {"b": "1"}}),
         "package-lock.json", "npm", ["a", "b"], ["c"]),
        ("pyproject.toml", '[project]\ndependencies = ["My_Lib[x]>=1", "b ; python_version>\'3\'"]',
         "uv.lock", "PyPI", ["my-lib", "b"], ["c"]),
        ("pyproject.toml", '[tool.poetry.dependencies]\npython = "^3.11"\na = "^1"',
         "poetry.lock", "PyPI", ["a"], ["c"]),
        ("Pipfile", '[packages]\na = "*"\n[dev-packages]\nb = "*"',
         "Pipfile.lock", "PyPI", ["a", "b"], ["c"]),
        ("go.mod", "module x\nrequire (\n\texample.com/a v1.0.0\n"
         "\texample.com/c v1.0.0 // indirect\n)",
         "go.mod", "Go", ["example.com/a"], ["example.com/c"]),
        ("Cargo.toml", '[dependencies]\na = "1"\nb = { version = "1" }',
         "Cargo.lock", "crates.io", ["a", "b"], ["c"]),
        ("composer.json", json.dumps({"require": {"v/a": "1", "php": "8"}}),
         "composer.lock", "Packagist", ["v/a"], ["v/c"]),
        ("Gemfile.lock", "GEM\n  specs:\n    a (1.0)\n    c (1.0)\n\nDEPENDENCIES\n  a (~> 1.0)\n",
         "Gemfile.lock", "RubyGems", ["a"], ["c"]),
    ],
)  # fmt: skip
def test_tells_direct_from_indirect(
    tmp_path, manifest, content, lockfile, ecosystem, direct, indirect
):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / manifest).write_text(content)
    packages = [package(n, f"app/{lockfile}", ecosystem) for n in direct + indirect]

    mark_direct(packages, tmp_path)

    assert [p.name for p in packages if p.direct is True] == direct
    assert [p.name for p in packages if p.direct is False] == indirect


def test_packages_listed_in_requirements_are_direct_and_worked_out_ones_are_not(tmp_path):
    (tmp_path / "requirements.txt").write_text("a==1\n")
    packages = [
        package("a", "requirements.txt", "PyPI"),
        package("b", "requirements.txt", "PyPI", estimated=True),
    ]
    mark_direct(packages, tmp_path)

    assert [p.direct for p in packages] == [True, False]


def test_compiled_requirements_are_unknown(tmp_path):
    (tmp_path / "requirements.txt").write_text("a==1\nb==1\n    # via a\n")
    packages = [package("a", "requirements.txt", "PyPI")]
    mark_direct(packages, tmp_path)

    assert packages[0].direct is None


@pytest.mark.parametrize("content", [None, "{not json", '{"workspaces": ["packages/*"]}'])
def test_says_unknown_rather_than_guessing(tmp_path, content):
    if content is not None:
        (tmp_path / "package.json").write_text(content)
    packages = [package("a", "package-lock.json")]
    mark_direct(packages, tmp_path)

    assert packages[0].direct is None


def test_only_the_version_npm_installed_for_the_project_is_direct(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"jwt": "2", "short": "npm:real@1"}}')
    lock = {
        "packages": {
            "": {},
            "node_modules/jwt": {"version": "2.0.0"},
            "node_modules/other/node_modules/jwt": {"version": "1.0.0"},
            "node_modules/short": {"name": "real", "version": "1.0.0"},
        }
    }
    (tmp_path / "package-lock.json").write_text(json.dumps(lock))
    old, new, aliased = (package(n, "package-lock.json") for n in ("jwt", "jwt", "real"))
    new.version = "2.0.0"
    mark_direct([old, new, aliased], tmp_path)

    assert [old.direct, new.direct, aliased.direct] == [False, True, True]


NPM = {"dependencies": {"a": "^1"}}
NPM_LOCK = {
    "packages": {
        "": NPM,
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1"}},
        "node_modules/b": {"version": "1.0.0", "dependencies": {"c": "^1"}},
        "node_modules/c": {"version": "1.0.0"},
    }
}
OLD_NPM_LOCK = {
    "lockfileVersion": 1,
    "dependencies": {
        "a": {
            "version": "1.0.0", "requires": {"b": "^1"},
            "dependencies": {"b": {"version": "1.0.0", "requires": {"c": "^1"}}},
        },
        "c": {"version": "1.0.0"},
    },
}  # fmt: skip
YARN = """# yarn lockfile v1

a@^1:
  version "1.0.0"
  dependencies:
    b "^1"

b@^1, "b@>=1 <2":
  version "1.0.0"
  dependencies:
    c "^1"

c@^1:
  version "1.0.0"
"""
YARN_BERRY = """__metadata:
  version: 8

"a@npm:^1":
  version: 1.0.0
  dependencies:
    b: "npm:^1"
  languageName: node

"app@workspace:.":
  version: 0.0.0-use.local
  dependencies:
    a: "npm:^1"
  languageName: unknown

"b@npm:^1":
  version: 1.0.0
  dependencies:
    c: "npm:^1"

"c@npm:^1":
  version: 1.0.0
"""
POETRY = """
[[package]]
name = "a"
version = "1.0.0"
[package.dependencies]
B = ">=1"
[[package]]
name = "b"
version = "1.0.0"
[package.dependencies]
c = {version = ">=1", optional = true}
[[package]]
name = "c"
version = "1.0.0"
"""
UV = """
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "a" }]
[[package]]
name = "a"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "b" }]
[[package]]
name = "b"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "c", marker = "python_version > '3'" }]
[[package]]
name = "c"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
"""
CARGO = """
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["a"]
[[package]]
name = "a"
version = "1.0.0"
source = "registry+x"
dependencies = ["b 1.0.0"]
[[package]]
name = "b"
version = "1.0.0"
source = "registry+x"
dependencies = ["c 1.0.0 (registry+x)"]
[[package]]
name = "c"
version = "1.0.0"
source = "registry+x"
"""
COMPOSER = {
    "packages": [
        {"name": "a", "version": "1.0.0", "require": {"php": "8", "b": "1"}},
        {"name": "b", "version": "1.0.0", "require": {"c": "1"}},
    ],
    "packages-dev": [{"name": "c", "version": "1.0.0"}],
}
GEMS = """GEM
  remote: https://rubygems.org/
  specs:
    a (1.0.0)
      b (~> 1.0)
    b (1.0.0)
      c
    c (1.0.0)

DEPENDENCIES
  a (~> 1.0)
"""
NUGET = {
    "dependencies": {
        "net8.0": {
            "a": {"type": "Direct", "resolved": "1.0.0", "dependencies": {"B": "1.0.0"}},
            "B": {"type": "Transitive", "resolved": "1.0.0", "dependencies": {"c": "1.0.0"}},
            "C": {"type": "Transitive", "resolved": "1.0.0"},
        }
    }
}
LOCKFILES = [
    ("package-lock.json", NPM_LOCK, "package.json", NPM),
    ("package-lock.json", OLD_NPM_LOCK, "package.json", NPM),
    ("yarn.lock", YARN, "package.json", NPM),
    ("yarn.lock", YARN_BERRY, "package.json", NPM | {"workspaces": ["x/*"]}),
    ("poetry.lock", POETRY, "pyproject.toml", '[tool.poetry.dependencies]\na = "^1"'),
    ("uv.lock", UV, "pyproject.toml", '[project]\ndependencies = ["a"]'),
    ("Cargo.lock", CARGO, "Cargo.toml", "[workspace]\nmembers = ['app']"),
    ("composer.lock", COMPOSER, "composer.json", {"require": {"a": "1"}}),
    ("Gemfile.lock", GEMS, "Gemfile", "gem 'a'"),
    ("packages.lock.json", NUGET, "app.csproj", "<Project/>"),
]


ECOSYSTEMS = {
    "poetry.lock": "PyPI", "uv.lock": "PyPI", "Cargo.lock": "crates.io",
    "composer.lock": "Packagist", "Gemfile.lock": "RubyGems", "packages.lock.json": "NuGet",
}  # fmt: skip


def write(path, content):
    path.write_text(content if isinstance(content, str) else json.dumps(content))


@pytest.mark.parametrize(("lockfile", "lock", "manifest", "content"), LOCKFILES)
def test_names_the_direct_package_that_brings_in_an_indirect_one(
    tmp_path, lockfile, lock, manifest, content
):
    write(tmp_path / lockfile, lock)
    write(tmp_path / manifest, content)
    packages = [package(name, lockfile, ECOSYSTEMS.get(lockfile, "npm")) for name in "abc"]
    mark_direct(packages, tmp_path)

    assert [p.direct for p in packages] == [True, False, False]
    assert [p.brought_in_by for p in packages] == [[], ["a 1.0.0"], ["a 1.0.0"]]


def npm_project(tmp_path, entries):
    write(tmp_path / "package.json", {"dependencies": entries[""].get("dependencies", {})})
    write(tmp_path / "package-lock.json", {"packages": entries})


def test_each_installed_copy_has_its_own_parent(tmp_path):
    npm_project(tmp_path, {
        "": {"dependencies": {"x": "1", "y": "1"}},
        "node_modules/x": {"version": "1.0.0", "dependencies": {"c": "1"}},
        "node_modules/y": {"version": "1.0.0", "dependencies": {"c": "2"}},
        "node_modules/y/node_modules/c": {"version": "2.0.0"},
        "node_modules/c": {"version": "1.0.0"},
    })  # fmt: skip
    old, new = package("c", "package-lock.json"), package("c", "package-lock.json")
    new.version = "2.0.0"
    mark_direct([old, new], tmp_path)

    assert old.brought_in_by == ["x 1.0.0"]
    assert new.brought_in_by == ["y 1.0.0"]


def test_names_every_parent_and_survives_circles(tmp_path):
    npm_project(tmp_path, {
        "": {"dependencies": {"x": "1", "y": "1"}},
        "node_modules/x": {"version": "1.0.0", "dependencies": {"c": "1"}},
        "node_modules/y": {"version": "1.0.0", "dependencies": {"d": "1"}},
        "node_modules/c": {"version": "1.0.0", "dependencies": {"d": "1"}},
        "node_modules/d": {"version": "1.0.0", "dependencies": {"c": "1"}},
    })  # fmt: skip
    packages = [package("c", "package-lock.json")]
    mark_direct(packages, tmp_path)

    assert packages[0].brought_in_by == ["x 1.0.0", "y 1.0.0"]


def test_npm_workspaces_are_part_of_the_project(tmp_path):
    entries = {
        "": {"workspaces": ["apps/*"]},
        "apps/web": {"version": "0.1.0", "dependencies": {"a": "1"}},
        "node_modules/web": {"resolved": "apps/web", "link": True},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "1"}},
        "node_modules/b": {"version": "1.0.0"},
    }
    write(tmp_path / "package.json", {"workspaces": ["apps/*"]})
    write(tmp_path / "package-lock.json", {"packages": entries})
    packages = [package("a", "package-lock.json"), package("b", "package-lock.json")]
    mark_direct(packages, tmp_path)

    assert [p.direct for p in packages] == [True, False]
    assert packages[1].brought_in_by == ["a 1.0.0"]


@pytest.mark.parametrize("lock", ["{broken", "[]", '{"packages": {"node_modules/b": 3}}'])
def test_a_damaged_lockfile_gives_no_parent(tmp_path, lock):
    write(tmp_path / "package.json", NPM)
    write(tmp_path / "package-lock.json", lock)
    packages = [package("b", "package-lock.json")]
    mark_direct(packages, tmp_path)

    assert packages[0].brought_in_by == []


def test_similar_npm_names_are_different_packages(tmp_path):
    npm_project(tmp_path, {
        "": {"dependencies": {"x": "1", "object-assign": "1"}},
        "node_modules/x": {"version": "1.0.0", "dependencies": {"object.assign": "1"}},
        "node_modules/object.assign": {"version": "1.0.0"},
        "node_modules/object-assign": {"version": "1.0.0"},
    })  # fmt: skip
    dot, dash = (package(n, "package-lock.json") for n in ("object.assign", "object-assign"))
    mark_direct([dot, dash], tmp_path)

    assert [dot.direct, dash.direct] == [False, True]
    assert dot.brought_in_by == ["x 1.0.0"]


def test_similar_npm_names_are_different_without_a_readable_lockfile(tmp_path):
    write(tmp_path / "package.json", {"dependencies": {"object-assign": "1"}})
    packages = [package("object.assign", "pnpm-lock.yaml")]
    mark_direct(packages, tmp_path)

    assert packages[0].direct is False
