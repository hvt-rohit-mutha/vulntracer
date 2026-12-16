import pytest

from vulntracer.dependencies.versions import compare, is_newer


@pytest.mark.parametrize(
    ("older", "newer"),
    [
        ("1.9.0", "1.10.0"),
        ("2.10", "2.10.1"),
        ("1.0.0-rc.1", "1.0.0"),
        ("1.0.0-alpha", "1.0.0-beta"),
        ("2.0.0rc1", "2.0.0"),
        ("1.0.0-rc.2", "1.0.0-rc.10"),
        ("v1.2.3", "v1.2.4"),
        ("2.14.1", "2.15.0"),
        ("5.3.0", "5.3.0.1"),
    ],
)
def test_orders_versions_from_different_ecosystems(older, newer):
    assert compare(older, newer) < 0
    assert compare(newer, older) > 0


@pytest.mark.parametrize(
    ("a", "b"),
    [("2.10", "2.10.0"), ("v1.2.3", "1.2.3"), ("1.0+build5", "1.0"), ("5.3.0.RELEASE", "5.3.0")],
)
def test_treats_different_spellings_of_a_version_as_equal(a, b):
    assert compare(a, b) == 0


def test_is_newer_is_false_for_the_same_version():
    assert not is_newer("2.10.0", than="2.10")
