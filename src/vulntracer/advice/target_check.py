"""Check the versions that a report is about to recommend.

The version that fixes one problem can have another problem of its own.
"""

from collections.abc import Callable, Iterable

from ..dependencies.lockfile_graph import normal
from ..dependencies.versions import compare
from ..models import Finding, Package, TargetCheck
from .updates import best_target, group_by_package

Find = Callable[[list[Package]], list[Finding]]
"""Returns the known problems of these package versions."""


def check_targets(findings: Iterable[Finding], find: Find) -> list[TargetCheck]:
    groups = group_by_package(findings)
    problems: dict[tuple[str, str, str], list[Finding]] = {key: [] for key in groups}
    malicious: dict[tuple[str, str, str], set[str]] = {key: set() for key in groups}
    checked: set[tuple[tuple[str, str, str], str]] = set()

    while True:
        targets = {
            key: best_target(group + problems[key], group[0].package.version, malicious[key])
            for key, group in groups.items()
        }
        todo = {
            key: groups[key][0].package.model_copy(update={"version": target})
            for key, target in targets.items()
            if target and (key, target) not in checked
        }
        if not todo:
            break
        found = find(list(todo.values()))
        for key, proposed in todo.items():
            checked.add((key, proposed.version))
            own = [f for f in found if _is_same(f.package, proposed)]
            problems[key] += own
            if any(f.malicious for f in own):
                malicious[key].add(proposed.version)

    return [
        TargetCheck(
            package=group[0].package,
            target=targets[key],
            remaining=_remaining(group, problems[key], targets[key]),
        )
        for key, group in groups.items()
    ]


def _remaining(group: list[Finding], problems: list[Finding], target: str | None) -> list[str]:
    """Problems of the target that the project does not have today."""
    if target is None:
        return []
    today = {i for f in group for i in f.advisory_ids}
    return [
        f.advisory_ids[0]
        for f in problems
        if compare(f.package.version, target) == 0 and today.isdisjoint(f.advisory_ids)
    ]


def _is_same(a: Package, b: Package) -> bool:
    return (
        a.ecosystem == b.ecosystem
        and normal(a.name, a.ecosystem) == normal(b.name, b.ecosystem)
        and compare(a.version, b.version) == 0
    )
