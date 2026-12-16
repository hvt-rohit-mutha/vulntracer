"""One scan, from a folder to a report. The terminal and the AI tools both use this."""

import tempfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .advice.parent_updates import find_parent_updates
from .advice.target_check import check_targets
from .branch_diff import compare_packages, export_revision
from .dependencies.direct import mark_direct
from .lookups.end_of_life import check_eol, discover_runtimes
from .lookups.http_cache import Fetch, Lookup
from .lookups.newer_versions import find_outdated
from .models import Finding, Package
from .report import Report
from .scanner.coverage import find_gaps, short_list
from .scanner.osv_results import parse_osv_output
from .scanner.osv_scanner import EngineError, cache_dir, check_versions, ensure_scanner, run_scanner

Run = Callable[[Path], dict[str, Any] | None]
Check = Callable[[list[Package]], dict[str, Any] | None]


def scan(
    project: Path,
    *,
    base: str | None = None,
    run: Run | None = None,
    check: Check | None = None,
    fetch: Fetch | None = None,
) -> Report:
    project = project.resolve()
    if not project.is_dir():
        raise EngineError(f"{project} is not a folder.")
    if run is None:
        scanner = ensure_scanner()

        def run(folder: Path) -> dict[str, Any] | None:
            return run_scanner(scanner, folder)

        def check(packages: list[Package]) -> dict[str, Any] | None:
            return check_versions(scanner, packages)

    output = run(project)
    if output is None:
        message = f"No supported package files were found in {project}, so nothing was checked."
        raise EngineError(" ".join([message, *find_gaps(project, [])]))
    packages, findings = parse_osv_output(output, str(project))
    report = Report(
        project=project.name,
        package_count=len(packages),
        estimated_count=sum(p.estimated for p in packages),
        ecosystems=dict(Counter(p.ecosystem or "other" for p in packages).most_common()),
        findings=findings,
        notices=find_gaps(project, [x for p in packages for x in p.locations]),
        base=base,
    )
    checked = packages
    if base is not None:
        checked = _keep_changes(report, project, base, packages, run)
    mark_direct(packages, project)
    if check is not None:
        _check_targets(report, check)

    fetch = fetch or Lookup(cache_dir())
    _add_lookups(report, project, checked, fetch)
    _add_parent_updates(report, packages, fetch, check)
    return report


def _keep_changes(
    report: Report, project: Path, base: str, packages: list[Package], run: Run
) -> list[Package]:
    """Reduce the report to the packages that differ from the base. Returns those packages."""
    with tempfile.TemporaryDirectory(prefix="vulntracer-base-") as temporary:
        folder = Path(temporary).resolve()
        export_revision(project, base, folder)
        old_packages, old_findings = parse_osv_output(run(folder) or {}, str(folder))

    report.changes = compare_packages(old_packages, packages)
    old_keys = {p.key for p in old_packages}
    report.findings = [f for f in report.findings if f.package.key not in old_keys]

    def problem(finding: Finding) -> tuple[str, str, str]:
        package = finding.package
        return package.ecosystem, package.name, finding.id.split(":", 1)[0]

    new_keys = {p.key for p in packages}
    remaining = {problem(f) for f in report.findings}
    report.resolved = [
        f for f in old_findings if f.package.key not in new_keys and problem(f) not in remaining
    ]
    return [p for p in packages if p.key not in old_keys]


def _check_targets(report: Report, check: Check) -> None:
    def find(packages: list[Package]) -> list[Finding]:
        return parse_osv_output(check(packages) or {}, "")[1]

    try:
        report.targets = check_targets(report.findings, find)
    except EngineError as error:
        report.notices.append(
            f"Could not check whether the proposed versions have problems of their own: {error}"
        )


def _add_parent_updates(
    report: Report, packages: list[Package], fetch: Fetch, check: Check | None
) -> None:
    def find(proposed: list[Package]) -> list[Finding]:
        return parse_osv_output(check(proposed) or {}, "")[1] if check else []

    try:
        report.parents = find_parent_updates(
            report.findings, report.targets, fetch, find, used=packages
        )
    except EngineError as error:
        report.notices.append(
            f"Could not work out which parent packages to update, and to what: {error}"
        )


def _add_lookups(report: Report, project: Path, packages: list[Package], fetch: Fetch) -> None:
    newer = find_outdated(packages, fetch)
    report.outdated = sorted(newer.outdated, key=lambda o: (not o.deprecated, o.package.name))
    if newer.unchecked:
        names = short_list([p.name for p in newer.unchecked])
        report.notices.append(f"Could not find the latest version of: {names}.")

    runtimes = discover_runtimes(project) if report.base is None else []
    support = check_eol(runtimes, packages, fetch)
    report.eol = sorted(support.items, key=lambda i: (not i.ended, str(i.date)))
    if support.unchecked:
        names = short_list(support.unchecked)
        report.notices.append(f"Could not check the end-of-life date of: {names}.")
