"""Turn osv-scanner's JSON into packages and findings, without losing any."""

import re
from functools import cmp_to_key
from typing import Any

from ..dependencies.versions import compare, is_newer
from ..models import AffectedRange, Finding, Package, Severity

_LABELS = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
_ID_ORDER = ("MAL-", "GHSA-", "CVE-")

Json = dict[str, Any]


def parse_osv_output(output: Json, root: str) -> tuple[list[Package], list[Finding]]:
    """Return every package and every finding, each listed once across all package files."""
    packages: dict[tuple[str, str, str], Package] = {}
    findings: dict[tuple[tuple[str, str, str], str], Finding] = {}

    for result in output.get("results", []):
        location = _relative(result["source"]["path"], root)
        estimated = result["source"].get("type") == "unknown"
        for entry in result.get("packages", []):
            package = _merge_package(packages, entry, location, estimated)
            for finding in _findings(entry, package):
                findings.setdefault((package.key, finding.id), finding)
    return list(packages.values()), list(findings.values())


def _relative(path: str, root: str) -> str:
    path, root = path.replace("\\", "/"), root.replace("\\", "/").rstrip("/")
    if path.lower().startswith(root.lower() + "/"):
        return path[len(root) + 1 :]
    return path


def _merge_package(
    packages: dict[tuple[str, str, str], Package], entry: Json, location: str, estimated: bool
) -> Package:
    info = entry["package"]
    version = info.get("version") or info.get("commit") or "unknown"
    key = (info.get("ecosystem", ""), info.get("name") or location, version)
    dev = _is_dev(entry.get("dependency_groups", []))
    package = packages.get(key)
    if package is None:
        package = packages[key] = Package(
            ecosystem=key[0], name=key[1], version=version, dev=dev, estimated=estimated
        )
    else:
        package.dev = package.dev and dev
        package.estimated = package.estimated and estimated
    if location not in package.locations:
        package.locations.append(location)
    return package


def _is_dev(groups: list[str]) -> bool:
    names = {g.lower() for g in groups}
    return bool(names) and names <= {"dev", "development", "test", "tests", "lint", "docs"}


def _findings(entry: Json, package: Package) -> list[Finding]:
    advisories: dict[str, Json] = {v["id"]: v for v in entry.get("vulnerabilities", [])}
    groups: list[Json] = list(entry.get("groups", []))
    grouped = {i for g in groups for i in g["ids"]}
    groups += [{"ids": [i]} for i in advisories if i not in grouped]

    findings = []
    for group in groups:
        members = [advisories[i] for i in group["ids"] if i in advisories]
        if members:
            findings.append(_finding(group, members, package))
    return findings


def _finding(group: Json, members: list[Json], package: Package) -> Finding:
    ids = {i for i in group["ids"]} | set(group.get("aliases") or [])
    for member in members:
        ids |= set(member.get("aliases") or [])
    ordered = sorted(ids, key=_id_rank)
    own_ids = sorted(group["ids"], key=_id_rank)
    members = sorted(members, key=lambda m: own_ids.index(m["id"]))

    malicious = any(i.startswith("MAL-") for i in ids)
    score = _score(group.get("max_severity"))
    ranges = _ranges(members, package)
    return Finding(
        id=f"{own_ids[0]}:{package.name}@{package.version}",
        package=package,
        advisory_ids=ordered,
        summary=next((m["summary"] for m in members if m.get("summary")), own_ids[0]),
        details=next((m["details"] for m in members if m.get("details")), ""),
        severity=Severity.CRITICAL if malicious else _severity(score, members),
        score=score,
        malicious=malicious,
        fixed_version=_fixed_version(ranges, package.version),
        affected=ranges,
        references=list(
            dict.fromkeys(r["url"] for m in members for r in m.get("references") or [])
        ),
    )


def _id_rank(advisory_id: str) -> tuple[int, str]:
    for rank, prefix in enumerate(_ID_ORDER):
        if advisory_id.startswith(prefix):
            return rank, advisory_id
    return len(_ID_ORDER), advisory_id


def _score(text: str | None) -> float | None:
    try:
        return float(text) if text else None
    except ValueError:
        return None


def _severity(score: float | None, members: list[Json]) -> Severity:
    if score:
        if score >= 9:
            return Severity.CRITICAL
        if score >= 7:
            return Severity.HIGH
        return Severity.MEDIUM if score >= 4 else Severity.LOW
    for member in members:
        label = (member.get("database_specific") or {}).get("severity")
        if isinstance(label, str) and label.upper() in _LABELS:
            return _LABELS[label.upper()]
    return Severity.UNKNOWN


def _same_name(a: str, b: str, ecosystem: str) -> bool:
    if ecosystem == "PyPI":
        a, b = (re.sub(r"[-_.]+", "-", n).lower() for n in (a, b))
    return a == b


def _ranges(members: list[Json], package: Package) -> list[AffectedRange]:
    ranges: list[AffectedRange] = []
    for member in members:
        for affected in member.get("affected") or []:
            name = (affected.get("package") or {}).get("name", "")
            if not _same_name(name, package.name, package.ecosystem):
                continue
            for item in affected.get("ranges") or []:
                if item.get("type") != "GIT":
                    ranges += _split_events(item.get("events") or [])
    unique = {(r.introduced, r.fixed, r.last_affected): r for r in ranges}
    return list(unique.values())


def _split_events(events: list[Json]) -> list[AffectedRange]:
    """One OSV range can hold several introduced/fixed pairs, one per release line."""
    ranges: list[AffectedRange] = []
    current: AffectedRange | None = None
    for event in events:
        if "introduced" in event:
            current = AffectedRange(introduced=event["introduced"])
            ranges.append(current)
        elif current is not None:
            current.fixed = event.get("fixed", current.fixed)
            current.last_affected = event.get("last_affected", current.last_affected)
    return ranges


def _fixed_version(ranges: list[AffectedRange], version: str) -> str | None:
    """The lowest published fix for the release line in use."""
    fixes = [
        r.fixed
        for r in ranges
        if r.fixed
        and is_newer(r.fixed, than=version)
        and (r.introduced == "0" or compare(r.introduced, version) <= 0)
    ]
    return min(fixes, key=cmp_to_key(compare)) if fixes else None
