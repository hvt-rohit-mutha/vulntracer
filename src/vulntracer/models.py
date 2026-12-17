"""The data that every part of Vulntracer shares."""

import datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class Package(BaseModel):
    name: str
    version: str
    ecosystem: str
    locations: list[str] = Field(default_factory=list)
    dev: bool = False
    """Used only for development, as far as the package files say."""
    estimated: bool = False
    """The version was worked out by the scanner, not read from a package file."""
    direct: bool | None = None
    """Asked for by the project itself. None means the package files do not say."""
    brought_in_by: list[str] = Field(default_factory=list)
    """For an indirect package: the direct ones that need it, as "name version". May be unknown."""

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.ecosystem, self.name, self.version)


class AffectedRange(BaseModel):
    introduced: str = "0"
    fixed: str | None = None
    last_affected: str | None = None


class Verdict(StrEnum):
    REACHABLE = "likely_reachable"
    UNREACHABLE = "likely_unreachable"
    UNSURE = "unsure"


class Evidence(BaseModel):
    file: str
    line: int
    snippet: str


class Search(BaseModel):
    """A text search that Vulntracer ran itself, and what it found."""

    text: str
    matches: int = 0
    examples: list[str] = Field(default_factory=list)


class Analysis(BaseModel):
    """What an AI concluded about a finding, after its evidence was checked."""

    verdict: Verdict
    explanation: str
    evidence: list[Evidence] = Field(default_factory=list)
    searches: list[Search] = Field(default_factory=list)
    upgrade_notes: str = ""
    effort: str | None = None
    suggested_fix: str = ""
    """How to change the project's code, as advice for a person. Nothing is ever edited."""


class Finding(BaseModel):
    """One known vulnerability in one package version."""

    id: str
    package: Package
    advisory_ids: list[str]
    summary: str
    details: str = ""
    severity: Severity
    score: float | None = None
    malicious: bool = False
    fixed_version: str | None = None
    affected: list[AffectedRange] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    analysis: Analysis | None = None


class Priority(StrEnum):
    FIX_FIRST = "fix_first"
    FIX_SOON = "fix_soon"
    LATER = "later"


class ParentUpdate(BaseModel):
    """What to do with a direct package that brings in a vulnerable one."""

    name: str
    version: str
    state: Literal["update", "refresh", "none", "unknown"]
    """update: move to the target. refresh: this version already accepts a fixed one.
    none: no newer version helps. unknown: it could not be worked out."""
    target: str | None = None
    newest: str | None = None
    remaining: list[str] = Field(default_factory=list)
    """Known problems of the target version itself that the project does not have today."""


class ParentCheck(BaseModel):
    package: Package
    updates: list[ParentUpdate]


class Action(BaseModel):
    """One package to update, and everything that the update fixes."""

    package: Package
    findings: list[Finding]
    unfixed: list[Finding] = Field(default_factory=list)
    """Findings with no published fix. They are also in findings."""
    target_version: str | None
    remaining: list[str] = Field(default_factory=list)
    """Known problems of the target version itself that no version fixes yet."""
    parent_updates: list[ParentUpdate] = Field(default_factory=list)
    priority: Priority


class TargetCheck(BaseModel):
    """The version to update a package to, after checking that version as well."""

    package: Package
    target: str | None
    remaining: list[str] = Field(default_factory=list)


class Outdated(BaseModel):
    package: Package
    latest: str
    change: str
    deprecated: bool = False


class EolItem(BaseModel):
    """A runtime or framework whose support has ended, or ends soon."""

    label: str
    version: str
    location: str
    ended: bool
    date: datetime.date | None = None
    supported: str | None = None
    """The newest release that is still supported, to move to."""


class Change(BaseModel):
    """A package whose version differs between two revisions."""

    ecosystem: str
    name: str
    before: list[str]
    after: list[str]


class IssueKind(StrEnum):
    SECURITY = "security"
    OUT_OF_SUPPORT = "out_of_support"
    DEPRECATED = "deprecated"


class Risk(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Issue(BaseModel):
    """One row of the issues table: what was found, where, how to fix it, and how risky it is."""

    kind: IssueKind
    title: str
    name: str
    """The package, runtime or framework."""
    ids: list[str] = Field(default_factory=list)
    subject: str
    """What has the issue, as "name version"."""
    declared_in: list[str] = Field(default_factory=list)
    """The files that set the version."""
    update_to: str | None = None
    """The version to move to. None when there is none."""
    brought_in_by: list[str] = Field(default_factory=list)
    parent_updates: list[ParentUpdate] = Field(default_factory=list)
    analysed: bool = False
    """Whether an AI looked at the code for this issue."""
    verdict: Verdict | None = None
    used_at: list[Evidence] = Field(default_factory=list)
    searches: list[Search] = Field(default_factory=list)
    """Lines of the project's code that use the vulnerable part, each checked."""
    suggestion: str = ""
    """The AI's suggested fix, for a person to review. Never applied."""
    risk: Risk
    risk_reason: str
    finding_id: str | None = None
