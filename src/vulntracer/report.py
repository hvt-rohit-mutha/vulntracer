"""The result of one scan. Every output format is made from this."""

import datetime

from pydantic import BaseModel, Field, computed_field

from . import __version__
from .advice.issues import build_issues
from .advice.updates import build_actions
from .models import (
    Action,
    Change,
    EolItem,
    Finding,
    Issue,
    Outdated,
    ParentCheck,
    TargetCheck,
)
from .scanner.osv_scanner import SCANNER_VERSION

REPORT_NAME = "vulntracer-report"
"""File name, without the extension, of the reports that Vulntracer saves by default."""


class Report(BaseModel):
    project: str
    created: datetime.datetime = Field(default_factory=lambda: datetime.datetime.now(datetime.UTC))
    vulntracer_version: str = __version__
    scanner_version: str = SCANNER_VERSION
    package_count: int
    estimated_count: int = 0
    """Packages whose version is not written in the project."""
    ecosystems: dict[str, int]
    findings: list[Finding]
    targets: list[TargetCheck] = Field(default_factory=list)
    parents: list[ParentCheck] = Field(default_factory=list)
    """What to do with the packages that bring in an indirect one."""
    outdated: list[Outdated] = Field(default_factory=list)
    eol: list[EolItem] = Field(default_factory=list)
    notices: list[str] = Field(default_factory=list)
    """What could not be checked."""
    analysed_by: str | None = None
    """The AI model that judged reachability, when Vulntracer asked one itself."""
    base: str | None = None
    """Set when only the changes since this branch or commit were reported."""
    changes: list[Change] = Field(default_factory=list)
    resolved: list[Finding] = Field(default_factory=list)
    """Findings in the base that the changes remove."""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def actions(self) -> list[Action]:
        return build_actions(self.findings, self.targets, self.parents)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def issues(self) -> list[Issue]:
        """One row for each vulnerability, end of life and deprecated version, riskiest first."""
        return build_issues(self.actions, self.eol, self.outdated)
