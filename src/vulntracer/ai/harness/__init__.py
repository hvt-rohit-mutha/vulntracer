"""The built-in AI agent: picks the most urgent findings and asks a model about each one."""

from collections.abc import Callable
from pathlib import Path

from ...advice.updates import SEVERITY_ORDER, finding_priority
from ...models import Finding, Priority
from ...report import Report
from ..connectors.base import Connector, ConnectorError
from .agent import Outcome, investigate

__all__ = ["analyze", "choose"]


def choose(report: Report, limit: int) -> list[Finding]:
    """The findings worth a model's time: fix-first, then fix-soon, most severe first.

    Findings in packages whose version is only an estimate come last.
    """
    urgent = [
        f
        for f in report.findings
        if f.analysis is None and finding_priority(f) is not Priority.LATER
    ]
    urgent.sort(
        key=lambda f: (
            f.package.estimated,
            finding_priority(f) is not Priority.FIX_FIRST,
            not f.malicious,
            SEVERITY_ORDER.get(f.severity, len(SEVERITY_ORDER)),
            -(f.score or 0),
        )
    )
    return urgent[:limit]


def analyze(
    report: Report,
    project: Path,
    connector: Connector,
    *,
    limit: int,
    progress: Callable[[int, int, Finding], None] = lambda done, total, finding: None,
) -> None:
    """Investigate the chosen findings one at a time. Adds notes to the report.

    If the AI service stops working, the findings done so far are kept, a note says what
    happened, and ConnectorError is raised again.
    """
    candidates = choose(report, len(report.findings))
    chosen = candidates[:limit]
    skipped = len(candidates) - len(chosen)
    failures: list[str] = []
    fallbacks: dict[str, None] = {}
    analysed = 0
    stopped = False
    try:
        for done, finding in enumerate(chosen):
            progress(done, len(chosen), finding)
            outcome: Outcome = investigate(connector, project, finding)
            if outcome.fallback_model:
                fallbacks[outcome.fallback_model] = None
            if outcome.analysed:
                analysed += 1
            else:
                failures.append(f"{finding.id} ({finding.package.name}): {outcome.problem}")
    except ConnectorError as error:
        stopped = True
        report.notices.append(
            f"AI analysis stopped after {analysed} of {len(chosen)} findings: {error}"
        )
        raise
    finally:
        if analysed:
            report.analysed_by = connector.description
            if fallbacks:
                report.analysed_by += (
                    f"; after a refusal, {', '.join(fallbacks)} answered some findings"
                )
        if failures:
            report.notices.append("AI analysis gave no conclusion for " + "; ".join(failures) + ".")
        if skipped > 0 and not stopped:
            report.notices.append(
                f"AI analysis covered the {len(chosen)} most urgent findings. {skipped} other"
                " fix-first or fix-soon findings were not analysed (raise max_findings for more)."
            )
