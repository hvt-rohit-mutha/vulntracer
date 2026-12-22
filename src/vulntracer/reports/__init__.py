"""Turn a report into text, or a PDF. All formats show the same findings."""

from enum import StrEnum

from ..report import Report
from .html import render_html
from .markdown import render_markdown
from .pdf import render_pdf
from .terminal import render_terminal


class Format(StrEnum):
    TERMINAL = "terminal"
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"
    PDF = "pdf"


def render(report: Report, kind: str) -> str:
    """The report as text. For a PDF, which is not text, use render_file."""
    match Format(kind):
        case Format.TERMINAL:
            return render_terminal(report)
        case Format.MARKDOWN:
            return render_markdown(report)
        case Format.HTML:
            return render_html(report)
        case Format.JSON:
            return report.model_dump_json(indent=2)
        case Format.PDF:
            raise ValueError("A PDF is not text: use render_file.")


def render_file(report: Report, kind: str) -> bytes:
    """The report as the bytes of a file, in any format."""
    if Format(kind) is Format.PDF:
        return render_pdf(report)
    return render(report, kind).encode("utf-8")
