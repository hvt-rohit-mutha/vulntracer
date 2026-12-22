"""PDF, with Vulntracer's branding: for sharing, printing and the emailed report.

It shows the same findings as the other formats. The text uses the PDF's built-in Helvetica, which
covers Western European characters; anything else is shown as "?". The HTML and JSON reports keep
every character.
"""

import io
from collections import Counter
from collections.abc import Callable
from xml.sax.saxutils import escape

from reportlab.graphics.shapes import Drawing, Group, Path, PolyLine
from reportlab.lib.colors import Color, HexColor, white
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    CondPageBreak,
    Flowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ..models import Action, Finding, Issue, Risk
from ..report import Report
from . import wording as w

NAVY = HexColor("#0f172a")
TEAL = HexColor("#0f766e")
TEAL_LIGHT = HexColor("#5eead4")
INK = HexColor("#1e293b")
SOFT = HexColor("#5b6b80")
LINE = HexColor("#d5dde7")
CARD = HexColor("#f6f8fb")
RED = HexColor("#b42318")
GREEN = HexColor("#15703a")
RISK_COLOURS = {
    Risk.CRITICAL: HexColor("#7f1d1d"),
    Risk.HIGH: RED,
    Risk.MEDIUM: HexColor("#8a5300"),
    Risk.LOW: HexColor("#1d4ed8"),
}
SEVERITY_COLOURS = {
    "critical": "#7f1d1d",
    "high": "#b42318",
    "medium": "#8a5300",
    "unknown": "#8a5300",
    "low": "#1d4ed8",
}

PAGE_WIDTH, PAGE_HEIGHT = A4
MARGIN = 16 * mm
BAND = 18 * mm
"""Height of the navy band at the top of every page."""
CONTENT_WIDTH = PAGE_WIDTH - 2 * MARGIN


def _cp1252(text: str) -> str:
    return text.encode("cp1252", "replace").decode("cp1252")


def _latin(value: str) -> str:
    """One line of text that the built-in font can show."""
    return _cp1252(w.plain(value).replace("→", "->"))


def _t(value: str) -> str:
    """Text from outside, made safe for a Paragraph: Paragraphs read their text as markup.

    Arrows come from the built-in Symbol font, which has one; Helvetica does not.
    """
    parts = [escape(_cp1252(part)) for part in w.plain(value).split("→")]
    return '<font name="Symbol">→</font>'.join(parts)


def _hex(colour: Color) -> str:
    return "#" + colour.hexval()[2:]


def _styles() -> dict[str, ParagraphStyle]:
    body = ParagraphStyle("body", fontName="Helvetica", fontSize=9.5, leading=13, textColor=INK)

    def style(name: str, **changes: object) -> ParagraphStyle:
        return ParagraphStyle(name, parent=body, **changes)  # type: ignore[arg-type]

    return {
        "body": body,
        "soft": style("soft", textColor=SOFT, fontSize=8.5, leading=11.5),
        "title": style("title", fontName="Helvetica-Bold", fontSize=20, leading=24, textColor=NAVY),
        "headline": style(
            "headline", fontName="Helvetica-Bold", fontSize=12.5, leading=16, spaceBefore=8
        ),
        "h2": style(
            "h2",
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=17,
            textColor=NAVY,
            spaceBefore=14,
            spaceAfter=6,
        ),
        "h3": style("h3", fontName="Helvetica-Bold", fontSize=10.5, leading=14, spaceBefore=9),
        "bullet": style("bullet", leftIndent=11, bulletIndent=2, spaceBefore=2),
        "detail": style("detail", leftIndent=22, fontSize=8.5, leading=11.5, spaceBefore=1),
        "code": style(
            "code", fontName="Courier", fontSize=7.8, leading=10.5, leftIndent=22, textColor=INK
        ),
        "cell": style("cell", fontSize=8.2, leading=10.8),
        "head": style("head", fontName="Helvetica-Bold", fontSize=8.2, textColor=white),
        "tile_number": style(
            "tile_number", fontName="Helvetica-Bold", fontSize=18, leading=21, alignment=1
        ),
        "tile_label": style("tile_label", fontSize=7.5, leading=9, textColor=SOFT, alignment=1),
    }


def mark(size: float) -> Drawing:
    """The Vulntracer mark: a shield with a trace running through it."""
    drawing = Drawing(size, size * 1.12)
    shield = Path(fillColor=TEAL, strokeColor=None)
    shield.moveTo(0.06, 0.95)
    shield.lineTo(0.5, 1.12)
    shield.lineTo(0.94, 0.95)
    shield.lineTo(0.94, 0.58)
    shield.curveTo(0.94, 0.28, 0.72, 0.1, 0.5, 0.0)
    shield.curveTo(0.28, 0.1, 0.06, 0.28, 0.06, 0.58)
    shield.closePath()
    trace = PolyLine(
        [0.17, 0.55, 0.35, 0.55, 0.45, 0.8, 0.56, 0.3, 0.65, 0.55, 0.83, 0.55],
        strokeColor=white,
        strokeWidth=0.075,
        strokeLineJoin=1,
        strokeLineCap=1,
    )
    group = Group(shield, trace)
    group.scale(size, size)
    drawing.add(group)
    return drawing


def _decorate(report: Report, total: int) -> Callable[[Canvas, SimpleDocTemplate], None]:
    """Draw the band and the footer on each page."""
    created = report.created.strftime("%d %b %Y %H:%M UTC")
    footer = f"{report.project} · {created} · Vulntracer {report.vulntracer_version}"

    def draw(canvas: Canvas, doc: SimpleDocTemplate) -> None:
        canvas.saveState()
        canvas.setFillColor(NAVY)
        canvas.rect(0, PAGE_HEIGHT - BAND, PAGE_WIDTH, BAND, stroke=0, fill=1)
        canvas.setFillColor(TEAL)
        canvas.rect(0, PAGE_HEIGHT - BAND - 1.2 * mm, PAGE_WIDTH, 1.2 * mm, stroke=0, fill=1)
        size = 9 * mm
        mark(size).drawOn(canvas, MARGIN, PAGE_HEIGHT - BAND / 2 - size * 0.56)
        canvas.setFillColor(white)
        canvas.setFont("Helvetica-Bold", 15)
        canvas.drawString(MARGIN + size + 3 * mm, PAGE_HEIGHT - BAND / 2 - 5, "Vulntracer")
        canvas.setFillColor(TEAL_LIGHT)
        canvas.setFont("Helvetica", 8.5)
        canvas.drawRightString(
            PAGE_WIDTH - MARGIN, PAGE_HEIGHT - BAND / 2 - 3, "Dependency risk report"
        )
        canvas.setStrokeColor(LINE)
        canvas.setLineWidth(0.6)
        canvas.line(MARGIN, 13 * mm, PAGE_WIDTH - MARGIN, 13 * mm)
        canvas.setFillColor(SOFT)
        canvas.setFont("Helvetica", 7.5)
        canvas.drawString(MARGIN, 9 * mm, _latin(footer)[:110])
        canvas.drawRightString(PAGE_WIDTH - MARGIN, 9 * mm, f"Page {doc.page} of {total}")
        canvas.restoreState()

    return draw


def render_pdf(report: Report, *, compress: bool = True) -> bytes:
    """The report as a PDF. compress=False leaves the text readable in the file, for tests."""
    total = 0
    for _ in range(2):  # the first build counts the pages for "Page N of M"
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            leftMargin=MARGIN,
            rightMargin=MARGIN,
            topMargin=BAND + 12 * mm,
            bottomMargin=20 * mm,
            title=f"Vulntracer report: {report.project}",
            author="Vulntracer",
            subject=w.headline(report),
            creator=f"Vulntracer {report.vulntracer_version}",
            pageCompression=1 if compress else 0,
        )
        page = _decorate(report, total)
        doc.build(_story(report, _styles()), onFirstPage=page, onLaterPages=page)
        total = doc.page
    return buffer.getvalue()


def _story(report: Report, s: dict[str, ParagraphStyle]) -> list[Flowable]:
    created = report.created.strftime("%d %b %Y %H:%M UTC")
    story: list[Flowable] = [
        Paragraph(_t(report.project), s["title"]),
        Paragraph(
            _t(
                f"Created {created} · Vulntracer {report.vulntracer_version}"
                f" · osv-scanner {report.scanner_version}"
            ),
            s["soft"],
        ),
        Paragraph(
            f'<font color="{_hex(RED if report.findings else GREEN)}">'
            f"{_t(w.headline(report))}</font>",
            s["headline"],
        ),
        Paragraph(_t(w.scope(report)), s["soft"]),
        Spacer(1, 4 * mm),
        _tiles(report, s),
    ]

    if report.changes:
        story.append(Paragraph("What changed", s["h2"]))
        story += [_bullet(f"<b>{_t(c.name)}</b>: {_t(w.change(c))}", s) for c in report.changes]
    if report.resolved:
        story.append(Paragraph("Fixed by this change", s["h2"]))
        story += [_bullet(_short(f), s) for f in report.resolved]

    if report.issues:
        story.append(Paragraph("Issues", s["h2"]))
        story.append(_issues_table(report.issues, s))

    for title, actions in w.by_priority(report):
        story.append(CondPageBreak(40 * mm))
        story.append(Paragraph(_t(title), s["h2"]))
        for action in actions:
            story += _action(action, s)

    if report.eol:
        story.append(Paragraph("End of life", s["h2"]))
        story += [
            _bullet(
                f"<b>{_t(i.label)} {_t(i.version)}</b>: {_t(w.end_of_life(i))} ({_t(i.location)})",
                s,
            )
            for i in report.eol
        ]
    if report.outdated:
        story.append(Paragraph("Newer versions", s["h2"]))
        newer, hidden = w.newer_versions(report)
        story += [_bullet(f"<b>{_t(o.package.name)}</b>: {_t(w.outdated(o))}", s) for o in newer]
        if hidden:
            story.append(_bullet(f"and {hidden} more (in the JSON report)", s))
    if report.notices:
        story.append(Paragraph("Not checked", s["h2"]))
        story += [_bullet(_t(n), s) for n in report.notices]
    if report.analysed_by:
        story.append(Spacer(1, 4 * mm))
        story.append(
            Paragraph(
                f"<i>Reachability judged by {_t(report.analysed_by)}. These are estimates.</i>",
                s["soft"],
            )
        )
    return story


def _tiles(report: Report, s: dict[str, ParagraphStyle]) -> Table:
    """Packages checked, and how many issues there are at each risk."""
    risks = Counter(issue.risk for issue in report.issues)
    tiles: list[tuple[str, int, Color]] = [("Packages checked", report.package_count, NAVY)]
    tiles += [(w.RISKS[risk], risks[risk], RISK_COLOURS[risk]) for risk in Risk]
    cells = [
        [
            Paragraph(f'<font color="{_hex(colour)}">{number}</font>', s["tile_number"]),
            Paragraph(_t(label), s["tile_label"]),
        ]
        for label, number, colour in tiles
    ]
    table = Table([cells], colWidths=[CONTENT_WIDTH / len(tiles)] * len(tiles))
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), CARD),
                ("LINEAFTER", (0, 0), (-2, -1), 5, white),
                ("LINEABOVE", (0, 0), (-1, 0), 2, TEAL),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    return table


def _issues_table(issues: list[Issue], s: dict[str, ParagraphStyle]) -> Table:
    head = ["Issue", "Type", "Fix and recommendation", "Risk"]
    rows: list[list[Paragraph]] = [[Paragraph(h, s["head"]) for h in head]]
    for issue in issues:
        found = [_t(w.issue_declared(issue))] + [_t(u) for u in w.issue_used(issue)]
        name = f"<b>{_t(w.issue_name(issue))}</b><br/>"
        name += "<br/>".join(f'<font color="#5b6b80">{line}</font>' for line in found)
        fix = [_t(line) for line in w.issue_fix(issue)]
        if issue.suggestion:
            fix.append(f"<i>{_t(w.AI_SUGGESTION)}:</i> {_t(issue.suggestion)}")
        colour = _hex(RISK_COLOURS[issue.risk])
        risk = (
            f'<font color="{colour}"><b>{w.RISKS[issue.risk]}</b></font><br/>'
            f'<font color="#5b6b80">{_t(issue.risk_reason)}</font>'
        )
        rows.append(
            [
                Paragraph(name, s["cell"]),
                Paragraph(_t(w.KINDS[issue.kind]), s["cell"]),
                Paragraph("<br/>".join(fix), s["cell"]),
                Paragraph(risk, s["cell"]),
            ]
        )
    widths = [0.36, 0.13, 0.33, 0.18]
    table = Table(rows, colWidths=[CONTENT_WIDTH * f for f in widths], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [white, CARD]),
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return table


def _action(action: Action, s: dict[str, ParagraphStyle]) -> list[Flowable]:
    package = action.package
    parts: list[Flowable] = [
        CondPageBreak(25 * mm),
        Paragraph(f"{_t(package.name)}  {_t(w.update(action))}", s["h3"]),
        Paragraph(f"{_t(w.result(action))} · {_t(w.facts(action))}", s["soft"]),
    ]
    parts += [Paragraph(_t(parent), s["soft"]) for parent in w.parents(action)]
    parts.append(Paragraph("Found in: " + _t(", ".join(package.locations)), s["soft"]))
    for finding in action.findings:
        parts += _finding(finding, s)
    return parts


def _finding(finding: Finding, s: dict[str, ParagraphStyle]) -> list[Flowable]:
    ids = _t(", ".join(finding.advisory_ids))
    fix = f"fixed in {_t(finding.fixed_version)}" if finding.fixed_version else "no fix yet"
    colour = SEVERITY_COLOURS.get(finding.severity, "#7f1d1d")
    parts: list[Flowable] = [
        _bullet(
            f'<font color="{colour}"><b>{_t(w.severity(finding))}</b></font>:'
            f" {_t(finding.summary)} ({ids}; {fix})",
            s,
        )
    ]
    if analysis := finding.analysis:
        parts.append(
            Paragraph(f"<b>{_t(w.verdict(finding))}.</b> {_t(analysis.explanation)}", s["detail"])
        )
        parts += [
            Paragraph(f"{_t(f'{e.file}:{e.line}')}  {_t(e.snippet)}", s["code"])
            for e in analysis.evidence
        ]
        parts += [
            Paragraph(f"Searched for {_t(w.search(item))}", s["detail"])
            for item in analysis.searches
        ]
        if analysis.upgrade_notes:
            effort = f" ({w.EFFORT[analysis.effort]} effort)" if analysis.effort else ""
            parts.append(Paragraph(f"Updating{effort}: {_t(analysis.upgrade_notes)}", s["detail"]))
    return parts


def _short(finding: Finding) -> str:
    ids = ", ".join(finding.advisory_ids)
    return (
        f"<b>{_t(finding.package.name)}</b>: {_t(finding.summary)}"
        f" ({_t(w.severity(finding))}; {_t(ids)})"
    )


def _bullet(text: str, s: dict[str, ParagraphStyle]) -> Paragraph:
    return Paragraph(text, s["bullet"], bulletText="•")
