# ruff: noqa: E501  (the diagram text is easier to edit as whole sentences)
"""Draw docs/Vulntracer_Architecture.pdf, the architecture diagram.

Needs reportlab, which Vulntracer itself does not use: pip install reportlab
Run it after a change that the diagram shows: python scripts/build_architecture.py
"""

import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from reportlab.lib.colors import Color, HexColor, white
from reportlab.lib.fonts import addMapping
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Paragraph

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "Vulntracer_Architecture.pdf"
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]["version"]
REPOSITORY = "github.com/hvt-rohit-mutha/vulntracer"

W, H = A4
MARGIN = 48
GAP = 10

INK = HexColor("#1f2937")
MUTED = HexColor("#4b5563")
TEAL = HexColor("#0f766e")
AMBER = HexColor("#b45309")
ROSE = HexColor("#9f1239")
RED = HexColor("#c81e1e")
SLATE = HexColor("#64748b")


def _fonts() -> tuple[str, str, str]:
    """Segoe UI and Consolas where they exist (Windows), otherwise DejaVu, then Helvetica."""
    choices = [
        (
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/segoeuib.ttf",
            "C:/Windows/Fonts/consola.ttf",
        ),
        (
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        ),
    ]
    for regular, bold, mono in choices:
        if all(Path(p).is_file() for p in (regular, bold, mono)):
            pdfmetrics.registerFont(TTFont("Body", regular))
            pdfmetrics.registerFont(TTFont("BodyBold", bold))
            pdfmetrics.registerFont(TTFont("Mono", mono))
            addMapping("Body", 0, 0, "Body")
            addMapping("Body", 1, 0, "BodyBold")
            addMapping("Body", 0, 1, "Body")
            addMapping("Body", 1, 1, "BodyBold")
            return "Body", "BodyBold", "Mono"
    return "Helvetica", "Helvetica-Bold", "Courier"


BODY, BOLD, MONO = _fonts()

# fill, border, title, emphasis, body
KINDS: dict[str, tuple[Color, Color, Color, Color, Color]] = {
    "teal": (HexColor("#e6f4f1"), HexColor("#1f7a6d"), INK, TEAL, MUTED),
    "amber": (HexColor("#fdf1c7"), HexColor("#c2661a"), INK, AMBER, MUTED),
    "rose": (HexColor("#fde4e8"), HexColor("#be123c"), INK, ROSE, MUTED),
    "grey": (HexColor("#f1f3f5"), HexColor("#9aa3ad"), INK, AMBER, MUTED),
    "dark": (INK, INK, white, HexColor("#fcd34d"), HexColor("#d1d5db")),
    "frame": (HexColor("#fbfcfd"), HexColor("#cbd5e1"), INK, TEAL, MUTED),
}
PILLS = {"teal": HexColor("#1d4ed8"), "grey": SLATE, "rose": ROSE, "amber": AMBER}


def mono(text: str) -> str:
    return f'<font face="{MONO}">{text}</font>'


def style(
    size: float, color: Color, *, bold: bool = False, leading: float | None = None
) -> ParagraphStyle:
    return ParagraphStyle(
        "s",
        fontName=BOLD if bold else BODY,
        fontSize=size,
        leading=leading or size * 1.28,
        textColor=color,
    )


@dataclass
class Box:
    x: float
    y: float
    w: float
    h: float

    @property
    def bottom(self) -> float:
        return self.y + self.h

    @property
    def right(self) -> float:
        return self.x + self.w

    @property
    def cx(self) -> float:
        return self.x + self.w / 2

    @property
    def cy(self) -> float:
        return self.y + self.h / 2


def _parts(
    w: float, title: str, body: str, em: str, kind: str, pill: str | None
) -> list[tuple[Paragraph, float, float]]:
    _, _, title_color, em_color, body_color = KINDS[kind]
    inner = w - 14
    title_width = inner - (_pill_width(pill) + 6 if pill else 0)
    items = [(Paragraph(title, style(8.4, title_color, bold=True)), title_width)]
    if body:
        items.append((Paragraph(body, style(6.9, body_color)), inner))
    if em:
        items.append((Paragraph(em, style(6.9, em_color, bold=True)), inner))
    result = []
    for paragraph, width in items:
        _, height = paragraph.wrap(width, 1000)
        result.append((paragraph, width, height))
    return result


def measure(
    w: float, title: str, body: str = "", em: str = "", kind: str = "grey", pill: str | None = None
) -> float:
    parts = _parts(w, title, body, em, kind, pill)
    return 12 + sum(h for _, _, h in parts) + 2 * (len(parts) - 1)


def box(
    c: Canvas,
    x: float,
    y: float,
    w: float,
    title: str,
    body: str = "",
    em: str = "",
    *,
    kind: str = "grey",
    pill: str | None = None,
    h: float | None = None,
) -> Box:
    """Draw a box whose top-left corner is (x, y), measured from the top of the page."""
    fill, border, *_ = KINDS[kind]
    parts = _parts(w, title, body, em, kind, pill)
    height = h or measure(w, title, body, em, kind, pill)
    c.setFillColor(fill)
    c.setStrokeColor(border)
    c.setLineWidth(1)
    c.roundRect(x, H - y - height, w, height, 5, stroke=1, fill=1)
    top = y + 6
    for paragraph, _, part_height in parts:
        paragraph.drawOn(c, x + 7, H - top - part_height)
        top += part_height + 2
    if pill:
        width = _pill_width(pill)
        c.setFillColor(PILLS.get(kind, SLATE) if kind != "dark" else SLATE)
        c.roundRect(x + w - 7 - width, H - y - 15, width, 9.5, 4.75, stroke=0, fill=1)
        c.setFillColor(white)
        c.setFont(BOLD, 6.2)
        c.drawCentredString(x + w - 7 - width / 2, H - y - 12.2, pill)
    return Box(x, y, w, height)


def _pill_width(text: str | None) -> float:
    return pdfmetrics.stringWidth(text or "", BOLD, 6.2) + 10


def row(
    c: Canvas,
    x: float,
    y: float,
    width: float,
    items: Sequence[dict[str, str]],
    *,
    gap: float = 8,
    kind: str = "grey",
) -> list[Box]:
    """Boxes side by side, all as tall as the tallest."""
    w = (width - gap * (len(items) - 1)) / len(items)
    keys = ("title", "body", "em")
    height = max(
        measure(w, *(i.get(k, "") for k in keys), kind=i.get("kind", kind), pill=i.get("pill"))
        for i in items
    )
    return [
        box(
            c,
            x + n * (w + gap),
            y,
            w,
            *(i.get(k, "") for k in keys),
            kind=i.get("kind", kind),
            pill=i.get("pill"),
            h=height,
        )
        for n, i in enumerate(items)
    ]


def arrow(
    c: Canvas,
    points: Sequence[tuple[float, float]],
    *,
    color: Color = INK,
    dashed: bool = False,
    label: str = "",
    label_at: tuple[float, float] | None = None,
) -> None:
    """A line through points measured from the top of the page, with a head at the last one."""
    c.saveState()
    c.setStrokeColor(color)
    c.setFillColor(color)
    c.setLineWidth(0.9)
    if dashed:
        c.setDash(2.5, 2)
    path = c.beginPath()
    path.moveTo(points[0][0], H - points[0][1])
    for px, py in points[1:]:
        path.lineTo(px, H - py)
    c.drawPath(path, stroke=1, fill=0)
    c.setDash()
    (x1, y1), (x2, y2) = points[-2], points[-1]
    length = ((x2 - x1) ** 2 + (y2 - y1) ** 2) ** 0.5 or 1
    ux, uy = (x2 - x1) / length, (y2 - y1) / length
    size = 4.2
    head = c.beginPath()
    head.moveTo(x2, H - y2)
    head.lineTo(x2 - ux * size - uy * size * 0.55, H - (y2 - uy * size + ux * size * 0.55))
    head.lineTo(x2 - ux * size + uy * size * 0.55, H - (y2 - uy * size - ux * size * 0.55))
    head.close()
    c.drawPath(head, stroke=0, fill=1)
    if label:
        lx, ly = label_at or points[0]
        c.setFont(BOLD, 6.3)
        c.drawString(lx, H - ly, label)
    c.restoreState()


def fan_out(c: Canvas, source: Box, targets: Sequence[Box]) -> None:
    """Lines from the middle of a box's bottom edge, along a bar, down to each target."""
    bar = source.bottom + (targets[0].y - source.bottom) / 2
    for target in targets:
        arrow(
            c,
            [(source.cx, source.bottom), (source.cx, bar), (target.cx, bar), (target.cx, target.y)],
        )


def fan_in(c: Canvas, sources: Sequence[Box], target: Box) -> None:
    bar = sources[0].bottom + (target.y - sources[0].bottom) / 2
    for source in sources:
        arrow(
            c,
            [(source.cx, source.bottom), (source.cx, bar), (target.cx, bar), (target.cx, target.y)],
        )


def down(c: Canvas, upper: Box, lower: Box, x: float | None = None) -> None:
    px = upper.cx if x is None else x
    arrow(c, [(px, upper.bottom), (px, lower.y)])


def heading(c: Canvas, x: float, y: float, title: str, note: str = "", color: Color = TEAL) -> None:
    c.setFillColor(color)
    c.setFont(BOLD, 7.6)
    c.drawCentredString(x, H - y, title)
    if note:
        c.setFillColor(MUTED)
        c.setFont(BODY, 6.6)
        c.drawCentredString(x, H - y - 9, note)


def paragraph(c: Canvas, y: float, markup: str, *, size: float = 8.6, x: float = MARGIN) -> float:
    """Text across the page. Returns the y below it."""
    p = Paragraph(markup, style(size, MUTED, leading=size * 1.42))
    _, height = p.wrap(W - x - MARGIN, 1000)
    p.drawOn(c, x, H - y - height)
    return y + height


def page_start(c: Canvas, number: int, title: str, intro: str) -> float:
    c.setFillColor(TEAL)
    c.rect(0, H - 3, W, 3, stroke=0, fill=1)
    c.setFillColor(INK)
    c.setFont(BOLD, 17)
    c.drawString(MARGIN, H - 62, title)
    c.setFillColor(MUTED)
    c.setFont(BODY, 7.5)
    c.drawString(
        MARGIN, H - (H - 34), f"Vulntracer  ·  Architecture v{VERSION}  ·  page {number} of 3"
    )
    c.drawRightString(W - MARGIN, H - (H - 34), REPOSITORY)
    return paragraph(c, 72, intro) + GAP


LEGEND = (
    f'<font color="{TEAL.hexval()}"><b>Teal</b></font> = an AI model'
    f' (the model is shown on the right of its box), <font color="{ROSE.hexval()}"><b>rose</b></font> ='
    f' a safety check, <font color="{AMBER.hexval()}"><b>amber</b></font> = something you choose,'
    " grey = plain code that uses no AI."
)


def page_flow(c: Canvas) -> None:
    y = page_start(
        c,
        1,
        f"How a scan flows through Vulntracer {VERSION}",
        "Every route starts with the same scan. The facts (what is vulnerable, the safe version, what"
        " is out of date or out of support) come from public databases, never from an AI. An AI only"
        f" judges whether the project's code really uses the vulnerable part. {LEGEND}",
    )
    width = W - 2 * MARGIN
    bw, bx = 380, (W - 380) / 2

    start = box(
        c,
        bx,
        y,
        bw,
        "You run Vulntracer",
        f"{mono('vulntracer scan')}  ·  {mono('vulntracer analyze')}  ·  or ask your AI coding"
        f" assistant, which starts {mono('vulntracer mcp')} through the plugin",
        kind="dark",
    )
    settings = box(
        c,
        bx,
        start.bottom + GAP,
        bw,
        "Settings and API key  ·  analyze only",
        f"command options → an {mono('--env-file')} you name → environment variables → your own config"
        " file. The key: environment → the computer's password store → keys.toml (only you can read it)",
        "never read from the scanned project or the current folder  ·  a bad setup stops before scanning",
        kind="amber",
    )
    down(c, start, settings)
    scan = box(
        c,
        bx,
        settings.bottom + GAP,
        bw,
        "Scan  ·  osv-scanner " + "2.7.1",
        "reads the lockfiles and manifests of every ecosystem it supports  ·  nothing in the project is"
        " installed, built or run  ·  the scanner download is pinned by SHA-256  ·  package names and"
        " versions go to OSV.dev  ·  then four lookups below; web answers are cached for 24 hours",
        f"{mono('--base main')}: also scans that branch and keeps only what changed",
        pill="no AI",
    )
    down(c, settings, scan)

    lookups = row(
        c,
        MARGIN,
        scan.bottom + 2 * GAP,
        width,
        [
            {
                "title": "Fixed version re-checked",
                "body": "the proposed version is scanned too, so an update never brings a known problem of its own",
            },
            {
                "title": "Parent package updates",
                "body": "for an indirect package: which package you asked for brings it in, and which"
                " version of that parent fixes it  ·  deps.dev, Packagist",
            },
            {
                "title": "Newer versions",
                "body": "latest release, whether the jump is major, minor or patch, and deprecations  ·  deps.dev",
            },
            {
                "title": "End of life",
                "body": "runtimes and frameworks whose support has ended or ends soon  ·  endoflife.date",
            },
        ],
    )
    fan_out(c, scan, lookups)
    report = box(
        c,
        bx,
        lookups[0].bottom + 2 * GAP,
        bw,
        "Report  ·  every finding ranked",
        "<b>fix first</b>: malicious, critical or high  ·  <b>fix soon</b>: medium or unknown  ·"
        " <b>later</b>: low  ·  used only in development: one step lower  ·  one action per package:"
        " what to update, and to which version",
        "anything that could not be checked becomes a notice  ·  nothing is dropped silently",
    )
    fan_in(c, lookups, report)

    left_w, mid_w = 132, 172
    left_x = MARGIN
    mid_x = left_x + left_w + 12
    right_x = mid_x + mid_w + 12
    right_w = W - MARGIN - right_x
    track_y = report.bottom + 2 * GAP + 8
    heading(c, left_x + left_w / 2, track_y, "SCAN", "mode 1  ·  no AI")
    heading(c, mid_x + mid_w / 2, track_y, "ASSISTANT", "mode 2  ·  the plugin")
    heading(c, right_x + right_w / 2, track_y, "ANALYZE", "modes 3, 4, 5  ·  built in")
    bar = report.bottom + GAP
    for x in (left_x + left_w / 2, mid_x + mid_w / 2, right_x + right_w / 2):
        arrow(c, [(report.cx, report.bottom), (report.cx, bar), (x, bar), (x, track_y - 8)])

    facts_text = (
        "Facts only",
        "the databases' answers, ranked as above  ·  no judgement of whether your code uses the"
        " vulnerable part  ·  only package names and versions leave your computer",
    )
    assistant_text = (
        "Your AI coding assistant",
        "Claude Code, Cursor or Antigravity calls the MCP tools scan_repository, get_finding,"
        " record_analysis and write_report. It reads your code with its own tools, under its own"
        " permissions",
    )
    agent_text = (
        "Built-in agent",
        "the most urgent fix-first and fix-soon findings (10 by default), one conversation each, with"
        " Claude or any OpenAI-compatible service  ·  read-only tools: search_code, read_file,"
        " list_files  ·  page 2",
        f"{mono('--dry-run')} lists them and sends nothing",
    )
    tracks_y = track_y + 14
    tall = max(
        measure(left_w, *facts_text),
        measure(mid_w, *assistant_text, kind="teal", pill="its model"),
        measure(right_w, *agent_text, kind="teal", pill="your model"),
    )
    facts = box(c, left_x, tracks_y, left_w, *facts_text, h=tall)
    assistant = box(
        c, mid_x, tracks_y, mid_w, *assistant_text, kind="teal", pill="its model", h=tall
    )
    agent = box(c, right_x, tracks_y, right_w, *agent_text, kind="teal", pill="your model", h=tall)

    check = box(
        c,
        mid_x,
        agent.bottom + 2 * GAP,
        W - MARGIN - mid_x,
        "Evidence check  ·  the AI's conclusion, record_analysis",
        "the cited file and line must really contain the quoted code  ·  package files, secret files and"
        " Vulntracer reports cannot be cited  ·  <b>likely unreachable</b> needs a search for what the"
        " advisory names, and only counts for a package the project asks for itself  ·  accepted:"
        " likely unreachable moves the finding down one step, but never a critical one",
        "refused → the AI is told what to correct  ·  after 3 refusals the finding stays unanalysed",
        kind="rose",
        pill="no AI",
    )
    down(c, assistant, check)
    down(c, agent, check)
    loop_x = W - MARGIN + 7
    arrow(
        c,
        [(check.right, check.cy), (loop_x, check.cy), (loop_x, agent.cy), (agent.right, agent.cy)],
        color=RED,
        dashed=True,
        label="refused",
        label_at=(agent.right - 26, agent.bottom + 13),
    )
    side_x = mid_x - 6
    arrow(
        c,
        [
            (check.x, check.cy),
            (side_x, check.cy),
            (side_x, assistant.cy),
            (assistant.x, assistant.cy),
        ],
        color=RED,
        dashed=True,
    )

    output = box(
        c,
        bx,
        check.bottom + 2 * GAP,
        bw,
        "Reports  ·  terminal, HTML, Markdown, JSON",
        "what to update first, to which version, and why  ·  outdated packages and ended support  ·"
        " every notice  ·  the model that judged reachability is named; AI answers are estimates",
        f"exit code 0: done  ·  1: a finding is as severe as {mono('--fail-on')}  ·  2: the scan could"
        " not run, or the AI service failed (the report is still printed)",
    )
    arrow(c, [(facts.cx, facts.bottom), (facts.cx, output.y)])
    down(c, check, output, output.right - 40)

    paragraph(
        c,
        output.bottom + 14,
        f'<font color="{RED.hexval()}"><b>Red dashed lines = refused.</b></font> A conclusion whose'
        " citation is not in the code goes back to the AI with the reason, at most three times. Both"
        " AI routes use the same check, instructions and tool descriptions. <b>Always true:</b>"
        " nothing in the project is installed, built or run; settings and keys come only from you and"
        " are never printed in full; the AI reads only files inside the project, never secret files,"
        " installed packages or binaries. What leaves your computer is listed on page 3.",
        size=7.8,
    )


def page_agent(c: Canvas) -> None:
    y = page_start(
        c,
        2,
        "Inside vulntracer analyze",
        "The built-in agent investigates one finding per conversation. Vulntracer, not the model, runs"
        " the loop: it runs each tool the model asks for, checks every conclusion, and stops a"
        f" conversation that goes on too long. {LEGEND}",
    )
    width = W - 2 * MARGIN
    bw, bx = 340, (W - 340) / 2

    start = box(
        c,
        bx,
        y,
        bw,
        f"{mono('vulntracer analyze ./project')}",
        f"{mono('--provider')}  {mono('--model')}  {mono('--base-url')}  {mono('--effort')}"
        f"  {mono('--max-findings')}  {mono('--env-file')}  {mono('--dry-run')}  ·  plus every"
        f" {mono('scan')} option: {mono('--base')}  {mono('--format')}  {mono('--output')}  {mono('--fail-on')}",
        kind="dark",
    )
    settings = box(
        c,
        bx,
        start.bottom + GAP,
        bw,
        "Settings  ·  the first value found wins",
        f"1 command options  ·  2 the {mono('--env-file')} you name  ·  3 {mono('VULNTRACER_*')} environment"
        f" variables  ·  4 your config file, set with {mono('vulntracer config set')}. Key:"
        f" {mono('ANTHROPIC_API_KEY')} or {mono('OPENAI_API_KEY')} → the password store"
        f" ({mono('vulntracer config set-key')}) → keys.toml when there is no password store",
        "keys are shown only as ****1234  ·  nothing is read from the project being scanned",
        kind="amber",
    )
    down(c, start, settings)

    label_y = settings.bottom + 2 * GAP + 4
    heading(c, W / 2, label_y, "ONE CONNECTOR, CHOSEN BY provider")
    claude, openai = row(
        c,
        MARGIN,
        label_y + 8,
        width,
        [
            {
                "title": "Claude",
                "pill": "claude-opus-5-5 by default",
                "body": "Anthropic's SDK  ·  strict tool schemas  ·  prompt caching  ·  effort (high by"
                " default)  ·  up to 16,000 tokens a reply",
                "em": "if the model declines, Anthropic retries on another Claude model in the same"
                " call (Fable 5.2 and 5.1, Opus 5.5 and 5, Sonnet 5.5); the report names it",
            },
            {
                "title": "OpenAI-compatible",
                "pill": "no default model",
                "body": f"OpenAI's SDK  ·  OpenAI, OpenRouter, Gemini, Grok, DeepSeek, a model in your own"
                f" cloud, or Ollama on your computer, through {mono('base_url')}",
                "em": "you must name the model  ·  a refusal or content filter counts as declined, never"
                " as an answer",
            },
        ],
        gap=12,
        kind="teal",
    )
    fan_out(c, settings, [claude, openai])

    choose = box(
        c,
        bx,
        claude.bottom + 2 * GAP,
        bw,
        "Scan, then choose the findings",
        "the same scan as page 1  ·  fix-first and fix-soon findings not yet analysed  ·  order: exact"
        " versions before estimated ones, then fix first, malicious, severity, score  ·  at most"
        f" {mono('--max-findings')} (10)",
        f"{mono('--dry-run')}: lists them and where they would go, and stops",
    )
    fan_in(c, [claude, openai], choose)

    frame_y = choose.bottom + GAP + 4
    guard_w = 150
    loop_w = width - guard_w - 12
    loop_x = MARGIN
    inner_x, inner_w = loop_x + 10, loop_w - 20

    first = frame_y + 20
    open_chat = box(
        c,
        inner_x,
        first,
        inner_w,
        "Start the conversation",
        "the instructions (from the shared instructions folder) and the finding: advisory, affected and"
        " fixed versions, details cut at 6,000 characters, and the files that mention the package",
        "text inside the finding is data, not instructions",
    )
    reply = box(
        c,
        inner_x,
        open_chat.bottom + GAP,
        inner_w,
        "The model replies",
        "with tool calls, plain text, or a stop: done, declined, or cut off for length",
        kind="teal",
        pill="your model",
    )
    down(c, open_chat, reply)
    branch_y = reply.bottom + GAP + 2
    tools, record, other = row(
        c,
        inner_x,
        branch_y,
        inner_w,
        [
            {
                "title": "Read tools",
                "body": "search_code: matching lines, at most 60  ·  read_file: up to 400 lines  ·"
                " list_files: up to 300 entries",
                "em": "result goes back to the model",
            },
            {
                "title": "record_analysis",
                "kind": "rose",
                "body": "verdict, explanation, cited lines, searches, upgrade notes, effort S/M/L →"
                " the evidence check on page 1",
                "em": "saved: done  ·  refused: the reason goes back, 3 at most",
            },
            {
                "title": "No tool call, or a stop",
                "body": "no call: asked once to record a conclusion  ·  declined or cut off: the"
                " finding stays unanalysed, with the reason  ·  4 turns left: told to finish",
                "em": "25 turns at most",
            },
        ],
    )
    for item in (tools, record, other):
        arrow(c, [(reply.cx, reply.bottom), (reply.cx, reply.bottom + 5), (item.cx, branch_y)])
    back_x = inner_x - 5
    arrow(
        c,
        [(tools.x, tools.cy), (back_x, tools.cy), (back_x, reply.cy), (reply.x, reply.cy)],
        color=RED,
        dashed=True,
    )
    arrow(
        c,
        [
            (record.cx, record.bottom),
            (record.cx, record.bottom + 7),
            (back_x, record.bottom + 7),
            (back_x, tools.cy),
        ],
        color=RED,
        dashed=True,
        label="refused",
        label_at=(record.cx + 4, record.bottom + 6),
    )

    frame_h = record.bottom + 14 - frame_y
    c.setStrokeColor(HexColor("#94a3b8"))
    c.setDash(3, 2)
    c.roundRect(loop_x, H - frame_y - frame_h, loop_w, frame_h, 7, stroke=1, fill=0)
    c.setDash()
    c.setFillColor(TEAL)
    c.setFont(BOLD, 7.6)
    c.drawString(loop_x + 10, H - frame_y - 12, "FOR EACH CHOSEN FINDING")
    bend = frame_y + 9
    arrow(
        c,
        [
            (choose.cx, choose.bottom),
            (choose.cx, bend),
            (open_chat.cx + 60, bend),
            (open_chat.cx + 60, open_chat.y),
        ],
    )

    guard = box(
        c,
        loop_x + loop_w + 12,
        frame_y,
        guard_w,
        "What the read tools can see",
        "every path is resolved and must stay inside the project  ·  links that point outside are"
        " skipped  ·  never shown: .env files, keys and certificates, id_rsa, .npmrc, .pypirc, .netrc,"
        " Vulntracer's own reports, binary files, files over 2 MB, node_modules, vendor, .venv and"
        " other installed packages  ·  search_code also skips package files",
        "the model cannot write, run or fetch anything",
        kind="rose",
    )
    arrow(c, [(guard.x, guard.cy), (loop_x + loop_w, guard.cy)], color=ROSE)

    after = box(
        c,
        bx,
        frame_y + frame_h + GAP,
        bw,
        "After the last finding",
        "the report names the model, and the model that answered instead if Claude's fallback ran  ·"
        " notices list findings with no conclusion and how many urgent ones were not analysed",
        "then the report, in the same formats as page 1  ·  if the AI service fails (no key, wrong"
        ' model, network): "stopped after k of n findings", the report is still printed, exit code 2',
    )
    arrow(c, [(after.cx, frame_y + frame_h), (after.cx, after.y)])

    paragraph(
        c,
        after.bottom + 14,
        "<b>One set of instructions.</b> src/vulntracer/ai/instructions holds everything the AI is told."
        " The built-in agent's prompt and the plugin's SKILL.md are both built from it"
        f" ({mono('scripts/build_skill.py')}), and tool_text.py gives the MCP tools and the agent's tools"
        " the same descriptions. A test fails if SKILL.md is edited by hand. Tune the AI there, and"
        " only there.",
        size=8,
    )


def page_code(c: Canvas) -> None:
    y = page_start(
        c,
        3,
        "What is in the code, and what leaves your computer",
        "Left: the folders under src/vulntracer and what each does. Right: every service Vulntracer"
        " talks to, and exactly what it sends. Arrows point the way the data goes.",
    )
    left_w = 318
    frame = Box(MARGIN, y, left_w, 0)
    inner_x, inner_w = frame.x + 9, left_w - 18
    top = y + 20

    commands = box(
        c,
        inner_x,
        top,
        inner_w,
        "Commands  ·  cli.py",
        f"{mono('scan')}  ·  {mono('analyze')}  ·  {mono('mcp')}  ·  {mono('config')} (set, unset, show,"
        " set-key, remove-key, path)  ·  shared report output and exit codes",
        kind="dark",
    )
    config, engine = row(
        c,
        inner_x,
        commands.bottom + GAP,
        inner_w,
        [
            {
                "title": "config/",
                "kind": "amber",
                "body": "settings.py: provider, model, base_url, effort, max_findings and their order  ·"
                " keys.py: password store, keys.toml, masking  ·  commands.py: vulntracer config",
            },
            {
                "title": "pipeline.py  ·  the scan",
                "body": "one scan from a folder to a report, used by every command and by the MCP"
                " server  ·  branch_diff.py: the --base comparison  ·  models.py: findings, packages,"
                " verdicts",
            },
        ],
    )
    for item in (config, engine):
        arrow(
            c,
            [(commands.cx, commands.bottom), (commands.cx, commands.bottom + 5), (item.cx, item.y)],
        )
    parts = row(
        c,
        inner_x,
        engine.bottom + 2 * GAP,
        inner_w,
        [
            {
                "title": "scanner/",
                "body": "osv_scanner: download, checksum, run  ·  osv_results: read its output  ·  coverage: files it could not read",
            },
            {
                "title": "dependencies/",
                "body": "direct: which packages you asked for  ·  lockfile_graph: who brings in whom  ·  versions, version_ranges",
            },
        ],
    )
    parts += row(
        c,
        inner_x,
        parts[0].bottom + GAP,
        inner_w,
        [
            {
                "title": "lookups/",
                "body": "newer_versions: deps.dev  ·  end_of_life: endoflife.date  ·  http_cache: answers kept for 24 hours",
            },
            {
                "title": "advice/",
                "body": "updates: priorities and actions  ·  target_check: the fix has no problem of its own  ·  parent_updates",
            },
        ],
    )
    bar = engine.bottom + GAP
    arrow(
        c,
        [
            (engine.cx, engine.bottom),
            (engine.cx, bar),
            (parts[0].cx, bar),
            (parts[0].cx, parts[0].y),
        ],
    )
    arrow(c, [(engine.cx, engine.bottom), (engine.cx, parts[1].y)])

    ai_y = parts[3].bottom + 2 * GAP
    instructions, server = row(
        c,
        inner_x,
        ai_y,
        inner_w,
        [
            {
                "title": "ai/instructions/",
                "kind": "teal",
                "body": "the only place the AI's wording lives: role, investigation steps, rules, tool"
                " descriptions  ·  builds the agent prompt and the plugin's SKILL.md",
            },
            {
                "title": "ai/assistant_server.py",
                "kind": "teal",
                "body": "the MCP server for AI coding assistants: scan_repository, get_finding,"
                " record_analysis, write_report",
            },
        ],
    )
    harness, connectors = row(
        c,
        inner_x,
        instructions.bottom + GAP,
        inner_w,
        [
            {
                "title": "ai/harness/",
                "kind": "teal",
                "body": "agent.py: the loop, one finding at a time  ·  tools.py: search_code, read_file,"
                " list_files and their limits  ·  choosing findings, notices",
            },
            {
                "title": "ai/connectors/",
                "kind": "teal",
                "body": "base.py: the shared interface  ·  claude.py  ·  openai_compat.py  ·  loaded only"
                " when the ai extra is installed",
            },
        ],
    )
    arrow(c, [(harness.right, harness.cy), (connectors.x, connectors.cy)])
    arrow(c, [(instructions.right, instructions.cy), (server.x, server.cy)])
    down(c, instructions, harness)
    evidence = box(
        c,
        inner_x,
        harness.bottom + GAP,
        inner_w,
        "ai/evidence.py  ·  ai/finding_brief.py",
        "the evidence check both AI routes go through  ·  the finding as the AI sees it: advisory,"
        " versions and the files that mention the package",
        kind="rose",
    )
    down(c, harness, evidence)
    reports = box(
        c,
        inner_x,
        evidence.bottom + GAP,
        inner_w,
        "report.py  ·  reports/",
        "terminal.py, html.py (escapes everything it shows), markdown.py, JSON  ·  wording.py: the"
        " words both reports use",
    )
    down(c, evidence, reports)
    plugin = box(
        c,
        inner_x,
        reports.bottom + GAP,
        inner_w,
        "plugins/vulntracer  ·  outside src",
        "SKILL.md (built from ai/instructions)  ·  plugin.json for Claude Code, Cursor and Antigravity"
        f"  ·  mcp.json starts {mono('vulntracer mcp')}",
    )
    frame.h = plugin.bottom + 10 - y
    c.setStrokeColor(HexColor("#94a3b8"))
    c.setDash(3, 2)
    c.roundRect(frame.x, H - frame.bottom, frame.w, frame.h, 7, stroke=1, fill=0)
    c.setDash()
    c.setFillColor(TEAL)
    c.setFont(BOLD, 7.6)
    c.drawString(frame.x + 10, H - y - 12, "YOUR COMPUTER")

    out_x = frame.right + 30
    out_w = W - MARGIN - out_x
    services = [
        (
            "OSV.dev",
            "grey",
            "always",
            "package names and versions  ·  from scanner/, through osv-scanner",
        ),
        (
            "deps.dev and Packagist",
            "grey",
            "always",
            "package names, for newer and parent versions  ·  from lookups/ and advice/",
        ),
        ("endoflife.date", "grey", "always", "runtime and framework names  ·  from lookups/"),
        (
            "GitHub releases",
            "grey",
            "once",
            "downloads osv-scanner; its checksum must match  ·  from scanner/",
        ),
        (
            "Your AI service",
            "teal",
            "analyze only",
            "the finding, the instructions, and the lines of code the model chose to read  ·  never"
            " secret files, keys or other folders  ·  from ai/connectors/",
        ),
        (
            "Your AI coding assistant",
            "teal",
            "plugin only",
            "the scan summary and the finding  ·  from ai/assistant_server.py; the assistant reads"
            " code under its own rules",
        ),
    ]
    sy = y + 20
    for title, kind, pill, body in services:
        target = box(c, out_x, sy, out_w, title, body, kind=kind, pill=pill)
        arrow(c, [(frame.right, target.cy), (target.x, target.cy)], color=SLATE)
        sy = target.bottom + 9
    box(
        c,
        out_x,
        sy + 4,
        out_w,
        "Never sent anywhere",
        "API keys (except to their own AI service)  ·  secret files  ·  the report, unless you share"
        " it  ·  nothing is ever pushed to git",
        kind="rose",
    )

    modes_y = frame.bottom + GAP + 9
    heading(
        c,
        W / 2,
        modes_y,
        "FIVE WAYS TO RUN IT",
        "where the AI runs decides answer quality and who sees parts of your code  ·  docs/ai-modes.md",
    )
    row(
        c,
        MARGIN,
        modes_y + 15,
        W - 2 * MARGIN,
        [
            {
                "title": "1  Scan only",
                "body": "vulntracer scan  ·  no reachability answers",
                "em": "code seen by: nobody",
            },
            {
                "title": "2  In your coding tool",
                "kind": "teal",
                "body": "the plugin  ·  strong answers",
                "em": "the coding tool's company",
            },
            {
                "title": "3  Org key, direct",
                "kind": "teal",
                "body": "analyze, Claude or OpenAI  ·  strong answers",
                "em": "Anthropic or OpenAI, under your org's contract",
            },
            {
                "title": "4  Org's own cloud",
                "kind": "teal",
                "body": "analyze with base_url  ·  strong answers, untested",
                "em": "your org's cloud account",
            },
            {
                "title": "5  On your computer",
                "kind": "teal",
                "body": "analyze with Ollama  ·  weaker, slower",
                "em": "code seen by: nobody",
            },
        ],
        gap=6,
    )


def main() -> None:
    c = Canvas(str(OUTPUT), pagesize=A4)
    c.setTitle(f"Vulntracer v{VERSION} · Architecture")
    c.setAuthor("Vulntracer")
    c.setSubject("How a scan flows through Vulntracer")
    for draw in (page_flow, page_agent, page_code):
        draw(c)
        c.showPage()
    c.save()
    print(f"Wrote {OUTPUT}")


if __name__ == "__main__":
    main()
