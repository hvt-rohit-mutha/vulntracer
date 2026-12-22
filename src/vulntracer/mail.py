"""Email a report through the Vulntracer email service.

The service is a small Google Apps Script web app that the Vulntracer maintainers run (see
service/README.md). It sends from its own Gmail account, so the person running Vulntracer sets
nothing up: no account, key or setting. The email has a short summary, with the full report
attached as a branded PDF.

What is sent: the report, which holds package names and versions, the project folder's name and,
after AI analysis, the lines of code the AI cited.
"""

import base64
import html
import os
import re

import httpx

from . import __version__
from .report import Report
from .reports.pdf import render_pdf
from .reports.wording import by_priority, count, headline, plain, scope, update

EMAIL_SERVICE = (
    "https://script.google.com/macros/s/"
    "AKfycbyb-O-CRr1AXvBWY6U8XypVQAeKIPDOnwD80uXjg3zNffyJ0o67Z3pq8aT1GwhctDqn/exec"
)
SERVICE_VARIABLE = "VULNTRACER_EMAIL_SERVICE"
"""Set this to use another deployment of the service, for example while testing a change."""

MAX_RECIPIENTS = 5
MAX_REPORT_BYTES = 5 * 1024 * 1024
TOP_UPDATES = 5
"""How many updates the email body lists. The attached report has every one."""
_TIMEOUT = 60.0
_ADDRESS = re.compile(r'[^\s@,;<>"]+@[^\s@,;<>"]+\.[^\s@,;<>"]+')
"""The same rule as the service's, so a bad address is caught before the scan starts."""


class EmailError(Exception):
    """The report could not be emailed. The message says why."""


def check_addresses(values: list[str]) -> list[str]:
    """The addresses to send to, from options that may each hold several, separated by commas."""
    addresses: list[str] = []
    for value in values:
        for part in value.split(","):
            address = part.strip()
            if not address:
                continue
            if not _ADDRESS.fullmatch(address):
                raise EmailError(f"{plain(address)!r} is not an email address.")
            if address.lower() not in (a.lower() for a in addresses):
                addresses.append(address)
    if not addresses:
        raise EmailError("Give at least one email address.")
    if len(addresses) > MAX_RECIPIENTS:
        raise EmailError(
            f"Give at most {MAX_RECIPIENTS} email addresses; {len(addresses)} were given."
        )
    return addresses


def compose(report: Report) -> tuple[str, str, str]:
    """The subject, the HTML body and the plain-text body of the email."""
    title = headline(report)
    subject = f"{title.rstrip('.')} ({plain(report.project)})"
    groups = by_priority(report)
    counts = " · ".join(f"{name}: {count(len(actions), 'package')}" for name, actions in groups)
    first = [(name, action) for name, actions in groups for action in actions][:TOP_UPDATES]
    issues = count(len(report.issues), "issue")
    attached = "The full report is attached as vulntracer-report.pdf."
    footer = f"Sent by Vulntracer {__version__}."
    if report.analysed_by:
        footer = f"Analysed by {plain(report.analysed_by)}. {footer}"

    text = [title, "", scope(report), f"{issues} in total, riskiest first in the report."]
    if counts:
        text += ["", counts]
    if first:
        text += ["", "Updates to make first:"]
        text += [f"- {plain(a.package.name)} {update(a)} ({name})" for name, a in first]
    text += ["", attached, "", footer]

    def e(value: str) -> str:
        return html.escape(value, quote=True)

    body = [
        '<div style="font-family:Segoe UI,Helvetica,Arial,sans-serif;font-size:14px;'
        'color:#1e293b;max-width:640px">',
        '<div style="background:#0f172a;border-bottom:4px solid #0f766e;padding:14px 18px;'
        'margin:0 0 16px">'
        '<span style="color:#ffffff;font-size:20px;font-weight:700">Vulntracer</span>'
        '<span style="color:#5eead4;font-size:12px;float:right;line-height:28px">'
        "Dependency risk report</span></div>",
        f'<p style="font-size:16px;font-weight:600;margin:0 0 8px">{e(title)}</p>',
        f'<p style="margin:0 0 8px;color:#57606a">{e(scope(report))}</p>',
        f'<p style="margin:0 0 8px">{e(issues)} in total, riskiest first in the report.</p>',
    ]
    if counts:
        body.append(f'<p style="margin:0 0 8px">{e(counts)}</p>')
    if first:
        body.append('<p style="margin:12px 0 4px;font-weight:600">Updates to make first</p>')
        body.append('<ul style="margin:0 0 8px;padding-left:20px">')
        body += [
            f"<li><b>{e(plain(a.package.name))}</b> {e(update(a))}"
            f' <span style="color:#57606a">({e(name)})</span></li>'
            for name, a in first
        ]
        body.append("</ul>")
    body += [
        f'<p style="margin:12px 0 8px">{e(attached)}</p>',
        f'<p style="margin:16px 0 0;font-size:12px;color:#57606a">{e(footer)}</p>',
        "</div>",
    ]
    return subject, "\n".join(body), "\n".join(text)


def service_url() -> str:
    return os.environ.get(SERVICE_VARIABLE) or EMAIL_SERVICE


def send_report(
    report: Report, recipients: list[str], *, transport: httpx.BaseTransport | None = None
) -> int:
    """Email the report through the Vulntracer email service. Returns how many it went to."""
    page = render_pdf(report)
    if len(page) > MAX_REPORT_BYTES:
        raise EmailError(
            "The report is too large to email (over 5 MB). Save it with --format pdf and share"
            " the file instead."
        )
    subject, body_html, body_text = compose(report)
    payload = {
        "recipients": recipients,
        "subject": subject,
        "summary_html": body_html,
        "summary_text": body_text,
        "report_base64": base64.b64encode(page).decode("ascii"),
        "report_type": "pdf",
        "version": __version__,
    }
    try:
        # The service answers a POST with a redirect to where its answer is.
        with httpx.Client(transport=transport, follow_redirects=True, timeout=_TIMEOUT) as client:
            response = client.post(
                service_url(), json=payload, headers={"User-Agent": f"vulntracer/{__version__}"}
            )
    except httpx.HTTPError as error:
        raise EmailError(f"Could not reach the email service: {error}") from error
    try:
        answer = response.json()
    except ValueError:
        answer = None
    if not isinstance(answer, dict) or "ok" not in answer:
        raise EmailError(
            f"The email service gave an unexpected answer (HTTP {response.status_code})."
            " Try again later."
        )
    if answer["ok"] is not True:
        reason = plain(str(answer.get("error") or "no reason was given"))[:300]
        raise EmailError(f"The email was not sent: {reason}")
    sent = answer.get("sent")
    if not isinstance(sent, int) or isinstance(sent, bool):
        # Only the real script says how many it sent; a placeholder deployment answers ok alone.
        raise EmailError("The email service answered without sending. It may not be set up yet.")
    if answer.get("attached") != "vulntracer-report.pdf":
        # A service from before PDFs would attach the PDF under an .html name.
        raise EmailError(
            "The email was sent, but the email service is out of date, so the attachment may"
            " not open. Ask the Vulntracer maintainers to update it (see service/README.md)."
        )
    return sent
