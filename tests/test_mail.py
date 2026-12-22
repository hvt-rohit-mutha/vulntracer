import base64
import json

import httpx
import pytest
from test_reports import make_finding, make_report

from vulntracer.mail import SERVICE_VARIABLE, EmailError, check_addresses, compose, send_report

ANSWER_PAGE = "https://script.googleusercontent.com/macros/echo?user_content_key=abc"


def test_addresses_can_be_repeated_or_separated_by_commas():
    addresses = check_addresses(["a@x.com, b@y.org", "c@z.io", "A@x.com", " "])

    assert addresses == ["a@x.com", "b@y.org", "c@z.io"]


@pytest.mark.parametrize("value", ["not-an-address", "a@b", "a b@x.com", "<a@x.com>", "a@x.com;b"])
def test_bad_addresses_are_refused(value):
    with pytest.raises(EmailError, match="not an email address"):
        check_addresses([value])


def test_at_least_one_address_and_at_most_five():
    with pytest.raises(EmailError, match="at least one"):
        check_addresses([" , "])
    with pytest.raises(EmailError, match="at most 5"):
        check_addresses([",".join(f"{c}@x.com" for c in "abcdef")])


def test_the_email_names_the_project_and_the_updates_to_make_first():
    subject, body_html, text = compose(make_report(make_finding()))

    assert subject == "1 known vulnerability in 1 package, out of 12 checked (demo)"
    for body in (body_html, text):
        assert "lodash" in body
        assert "4.17.15 → 4.17.21" in body
        assert "vulntracer-report.pdf" in body
    assert "Vulntracer</span>" in body_html, "the email carries the Vulntracer header"


def test_a_clean_report_says_so_and_lists_no_updates():
    subject, body_html, text = compose(make_report())

    assert subject == "No known vulnerabilities in 12 packages (demo)"
    assert "Updates to make first" not in text
    assert "Updates to make first" not in body_html


def test_the_email_body_escapes_what_comes_from_outside():
    _, body_html, _ = compose(make_report(make_finding("<img src=x onerror=alert(1)>")))

    assert "<img" not in body_html
    assert "&lt;img" in body_html


def service(answer, seen):
    """The email service as Apps Script runs it: a POST is answered with a redirect."""

    def handle(request):
        seen.append(request)
        if request.method == "POST":
            return httpx.Response(302, headers={"Location": ANSWER_PAGE})
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, str):
            return httpx.Response(200, text=answer, headers={"Content-Type": "text/html"})
        return httpx.Response(200, json=answer)

    return httpx.MockTransport(handle)


SENT = {"ok": True, "sent": 1, "attached": "vulntracer-report.pdf"}


def test_the_report_is_sent_with_the_summary_and_the_pdf_attached():
    report = make_report(make_finding())
    seen = []

    sent = send_report(report, ["a@x.com"], transport=service(SENT, seen))

    assert sent == 1
    post, answer = seen
    assert post.url.host == "script.google.com"
    assert str(answer.url) == ANSWER_PAGE, "the redirect to the answer is followed"
    payload = json.loads(post.content)
    assert payload["recipients"] == ["a@x.com"]
    assert payload["subject"].startswith("1 known vulnerability")
    assert "lodash" in payload["summary_text"]
    assert payload["report_type"] == "pdf"
    assert base64.b64decode(payload["report_base64"]).startswith(b"%PDF-")


def test_the_service_address_can_be_changed_for_testing(monkeypatch):
    monkeypatch.setenv(SERVICE_VARIABLE, "https://mail.example.test/send")
    seen = []

    send_report(make_report(), ["a@x.com"], transport=service(SENT, seen))

    assert seen[0].url.host == "mail.example.test"


def test_an_answer_that_sent_nothing_is_not_taken_as_sent():
    placeholder = {"ok": True, "service": "vulntracer-mail"}

    with pytest.raises(EmailError, match="answered without sending"):
        send_report(make_report(), ["a@x.com"], transport=service(placeholder, []))


def test_a_service_from_before_pdfs_is_reported():
    old = {"ok": True, "sent": 1}

    with pytest.raises(EmailError, match="out of date"):
        send_report(make_report(), ["a@x.com"], transport=service(old, []))


def test_a_refusal_from_the_service_is_passed_on():
    answer = {"ok": False, "error": "Too many emails were sent this hour. Try again later."}

    with pytest.raises(EmailError, match="not sent: Too many emails"):
        send_report(make_report(), ["a@x.com"], transport=service(answer, []))


def test_a_page_instead_of_an_answer_is_explained():
    with pytest.raises(EmailError, match="unexpected answer"):
        send_report(make_report(), ["a@x.com"], transport=service("<html>Sign in</html>", []))


def test_a_network_failure_is_explained():
    failure = httpx.ConnectError("no route to host")

    with pytest.raises(EmailError, match="Could not reach the email service"):
        send_report(make_report(), ["a@x.com"], transport=service(failure, []))
