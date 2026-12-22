/**
 * The Vulntracer email service: a Google Apps Script web app.
 *
 * `vulntracer scan --email ...` and the plugin's email_report tool POST a report here, and this
 * script emails it from the Gmail account that deployed it. Users set nothing up.
 *
 * Request (JSON): recipients, subject, summary_html, summary_text, report_base64, report_type
 * ("pdf" or "html"; html if left out) and version.
 * Answer (JSON, always HTTP 200, because a web app cannot set a status code):
 *   {"ok": true, "sent": 2, "attached": "vulntracer-report.pdf"}  or  {"ok": false, "error": "..."}
 *
 * Nothing is stored except an hourly counter for the rate limit. Deploy it as described in
 * service/README.md.
 */

const MAX_RECIPIENTS = 5;
const MAX_REPORT_BYTES = 5 * 1024 * 1024;
const MAX_SUMMARY_CHARS = 100 * 1024;
const MAX_SUBJECT_CHARS = 150;
const EMAILS_PER_HOUR = 20;
const SUBJECT_PREFIX = "Vulntracer report: ";
const REPORT_TYPES = {
  pdf: { mime: "application/pdf", file: "vulntracer-report.pdf" },
  html: { mime: "text/html", file: "vulntracer-report.html" },
};
const ADDRESS = /^[^\s@,;<>"]+@[^\s@,;<>"]+\.[^\s@,;<>"]+$/;

function doGet() {
  return answer_({ ok: true, service: "vulntracer-mail" });
}

function doPost(e) {
  try {
    return answer_(handle_(e));
  } catch (error) {
    return answer_({ ok: false, error: "The email service failed: " + error.message });
  }
}

function handle_(e) {
  let body;
  try {
    body = JSON.parse(e && e.postData ? e.postData.contents : "");
  } catch (error) {
    return { ok: false, error: "The request is not JSON." };
  }
  const checked = validate(body);
  if (!checked.ok) {
    return checked;
  }
  const email = checked.email;
  const limited = reserve_(email.to.length);
  if (limited) {
    return { ok: false, error: limited };
  }
  MailApp.sendEmail({
    to: email.to.join(","),
    subject: email.subject,
    htmlBody: email.html,
    body: email.text,
    name: "Vulntracer",
    attachments: [
      Utilities.newBlob(Utilities.base64Decode(email.report), email.type.mime, email.type.file),
    ],
  });
  return { ok: true, sent: email.to.length, attached: email.type.file };
}

/** Check a request. Returns {ok: true, email} or {ok: false, error}. */
function validate(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { ok: false, error: "The request must be a JSON object." };
  }
  const kind = body.report_type === undefined ? "html" : body.report_type;
  if (typeof kind !== "string" || !Object.prototype.hasOwnProperty.call(REPORT_TYPES, kind)) {
    return { ok: false, error: "Unknown report_type. Use pdf or html." };
  }
  const type = REPORT_TYPES[kind];
  const to = body.recipients;
  if (!Array.isArray(to) || to.length === 0) {
    return { ok: false, error: "Give at least one email address." };
  }
  if (to.length > MAX_RECIPIENTS) {
    return { ok: false, error: "Give at most " + MAX_RECIPIENTS + " email addresses." };
  }
  for (const address of to) {
    if (typeof address !== "string" || !ADDRESS.test(address)) {
      return { ok: false, error: "Not an email address: " + String(address).slice(0, 100) };
    }
  }
  for (const name of ["subject", "summary_html", "summary_text", "report_base64"]) {
    if (typeof body[name] !== "string" || body[name].trim() === "") {
      return { ok: false, error: "Missing " + name + "." };
    }
  }
  if (body.summary_html.length > MAX_SUMMARY_CHARS || body.summary_text.length > MAX_SUMMARY_CHARS) {
    return { ok: false, error: "The summary is too long." };
  }
  if ((body.report_base64.length * 3) / 4 > MAX_REPORT_BYTES + 3) {
    return { ok: false, error: "The report is too large to email (over 5 MB)." };
  }
  const subject = body.subject.replace(/[\r\n\t]+/g, " ").trim().slice(0, MAX_SUBJECT_CHARS);
  return {
    ok: true,
    email: {
      to: to,
      subject: SUBJECT_PREFIX + subject,
      html: body.summary_html,
      text: body.summary_text,
      report: body.report_base64,
      type: type,
    },
  };
}

/** Count one email against the limits. Returns the reason it may not be sent, or "". */
function reserve_(recipients) {
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    if (MailApp.getRemainingDailyQuota() < recipients) {
      return "The daily email limit is reached. Try again tomorrow.";
    }
    const cache = CacheService.getScriptCache();
    const key = "count-" + Utilities.formatDate(new Date(), "UTC", "yyyyMMddHH");
    const sent = Number(cache.get(key) || 0);
    if (sent >= EMAILS_PER_HOUR) {
      return "Too many emails were sent this hour. Try again later.";
    }
    cache.put(key, String(sent + 1), 3600);
    return "";
  } finally {
    lock.releaseLock();
  }
}

function answer_(result) {
  return ContentService.createTextOutput(JSON.stringify(result)).setMimeType(
    ContentService.MimeType.JSON
  );
}
