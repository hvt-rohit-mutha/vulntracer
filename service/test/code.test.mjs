// Tests for Code.gs, run with: node --test "service/test/*.test.mjs"
// Code.gs is loaded into a sandbox with fake Google services, so nothing is sent.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";

const source = readFileSync(new URL("../Code.gs", import.meta.url), "utf8");
const REPORT = "%PDF-1.4 report";

function load({ quota = 100, sendEmail } = {}) {
  const sent = [];
  const cache = new Map();
  const context = {
    MailApp: {
      sendEmail: sendEmail ?? ((options) => sent.push(options)),
      getRemainingDailyQuota: () => quota,
    },
    CacheService: {
      getScriptCache: () => ({
        get: (key) => cache.get(key) ?? null,
        put: (key, value) => cache.set(key, value),
      }),
    },
    LockService: { getScriptLock: () => ({ waitLock() {}, releaseLock() {} }) },
    Utilities: {
      formatDate: () => "2026122210",
      base64Decode: (text) => Array.from(Buffer.from(text, "base64")),
      newBlob: (bytes, type, name) => ({ text: Buffer.from(bytes).toString("utf8"), type, name }),
    },
    ContentService: {
      MimeType: { JSON: "application/json" },
      createTextOutput: (text) => ({
        text,
        setMimeType(type) {
          this.type = type;
          return this;
        },
      }),
    },
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  const post = (body) => {
    const contents = typeof body === "string" ? body : JSON.stringify(body);
    return JSON.parse(context.doPost({ postData: { contents } }).text);
  };
  return { context, sent, post };
}

function request(changes = {}) {
  return {
    recipients: ["a@example.com", "b@example.org"],
    subject: "2 known vulnerabilities in 1 package (shop)",
    summary_html: "<p>Summary</p>",
    summary_text: "Summary",
    report_base64: Buffer.from(REPORT).toString("base64"),
    report_type: "pdf",
    version: "0.4.0",
    ...changes,
  };
}

test("GET shows that the service is running", () => {
  const { context } = load();
  assert.deepEqual(JSON.parse(context.doGet().text), { ok: true, service: "vulntracer-mail" });
});

test("a good request sends one email with the report attached", () => {
  const { post, sent } = load();

  assert.deepEqual(post(request()), { ok: true, sent: 2, attached: "vulntracer-report.pdf" });
  assert.equal(sent.length, 1);
  const email = sent[0];
  assert.equal(email.to, "a@example.com,b@example.org");
  assert.equal(email.subject, "Vulntracer report: 2 known vulnerabilities in 1 package (shop)");
  assert.equal(email.htmlBody, "<p>Summary</p>");
  assert.equal(email.body, "Summary");
  assert.equal(email.name, "Vulntracer");
  assert.equal(email.attachments.length, 1);
  assert.equal(email.attachments[0].name, "vulntracer-report.pdf");
  assert.equal(email.attachments[0].type, "application/pdf");
  assert.equal(email.attachments[0].text, REPORT);
});

test("without a report_type the report is attached as HTML, as before PDFs", () => {
  const { post, sent } = load();
  const answer = post(request({ report_type: undefined }));

  assert.equal(answer.attached, "vulntracer-report.html");
  assert.equal(sent[0].attachments[0].type, "text/html");
});

test("the subject is kept to one line of at most 150 characters", () => {
  const { post, sent } = load();
  post(request({ subject: "line one\r\nline two " + "x".repeat(300) }));

  const subject = sent[0].subject.slice("Vulntracer report: ".length);
  assert.ok(subject.startsWith("line one line two x"));
  assert.equal(subject.length, 150);
});

const refused = [
  ["no recipients", request({ recipients: [] }), "at least one"],
  ["six recipients", request({ recipients: "abcdef".split("").map((c) => `${c}@x.com`) }), "at most 5"],
  ["a bad address", request({ recipients: ["not-an-address"] }), "Not an email address"],
  ["a list in one address", request({ recipients: ["a@x.com,b@y.com"] }), "Not an email address"],
  ["no subject", request({ subject: " " }), "Missing subject"],
  ["no report", request({ report_base64: undefined }), "Missing report_base64"],
  ["a long summary", request({ summary_html: "x".repeat(200 * 1024) }), "too long"],
  ["a large report", request({ report_base64: "A".repeat(8 * 1024 * 1024) }), "too large"],
  ["a list for a body", [], "JSON object"],
  ["an unknown report type", request({ report_type: "exe" }), "Unknown report_type"],
  ["a report type from the prototype", request({ report_type: "__proto__" }), "Unknown report_type"],
  ["a report type that is not text", request({ report_type: 1 }), "Unknown report_type"],
  ["text that is not JSON", "hello", "not JSON"],
];

for (const [name, body, message] of refused) {
  test(`refuses ${name}`, () => {
    const { post, sent } = load();
    const answer = post(body);

    assert.equal(answer.ok, false);
    assert.match(answer.error, new RegExp(message));
    assert.equal(sent.length, 0);
  });
}

test("at most 20 emails are sent in an hour", () => {
  const { post, sent } = load();
  for (let i = 0; i < 20; i++) {
    assert.equal(post(request()).ok, true);
  }

  const answer = post(request());
  assert.equal(answer.ok, false);
  assert.match(answer.error, /this hour/);
  assert.equal(sent.length, 20);
});

test("nothing is sent when Google's daily limit would be passed", () => {
  const { post, sent } = load({ quota: 1 });
  const answer = post(request());

  assert.equal(answer.ok, false);
  assert.match(answer.error, /daily email limit/);
  assert.equal(sent.length, 0);
});

test("a failure while sending becomes an error answer", () => {
  const { post } = load({
    sendEmail: () => {
      throw new Error("Service invoked too many times");
    },
  });
  const answer = post(request());

  assert.equal(answer.ok, false);
  assert.match(answer.error, /too many times/);
});
