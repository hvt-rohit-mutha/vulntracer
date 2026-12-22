# The Vulntracer email service

`vulntracer scan --email ...` and the plugin's `email_report` tool send the report here, and this
service emails it. Users set nothing up. The service is a Google Apps Script web app that runs in
a Gmail account made for Vulntracer, so it needs no server, no domain and no API key.

This folder is for the maintainers who deploy it. Vulntracer users never need it.

| File | What it is |
| --- | --- |
| `Code.gs` | The script: checks a request, applies the limits, sends the email |
| `appsscript.json` | The project's manifest: the web app settings and the one permission (send email) |
| `test/code.test.mjs` | Tests, with fake Google services: `node --test "service/test/*.test.mjs"` |

## What it does

The client POSTs JSON: `recipients`, `subject`, `summary_html`, `summary_text`, `report_base64`,
`report_type` (`pdf`, or `html`, which is assumed when it is left out) and `version`. The script:

1. checks the request: 1 to 5 valid addresses, a subject and summary, a report of at most 5 MB;
2. applies the limits: at most 20 emails an hour in total, and never past Google's daily quota;
3. sends one email from the account, named "Vulntracer", with the subject
   `Vulntracer report: ...`, the summary as its body and the report attached as
   `vulntracer-report.pdf` (or `.html`).

It always answers HTTP 200, because a web app cannot set a status code: `{"ok": true, "sent": 2}`
with the name of the file it attached, such as `"attached": "vulntracer-report.pdf"`, or
`{"ok": false, "error": "..."}`. The client checks that name, so it notices an out-of-date
deployment. A POST is first answered with a redirect to that answer, so
clients must follow redirects. A GET answers `{"ok": true, "service": "vulntracer-mail"}`.

Nothing is stored except the hourly counter. Sent emails do stay in the account's **Sent** folder.

## Limits

- A normal Gmail account can send to **100 recipients a day** through Apps Script; every
  recipient of every email counts. A Google Workspace account can send to 1,500.
- 20 emails an hour in total, set by `EMAILS_PER_HOUR` in `Code.gs`. Apps Script cannot see who
  is calling, so this limit is shared by everyone.
- Google can change its quotas: see
  [Quotas for Google Services](https://developers.google.com/apps-script/guides/services/quotas).

## Deploying it the first time

1. Create a new Gmail account just for this, such as `vulntracer.reports@gmail.com`, named
   "Vulntracer". Do not use a personal account. Turn on 2-Step Verification.
2. Signed in as that account, open [script.google.com](https://script.google.com) and create a
   new project named `vulntracer-mail`.
3. Replace the contents of `Code.gs` with this folder's `Code.gs`, and save. To use this folder's
   manifest too, turn on *Project Settings → Show "appsscript.json" manifest file in editor* and
   paste `appsscript.json` there. Or push both with [clasp](https://github.com/google/clasp).
4. Choose **Deploy → New deployment → Web app**, with *Execute as: Me* and *Who has access:
   Anyone*. Allow it to send email when asked. Google warns that it has not verified the app:
   choose *Advanced → Go to vulntracer-mail*.
5. Copy the web app URL, which ends in `/exec`. Open it in a private window: it should show
   `{"ok":true,"service":"vulntracer-mail"}`. A sign-in page means *Who has access* is not
   *Anyone*.
6. Put the URL in `EMAIL_SERVICE` in `src/vulntracer/mail.py`.

## Changing it

Edit `Code.gs` here, run the tests, then paste it into the project and save. Then choose
**Deploy → Manage deployments**, edit the deployment, pick **New version** and deploy. The URL
stays the same. Do not make a *New deployment*: that gives a new URL, and released versions of
Vulntracer would keep using the old one.

To try a change before publishing it, use the editor's **Test deployments** URL, and point
Vulntracer at it:

```
set VULNTRACER_EMAIL_SERVICE=https://script.google.com/macros/s/.../dev   # Windows
export VULNTRACER_EMAIL_SERVICE=https://script.google.com/macros/s/.../dev  # macOS, Linux
vulntracer scan . --email you@example.com
```
