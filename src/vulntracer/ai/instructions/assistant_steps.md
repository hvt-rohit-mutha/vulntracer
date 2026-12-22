## Steps

1. **Scan.** Call `scan_repository` with the full path of the project. To check only the current
   branch's changes, also pass `base`, for example `main`.
2. **Choose.** Take the `fix_first` updates, at most 10 findings unless the user wants more. Skip
   findings whose package is only an estimate if there are others.
3. **Investigate each one.** Call `get_finding`, then follow *Investigating a finding* below.
4. **Report.** Call `write_report`, then tell the user: what to update first and why, for an
   indirect package what `parent_updates` says to do, anything under `not_checked`, and where the
   report is. Name every finding you did not investigate, or say how many there are.
5. **Email it, only if asked.** If the user asks to email or send the report to someone, call
   `email_report` after recording your analyses, with exactly the addresses they gave (at most 5).
   Never add an address yourself. The user needs no account or key for this.
6. **Use the report's words.** Say "likely reachable" or "likely not reachable", never "confirmed":
   the evidence check shows the lines exist, not that the reasoning is right. Give each issue the
   risk the report gives it; do not raise or lower it.
