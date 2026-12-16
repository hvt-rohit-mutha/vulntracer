## Steps

1. **Scan.** Call `scan_repository` with the full path of the project. To check only the current
   branch's changes, also pass `base`, for example `main`.
2. **Choose.** Take the `fix_first` updates, at most 10 findings unless the user wants more. Skip
   findings whose package is only an estimate if there are others.
3. **Investigate each one.** Call `get_finding`, then follow *Investigating a finding* below.
4. **Report.** Call `write_report`, then tell the user: what to update first and why, what you did
   not investigate, for an indirect package what `parent_updates` says to do, anything under
   `not_checked`, and where the report is.
