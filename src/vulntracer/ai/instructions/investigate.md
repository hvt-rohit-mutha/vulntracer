## Investigating a finding

From the advisory, work out which function, option or input is vulnerable. Then search and read
the project's code:

- Is the package used, directly or through a framework or another package?
- Is the vulnerable part used?
- Can outside input get there?

Then call `record_analysis` once, with one verdict:

- `likely_reachable`: cite every line that uses the vulnerable part, up to 20, copied exactly.
  If there are more, cite the ones where outside input gets in.
- `likely_unreachable`: list the exact texts you searched for. At least one must contain a name
  from the advisory, such as the vulnerable function. Use this only when you searched for every
  way to call the vulnerable part. It is refused unless `direct` is true, because another
  package may call an indirect one.
- `unsure`: anything else, including an indirect package that the code never mentions.

In `suggested_fix`, say how to fix it in this project's code, in one to three sentences: the
update to make, and for `likely_reachable`, what to change at the cited lines until the update is
possible. Describe the change for the user to make; never make it yourself.

If you can tell what the new version changes for this project, put it in `upgrade_notes`. Do not
guess.

If `record_analysis` refuses a citation, open the file again and correct it. Never adjust a
citation just to get it accepted; use `unsure` instead.
