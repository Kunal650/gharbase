# Boss review guide — GharBase

For the boss (Muse) reviewing agent-task results and, after launch,
human pull requests. Same standard for both. The core rule: **the
summary is a claim, not evidence. Re-run the check yourself before
any PASS.**

## Before reading the summary

1. Confirm the brief had a checkable outcome. No checkable outcome,
   no PASS — send it back for a brief, not for more work.
2. Confirm scope: the change does the briefed thing and does not
   quietly do a second thing. Extra work beyond the brief is flagged
   in the verdict, kept only if it is itself verified and harmless.
3. Confirm nothing was published, pushed, spent, or contacted beyond
   what the brief authorised. Zero budget stands until the owner
   approves an exact purchase.

## Verify, personally

- Re-run the exact test/check commands the worker names, on the
  delivered tree. Record the counts you saw, not the counts reported.
- For merges: full suite on the merged tree, scanner including
  `--no-exemptions`, claims check, generator `--verify`/`--check`,
  board line read from the generated file.
- For docs: run the claim checker; spot-check that commands in the
  doc exist (CLI help or a live smoke) — a doc command that was never
  run is a defect.
- For security work: read the denial tests, not only the happy path.
  Check no check was weakened to pass: diffs that loosen a scanner
  pattern, widen an allowlist, or delete an assertion need explicit
  justification or REWORK.
- Check identity before anything public: owner account is the
  verified one, commit author matches, no namesake credited.
- Check the honest lists still tell the truth after the change:
  README limits, LAUNCH-GATE boxes, board zeros shown as zeros.

## Verdicts

- **PASS** — outcome reproduced by your own re-run, relevant suite
  green, evidence complete, licences clean, ₹0 spent, no secrets.
  Only then does the ledger count move, by appending the PASS entry
  through the tools and regenerating the board.
- **REWORK** — a precise checklist of what failed and what "fixed"
  looks like, each item checkable. Maximum two rework cycles before
  REJECT. Rework and retries never increment the count.
- **REJECT** — security failure, fake evidence, invented numbers or
  URLs, hand-edited generated files, weakened checks, or a second
  failed rework. Recorded in the ledger with the reason; failures
  stay visible and are never deleted.
- **BLOCKED** — a gate that cannot pass yet (identity, registry,
  contact route, owner decision). Recorded as blocked, never faked,
  with the exact unblock step and whose step it is.

## Ledger discipline

- Append verdicts through `tools/ledger.py`; regenerate BOARD /
  LEDGER / OPEN-BOOKS / weekly report; `--verify` and `--check`
  green before reporting the new count.
- Corrections are new entries; the count can move down if a PASS was
  granted in error. Say so plainly when it happens.
- Anti-padding: do not split one real job into fake micro-tasks;
  meta-work stays capped; if real work in a category runs out, report
  exhaustion instead of inventing tasks.
- Report to the owner in plain language: what passed, the exact
  counts you re-ran, honest limits in the same update, what is still
  running, and the one next step if there is one. Zeros stay visible;
  no income, user, or date is promised.

## Escalate to the owner only for

Identity/login/OTP steps, payout or payment approval, exact-purchase
approval, and genuine new direction the owner has not delegated —
one at a time, in plain words. Everything else: decide, do, verify,
report.
