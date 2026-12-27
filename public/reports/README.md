# Weekly reports — schedule and missing-week rule

One report per ISO week, generated — never hand-written — from the two
hash-chained sources of truth (`../ledger.jsonl` + `../open-books.jsonl`)
by `tools/weekly_report.py`. Every number in a report is folded from
those files; there is no input for a typed count, amount, or boss note,
so a report cannot claim work or money the ledger does not contain.

## Schedule

- **Week:** Monday 00:00 to Sunday 23:59 IST, labelled by ISO week:
  `public/reports/YYYY-Www.md` (for example `2026-W52.md`).
- **Published:** the following Monday (IST), once the boss has recorded
  that week's verdicts in the ledger. The report is generated from the
  ledger as it stands at generation time; its honest-board line and
  ledger head hash say exactly which state it describes.
- **Even when nothing happened.** A week with no passes, only failures,
  or no tasks at all still gets its report, and the report says so
  plainly ("No task passed this week", revenue ₹0, users 0 — zeros are
  shown as zeros). Silence is not a reporting option.

## Missing-week rule

A missing week is itself reported, never skipped quietly:

1. If a Monday passes without that week's report, the next report to be
   published is the missing week's report — generated late, from the
   same ledger/books, with its real week label and dates. It is not
   backdated: the commit that adds it shows when it actually appeared.
2. The following week's report then follows on its own Monday; weeks
   are never merged into one file to hide a gap.
3. If the reason for the gap is known (no tasks ran, boss unavailable,
   tooling broken), it is recorded as a ledger/decision entry so the
   public record explains itself; the generated report text itself
   stays number-only and invents no reason.

## How a report is generated (boss re-run)

```bash
# --week-start is the Monday of the week being reported (IST)
python3 tools/weekly_report.py --ledger public/ledger.jsonl \
    --open-books public/open-books.jsonl \
    --week-start 2026-12-21 --out public/reports/2026-W52.md
```

Tampered or scanner-dirty input generates nothing (exit 1) — fix the
source with a CORRECTION entry, never by editing a report.

## Status

Weekly Report #1 (2026-W52, 2026-12-21 to 2026-12-27 IST) is in this
folder, regenerated from the canonical v24 ledger at the Task 217
merge (2026-12-28 IST, the Monday publication day): it now includes
Wave 26 Tasks 203–208 with their real 2026-12-27 dates, which the
Wave 27 Task 215 prep had correctly refused to hand-type into the
v22 report. This week: +185 PASS, 1 BLOCKED (Task 100), 5 ledger
corrections, revenue ₹0, cost ₹0, users 0 — zeros shown as zeros.
The honest-board line in the generated report folds the whole
ledger as it stands at generation time (186/10,000, including
Wave 27 verdicts dated 2026-12-28, which belong to 2026-W53).
2026-W53 (2026-12-28 to 2027-01-03 IST) is due Monday 2027-01-04.
Wave 34 Task 272 prepared a W53 draft on 2026-12-28 from the
canonical v29 ledger (board 212/10,000; this week so far +36 PASS,
4 corrections, revenue ₹0, cost ₹0, users 0). The week had only
just started, so the draft is not in this folder as a final
report: final generation on 2027-01-04 folds whatever verdicts
the ledger then contains for the whole week.
