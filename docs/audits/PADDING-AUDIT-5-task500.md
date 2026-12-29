# Padding Audit 5 — Tasks 395–499 (2026-12-29)

Scope: ledger rows 395–499 (Waves 50–74), read from `public/LEDGER.md`.
Board at audit start: 351 PASS + 1 BLOCKED · 0 users · ₹0/₹0.
Task 499 (Audit20 Lows) was still RUNNING at audit time — not judged. 497/498 uncounted. Boss accepted both de-counts; applied as CORRECTION entries at the Task 501 merge (canonical v71).

## Counts (exact, from ledger)

105 rows: **50 counted PASS** (incl. 405 PASS-after-REWORK), **52 DONE-UNCOUNTED**, 3 RUNNING.
Uncounted discipline held perfectly: every merge + clean-clone uncounted,
formula tasks 398/399/400 uncounted, gate check 406 uncounted. No snapshot
re-audit, weekly draft, or no-change gate check was counted. Padding Audit 4
caps (docs/load/browser/templates ≤1 counted per 3 waves) were not just held —
**zero** such tasks counted in 25 waves.

## The new formula (the real finding)

Counted 50 by class:

| Class | Count | Share |
|---|---:|---:|
| Fuzz rounds 12–34 (407…496) | 23 | 46% |
| Audit runs 13–20 (397,415,431,443,455,467,479,491) | 8 | 16% |
| Audit Medium fixes | 9 | 18% |
| Audit Low fixes | 7 | 14% |
| Padding Audit 4 (401) | 1 | 2% |
| Other real work (408 Ruby gemspec, 427 board perf) | 2 | 4% |

**Audit cycle + fuzz = 47/50 = 94% of all counted progress.** The wave shape
locked at 2 counted + 2 uncounted, and the 2 counted slots are almost always
{audit-run | medium-fix | low-fix} + fuzz. We capped docs/load/browser/templates
and the count simply moved into an uncapped formula. That is padding by
substitution, even though individual tasks did real work.

Evidence it is formula, not need:
- Every fuzz round reports exactly "2 fixed" — 23/23 rounds. Real, but the
  cadence is calendar-driven (one per wave), not risk-driven.
- Audits 13–20 (8 audits, ~3 waves apart) keep finding 5–9 Mediums + 12–27 Lows,
  repeatedly "next shape set" of the same classes (audit-log redaction, scanner
  shapes, cross-instance residuals). Severity is not converging; each audit
  manufactures the next two counted fix tasks.
- In the same 25 waves the launch gate did not move (17/24 throughout),
  users stayed 0, no pilot started, phone/screen-reader still owed, first
  fully-green CI still unverified. Counted progress decoupled from every
  user-facing milestone.

## Recommended de-counts (2)

1. **Task 408 — Ruby gemspec authors fix.** A one-field config fix counted as a
   full task. Precedent: Task 328 (docs-only refresh) de-counted in Audit 4.
   Real fix, wrong weight. **De-count.**
2. **Task 404 — Audit13 auth+data Mediums.** Audit13 Mediums were split into
   two counted tasks (404 auth+data, 405 platform); every later audit
   (14–20) fixed all Mediums in one counted task. Inconsistent splitting is
   exactly what anti-padding exists to catch. Keep 405 (it carries the first
   honest REWORK→PASS history), **de-count 404.**

Not de-counted: fuzz rounds and audit fixes individually — findings were real
and fixed with tests; retro-de-counting honest work would itself be dishonest.
The fix is caps going forward, not rewriting history. 401 (Padding Audit 4)
counted, consistent with Audits 1–3.

Effect (boss accepted both): canonical Rejected 22 → 24 at the Task 501 merge;
with Tasks 499+500 PASS the board stays **351 PASS + 1 BLOCKED**. Count moving down = anti-padding working.

## New caps (recommend boss adopt)

1. **Fuzz counted ≤1 per 2 waves** (other rounds DONE-UNCOUNTED or skipped).
   A fuzz round counts only if it finds a reachable-surface bug, not only
   internal-API absurd shapes.
2. **No new audit run** until previous audit is fully fixed canonical **and**
   one non-audit milestone lands between audits (gate criterion, pilot step,
   CI-green proof, phone/screen-reader, user-facing feature).
3. **Audit cycle ≤3 counted per audit** (run + Mediums + Lows); Mediums never
   split into 2 counted tasks again.
4. **At least 1 of every 4 counted tasks must be non-audit/non-fuzz**
   (feature, gate, pilot, docs-that-unblock, SDK proof). If none available,
   run the wave uncounted rather than fill slots with formula.
5. Small config/one-line fixes are DONE-UNCOUNTED by default.
6. Next padding audit at **Task 600**, or sooner if gate still 17/24 at Task 550.

## Honest limits

Ledger-row audit only; older wave trees were cleaned locally, so per-task
artifact depth was judged from verdicts + wave reports in context, not re-run.
499 not judged (running at audit time). No push, no spend.
