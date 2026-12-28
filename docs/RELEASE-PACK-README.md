# Task 46 — Release notes, versioning, changelog, Hindi upgrade guide

Wave 6 of "10,000 Agents, Ek Cloud" (GharBase). Docs only:
nothing published, pushed, spent, or released by this task.
No release was created and no version label in code was changed.

## Files

| File | What it is |
|---|---|
| `VERSIONING.md` | Versioning policy: Semantic Versioning with plain pre-1.0 rules, what `0.1.0`/`0.2.0` in code actually covered (internal only, never released), what 1.0.0 would require, and the recommendation that the first public release be `v0.3.0` (SDKs `0.2.0`) |
| `CHANGELOG.md` | Changelog from Waves 1–5, real entries only, grouped by internal milestone; failures, the NeenvCloud name rejection, and all 20 Task 24 audit findings included with fix status as recorded in the wave reports |
| `RELEASE-NOTES-v0.3.0-DRAFT.md` | Draft notes for the first public release: honest board (40/10,000 at writing, users 0, ₹0/₹0), what works, what does not, security warnings, verify-it-yourself steps, and the gate checklist that must pass before this text may be published |
| `UPGRADE-hi.md` | Hindi upgrade guide: backup pehle, phir update, phir jaanch, aur rollback (purana code + backup, naye khaali folder me restore, dobara login) |
| `check_claims.py` | Forbidden-claims checker, ban list copied unchanged from Task 23 (`wave3/task23-docs/check_claims.py`), which encodes the 12 never-make claims from Wave 1 Task 1 plus the no-income-promise rule |

## Sources used

`PROJECT.md`, `WAVE1-REPORT.md` … `WAVE5-REPORT.md`,
`public/LEDGER.md`, Wave 1 Task 1 never-make claims, Wave 3
Task 24 audit (`AUDIT.md`), Wave 3 Task 23 Hindi docs + claim
checker, and the version labels/CLI found in code
(`__version__` 0.1.0 in Wave 2 Task 10, 0.2.0 from Wave 3 Task 17
through Wave 5 branches; SDKs 0.1.0; CLI subcommands
serve/restore/doctor/version). Every number in these docs traces
to those sources; where a fix is not recorded in the wave reports,
the docs say it remains open rather than assuming it done.

## Claim check

Run: `python3 check_claims.py` in this folder. Result recorded
below after the final run; the checker fails (exit 1) on any
forbidden phrase, including inside a negation, so the docs
paraphrase instead of quoting banned claims.

Result (2026-12-27, final run after all edits):
`PASS: 0 forbidden-claim phrases in 5 docs (CHANGELOG.md,
README.md, RELEASE-NOTES-v0.3.0-DRAFT.md, UPGRADE-hi.md,
VERSIONING.md); 65 patterns checked` — exit 0.

## For the boss / merge task

- Version bump is recommended, not done here: `gharbase/__init__.py`
  `__version__` → `0.3.0`, JS SDK `package.json` and Python SDK →
  `0.2.0`, at merge (Task 41) or as a follow-up, with the
  changelog Unreleased section promoted only after verification.
- Release notes carry a DRAFT gate checklist (Tasks 41–45,
  full-suite re-run on the exact release tree, board numbers
  refreshed from the generated board). Publish only when every
  box is honestly ticked; otherwise record BLOCKED.
- Known defect recorded in `VERSIONING.md`: the app label stayed
  `0.2.0` through Waves 4–5 while capability grew — the reason
  the first public release must not reuse `0.2.0`.

## Update (Task 83, Wave 11)

The `0.3.0` label (SDKs `0.2.0`) was applied in Task 83;
canonical v12 (Task 121 merge, Wave 16) carries it with
`CHANGELOG.md` synced through Wave 15 and
`RELEASE-NOTES-v0.3.0-DRAFT.md` on the current board/audit truth
(Audit2 fixes merged in v7, carried into v12; Audit3 High unfixed;
Task 100 BLOCKED). Still no tag, no
release, nothing published or pushed: the launch gate must pass
first.

## Update (Task 176, Wave 22) — release pack final

On canonical v17 (board 144/10,000 then; merged into canonical
v19 board 156/10,000 at Task 177, 0 users, ₹0/₹0, Blocked 1):
release notes synced to current truth (repo live, PVR enabled,
MFA/email-OTP, relations, webhooks/reports, 10 templates,
24 Hindi guides, Dart/Go SDKs `0.1.0` compile owed), CHANGELOG
Unreleased entry added, VERSIONING table synced, and
`TAG-CHECKLIST-v0.3.0.md` added as the tag gate. **No tag, no
GitHub Release, nothing published by this task.** Open gates:
IP India check, contact/conduct emails, boss clean-clone of the
final tree, phone/screen-reader tests, Task 100 re-run, launch
decision.

## Update (Task 328, Wave 41) — release pack refresh

On canonical v36 (board 245/10,000 · 0 users · ₹0/₹0 · Blocked 1 ·
Rejected 17 after padding-audit de-counts): release notes synced
to current truth (nine audits, Audit9 fully fixed; gate 17/24
BLOCKED at Task 295; history scan 27/27 clean; six SDKs,
Dart/Go/PHP/Ruby compile owed; 58 templates; 48 Hindi guides;
v36 suite counts), tag checklist refreshed (history-scan box
ticked with evidence, exact-tree CI/clean-clone still owed),
VERSIONING table synced. **No tag, no GitHub Release, nothing
published or pushed by this task.** Open gates unchanged: IP
India check, contact/conduct emails, boss clean-clone of the
final tree, phone/screen-reader tests, Task 100 re-run, launch
decision.
