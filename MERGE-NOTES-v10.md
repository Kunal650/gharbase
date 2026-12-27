# Task 105 — Canonical repo v10 merge notes

Wave 14, "10,000 Agents, Ek Cloud" (GharBase). Boss: Muse.
Date: 2026-12-27. Nothing published, pushed, or spent. No GitHub repo.
Users 0 · Revenue ₹0 · Cost ₹0. Board: **103/10,000 (1.03%)**,
generated, with **1 BLOCKED** visible.

Base: Task 97 canonical v9 (207 files, board 96/10,000). Merged the
Wave 13 branches — Tasks 98, 101, 102, 103 — by 3-way merge
(`git merge-file`, base = each branch's true base: v8 for Task 98,
Task 92 tree for Tasks 101/102, Task 95 tree for Task 103)
sequentially in task order. Result: 210 files (v9 + `csv_export.py`
+ its test + these notes; v9 notes kept as `MERGE-NOTES-v9.md`).
Branch Hindi-guide renumbering from v9 was honoured: Task 101/102
changes to `17-mfa.md` landed in `docs/hi/18-mfa.md`, Task 103
changes to `17-csv-import.md` in `docs/hi/20-csv-import.md`.

## What merged

- **Task 98 (gate docs):** SECURITY.md/README stale audit claims
  fixed (both internal audits, Audit2 fixes in v7, 2 Low partials);
  LAUNCH-GATE evidence refreshed, boxes unchanged 20/34 NOT passed;
  decision D-0010 remains drafted, not logged (Task 107 owns it).
- **Task 101 (MFA dashboard UI):** Hindi-first सुरक्षा page — enrol
  secret/URI shown once (no QR claimed), confirm, recovery codes
  shown once, disable/regenerate, admin reset, login second step
  with the challenge token in memory only.
- **Task 102 (SDK MFA):** JS + Python `MfaRequiredError`,
  `completeMfaLogin()` / `complete_mfa_login()`, one-call code and
  code-provider options; no session before the second step, no
  bypass, no SDK enrol helper.
- **Task 103 (CSV export):** formula-safe `export.csv` + dashboard
  card on the same actor/read path as JSON export; hidden columns
  never reach members; truncation surfaced, never silent.

## Ledger

Wave 13 appended via `ledger.append_entry` from boss verdicts in
WAVE13-REPORT.md (each entry notes the assignment predates it):
PASS 97, 98, 99, 101, 102, 103, 104 and **BLOCKED 100** with its
reason (10/24 gate criteria; owner sitting required). Board counts
PASS only: **103/10,000**, Blocked 1, ledger 168 entries, head
`15eaae164987`. BOARD/LEDGER/OPEN-BOOKS/DECISIONS/Weekly Report #1/
HEAD-ANCHORS regenerated, never hand-edited.

## Conflicts and integration decisions

- **`gharbase/dashboard/app.js`:** i18n unioned in all three
  languages (account + CSV-import + MFA + CSV-export strings;
  duplicate `nav_account`/`account_title`/`account_note` resolved
  to one combined title); state unioned (`lastUsers`, `csvFileId`,
  `mfaStatus`, `mfaChallenge`, …); both account-security (Task 91)
  and MFA (Task 101) code kept. The two `loadAccount()` definitions
  were merged into one (login guard + `loadUsers()` + MFA status)
  — keeping only the later one would have silently dropped the
  admin users card.
- **`gharbase/dashboard/index.html`:** one `#view-account` section
  now holds the Task 91 cards and the Task 101 MFA cards; no
  duplicate ids.
- **`tests/qa_dashboard_http.py`:** account + MFA walks unioned.
  Merge-found limit: both walks together exceed the
  `credential_change` preset (10/hour per user **and** per IP —
  the shared-NAT bucket). The preset was **not** weakened; the
  MFA walk now runs as a second admin from a second loopback IP
  (`127.0.0.2`, a second device), same checks. Board expectation
  synced 96 → 103 with `tasks_blocked == 1` asserted.
- **`tests/test_dashboard_static.py` / `app.css`:** schedule +
  MFA + account checks/CSS unioned (360 PASS).
- **`CHANGELOG.md`:** rebuilt from the v9 changelog with a Wave 13
  section including the Task-100 BLOCKED verdict, instead of
  merging three branch tops.
- Stale current-tree wording updated to v10 truth in `README.md`
  (board 103, Task 100 BLOCKED, MFA UI/SDK present),
  `LAUNCH-GATE.md`, `VERSIONING.md`, and the release-pack docs;
  historical numbers kept. Tools board-count test synced to
  103 + Blocked 1 (no check weakened).

## Suites — all run locally on the final tree, no red suite

- App + module tests **509/509 OK** (502 v9 + 7 CSV export)
- Dashboard static **360 PASS** · dashboard live QA **194/194**
- Tools tests **134/134** · pilot **11/11** + `pilot/demo.py` PASS
  (demo-data removed after)
- Python SDK **27/27** · JS SDK **39/39** · live conformance
  **Python 67/67, JS 66/66**, keep-alive gap FIXED, `message_hi`
  present
- Templates **ALL VALID (6)** · claims **0 forbidden phrases in
  84 docs** (65 patterns)
- `generate_public --verify/--check` OK (head anchors match) ·
  `build_public --verify/--check` OK · decisions verify/check OK
  (9 entries) · open-books verify OK (₹0/₹0/0)
- Scanner clean incl. `--no-exemptions`

## Remaining launch blockers

LAUNCH-GATE.md: **NOT PASSED**, 20 ticked / 14 open. Kunal650
identity live verify (owner's one login step), repo name +
issue-template config URL, commit author, LICENSE copyright
holder, official IP India trademark check, contact activation
(owner email + enable private vulnerability reporting), boss
clean-clone re-run of this tree (Task 106), first GitHub Actions
run, git-history scan once a repo exists, decision entries
D-0010 (Task 107) + launch, LAUNCH-GATE publish decision.
Task-100 gate stands BLOCKED at 10/24 criteria and re-runs only
after the owner sitting. Real phone/screen-reader tests still owed.
