# Task 81 — Canonical repo v7 merge notes

Wave 11, "10,000 Agents, Ek Cloud" (GharBase). Boss: Muse.
Date: 2026-12-27. Nothing published, pushed, or spent. No GitHub repo.
Users 0 · Revenue ₹0 · Cost ₹0. Board: **80/10,000 (0.8%)**, generated.

Base: Task 79 canonical v6 (182 files). Merged the Wave 10 Audit2 fix
branches — Tasks 73–78 and 80, each based on canonical v5 — by 3-way
merge (`git merge-file`, base = v5) sequentially in task order, so
every branch's change was applied against the tree it was written on
and conflicts surfaced where branches touched the same lines.
Result: 191 files (v6 + 7 new regression test files +
`public/HEAD-ANCHORS.json` + v6 notes kept as `MERGE-NOTES-v6.md`).

## What merged

- **Task 73 (H1+M17):** revoked/expired API keys cannot rotate back to
  life (409, Hindi, denied attempt audit-logged); no API key or
  session survives any restore path, count reported.
- **Task 74 (H2+M16):** per-subscriber SSE permission filtering —
  hidden columns never reach members; permission flip/logout closes
  streams; per-user stream cap with honest Hindi 429.
- **Task 75 (M1–M3):** member key caps/expiry/rate ceilings,
  password-change/logout-all/deactivate routes, lockout that locks
  the attacker IP, honest Retry-After with one probe attempt.
- **Task 76 (M4/M14/M15):** trusted-proxy non-loopback bind refused,
  HEAD bodyless, board cached + rate-limited.
- **Task 77 (M5–M7):** write-only actors contained, zombie duplicates
  across reopen prevented, poisoned schedule isolated.
- **Task 78 (M8–M13):** decisions hash-chained, head anchors with the
  honest claim (truncation detected only against a previously
  committed copy), ledger state machine, open-books corrections
  bounded, scanner catches hidden PII shapes.
- **Task 80 (Lows):** 17/19 fixed; wildcard-Host pinning partial
  (startup warning + mitigation, documented), git-object history
  scan remains a launch-gate item.

## Conflicts and integration decisions

Seven files conflicted; each resolution keeps both branches' intent:

- `gharbase/app.py` (73 vs 74): error catalog keeps both
  `api_key_revoked`/`api_key_expired` and `too_many_streams`;
  restore-beside-live-data keeps Task 66's `encrypted` flag in the
  response and Task 73's `sessions_revoked`/`keys_revoked` in the
  audit details.
- `gharbase/backup.py` (73 vs v6): CLI restore keeps the encrypted
  `.gbenc` plain-path handling and then runs Task 73's
  session/key revocation on the restored tree.
- `gharbase/api_keys.py` (73 vs 75): `rotate_key` combines both —
  H1 live check + atomic lock from Task 73, M1 member clamping
  (rate ceiling, finite TTL, `_replacing_key_id` cap accounting)
  from Task 75. A member rotating a legacy never-expiring key gets
  a finite TTL; an admin rotating it keeps no-expiry.
- `gharbase/auth.py` (75 vs 80): Task 80's SQLite-backed login
  reservations (shared across instances) with Task 75's M3 probe
  admission inside the same transaction — after lock expiry exactly
  one probe is admitted.
- `gharbase/board.py` (78 vs 80): Task 78's correction bounds kept,
  with Task 80's non-echoing error messages (attacker values are
  never reflected in board errors).
- `gharbase/dashboard/app.js` (80 vs v6): restore upload keeps
  `application/octet-stream` (encrypted restore) and Task 80's
  removal of the CSRF-cookie fallback (`state.csrf` only).
- `gharbase/scheduler.py` (77 vs 80): poisoned-payload listing from
  Task 77 with Task 80's payload redaction by default.

The stricter Task 78/80 scanner flagged one fake UPI-shaped example
in `docs/audits/AUDIT2.md` (clean under the v6 scanner); the example
was redacted to prose rather than weakening the scanner or adding
an exemption. Scanner is clean with and without exemptions.

Generated public files (`BOARD.md`, `LEDGER.md`, `OPEN-BOOKS.md`,
`DECISIONS.md`, weekly report, `HEAD-ANCHORS.json`) were not merged
from branches; they were regenerated after appending the ledger.
Task 78's sealed `public/decisions.jsonl` was taken whole.

## Ledger

Wave 10 Tasks 73–80 appended as ASSIGNED+PASS via
`ledger.append_entry` from boss verdicts in `WAVE10-REPORT.md`
(each PASS notes the assignment predates the entry). Ledger: 120
entries, head `db49e1860e77`. Board generated: **80/10,000 (0.8%) ·
0 users · Revenue ₹0 · Cost ₹0**. Board/QA/generate test
expectations synced 72 → 80; no check weakened.

## Merge-found test updates (new secure semantics, not weakenings)

The merged suite caught Task 73's tests written against pre-M1/M80
semantics; updated to the stricter behaviour: member keys use finite
TTL (never-expiring is admin-minted, member rotation clamps), and
the member fixture password no longer contains the project name
(Task 80 password policy). Audit2 H1/H2 regression tests pass in
this canonical tree.

## Suites (all run locally on the final tree)

- App + module tests **432/432 OK**
- Dashboard static **232 PASS** · dashboard live QA **122/122**
- Tools tests **134/134** · pilot **11/11** + `pilot/demo.py` PASS
  (demo-data removed after)
- Python SDK **19/19** · JS SDK **32/32** · live conformance
  **Python 56/56, JS 55/55**, keep-alive gap FIXED, `message_hi`
  present
- Templates **ALL VALID (6)** · claims **0 forbidden phrases**
  (65 patterns, whole tree)
- `generate_public --verify/--check` OK (head anchors match) ·
  `build_public --verify/--check` OK · decisions verify/check OK ·
  open-books verify OK (₹0/₹0/0 users)
- Scanner clean incl. `--no-exemptions`

## Remaining launch blockers

Launch gate **NOT PASSED** (20 ticked / 14 open): Kunal650 identity
live verify (owner's one login step), repo name + issue-template
config URL, commit author, LICENSE copyright holder, official
IP India trademark check, contact activation (owner email + enable
private vulnerability reporting), boss clean-clone re-run of this
tree, first GitHub Actions run, git-history scan once a repo
exists, decision entries D-0010 + launch, LAUNCH-GATE publish
decision. Audit2 Highs are fixed and proven in this tree; the gate
now waits on identity/contact/name and the clean-clone re-run.
