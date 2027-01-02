# GharBase — Ek laptop, pura cloud

> **Status: early build — it runs, but do not put real data on it yet.**
> This repository is being built in public, task by task at
> https://github.com/Kunal650/gharbase. Read the honest board below
> before believing anything else on this page.

## Honest board

```
10,000 Agents, Ek Cloud — Honest Board
Tasks passed: 466 / 10,000 (4.66%)
Users: 0 · Revenue: ₹0 · Cost: ₹0
Updated: 2026-12-31 (IST) · Sources: public/ledger.jsonl + public/open-books.jsonl (generated board: public/BOARD.md; the running app folds the same files at GET /api/v1/board)
```

That number is generated, not typed: `public/BOARD.md` and the in-app
board both fold the hash-chained `public/ledger.jsonl` (boss PASS
entries through Task 604, Wave 100, including 24 padding-audit
CORRECTION de-counts that moved the count down; Task 100 is recorded
BLOCKED, not passed) and `public/open-books.jsonl`. One
caveat stays plain: Waves 1–5 were seeded retroactively as PASS events
only, so the first-attempt pass rate in the generated files is a seeding
artefact — do not quote it. From Wave 6 onward verdicts are recorded
live, including any REWORK/REJECT/BLOCKED.

Zeros are shown as zeros. If a number is not traceable to the public
ledger or a boss wave report, do not trust it — including numbers in old
posts about this project.

## What GharBase aims to be

An open-source, Hindi-first, self-hosted backend platform for a small
developer, dukaan, school, or NGO in India: one command on an old laptop or
a cheap VPS, giving — as these pieces are built and verified —

- Auth (email/password, sessions; email OTP service with a local outbox
  by default — real sending only through the owner's own SMTP, Task 93)
- A database with a simple REST API generated from tables
- File storage with safe, jailed uploads
- Realtime updates, background jobs, and cron
- A Hindi/Hinglish/English dashboard a non-expert can understand
- Backup/export in plain formats that the owner controls

Licence: MIT for code, CC BY 4.0 for docs. The software carries a ₹0
licence; you still pay for your own machine, electricity, and any VPS,
domain, SMS, or email service you choose to use.

## Honest positioning

Auth, table APIs, file storage, realtime, jobs, dashboards, SDKs, and
self-hosting already exist in mature platforms (for example Supabase,
Appwrite, PocketBase, Nhost, and Parse Server), generally with years more
hardening than this new codebase. GharBase does not claim any single
feature is new, and it starts far behind those platforms on features such
as SSO, passkeys, and mature SDKs.

The bet here is a combination aimed at a specific user, and it only counts
once shipped and tested:

- Hindi/Hinglish-first dashboard, docs, and error messages, written for a
  non-expert from the start
- Designed to run offline on one old machine, without Docker expertise
  (single-machine offline use is the MVP target; multi-device sync and
  conflict resolution are hard problems that are **not** solved here)
- India-shaped templates (dukaan / school / NGO) as they are built
- Plain-format backup/export with a Hindi restore guide
- The public build process itself: ledger, verdicts, failures, open books

## What works today

One command from the repo root (Python 3.11+, standard library only, no
install step, works offline, binds `127.0.0.1` by default):

```bash
python3 -m gharbase serve --data ./data   # then open http://127.0.0.1:8765/
```

First run prints a one-time setup token on the local console (it
expires after one hour); use it in the dashboard setup page to create
the first admin (strong password required; there is no default
password). Stop the server with `Ctrl+C`. `python3 -m gharbase doctor`
checks Python/SQLite before you start. Proven end to end by the test
suite in `tests/`: setup → login → create table → insert row → upload
file → live realtime (SSE) event → backup → restore into a fresh folder →
login again with rows and file present. Denials are tested too:
unauthenticated access, CSRF/Origin mismatch, cross-owner rows/files/SSE,
actor spoofing, and script uploads are refused.

Also in this repo, each with its own tests:

- **Dashboard** (`gharbase/dashboard/`) — Hindi-first (Hinglish/English
  switcher), login/setup, tables + rows CRUD with exact search, opt-in Hindi-aware
  search (`search_hi`: synonyms/Hinglish/nukta fold, see
  `docs/hi/08-khoj-page.md`) and pagination, files, backup list/create/download and
  restore-from-upload (verify → typed RESTORE confirmation → safety
  backup → swap; plain backups are **not encrypted** and the UI says
  so, and an opt-in password-encrypted backup (`.gbenc`, libsodium
  AEAD where available, lost password = lost backup) sits beside it,
  plus a backup schedule (Task 87: daily/weekly automatic plain
  backups with retention of the newest N scheduled files only and
  last/next/failure status; scheduled backups are deliberately not
  password-encrypted, because a stored password would defeat it),
  and scheduled Hindi summary reports (Task 118, admin only:
  daily/weekly aggregates only — row counts, new/changed rows, user/
  file counts, backup status; no row data, emails or file names;
  kept on this machine in the dashboard and optionally the local
  outbox, never emailed out by itself).
  No external assets; user data is rendered as text only. Server errors
  are trilingual (`message_hi` Devanagari + Hinglish + English).
- **API keys, rate limiting, audit log, persistent jobs** — wired into
  the app (Wave 5 Task 33): keys act on table routes only via
  `Authorization: Bearer <key>` with scopes enforced; login is
  rate-limited before the password check; security actions (auth,
  permission changes, table creation, file deletion, import/export,
  API keys, backup, jobs, hook dispatch) go to a hash-chained audit
  log -- ordinary row create/update/delete is not audited;
  jobs/cron persist in SQLite across restarts.
- **Trusted-proxy mode** (Task 34) — `--trusted-proxy --allowed-host
  <domain>` lets a same-machine TLS proxy (Caddy/nginx) serve a domain
  on a loopback bind; forwarded headers count only from a loopback peer,
  Secure cookies are forced. Off by default. See
  `docs/hi/07-https-suraksha.md`.
- **SDKs** (`sdk/js/`, `sdk/python/`, `sdk/dart/`, `sdk/go/`,
  `sdk/php/`, `sdk/ruby/`) — zero-dependency clients. JS/Python are
  unit tested and live-conformance tested against this server
  (`sdk/conformance/`, including API-key auth); Dart/Go/PHP/Ruby
  wire shapes are conformance-proven against the real server, and
  CI now compiles and unit-tests all four SDKs on every push
  (`.github/workflows/ci.yml`, Wave 40 Task 315) — the build
  machine itself still has no Dart/Go/PHP/Ruby toolchain, so the
  first green CI run is the compile proof, not a local claim.
  Browser-mode JS is
  code-reviewed, not live-tested yet.
- **Templates** (`templates/`) — twenty-six schemas (kirana dukaan,
  school, school attendance, NGO, NGO donor register, clinic
  appointment, coaching, salon, restaurant-dhaba, tailor, gym,
  repair-shop, library, tuition-home, pharmacy-safe,
  bakery, jewellery-safe, hardware-store, mobile-recharge-shop,
  courier-safe, optical-safe, printing-press, laundry,
  car-wash, pet-shop-safe, florist) with clearly-labelled fake
  seed data, validated against the real table API.
- **Pilot pack** (`pilot/`, `docs/pilot/`) — doctor checks, fake-data
  demo loader, Hindi pilot checklist, demo script, consent/feedback
  forms and success criteria, all with strict no-sensitive-data rules.
  Preparation only: no outreach, no pilot has started; users are 0.
- **Hindi docs** (`docs/hi/`) — Devanagari set 01–32: shuruaat,
  pehli table (incl. reference/relations), auth/users, files,
  realtime, backup/restore, HTTPS suraksha, khoj/page (FTS search,
  Hindi-aware `search_hi` + cursor), API keys, jobs, purana-laptop
  ops, samasya-samadhan, encrypted backup, upgrade, FAQ, suraksha
  page, LAN/phone access, MFA, email OTP, CSV import, and hooks,
  webhooks, scheduled reports, backup copy, board/ledger,
  SDK redirect safety, templates, audit transparency, ledger
  pagination, weekly report, load limits, and pilot readiness.
- **Dashboard API-keys + Jobs UI** (Task 62) — Hindi-first screens:
  create keys with a scope picker (raw key shown once), rotate/revoke,
  member isolation; jobs view shows queued/running/done/dead/zombie
  honestly. Read-only jobs view. A real-browser click-through ran on
  the v6 tree (Task 85, 13/13 checks; the one bug it found — logout
  button visible before login — is fixed in this tree); a real phone
  and screen-reader test are still owed.
- **Encrypted backup, opt-in module** (Task 61) — libsodium AEAD via
  the system library where present, scrypt-derived key, fail-closed:
  no library means a plain refusal, never silent plaintext. Wired
  into the dashboard and CLI (Task 66) with the lost-password warning
  shown before the password fields; plain backup stays labelled
  NOT encrypted. Lost password = lost backup.
- **Transparency tooling** (`tools/`) — hash-chained ledger, canonical
  generator (`tools/generate_public.py` renders BOARD/LEDGER/OPEN-BOOKS/
  weekly report from the two JSONL sources), secret/PII scanner (this
  tree scans clean, including `--no-exemptions`), open-books ledger
  (numbers derived from data, never typed). The dashboard board folds
  the same files live at `GET /api/v1/board`; a missing/corrupt source
  shows "unavailable", never invented numbers.
- **Contact + release packs** (`docs/contact-routes/`, `CHANGELOG.md`,
  `VERSIONING.md`, `docs/RELEASE-NOTES-v0.3.0-DRAFT.md`) — security
  reports go through GitHub private vulnerability reporting on this
  repository (enabled; see `SECURITY.md`); no contact address is
  invented and no tagged release exists yet.

## What is being built now (not yet passed)

This tree is the Task 413 canonical merge v49 (Wave 53, uncounted
routine merge): Wave 52 counted branches (Audit13 Lows 27/27 fixed
Task 411, fuzzing round 13 Task 412) merged into the Task 409
merge v48, which merged the Wave 51 counted branches (Audit13
Mediums fixed Tasks 404-405 — 405 after a recorded REWORK —
fuzzing round 12, Ruby gemspec authors fix) into the Task 402 merge v47,
which merged the Wave 50 counted branches (Audit13 0C/0H/9M/27L,
Padding Audit 4 with 5 de-count corrections) plus uncounted
formula-cap artifacts (Hindi guides 89-92, browser QA16,
load v19) into the Task 395 merge v46, which merged the
Wave 49 branches (Audit12 Lows 18/18 fixed, Hindi
guides 85-88, browser QA15, load v18, fuzzing round 11,
4-template batch to 78 templates) merged into the Task 387
merge v45, which merged the Wave 48 branches (Audit12 Medium
fixes Tasks 381-382, final re-audit, Hindi guides 81-84, browser
QA14, load v17) into the Task 379 merge v44, which merged the
Wave 47 branches (Audit12 0C/0H/6M/18L findings
open, Hindi guides 77-80, browser QA13, load v16, fuzzing round
10, 4-template batch to 74 templates) merged into the Task 371
merge v43, which merged the Wave 46 branches (Audit11 Lows Task 364,
Hindi guides 73-76, browser QA12, load v15, fuzzing round 9,
4-template batch to 70 templates, Ruby IPv6 loopback CI fix
Task 370) merged into the Task 362 merge v42, which merged
the Wave 45 branches (Audit11 Medium fixes Tasks 356-357,
Audit11 final re-audit, Hindi guides 69-72, browser QA11,
load v14) into the Task 354 merge v41, which merged the
Wave 44 branches (Audit11 0C/0H/7M/16L, Hindi
guides 65-68, board cold-cache single-flight, load v13, fuzzing
round 8, 4-template batch to 66 templates) into the Task 346
merge v40, which merged the Wave 43 branches
(Audit10 Lows Task 339, Audit10 final re-audit, Hindi guides
61-64, browser QA10, load v12, fuzzing round 7, SDK compile CI
fixes Task 345) into the Task 337 merge v39, which merged the Wave 42 branches (Audit10
Medium fixes Tasks 331-332, 4-template batch to 62 templates,
Hindi guides 57-60, fuzzing round 6) into the Task 329 merge v38, which merged
the Wave 41 branches (Audit10 0C/0H/7M/14L, browser QA9, Hindi
guides 53-56, FIFO timing-flake fix, load v11, release pack
refresh) into the Task 321 merge v37, which merged the Wave 40
branches (SDK compile CI jobs Task 315 — first CI run failed on
Ruby/Dart/Go compile errors, fixes canonical in v40 with the
green CI run still owed; browser QA8;
fuzzing round
5; Hindi guides 49-52; accessibility audit fixes; load v10) into
the Task 313 merge v36, which merged the Wave 39
branches (Audit9 Lows fixed Tasks 307-308, Audit9 final re-audit,
pilot readiness milestone, Hindi guides 45-48, load v9) into
the Task 305 merge v35,
which merged the Wave 38 branches (Audit9 Mediums fixed Tasks
299-301; 4-template batch to 58 templates; Padding
Audit 3 with 8 de-counts) into the Task 297 merge v34,
which merged the Wave 37 branches (Audit9 0C/0H/12M/18L,
4-template batch to 54 templates, login-bounce UX fix, fuzzing
round 4, gate re-check 4, browser QA7) into the Task 289
merge v33, which merged the Wave 36 branches (Audit8 Lows
batches 1-2, Audit8 final re-audit, 4-template batch to 50
templates, Hindi guides 41-44, load v8) into the Task 281
merge v32, which
merged the Wave 35 branches (Audit8 High+Mediums fixed,
Audit8 re-audit, 4-template batch to 46 templates, browser QA6)
into the Task 273 merge v31, which merged the Wave 34
branches (Audit8 0C/1H/15M/19L, 4-template batch to 42 templates,
Hindi guides 37-40, load v7, step-up masked dialog QA, weekly
W53 draft) into the Task 265 merge v30, which merged the Wave 33 branches
into the Task 257 merge v29, which merged the Wave 32 branches
into the Task 249 merge v28, which merged
the Wave 31 branches into the Task 241 merge v27, which
merged the Wave 30 branches (Audit6 Lows batches 1-2, Audit6
final re-audit, 4-template batch to 30 templates, browser QA4,
gate re-check 2) into the Task 233 merge v26, which merged the
Wave 29 branches into the Task 225 merge v25, which merged the
Wave 28 branches into the Task 217 merge v24, which merged the
Wave 27 branches
into the Task 209 merge v23, which merged the Wave 26 branches
into the Task 201 merge v22, which merged the Wave 25 branches into the Task 193 merge v21, which
merged the Wave 24 branches into the Task 185 merge v20,
which merged the Wave 23 branches into the Task 177 merge v19, which merged the Wave 22 branches into the Task 169
merge v18, which merged the Wave 21
branches into the Task 161 merge v17, which merged the Wave 20
branches into the Task 153 merge v16, which merged the Wave 19 branches into the
Task 145 merge v15, which merged the Wave 18
branches into the Task 137 merge v14, which merged the
Wave 17 branches into the Task 129 merge v13, which
merged the Wave 16 Audit3 fix branches into the Task 121 merge v12, which merged the Wave 15 branches into
the Task 113 merge v11, which merged the Wave 14 branches into the
Task 105 merge v10, which merged
the Wave 13 branches into the Task 97 merge v9, which
merged the Wave 12 branches into the Task 89 merge v8,
which carried the Wave 11 branches into the Task 81 merge v7,
which carried the Wave 10 Audit2 fixes: revocation means
revocation (H1+M17), SSE hidden-column leak closed (H2+M16), auth
hardening (M1–M3), platform fixes (M4/M14/M15), jobs/permissions
(M5–M7), transparency hardening (M8–M13), and 17 of 19 Low findings
fixed (2 partial, documented in `MERGE-NOTES.md`). The second audit
report is in `docs/audits/AUDIT2.md` (0 Critical / 2 High /
17 Medium / 19 Low), with the ledger/board synced to the boss count
(466/10,000 after the Task 120 + Task 224 + Task 304 + Task 401 + Task 500 padding-audit de-counts, with
Task 100 BLOCKED). Audit3 (Wave 15 Task 114) found 0 Critical /
1 High / 12 Medium / 27 Low — Wave 16 fixes are merged in this
tree; the closure re-audit (Task 138) proved the High fixed in
canonical v13 (10 Medium fixed, 2 partial — restrict oracle and
`search_hi` perf, the latter fixed in Task 140). Merge decisions are
recorded in `MERGE-NOTES.md` (v2–v96 notes kept alongside). Audit4
(0 Critical / 1 High / 17 Medium / 29 Low) High and Mediums are
fixed in this tree (Tasks 179–182); server and SDK Lows are fixed
(Tasks 187–188, Ruby parity Task 190) and the board/public-docs
Lows from Audit4 are fixed in this tree (Task 212). Audit5 (Wave 25 Task 195:
0 Critical / 0 High / 16 Medium / 22 Low, `docs/audits/AUDIT5.md`)
Mediums are fixed in this tree (Tasks 203–205, re-audit
`docs/audits/AUDIT5-REAUDIT.md`); Audit5 Lows are fixed in this
tree (Tasks 211–212, final re-audit
`docs/audits/AUDIT5-FINAL-REAUDIT.md`). Audit6 (Wave 28 Task 219:
0 Critical / 0 High / 9 Medium / 37 Low, `docs/audits/AUDIT6.md`)
Mediums are fixed in this tree (Tasks 227–229, re-audit
`docs/audits/AUDIT6-REAUDIT.md`); Audit6 Lows (37) are fixed in
this tree (Tasks 235–236, final re-audit
`docs/audits/AUDIT6-FINAL-REAUDIT.md`). Audit7 (Wave 31 Task 243:
0 Critical / 0 High / 14 Medium / 28 Low,
`docs/audits/AUDIT7.md`) Mediums are fixed in this tree
(Tasks 251–253, re-audit `docs/audits/AUDIT7-REAUDIT.md`);
Audit7 Lows (28) are fixed in this tree (Tasks 259–260, final
re-audit `docs/audits/AUDIT7-FINAL-REAUDIT.md`); Audit7 is fully
fixed in canonical. Audit8 (Wave 34 Task 267: 0 Critical / 1 High /
15 Medium / 19 Low, `docs/audits/AUDIT8.md`) High and Mediums are
fixed in this tree (Tasks 275-277, re-audit
`docs/audits/AUDIT8-REAUDIT.md`); the 19 Lows are fixed in
this tree (auth L1-L2 Task 275, data L1-L6 Task 283, platform
L1-L11 Task 284, final re-audit
`docs/audits/AUDIT8-FINAL-REAUDIT.md`); Audit8 is fully fixed
in canonical. Audit9 (Wave 37 Task 291: 0 Critical / 0 High /
12 Medium / 18 Low, `docs/audits/AUDIT9.md`) Mediums are fixed
in this tree (Tasks 299-301); the 18 Lows are fixed in this tree
(Tasks 307-308, final re-audit
`docs/audits/AUDIT9-FINAL-REAUDIT.md`); Audit9 is fully fixed in
canonical. Audit10 (Wave 41 Task 323: 0 Critical / 0 High /
7 Medium / 14 Low, `docs/audits/AUDIT10.md`) Mediums are fixed
in this tree (Tasks 331-332); the 14 Lows are fixed in this
tree (Task 339, final re-audit
`docs/audits/AUDIT10-FINAL-REAUDIT.md`); Audit10 is fully fixed
in canonical. Audit11 (Wave 44 Task 348: 0 Critical / 0 High /
7 Medium / 16 Low, `docs/audits/AUDIT11.md`) Mediums are fixed
in this tree (Tasks 356-357, final re-audit
`docs/audits/AUDIT11-FINAL-REAUDIT.md`); the 16 Lows are fixed
in this tree (Task 364); Audit11 is fully fixed in canonical.
Audit12 (Wave 47 Task 373: 0 Critical / 0 High / 6 Medium /
18 Low, `docs/audits/AUDIT12.md`) Mediums are fixed in this
tree (Tasks 381-382, final re-audit
`docs/audits/AUDIT12-FINAL-REAUDIT.md`); the 18 Lows are fixed
in this tree (Task 389); Audit12 is fully fixed in canonical.
Audit13 (Wave 50 Task 397: 0 Critical / 0 High / 9 Medium /
27 Low, `docs/audits/AUDIT13.md`) Mediums are fixed in this
tree (Tasks 404-405); the 27 Lows are fixed in this tree
(Task 411); Audit13 is fully fixed in canonical. Audit14 (Wave 53
Task 415: 0 Critical / 0 High / 6 Medium / 12 Low,
`docs/audits/AUDIT14.md`) Mediums are fixed in this
tree (Task 419); the 12 Lows are fixed in this tree
(Task 423); Audit14 is fully fixed in canonical. Audit15 (Wave 57
Task 431: 0 Critical / 0 High / 5 Medium / 14 Low,
`docs/audits/AUDIT15.md`) Mediums are fixed in this
tree (Task 435); the 14 Lows are fixed in this tree
(Task 439); Audit15 is fully fixed in canonical. Audit16 (Wave 60
Task 443: 0 Critical / 0 High / 6 Medium / 22 Low,
`docs/audits/AUDIT16.md`) Mediums are fixed in this
tree (Task 447); the 22 Lows are fixed in this tree
(Task 451); Audit16 is fully fixed in canonical. Audit17 (Wave 63
Task 455: 0 Critical / 0 High / 5 Medium / 27 Low,
`docs/audits/AUDIT17.md`) Mediums are fixed in this
tree (Task 459); the 27 Lows are fixed in this tree
(Task 463); Audit17 is fully fixed in canonical. Audit18 (Wave 66
Task 467: 0 Critical / 0 High / 5 Medium / 20 Low,
`docs/audits/AUDIT18.md`) Mediums are fixed in this
tree (Task 471); the 20 Lows are fixed in this tree
(Task 475); Audit18 is fully fixed in canonical. Audit19 (Wave 69
Task 479: 0 Critical / 0 High / 7 Medium / 18 Low,
`docs/audits/AUDIT19.md`) Mediums are fixed in this
tree (Task 483); the 18 Lows are fixed in this tree
(Task 487); Audit19 is fully fixed in canonical. Audit20 (Wave 72
Task 491: 0 Critical / 1 High / 8 Medium / 17 Low,
`docs/audits/AUDIT20.md`) High and Mediums are fixed in this
tree (Task 495); the 17 Lows are fixed in this tree
(Task 499); Audit20 is fully fixed in canonical. Audit21 (Wave 77
Task 511: 0 Critical / 0 High / 5 Medium / 16 Low,
`docs/audits/AUDIT21.md`) Mediums are fixed in this
tree (Task 515); the 16 Lows are fixed in this tree
(Task 519); Audit21 is fully fixed in canonical. Audit22 (Wave 80
Task 523: 0 Critical / 0 High / 7 Medium / 11 Low,
`docs/audits/AUDIT22.md`) Mediums are fixed in this
tree (Task 527); the 11 Lows are fixed in this tree
(Task 531); Audit22 is fully fixed in canonical. Audit23 (Wave 83
Task 535: 0 Critical / 0 High / 9 Medium / 10 Low,
`docs/audits/AUDIT23.md`) Mediums are fixed in this
tree (Task 539); the 10 Lows are fixed in this tree
(Task 543); Audit23 is fully fixed in canonical. Audit24 (Wave 86
Task 547: 0 Critical / 0 High / 6 Medium / 12 Low,
`docs/audits/AUDIT24.md`) Mediums are fixed in this
tree (Task 551); the 12 Lows are fixed in this tree
(Task 555); Audit24 is fully fixed in canonical. Audit25 (Wave 89
Task 559: 0 Critical / 0 High / 6 Medium / 15 Low,
`docs/audits/AUDIT25.md`) Mediums are fixed in this
tree (Task 563); the 15 Lows are fixed in this tree
(Task 567); Audit25 is fully fixed in canonical. Audit26 (Wave 92
Task 571: 0 Critical / 0 High / 6 Medium / 13 Low,
`docs/audits/AUDIT26.md`) Mediums are fixed in this
tree (Task 575); the 13 Lows are fixed in this tree
(Task 579); Audit26 is fully fixed in canonical.
Fuzzing round 41 (Task 580, reachable-surface only) is
in this tree. Hindi first-run onboarding (Task 512), the
phone-first mobile dashboard (Task 516), the Hindi
export/import wizard (Task 524), the reports
dashboard (Task 528), Hindi search-everywhere
(Task 536), the Hindi recent-activity feed
(Task 540), the Hindi machine-health page
(Task 548), and the Hindi settings overview (Task 552), and the
Hindi users overview (Task 560), and the
Hindi tables overview (Task 564), and the
Hindi files overview (Task 572), and the
Hindi jobs overview (Task 576) are in this tree. Padding Audit 4 (Task 401)
de-counted Tasks 309, 328, 340, 358, 383 by CORRECTION entries.
Padding Audit 5 (Task 500) found audit+fuzz was 94% of counted
progress and de-counted Tasks 404 and 408 (Rejected 24); new caps
require non-audit/non-fuzz milestones in the counted mix.
Board
ledger search (Task 232) and the quota dashboard card
(Task 248) are in this tree. The gate re-check 4 (Task 295)
records 17 PASS / 7 OPEN, launch still BLOCKED. The public
repository is live at https://github.com/Kunal650/gharbase (pushed at
the owner's instruction on 2026-12-27, with private vulnerability
reporting enabled), but the full launch gate (`LAUNCH-GATE.md`) has
**not** passed: the official IP India name check, a dedicated contact
email, phone/screen-reader tests, and other gate items are still owed.
The repository being public is not a production release: do not expose
an instance to the internet and do not store real users' data yet.
Wave reports and the boss ledger are in `docs/project-history/` (in the
pushed repo).

## What is not built yet

- No installable release, no hosted service, nothing published to npm/PyPI
- API keys work on table routes only; files/SSE/backup/jobs/audit still
  require cookie login.
- Plain backups are **not encrypted** — whoever has the backup file
  has the data. An opt-in password-encrypted backup (`.gbenc`) exists
  where the machine has libsodium (Task 61/66); where it does not, the
  feature refuses honestly instead of writing plaintext. A lost
  backup password means a lost backup — there is no recovery.
- `GET /files` returns no `total`; SDKs report `total=None/null`,
  never a faked number.
- No SDK methods yet for user admin, backup, jobs, or board routes.
- Load behaviour is measured only on an overloaded shared VM (Task 47):
  throughput plateaus at small-team scale. Wave 7 fixes for the login
  stall, table lock, indexes and upload streaming are merged in this
  tree (Tasks 50–53), but no performance number here is quotable until
  re-measured on a quiet old laptop.
- No SMS sending and no social login/passkeys. TOTP MFA exists
  (Task 92 API + Task 101 dashboard UI + Task 102 SDK second step;
  no QR code, and the stored-secret limit in `docs/hi/18-mfa.md`
  applies); email OTP
  is a local-outbox service by default (Task 93), not a sending
  service.
- No multi-server scaling story; SQLite has a single-writer ceiling and
  that limit applies here too.
- Search/sort/pagination (Tasks 52+60): tables get owner + per-column
  indexes automatically (first 8 eligible columns; `indexed: true/false`
  per column overrides), and list endpoints return a `next_cursor` for
  keyset paging -- pass it back as `?cursor=` instead of a deep `offset`.
  Text columns also get an FTS5 trigram search index automatically
  (first 8 text, non-hidden columns; `searchable: true/false` overrides):
  `contains` with a 3+ character needle and the multi-term `search`
  operator use it to narrow candidates, with the exact substring check
  still verifying every candidate, so results are unchanged. Honest
  limits: needles under 3 characters (e.g. घर, कि), non-searchable
  columns, and SQLite builds without FTS5 still scan the rows your
  permissions leave visible; exact search (`contains`/`search`) is
  exact-substring per term -- no stemming, no ranking, nukta/matra
  distinctions are kept exactly as typed, and case folding is
  ASCII-only. The separate opt-in `search_hi` operator is the
  forgiving mode (synonyms, Hinglish, nukta fold, stemming-lite;
  short Latin forms match whole words only). On searchable columns
  it runs on a folded shadow + FTS5 trigram index (Task 140) with
  exact verification on the stored folded text; hidden /
  `searchable: false` columns keep a folded scan over visible rows
  and are slower on large tables. See `docs/hi/08-khoj-page.md`.
- Twenty-seven internal security audits have happened (Wave 3 Task 24,
  Wave 9 Task 69 Audit2 with fixes merged in v7, Wave 15
  Task 114 Audit3: 0 Critical / 1 High / 12 Medium / 27 Low with
  Wave 16 fixes merged in v13, and Wave 22 Task 171 Audit4:
  0 Critical / 1 High / 17 Medium / 29 Low — the High is an SDK
  redirect credential leak, fixed Tasks 179–182 with Lows
  batches Tasks 187–188/190, see `docs/audits/AUDIT4.md`; and
  Wave 25 Task 195 Audit5: 0 Critical / 0 High / 16 Medium /
  22 Low, Mediums and Lows fixed Tasks 203–205/211–212, see `docs/audits/AUDIT5.md`; and
  Wave 28 Task 219 Audit6: 0 Critical / 0 High / 9 Medium /
  37 Low, Mediums fixed Tasks 227–229, Lows fixed Tasks 235–236, see `docs/audits/AUDIT6.md`; and
  Wave 31 Task 243 Audit7: 0 Critical / 0 High / 14 Medium /
  28 Low, Mediums fixed Tasks 251–253, Lows fixed Tasks 259–260, see `docs/audits/AUDIT7.md`; and
  Wave 34 Task 267 Audit8: 0 Critical / 1 High / 15 Medium /
  19 Low, High+Mediums fixed Tasks 275-277, Lows fixed Tasks 283-284, see `docs/audits/AUDIT8.md`; and
  Wave 37 Task 291 Audit9: 0 Critical / 0 High / 12 Medium /
  18 Low, Mediums fixed Tasks 299-301, Lows fixed Tasks 307-308, see `docs/audits/AUDIT9.md`; and
  Wave 41 Task 323 Audit10: 0 Critical / 0 High / 7 Medium /
  14 Low, Mediums fixed Tasks 331-332, Lows fixed Task 339, see `docs/audits/AUDIT10.md`; and
  Wave 44 Task 348 Audit11: 0 Critical / 0 High / 7 Medium /
  16 Low, Mediums fixed Tasks 356-357 and Lows fixed Task 364,
  see `docs/audits/AUDIT11.md`; and
  Wave 47 Task 373 Audit12: 0 Critical / 0 High / 6 Medium /
  18 Low, Mediums fixed Tasks 381-382, Lows fixed Task 389, see
  `docs/audits/AUDIT12.md`; and Wave 50 Task 397 Audit13:
  0 Critical / 0 High / 9 Medium / 27 Low, Mediums fixed
  Tasks 404-405, Lows fixed Task 411, see
  `docs/audits/AUDIT13.md`; and Wave 53 Task 415 Audit14:
  0 Critical / 0 High / 6 Medium / 12 Low, Mediums fixed
  Task 419, Lows fixed Task 423, see `docs/audits/AUDIT14.md`;
  and Wave 57 Task 431 Audit15: 0 Critical / 0 High / 5 Medium /
  14 Low, Mediums fixed Task 435, Lows fixed Task 439, see `docs/audits/AUDIT15.md`;
  Wave 60 Task 443 Audit16: 0 Critical / 0 High / 6 Medium /
  22 Low, Mediums fixed Task 447, Lows fixed Task 451, see `docs/audits/AUDIT16.md`;
  and Wave 63 Task 455 Audit17: 0 Critical / 0 High / 5 Medium /
  27 Low, Mediums fixed Task 459, Lows fixed Task 463, see `docs/audits/AUDIT17.md`;
  and Wave 66 Task 467 Audit18: 0 Critical / 0 High / 5 Medium /
  20 Low, Mediums fixed Task 471, Lows fixed Task 475, see `docs/audits/AUDIT18.md`;
  and Wave 69 Task 479 Audit19: 0 Critical / 0 High / 7 Medium /
  18 Low, Mediums fixed Task 483, Lows fixed Task 487, see
  `docs/audits/AUDIT19.md`; and Wave 72 Task 491 Audit20:
  0 Critical / 1 High / 8 Medium / 17 Low, High+Mediums fixed
  Task 495, Lows fixed Task 499, see `docs/audits/AUDIT20.md`;
  and Wave 77 Task 511 Audit21: 0 Critical / 0 High / 5 Medium /
  16 Low, Mediums fixed Task 515, Lows fixed Task 519, see `docs/audits/AUDIT21.md`;
  and Wave 80 Task 523 Audit22: 0 Critical / 0 High / 7 Medium /
  11 Low, Mediums fixed Task 527, Lows fixed Task 531, see
  `docs/audits/AUDIT22.md`; and Wave 83 Task 535 Audit23:
  0 Critical / 0 High / 9 Medium / 10 Low, Mediums fixed Task 539, Lows fixed Task 543, see
  `docs/audits/AUDIT23.md`; and Wave 86 Task 547 Audit24:
  0 Critical / 0 High / 6 Medium / 12 Low, Mediums fixed Task 551,
  Lows fixed Task 555, see `docs/audits/AUDIT24.md`; and
  Wave 89 Task 559 Audit25: 0 Critical / 0 High / 6 Medium /
  15 Low, Mediums fixed Task 563, Lows fixed Task 567, see `docs/audits/AUDIT25.md`; and
  Wave 92 Task 571 Audit26: 0 Critical / 0 High / 6 Medium /
  13 Low, Mediums fixed Task 575, Lows fixed Task 579, see `docs/audits/AUDIT26.md`; and
  Wave 95 Task 583 Audit27: 0 Critical / 0 High / 7 Medium /
  12 Low, Mediums fixed Task 587, Lows fixed Task 591, see `docs/audits/AUDIT27.md`; and
  Wave 98 Task 595 Audit28: 0 Critical / 0 High / 6 Medium /
  9 Low, Mediums fixed Task 599, Lows fixed Task 603, see `docs/audits/AUDIT28.md`; and
  Wave 101 Task 607 Audit29: 0 Critical / 0 High / 3 Medium /
  8 Low, Mediums fixed Task 611, Lows fixed Task 615, see `docs/audits/AUDIT29.md`; and
  Wave 104 Task 619 Audit30: 0 Critical / 0 High / 3 Medium /
  7 Low, Mediums fixed Task 623, Lows fixed Task 627, see `docs/audits/AUDIT30.md`; and
  Wave 107 Task 631 Audit31: 0 Critical / 0 High / 4 Medium /
  9 Low, Mediums fixed Task 635, Lows fixed Task 639, see `docs/audits/AUDIT31.md`; and
  Wave 110 Task 643 Audit32: 0 Critical / 0 High / 5 Medium /
  9 Low, Mediums fixed Task 647, Lows fixed Task 651, see `docs/audits/AUDIT32.md`; and
  Wave 113 Task 655 Audit33: 0 Critical / 0 High / 1 Medium /
  9 Low, Medium fixed Task 659, Lows fixed Task 663, see `docs/audits/AUDIT33.md`; and
  Wave 116 Task 667 Audit34: 0 Critical / 0 High / 1 Medium /
  9 Low, Medium fixed Task 671, Lows fixed Task 675, see `docs/audits/AUDIT34.md`; and
  Wave 119 Task 679 Audit35: 0 Critical / 0 High / 2 Medium /
  11 Low, Mediums fixed Task 683, Lows fixed Task 687, see `docs/audits/AUDIT35.md`; and
  Wave 122 Task 691 Audit36: 0 Critical / 0 High / 1 Medium /
  8 Low, Medium fixed Task 695, Platform Lows fixed Task 699, Auth+Data Lows fixed Task 711, see `docs/audits/AUDIT36.md`; and
  Wave 125 Task 703 Audit37: 0 Critical / 0 High / 1 Medium /
  9 Low, Medium fixed Task 707, Lows fixed Task 711, see `docs/audits/AUDIT37.md`; and
  Wave 128 Task 715 Audit38: 0 Critical / 0 High / 1 Medium /
  11 Low, Medium fixed Task 719, Lows fixed Task 723, see `docs/audits/AUDIT38.md`; and
  Wave 131 Task 727 Audit39: 0 Critical / 0 High / 1 Medium /
  10 Low, Medium fixed Task 731, Lows open, see `docs/audits/AUDIT39.md`). None is
  an external audit. This is
  a new codebase; treat it accordingly.
- Name availability: deep check done (keep "GharBase — Ek laptop, pura
  cloud", never shorten to "GBase"); the GitHub repository
  `Kunal650/gharbase` is live, but the official IP India registry
  search and domain checks are still owed; no trademark or domain is
  registered.

## How the 10,000 works (please read before quoting it)

10,000 specialist agent-tasks are run **in waves** (typically about 8 at a
time) under a boss (Muse), who assigns each task, independently verifies
the result, and records PASS, REWORK, or REJECT in the public ledger.
They do not run all at once. A task counts toward 10,000 only after boss
verification; failures stay visible and are never deleted. Corrections are
new entries, never silent edits, and the count can move down if a PASS was
granted in error. Splitting one real job into fake micro-tasks to inflate
the count is forbidden.

At the current pace this is a multi-year ledger. No finish date is
promised. The software is meant to become useful long before 10,000 —
the first public demo gate was Task 100: a stranger clones the repo,
runs it offline with one command, and completes the MVP flow. Task 100
was evaluated on 2026-12-27 and recorded **BLOCKED** (10 of 24 criteria
passed at that evaluation) — not faked, and visible in the ledger.
The public repo and private vulnerability reporting have since gone
live; Task 100 itself stays BLOCKED until it is honestly re-run
against all 24 criteria.

## Transparency

- **Public ledger** — every task: ID, role, brief, artifact, test result,
  boss verdict, date. `public/LEDGER.md` and `public/BOARD.md` are
  generated from the hash-chained `public/ledger.jsonl` by
  `tools/generate_public.py`; hand-edited numbers fail the `--check`
  gate. Tasks 1–40 are seeded as PASS events only (they predate routine
  JSONL recording; no ASSIGNED/DELIVERED history was invented), which is
  why the generated first-attempt pass rate reads 100% — read it with
  that caveat, not as a quality claim. Wave 6 (Tasks 41–48) is recorded
  as ASSIGNED + PASS from the boss verdicts.
- **Decision log** — `public/DECISIONS.md`, including the rename from the
  rejected working name "NeenvCloud" to GharBase, with reasons. It is
  generated from `public/decisions.jsonl` by `tools/decisions.py`
  (`--check` in CI); the JSONL is the source of truth, never hand-edit
  the generated file.
- **Open books** — `public/open-books.jsonl` (hash-chained, PII
  scanner-blocked) generates `public/OPEN-BOOKS.md`: every rupee in and
  out, users counted only from evidenced entries. Currently ₹0 in,
  ₹0 out, 0 users.
- **Weekly report** — `public/reports/2026-W52.md` (Weekly Report #1),
  generated by `tools/generate_public.py` (passed / rework / reject /
  blocked, failures with reasons, money, next wave; zero hand-typed
  numbers). Schedule and missing-week rule: `public/reports/README.md`
  (every ISO week gets a report, published the following Monday IST,
  even if nothing ran; a missing week is generated late under its own
  label, never merged away or backdated).
- **Privacy line** — transparency covers this project's work, never
  personal data, credentials, or user data. Demo data is fake and
  labelled fake. Full policy, data map and correction rules:
  `PRIVACY.md` (English + Hindi). No telemetry: the server makes no
  outbound calls (verified in code at Task 55).

Honest limit: the hash chains prove internal consistency — editing,
deleting or reordering an entry breaks verification — but a chain alone
cannot detect tail truncation or a whole-chain rewrite, because both
verify internally. `public/HEAD-ANCHORS.json` records each chain's head
and entry count at generation time; comparing it with a previously
committed copy (git history) is what catches truncation/rewrite. It is
not a signature. Nor does any of this prove the boss's judgement was
correct. That is why verdict reasons, test commands, and artifacts are
public — re-run them and disagree in the open.

## Security rules we build by

- Cryptography is never hand-rolled; standard-library and battle-tested
  primitives only (for example `hashlib.scrypt`, `secrets` tokens,
  hashed sessions). Every dependency will be listed with its licence;
  the current design uses the Python standard library with zero runtime
  dependencies.
- No default credentials; binds to `127.0.0.1` by default.
- Deny-by-default tables, jailed uploads with content checks, rate
  limits, and no public signup route at all (first admin via a
  one-time setup token, further users created by an admin — there is
  no signup toggle to turn on).
- Found a security issue? See `SECURITY.md`. Please do not open a public
  issue with exploit details before a fix exists.

## How to verify us

```bash
python3 -m unittest discover -s tests -v        # app + modules end-to-end
python3 tests/test_dashboard_static.py          # dashboard static checks
python3 tests/qa_dashboard_http.py              # dashboard live QA
python3 -m unittest discover -s tools/tests -v  # ledger/generator/scanner/books
python3 -m unittest discover -s pilot/tests -v  # pilot doctor/demo loader
python3 tools/generate_public.py --verify       # both hash chains + scanners
python3 tools/generate_public.py --check        # BOARD/LEDGER/OPEN-BOOKS/report match JSONL
python3 tools/build_public.py --ledger public/ledger.jsonl --verify
python3 tools/build_public.py --ledger public/ledger.jsonl --out-dir public --check
python3 tools/open_books.py verify --books public/open-books.jsonl
python3 tools/decisions.py --decisions public/decisions.jsonl --verify
python3 tools/decisions.py --decisions public/decisions.jsonl --out public/DECISIONS.md --check
python3 tools/scanner.py .                      # secret/PII scan of this tree
python3 tools/scanner.py --no-exemptions .      # launch-gate mode
python3 templates/validate_templates.py         # templates vs real table API
python3 docs/hi/check_claims.py .               # forbidden-claims check (all docs)
python3 sdk/conformance/run_conformance.py      # both SDKs vs live server
(cd sdk/js && node --test)                      # JS SDK (Node 18+)
(cd sdk/python && python3 -m unittest discover -s tests -v)
# Dart/Go/PHP/Ruby SDKs (only on machines with those toolchains;
# CI runs exactly these — see .github/workflows/ci.yml):
(cd sdk/dart && dart pub get --offline && dart analyze && dart run test/gharbase_test.dart)
(cd sdk/go && go vet ./... && go build ./... && go test ./...)
(cd sdk/php && php tests/gharbase_test.php)
(cd sdk/ruby && ruby -Ilib test/gharbase_test.rb)
```

## Money, honestly

The software is MIT-licensed. Any future income would come from work
around it (setup, hosting help, support for small Indian businesses),
only after a working MVP and real pilot users. No income is promised,
to anyone, ever. Revenue and cost stay on the honest board, including
when they are ₹0.

## Contributing

See `CONTRIBUTING.md`. Short version: small, checkable changes with
tests; honest claims only; failures and corrections stay visible.
Please also read `CODE_OF_CONDUCT.md`.

## Licence

- Code: MIT — see `LICENSE`.
- Docs: CC BY 4.0 — see `LICENSE-DOCS`.

Owner: Kunal650 (GitHub). Boss of the agent waves: Muse.
