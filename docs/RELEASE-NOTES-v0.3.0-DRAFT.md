# GharBase v0.3.0 — first public release (DRAFT, not released)

> **DRAFT — do not publish as-is, and do not tag yet.** First
> written 2026-12-27 (Task 46, Wave 6); label `0.3.0` applied in
> Task 83 (Wave 11); release pack finalised in Task 176
> (Wave 22, 2026-12-27) on canonical v17 and refreshed in
> Task 328 (Wave 41, 2026-12-28) on canonical v36. The repo is LIVE at
> https://github.com/Kunal650/gharbase (owner instruction
> 2026-12-27) and private vulnerability reporting is enabled,
> but **no tag and no GitHub Release exist**. Repo public is not
> a production release. Tag gate: `docs/TAG-CHECKLIST-v0.3.0.md`.
>
> **Do-not-publish checklist — every box must be honestly ticked
> on the exact tree being tagged, otherwise BLOCKED:**
>
> - [x] Audit2 and Audit3 High fixes merged into canonical tree
>       (Audit3 H1 proved fixed in v13, Task 138; 2 Medium partial,
>       documented in audits).
> - [x] Repo created under verified Kunal650 identity; commit
>       author and LICENSE copyright confirmed before first push.
> - [x] Private vulnerability reporting enabled as security route.
> - [ ] Boss clean-clone re-run on the final release tree, recorded
>       (routine clean-clones are uncounted; the boss recording on
>       the exact tagged tree is still owed).
> - [ ] Official IP India trademark check for GharBase (Class 9/42).
> - [ ] Dedicated contact + code-of-conduct emails designated by
>       owner (none invented).
> - [x] Git-history secret scan recorded (27/27 commits clean,
>       Task 295); Actions green on the exact commit to be
>       tagged is still owed at tag time.
> - [ ] Real-phone and screen-reader tests, or absence stated.
> - [ ] Task 100 gate re-run (BLOCKED, 17/24 at Task 295) and
>       launch decision recorded.
> - [ ] Every number below refreshed from the generated board and
>       full-suite run of the exact release tree.

## Honest board

```
10,000 Agents, Ek Cloud — Honest Board
This tree (canonical v123, generated board): 454 / 10,000 tasks passed
(Task 100 recorded BLOCKED, 17/24 gate criteria at Task 295;
Audit3 High proved fixed in canonical v13 at Task 138; Audit4
High — SDK redirect credential leak — fixed in this tree,
Task 179; Audit4 Mediums fixed Tasks 180–182; server/SDK Lows
fixed Tasks 187–188/190, board/public-docs Lows fixed Task 212;
Audit5 Mediums fixed Tasks 203–205, Audit5 Lows fixed
Tasks 211–212; Audit6 Mediums fixed Tasks 227–229, Audit6 Lows
fixed Tasks 235–236; Audit7 Mediums fixed Tasks 251–253, Audit7 Lows fixed
Tasks 259–260; Audit8 High+Mediums fixed Tasks 275–277, Lows fixed Tasks 283–284; Audit9 Mediums fixed Tasks 299–301, Lows fixed Tasks 307–308, Task 291; Audit10 Mediums fixed Tasks 331-332, Lows fixed Task 339, Task 323; Audit11 Mediums fixed Tasks 356-357, Lows fixed Task 364, Task 348; Audit12 Mediums fixed Tasks 381-382, Lows fixed Task 389, Task 373; Audit13 Mediums fixed Tasks 404-405, Lows fixed Task 411, Task 397; Audit14 Mediums fixed Task 419, Lows fixed Task 423, Task 415; Audit15 Mediums fixed Task 435, Lows fixed Task 439, Task 431; Audit16 Mediums fixed Task 447, Lows fixed Task 451, Task 443; Audit17 Mediums fixed Task 459, Lows fixed Task 463, Task 455; Audit18 Mediums fixed Task 471, Lows fixed Task 475, Task 467; Audit19 Mediums fixed Task 483, Lows fixed Task 487, Task 479; Audit20 High+Mediums fixed Task 495, Lows fixed Task 499, Task 491; Audit21 Mediums fixed Task 515, Lows fixed Task 519, Task 511; Hindi onboarding Task 512; mobile dashboard Task 516; Audit22 Mediums fixed Task 527, Lows fixed Task 531, Task 523; export/import wizard Task 524; reports dashboard Task 528; fuzzing round 37 Task 532; Audit23 recorded Task 535, Mediums fixed Task 539, Lows fixed Task 543; fuzzing round 38 Task 544; search-everywhere Task 536; activity feed Task 540; Audit24 recorded Task 547, Mediums fixed Task 551, Lows fixed Task 555; machine-health page Task 548; settings overview Task 552; fuzzing round 39 Task 556; Audit25 recorded Task 559, Mediums fixed Task 563, Lows fixed Task 567; users overview Task 560; tables overview Task 564; fuzzing round 40 Task 568; Audit26 recorded Task 571, Mediums fixed Task 575, Lows fixed Task 579; files overview Task 572; jobs overview Task 576; fuzzing round 41 Task 580; Audit27 recorded Task 583, Mediums fixed Task 587, Lows fixed Task 591; fuzzing round 42 Task 592; Padding Audit 4 de-counts Task 401; Padding Audit 5 de-counts Tasks 404, 408 (Task 500))
(refresh from the generated board at release)
Users: 0 · Revenue: ₹0 · Cost: ₹0
```

Zeros are shown as zeros. This is the first public release of a
project being built in public, task by task, in waves of
specialist agent-tasks under a boss who verifies each one before
it counts. The full ledger, decision log, audit findings, and open
books are in the repo (`public/`).

## What GharBase is

GharBase — "Ek laptop, pura cloud" — is an open-source,
Hindi-first, self-hosted backend platform: one command on an old
laptop or a cheap VPS gives a small developer, dukaan, school, or
NGO auth, a database with a REST API generated from tables, file
storage, realtime updates, background jobs/cron, a
Hindi/Hinglish/English dashboard, and backup/export in plain
formats the owner controls. Code is MIT-licensed, docs CC BY 4.0.
The software carries a ₹0 licence; you still pay for your own
machine, electricity, and any VPS, domain, SMS, or email service
you choose to use.

Plain positioning, so nobody is misled: auth, table APIs, file
storage, realtime, jobs, dashboards, SDKs, and self-hosting already
exist in mature platforms such as Supabase, Appwrite, PocketBase,
Nhost, and Parse Server, generally with years more hardening than
this new codebase. GharBase is not a substitute for those
platforms and starts far behind them — no SSO, passkeys,
vector search, image transforms, or hosted offering. TOTP MFA and
email/OTP exist with the honest limits stated in
`docs/hi/18-mfa.md` and `docs/hi/19-email-otp.md`. The bet is a
combination aimed at a specific user: Hindi/Hinglish-first UX for a
non-expert, offline operation on one old machine without Docker,
India-shaped templates, plain-format backup with a Hindi restore
guide, and a public build ledger. That bet only counts once real
users prove it. Users today: 0.

## What works in this tree

Each item below was boss-verified by re-running its test suite
before it counted in the ledger. Canonical v36 (Task 313 merge,
uncounted): app tests 1366/1366, dashboard live QA 239/239,
tools 134/134, pilot 11/11, SDK conformance Python 83/83 and
JS 82/82, Dart 126/126, Go 127/127, PHP 129/129 and Ruby
120/120 (compile owed, see below), templates 58/58 valid,
browser click-through 35/35 + 44/44 + 34/34, claim check 0
forbidden phrases in 241 docs, scanner clean incl.
`--no-exemptions`. The exact tagged tree's own full-suite result
must replace these counts at tag time.

- **One-command offline app.** `python3 -m gharbase serve --data
  ./data`, Python 3.11+, standard library only, no install step,
  no internet needed, binds `127.0.0.1` by default. First run
  prints a one-time setup token on the local console; there is no
  default password. End to end proven: setup → login → create
  table → insert row → upload file → live realtime (SSE) event →
  backup → restore into a fresh folder → login, rows and file
  present. Denials proven too: unauthenticated access, CSRF/Origin
  mismatch, cross-owner rows/files/SSE, actor spoofing, script
  uploads. Old-laptop profile measured: startup about 0.2 CPU-s,
  idle about 28 MB, works at a 96 MB memory floor, no committed
  loss on SIGKILL, disk-full answers an honest Hindi error.
- **Auth.** Email/password with scrypt hashing (bounded
  concurrency, exact rate limiting before verification), hashed
  revocable sessions with idle timeout, login lockout, password
  change/logout-all, TOTP MFA with hashed recovery codes (admin
  reset needs step-up password; no recovery code survives a
  restore), and email/OTP via local outbox or owner-configured
  SMTP (TLS verified, fail-closed). Sensitive admin acts
  (user creation, cross-owner/admin/never-expiring API keys,
  backup restore/download, webhook scope changes, permission
  widening, and similar) need the acting admin's own password
  again (step-up), with a per-account guessing lockout; a stolen
  session alone cannot do them. SMS OTP is not included; SMS
  costs money per message and waits for an owner-chosen provider.
- **Database + table REST API.** Deny-by-default tables, owner
  filtering in the query layer (cross-owner access fails as
  NotFound), parameterised SQL only, identifier allowlists,
  indexes, cursor pagination, relations/foreign keys with
  `restrict` delete by default (admin force-delete is audited and
  never silently breaks required references; no cascade), a
  reference picker, CSV import (dry-run, formula refusal) and
  formula-safe CSV export, FTS5 trigram search that keeps Hindi
  nukta distinct (किला and क़िला stay different), indexed
  Hindi-aware `search_hi` with an honest byte-budget refusal
  instead of a partial scan, and a table-data quota with
  contributor accounting shown in the dashboard.
- **File storage with an upload jail.** Magic-byte verification,
  renamed script/HTML/SVG rejected, quotas exact under races,
  traversal/zip-slip defences, streaming upload/download with a
  clean Hindi refusal over the cap.
- **Realtime, jobs, cron, hooks, webhooks.** SSE event bus with
  permission checks (hidden columns do not leak); admin-registered
  jobs only (no shell/eval path), retry/backoff/dead-letter,
  SQLite persistence with crash recovery, zombie jobs visible;
  operator-code-only hooks (no HTTP/dashboard route can supply
  hook code); admin-configured HTTPS webhooks with SSRF
  protections and a Hindi dashboard page (secret shown once);
  scheduled backups and scheduled Hindi aggregate reports with a
  reports viewer.
- **API keys.** Hashed, scoped, header-only, rate-limited, with a
  Hindi-first dashboard screen; the raw key is shown once.
  Audit2 H1 (revoked key rotatable back to life) is fixed and
  regression-tested in the canonical tree.
- **Audit log** on security actions; honest board generated from
  the hash-chained ledger and open-books, in the dashboard and in
  `public/BOARD.md`, never hand-typed.
- **Hindi-first dashboard.** Hindi/Hinglish/English, login/setup,
  tables and rows CRUD, files, Hindi multi-term search,
  pagination, API-keys, Jobs, MFA, webhook, reports and
  force-delete screens, backup download and restore UI (verify →
  confirm → safety backup), accessibility fixes (focus
  management, Hindi ARIA labels, contrast), and trilingual server
  error messages including Devanagari. Headless-browser
  click-through passes; a real-phone test and a screen-reader
  test are still owed.
- **Backup/export/restore.** Manifest hashes,
  verify-before-restore, tamper detection, streaming size caps,
  secrets excluded by default. Plain backup is **not encrypted**
  and is labelled so everywhere. Opt-in encrypted backup exists
  (libsodium AEAD, scrypt-derived key, fail-closed, lost-password
  warning in Hindi first); where libsodium is absent, encryption
  is refused, never silently replaced with plaintext.
- **SDKs.** JavaScript (zero dependency, browser + Node 18+) and
  Python (stdlib only) at `0.2.0`, plus Dart, Go, PHP, and Ruby
  clients at `0.1.0` — all conformance-tested against a live
  server for wire shape, and all refuse redirects rather than
  leaking credentials to a redirect target. Honest limit:
  Dart/Go/PHP/Ruby compile+run is NOT proven (no such toolchain
  on the build machine; CI compile jobs are prepared separately
  and are not proof until a green run on the exact tree).
  Pairing: server `0.3.0` with JS/Python SDKs `0.2.0`,
  Dart/Go/PHP/Ruby `0.1.0`.
- **Templates.** 58 India-shaped examples (kirana dukaan, school,
  NGO, clinic, coaching, salon, restaurant/dhaba, tailor, and
  many small-shop shapes) validated against the real table API
  with real relations; seed data is fake and labelled fake;
  sensitive columns are deliberately absent and the validator
  rejects them.
- **Hindi docs.** 48 Devanagari guides with live-verified
  commands and honest limits in each, plus a pilot pack
  (preparation only; no pilot has run, no outreach happened).
- **HTTPS behind a reverse proxy** is supported with an opt-in
  trusted-proxy mode (off by default; spoofed forwarded headers
  ignored), plus a Hindi security guide. TLS directly also works
  with a supplied cert/key. Neither has been tested against a
  real domain, VPS, or certificate yet.

## What does not work / is not included

- **Not ready for real business data.** This is an early build for
  trying, learning, and pilot feedback with fake or low-risk data.
  No pilot has run yet; there are no users to learn from yet.
- **Plain backup is not encrypted.** Anyone who gets the backup
  ZIP can read everything in it. Encrypted backup is opt-in and
  depends on libsodium being present on the machine; a lost
  backup password means a lost backup. Treat any backup file
  like the whole shop register.
- **Single process, single machine.** No clustering, no
  multi-device sync, no conflict resolution. Offline means the
  one machine works without internet; it does not mean your phone
  and laptop merge data later. That problem is hard and is not
  solved here.
- **No SSO, passkeys, SMS OTP, or social login.** Email/password,
  TOTP MFA, email/OTP, and API keys only.
- **No hosted version, no support promise.** Pre-1.0: only the
  latest minor version receives fixes (see `VERSIONING.md`).
  Breaking changes may arrive in a minor version and will be
  listed under "Breaking" in the changelog.
- **Scale is small-team by design and by measurement.** Load
  smoke on an overloaded shared VM (absolute numbers not
  quotable, shape trusted): zero errors at 10–50 concurrent
  clients on 10k rows, throughput plateaus instead of growing.
  It fits a small dukaan/school/NGO with a handful of staff at
  once; it is not built for hundreds of simultaneous users,
  public sign-up traffic, or large files. SQLite's single-writer
  ceiling applies here as it does elsewhere.
- **Name availability not fully verified.** GharBase is kept with
  its tagline and never shortened to "GBase"; the official IP
  India trademark search is still owed. Nothing is registered.

## Security warnings — read before running

1. **Keep the default bind.** GharBase binds `127.0.0.1` (this
   computer only) by default. Public bind is refused unless a real
   strong admin exists. Do not expose it to the internet without
   HTTPS (reverse proxy + trusted-proxy mode, or supplied
   cert/key), a strong admin password, and reading the Hindi
   suraksha guide first.
2. **Plain backup ZIP = full data, readable by anyone holding
   it.** Do not send it over chat apps, do not upload it to
   unknown places, do not leave it on a shared computer. Hashes
   inside detect corruption/tampering of files; they do not prove
   a backup is genuine. Encrypted backup (`.gbenc`) protects the
   file at rest; its password is never stored or logged, and
   losing it loses the backup.
3. **First-admin setup token is a key.** It prints on the local
   console once. Anyone with it during setup can become admin.
   Set up on a machine and network you control.
4. **Ten internal security audits exist and are public**
   (`docs/audits/`, Audit2–Audit10 plus the Wave 3 audit).
   Audit10 (Task 323: 0 critical, 0 high, 7 medium, 14 low) is
   fully fixed in this tree (Mediums Tasks 331-332, Lows
   Task 339).
   Audit9 (Task 291: 0 critical, 0 high, 12 medium, 18 low) is
   fully fixed in this tree (Mediums Tasks 299–301, Lows
   Tasks 307–308); earlier audits' High/Medium/Low findings are
   likewise fixed or honestly documented as partial in their
   reports. An audit is a snapshot, not a guarantee: new code
   can carry new findings.
5. **No outside audit, no certification.** All audits were done
   inside the project. No compliance claim of any kind is made.
   Crypto uses vetted primitives only (`hashlib.scrypt`, `secrets`
   tokens, hashed sessions/keys, libsodium AEAD for encrypted
   backup); nothing is hand-rolled.
6. **Report security issues via GitHub private vulnerability
   reporting** (enabled) or the route in `SECURITY.md`. A dedicated
   contact email is still owed and must not be invented.

## Upgrading

There is no earlier public version to upgrade from. Internal
`0.1.0`/`0.2.0` trees were never released and their data folders
are not a supported upgrade source. From this release onward:
backup first, then update, then verify — full steps in Hindi in
`docs/hi/14-upgrade.md`. Rollback means restoring the pre-upgrade
backup into a fresh folder with the previous version; keep the old
version's code until the new one is verified. Note: with the
Audit2 fixes merged, no API key survives a restore and
password change revokes all keys — integrations re-issue keys
after login. That behaviour change belongs in the published
notes of the tree that actually ships it.

## How to verify this release

- Check the honest board against `public/LEDGER.md` and the
  hash-chained `public/ledger.jsonl`; run
  `python3 tools/generate_public.py --verify` and the secret
  scanner (`python3 tools/scanner.py --no-exemptions .`).
- Run the test suites from a clean clone, offline, and compare
  with the counts recorded for the release tree in
  `CHANGELOG.md`.
- Read the audits and the known-issues list above before
  trusting it with anything.
- Licence: MIT (code), CC BY 4.0 (docs). Runtime dependencies:
  Python's standard library, plus libsodium only if you use
  encrypted backup. Everything else is listed publicly with its
  licence.

## What happens next

The repo is live and this pack is tag-ready except for the
checklist above: boss clean-clone of the final tree, IP India
check, contact emails, phone/screen-reader tests, Task 100
re-run, and the launch decision. Task 100 is the public MVP demo
gate and remains BLOCKED until its criteria pass. Pilots come
after that, with fake/low-risk data first; no pilot has run.
The ledger keeps counting honestly toward 10,000 — at 1–2 waves a
day that is years, and no finish date is promised.
