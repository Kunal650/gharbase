# GharBase v0.3.0 — first public release (DRAFT, not released)

> **DRAFT — do not publish as-is.** First written 2026-12-27
> (Task 46, Wave 6); updated in Task 83 (Wave 11) when the `0.3.0`
> label was applied in Task 83 (SDKs `0.2.0`) and carried into
> canonical v8 by the Task 89 merge, into canonical v9
> by the Task 97 merge, into canonical v10 by the Task 105
> merge (Wave 14), into canonical v11 by the Task 113
> merge (Wave 15), into canonical v12 by the Task 121 merge
> (Wave 16, uncounted), and into canonical v13 by the Task 129
> merge (Wave 17, uncounted routine merge), into canonical v14
> by the Task 137 merge (Wave 18, uncounted routine merge), and
> into canonical v15 by the Task 145 merge (Wave 19, uncounted),
> and into canonical v16 by the Task 153 merge (Wave 20,
> uncounted).
> Applying the label is not a release: no tag exists and no release
> has been published. The public repository is live at
> https://github.com/Kunal650/gharbase (pushed 2026-12-27 at the
> owner's instruction); that push is not this release.
>
> **Do-not-publish checklist — every box must be honestly ticked
> before this text is used, otherwise the ledger records BLOCKED:**
>
> - [x] Wave 10 Audit2 fixes merged into the canonical tree
>       (Task 81, merge v7; H1/H2 regression re-run by the boss in
>       that tree) and carried into v16 (Task 153), with the full
>       suites re-run green on the v16 tree (see `MERGE-NOTES.md`).
>       This box alone does not make a release: every box below
>       must also be honestly ticked.
> - [ ] Boss clean-clone re-run on the release tree, recorded.
> - [x] Repo created under Kunal650
>       (https://github.com/Kunal650/gharbase, live 2026-12-27);
>       commit author and LICENSE copyright holder still to confirm.
> - [ ] Official IP India trademark check for GharBase done
>       (OTP-gated; still owed), repo name and handles verified.
> - [ ] Security route live via private vulnerability reporting
>       (enabled; `SECURITY.md` names it); dedicated email and a
>       private code-of-conduct route still owed.
> - [ ] Git-history secret scan clean; first GitHub Actions run
>       green on the release tree.
> - [ ] Decision entries recorded (assembly D-0010 recorded at
>       Task 107; the launch decision still owed);
>       LAUNCH-GATE.md publish-or-keep-local decided.
> - [ ] Every number below refreshed from the generated board of
>       the release tree, and the full-suite result of that exact
>       tree added. If any number disagrees with the ledger,
>       trust the ledger and fix this file in a new entry.

## Honest board

```
10,000 Agents, Ek Cloud — Honest Board
This tree (canonical v17, generated board): 144 / 10,000 tasks passed
(Task 100 recorded BLOCKED, 10/24 gate criteria; Audit3 High proved
fixed in canonical v13 at Task 138, 2 Medium partial)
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
vector search, image transforms, or hosted offering. TOTP MFA
is new and API-only in this tree (Task 92), with the stored-secret
limit stated in `docs/hi/18-mfa.md`. The bet is a
combination aimed at a specific user: Hindi/Hinglish-first UX for a
non-expert, offline operation on one old machine without Docker,
India-shaped templates, plain-format backup with a Hindi restore
guide, and a public build ledger. That bet only counts once real
users prove it. Users today: 0.

## What works in this tree

Each item below was boss-verified by re-running its test suite
before it counted in the ledger. Canonical v10 (Task 105): app tests
509/509, dashboard static 360 PASS, dashboard live QA 194/194,
tools 134/134, SDK conformance Python 67/67 and JS 66/66,
templates 6/6 valid, claim check 0 forbidden phrases in 84 docs,
tree scan clean with exemptions disabled. The release
tree's own full-suite result must replace these counts at publish
time.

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
  revocable sessions with idle timeout, login lockout. OTP is not
  included; SMS messages cost money per message, so OTP waits for
  a provider the owner chooses and pays for.
- **Database + table REST API.** Deny-by-default tables, owner
  filtering in the query layer (cross-owner access fails as
  NotFound), parameterised SQL only, identifier allowlists,
  indexes, cursor pagination, and FTS5 trigram search that keeps
  Hindi nukta distinct (किला and क़िला stay different).
- **File storage with an upload jail.** Magic-byte verification,
  renamed script/HTML/SVG rejected, quotas exact under races,
  traversal/zip-slip defences, streaming upload/download with a
  clean Hindi refusal over the cap.
- **Realtime, jobs, cron.** SSE event bus with permission checks;
  admin-registered jobs only (no shell/eval path), retry/backoff/
  dead-letter, SQLite persistence with crash recovery, zombie jobs
  visible in the dashboard instead of hidden.
- **API keys.** Hashed, scoped, header-only, rate-limited, with a
  Hindi-first dashboard screen; the raw key is shown once.
  **Known hole in this tree:** Audit2 H1 — a revoked key could be
  rotated back to life. Fixed in a boss-verified branch; the fix
  must be in the release tree (see checklist).
- **Audit log** on security actions; honest board generated from
  the hash-chained ledger and open-books, in the dashboard and in
  `public/BOARD.md`, never hand-typed.
- **Hindi-first dashboard.** Hindi/Hinglish/English, login/setup,
  tables and rows CRUD, files, Hindi multi-term search,
  pagination, API-keys and Jobs screens, backup download and
  restore UI (verify → confirm → safety backup), accessibility
  fixes (focus management, Hindi ARIA labels, contrast), and
  trilingual server error messages including Devanagari. A real
  browser/phone click test and a screen-reader test are still
  owed; dashboard QA so far is automated.
- **Backup/export/restore.** Manifest hashes,
  verify-before-restore, tamper detection, streaming size caps,
  secrets excluded by default. Plain backup is **not encrypted**
  and is labelled so everywhere. Opt-in encrypted backup exists
  (libsodium AEAD, scrypt-derived key, fail-closed, lost-password
  warning in Hindi first); where libsodium is absent, encryption
  is refused, never silently replaced with plaintext.
- **SDKs.** JavaScript (zero dependency, browser + Node 18+) and
  Python (stdlib only), both conformance-tested against a live
  server. Pairing: server `0.3.0` with SDKs `0.2.0`.
- **Templates.** Six examples — kirana dukaan, school, NGO,
  school attendance, NGO donor register, clinic appointment —
  validated against the real table API; seed data is fake and
  labelled fake; sensitive columns are deliberately absent.
- **Hindi docs.** 13+ Devanagari guides with live-verified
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
- **No OTP, SSO, passkeys, MFA, or social login.** Email/password
  and API keys only.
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
4. **Two internal security audits exist and are public.** Wave 3
   (Task 24: 20 findings, 0 critical, 4 high) — all closed or
   honestly documented by Wave 7. Wave 9 Audit2 (Task 69:
   0 critical, 2 high, 17 medium, 19 low, `docs/audits/AUDIT2.md`)
   — H1 revoked-key rotation and H2 SSE hidden-column leak, plus
   the mediums and 17 of 19 lows, were fixed in Wave 10 and
   merged into the canonical tree in v7 (Task 81), carried into
   this v10 tree (Task 105). Wildcard-Host pinning remains partial
   (warning + mitigation, documented in the audit fix report).
5. **No outside audit, no certification.** Both audits were done
   inside the project. No compliance claim of any kind is made.
   Crypto uses vetted primitives only (`hashlib.scrypt`, `secrets`
   tokens, hashed sessions/keys, libsodium AEAD for encrypted
   backup); nothing is hand-rolled.
6. **Report security issues via the contact route in
   `SECURITY.md`.** That route must be live before publish — a
   release without a working security contact does not go out.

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
- Read both audits and the known-issues list above before
  trusting it with anything.
- Licence: MIT (code), CC BY 4.0 (docs). Runtime dependencies:
  Python's standard library, plus libsodium only if you use
  encrypted backup. Everything else is listed publicly with its
  licence.

## What happens next

The Audit2 fixes are merged (v7, carried into v8) and the launch
pack is prepared for the owner's one identity sitting; the boss
clean-clone re-run on the merged tree is still owed. Task 100 is the public MVP demo
gate: a stranger clones the repo and runs it offline with one
command. Pilots come after that, with fake/low-risk data first.
The ledger keeps counting honestly toward 10,000 — at 1–2 waves a
day that is years, and no finish date is promised.
