# Architecture map for newcomers — GharBase

One Python process, standard library only, SQLite files under a
`--data` folder, vanilla dashboard, no build step, no outbound calls
(no telemetry — verified in code at Task 55). This map describes the
canonical merge v4 tree (Wave 8 Task 57). Wave 8 branch work (scrypt
semaphore, FTS search, encrypted backup, dashboard keys/jobs UI,
complete Hindi docs, pilot pack) merges into this shape at v5; module
names below stay the landmarks.

## The server (`gharbase/`)

- `__main__.py` — CLI: `serve`, `doctor`, `restore`, `version`.
  Start here to see flags; unsafe binds refuse to start.
- `app.py` — HTTP layer and routing. Owns the security envelope:
  session cookie, CSRF token, Origin/Host checks, trilingual error
  shape (`code`, `message_hi`, `message_hinglish`, `message_en`),
  keep-alive body tracking. Most routes are thin: parse, authorise,
  call a service, render. Touch with care; tests in
  `tests/test_integration.py` and `tests/test_wiring_task33.py`.
- `auth.py` — users, scrypt password hashing, hashed revocable
  sessions, idle/absolute expiry, login throttling. Password verify
  runs outside the auth lock with in-flight reservations so rate
  limits stay exact (Task 50). Security-sensitive.
- `table_api.py` — tables and rows: deny-by-default permissions,
  owner filtering in the query layer, parameterised SQL only,
  identifier allowlists, automatic indexes and keyset cursor paging
  (Task 52), WAL reader connections so reads do not queue behind
  writes (Task 51). The permission semantics here are the product's
  core promise; `tests/test_lock_split_task51.py` and
  `tests/test_indexes_task52.py` guard them.
- `storage.py` — jailed file uploads: extension allowlist plus
  magic-byte checks, quotas exact under races, streaming upload and
  download (Task 53). Renamed scripts must stay refused.
- `realtime.py` — SSE subscriptions, owner-only topics, permission
  checked before subscribe.
- `jobs.py` + `scheduler.py` — persistent job queue and cron in
  SQLite, crash recovery, at-least-once delivery (jobs must be
  idempotent), zombie-thread visibility for hung jobs.
- `api_keys.py` — scoped keys, header-only (`Authorization: Bearer`),
  table routes only, raw key shown once, hashed at rest.
- `rate_limit.py` — presets (login, signup, upload, API) checked
  before expensive work; fails closed.
- `audit_log.py` — append-only hash-chained record of security
  actions, secrets/PII redacted on write. Tamper-evident, not
  tamper-proof without an external anchor; docs say so.
- `backup.py` — plain-format backup/verify/restore: hashes verified
  before restore, secrets excluded by default, honestly labelled not
  encrypted. Restore never overwrites live data without the
  verify → confirm → safety-backup flow in the dashboard.
- `proxy.py` — trusted-proxy mode, off by default: allowed-host
  list, forwarded headers honoured only from a loopback peer,
  Secure cookies forced (Task 34).
- `board.py` — folds `public/ledger.jsonl` + `public/open-books.jsonl`
  into the honest board at request time; missing/corrupt source
  returns "unavailable" with null numbers, never invented ones.
- `config.py`, `identity.py` — strict config types; private file
  permissions for databases and sidecars.
- `dashboard/` — vanilla HTML/CSS/JS, no CDN, no external assets,
  user data rendered as text only. Hindi-first with Hinglish/English
  switcher; string keys must stay identical across languages
  (`tests/test_dashboard_static.py` checks).

## Around the server

- `sdk/python/`, `sdk/js/` — zero-dependency clients. Unit tests plus
  live conformance against the real server (`sdk/conformance/`).
  Browser-mode JS is code-reviewed, not live-tested yet (known gap).
- `templates/` — kirana dukaan, school, NGO schemas with labelled
  fake seed data, validated against the real table API.
- `pilot/` — doctor checks, fake-data demo loader, Hindi pilot
  checklist. No pilot has started; users are 0.
- `docs/hi/` — Hindi docs plus `check_claims.py`, the
  forbidden-claims checker every doc change must pass.
- `docs/contact-routes/`, `CHANGELOG.md`, `VERSIONING.md` — prepared,
  claim-checked; security reporting is live via GitHub private
  vulnerability reporting (see `SECURITY.md`).

## Transparency tooling (`tools/`, `public/`)

- `public/ledger.jsonl` + `public/open-books.jsonl` are the sources
  of truth: hash-chained, append-only, corrections are new entries.
- `tools/generate_public.py` renders BOARD/LEDGER/OPEN-BOOKS/weekly
  report; `--verify` checks both chains, `--check` proves the
  generated files match the JSONL. Never hand-edit generated files.
- `tools/scanner.py` — secret/PII scanner; the tree must scan clean
  including `--no-exemptions`. Entries cannot exempt themselves.
- `tools/decisions.py` — decision log generated from
  `public/decisions.jsonl`; same never-hand-edit rule.
- `tools/ledger.py`, `tools/open_books.py`, `tools/chain.py`,
  `tools/build_public.py` — append/verify plumbing underneath.

## Where a first change usually lands

Docs (`docs/hi/`), a template (`templates/`), an SDK method with a
conformance check (`sdk/`), a dashboard string fix with static-check
coverage, or a test that pins behaviour the docs already promise.
Auth, permissions, uploads, backup/restore, and the ledger tools are
review-heavy areas: open an issue with the checkable outcome first.
