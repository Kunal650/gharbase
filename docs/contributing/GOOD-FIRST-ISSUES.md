# Good-first-issues v2 — drafts from honest gaps (refreshed Task 175)

Small, real tasks taken from limits the project already states in
public (canonical README "What is not built yet", `LAUNCH-GATE.md`,
SDK READMEs). Repo: https://github.com/Kunal650/gharbase — public,
but not a production release; no release/tag yet, 0 users, ₹0/₹0.

How to claim one: open an issue quoting the draft number below (or
comment if it is already filed), wait for a maintainer OK so work is
not duplicated, then send a PR with the exact acceptance command and
its result pasted in. Each draft names the gap source, a small scope,
and a check a reviewer can re-run from a clean clone.

**Retired from v1 because the gap closed** (kept visible, not silently
deleted): doctor libsodium line (done, `gharbase/__main__.py`), CSV
export formula escaping (Task 103), dashboard string-key parity
(`tests/test_dashboard_static.py` asserts identical hi/hinglish/en
key sets). Do not re-file those.

## 1. `GET /files` returns a real `total`

Gap: README states the files list returns no `total`; SDKs report
`total=None/null` rather than inventing a number.
Scope: add `total` (count after owner/permission filtering, before
paging) to the files list response; update Python + JS SDKs to
surface it; keep old fields unchanged.
Acceptance: new test uploads 3 fake files as user A and 1 as user B,
asserts A's list `total == 3` with `limit=1`, B's `total == 1`;
conformance green; README limit line removed in the same change.

## 2. SDK method for the board route (read-only)

Gap: README states no SDK methods yet for board (and user admin,
backup, jobs) routes.
Scope: `board()` in Python and JS SDKs returning the generated board
shape, including the honest `unavailable` state with null numbers.
Acceptance: conformance reads the board from a live server and
asserts passed/total match `public/BOARD.md`; a second check points
the SDK at a server with a missing ledger file and asserts nulls,
not zeros.

## 3. SDK methods for backup list + verify (read-only first)

Gap: same README line; backup download/restore stay admin-dashboard
flows for now.
Scope: `list_backups()` and `verify_backup(name)` in Python + JS
SDKs, admin session required, trilingual error mapping preserved.
Acceptance: conformance creates a backup via the API, lists it,
verifies it, then tampers a copy on disk and asserts verify refuses
with the documented error code. No download/restore methods in this
issue — that is a separate, review-heavy change.

## 4. Compile-verify the Dart SDK on a real Dart machine

Gap: `sdk/dart/README.md` states Dart was not installed where it was
built; conformance (102/102) ran through a Python harness, so Dart
compile/run is unproven.
Scope: on a machine with Dart, run `dart analyze` and the SDK tests
against a local server (fake data); fix only what the compiler/tests
actually flag; update the README limit line to match reality.
Acceptance: paste Dart version + exact commands + output in the PR.
No behaviour change beyond compile fixes.

## 5. Compile-verify the Go SDK on a real Go machine

Gap: same shape as Dart — Go conformance (104/104) ran without a Go
toolchain, so `go vet`/`go test` are unproven, and the module path
is still the local `gharbase/sdk/go`.
Scope: run `go vet ./...` and `go test ./...` in `sdk/go` against a
local server; propose the public module path in the issue first
(maintainer decision, do not guess); fix only flagged issues.
Acceptance: Go version + commands + output in the PR; README limit
line updated honestly either way.

## 6. Hindi glossary page for technical words

Gap: Hindi docs (`docs/hi/`, 24 guides) use terms like session,
token, backup, restore, permission with no shared explanation page
for non-experts.
Scope: `docs/hi/` glossary in Devanagari — plain one-line meaning
plus one dukaan-shaped example per term; link it from the docs index.
Acceptance: `python3 docs/hi/check_claims.py .` passes; every term
used in `01-shuruaat.md` appears (list them in the PR); no
English-only definitions.

## 7. Template validator errors in Hindi + English

Gap: `templates/validate_templates.py` reports errors a Hindi-first
template author may not follow.
Scope: error messages gain a Devanagari line beside the English one;
exit codes and checks unchanged.
Acceptance: break a copy of a template two ways (bad column type,
missing fake-data label), show both messages bilingual; validator on
the shipped templates still passes (`ALL VALID`).

## 8. Internal link checker for docs

Gap: doc links are checked by hand in rehearsals; nothing stops a
renamed file from breaking them again (this refresh itself fixed
stale "repo does not exist yet" lines).
Scope: small stdlib script under `tools/` that walks `*.md`,
resolves relative links, fails listing broken ones with file + line;
wire it into the verify block.
Acceptance: passes on the current tree; deliberately break a link in
a scratch copy and show it fail. External URLs are listed, not
fetched (offline rule).

## 9. Real-phone dashboard check (report, not code)

Gap: README + launch gate state a real phone and screen-reader test
are still owed; so far only headless Chromium click-throughs ran.
Scope: clone, run on your laptop, open the dashboard from a real
phone on the same LAN (follow `docs/hi/17-lan-phone.md`), walk
setup → login → table → upload → backup; report phone model,
browser, what broke or overflowed, with screenshots of fake data
only. Screen-reader pass (TalkBack/VoiceOver) equally welcome.
Acceptance: a filed report a maintainer can reproduce; fixes are
separate PRs. No real data, no public exposure of your instance.

## 10. Live test for browser-mode JS SDK

Gap: browser-mode JS SDK is code-reviewed, not live-tested.
Scope: headless, offline harness loading the browser build against a
local server (fake data): login, table CRUD, upload, one SSE event.
No paid service, no external network.
Acceptance: one documented command from a clean clone prints
pass/fail per flow; README gap line updated to match reality.
