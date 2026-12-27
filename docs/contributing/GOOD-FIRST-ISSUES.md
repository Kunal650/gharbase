# Good-first-issues — drafts from honest gaps

Ten small, real tasks taken from limits the project already states in
public (canonical README "What is not built yet", wave reports).
These are drafts for the boss to file when the public repo exists;
nothing here is filed yet, and no issue URL exists. Each draft names
the gap source, a small scope, and an acceptance check a reviewer can
re-run from a clean clone. If a Wave 9 task already covers one of
these, the draft is dropped, not duplicated — check the ledger first.

## 1. `GET /files` returns a real `total`

Gap: README states the files list returns no `total`; SDKs report
`total=None/null` rather than inventing a number.
Scope: add `total` (count after owner/permission filtering, before
paging) to the files list response; update both SDKs to surface it;
keep old fields unchanged.
Acceptance: new test uploads 3 fake files as user A and 1 as user B,
asserts A's list `total == 3` with `limit=1`, B's `total == 1`;
conformance run green; README limit line removed in the same change.

## 2. SDK method for the board route (read-only)

Gap: README states no SDK methods yet for board (and user admin,
backup, jobs) routes.
Scope: `board()` in Python and JS SDKs returning the generated board
shape, including the honest `unavailable` state with null numbers.
Acceptance: conformance check reads the board from a live server and
asserts passed/total match `public/BOARD.md`; a second check points
the SDK at a server with a missing ledger file and asserts nulls,
not zeros.

## 3. SDK methods for backup list + verify (read-only first)

Gap: same README line; backup download/restore stay admin-dashboard
flows for now.
Scope: `list_backups()` and `verify_backup(name)` in both SDKs,
admin session required, trilingual error mapping preserved.
Acceptance: conformance creates a backup via the API, lists it,
verifies it, then tampers a copy on disk and asserts verify refuses
with the documented error code. No download/restore methods in this
issue — that is a separate, review-heavy change.

## 4. Live test for browser-mode JS SDK

Gap: README states browser-mode JS is code-reviewed, not live-tested.
Scope: a headless, offline harness that loads the browser build
against a local server (fake data) and exercises login, table CRUD,
upload, and an SSE event; no paid service, no external network.
Acceptance: one documented command runs it from a clean clone and
prints pass/fail per flow; README gap line updated to match reality.

## 5. Hindi glossary page for technical words

Gap: Hindi docs use terms like session, token, backup, restore,
permission without one shared explanation page for non-experts.
Scope: `docs/hi/` glossary (Devanagari) with a plain one-line meaning
and one dukaan-shaped example per term; link it from the docs index.
Acceptance: `python3 docs/hi/check_claims.py .` passes; every term
used in the shuruaat doc appears in the glossary (list them in the
PR); no English-only definitions.

## 6. Template validator errors in Hindi + English

Gap: `templates/validate_templates.py` reports errors a Hindi-first
template author may not follow.
Scope: error messages gain a Devanagari line beside the English one;
exit codes and checks unchanged.
Acceptance: break a copy of a template two ways (bad column type,
missing fake-data label), show both messages bilingual; validator on
the shipped templates still passes.

## 7. Doctor reports encrypted-backup availability

Gap: encrypted backup (Task 61) needs system libsodium; without it
the feature refuses honestly, but the owner learns that late.
Scope: `python3 -m gharbase doctor` gains one line: libsodium found
(version) or not found, with Hindi guidance either way. Doctor stays
read-only and offline.
Acceptance: doctor output shown on a machine with libsodium and
simulated without it (env override in test); existing doctor tests
green; no behaviour change to backup itself.

## 8. Internal link checker for docs

Gap: doc links were checked by hand in rehearsals; nothing stops a
renamed file from breaking them again.
Scope: small stdlib script under `tools/` that walks `*.md`, resolves
relative links, and fails listing broken ones; wire it into the
verify block and CI.
Acceptance: script passes on the current tree; deliberately break a
link in a scratch copy and show it fail with file and line.

## 9. Dashboard string-key parity test, all three languages

Gap: dashboard strings are trilingual and static checks cover keys,
but a missing Hinglish string can still slip in as English fallback.
Scope: extend `tests/test_dashboard_static.py` to assert identical
key sets across hi/hinglish/en and flag values that are identical to
the English string where a translation is expected (allowlist for
proper nouns, documented).
Acceptance: test fails on a scratch copy with one key deleted;
passes on the tree; allowlist entries each carry a one-line reason.

## 10. CSV export escapes spreadsheet-formula cells

Gap: audit finding L4 rejects formula cells on upload; export should
be equally careful when rows leave as CSV.
Scope: table CSV export prefixes cells starting with `=`, `+`, `-`,
`@` (after trimming) so spreadsheet apps treat them as text; plain
signed numbers stay untouched; document in Hindi docs.
Acceptance: test exports rows containing `=2+2`, `+cmd`, `-5`, `@x`
and asserts the escaped forms plus `-5` unchanged; existing export
tests green.
