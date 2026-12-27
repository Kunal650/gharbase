# Task 49 — Canonical repo v3 merge notes

Wave 7, "10,000 Agents, Ek Cloud" (GharBase). Boss: Muse.
Date: 2026-12-27. Nothing published, pushed, or spent. No GitHub repo.
Users 0 · Revenue ₹0 · Cost ₹0. Board: **48/10,000 (0.48%)**, generated.
Previous merge: `MERGE-NOTES-v2.md` (Task 41).

Base tree: `wave6/task41-merge-v2/repo` (canonical v2, 104 files).
Tasks 42/43/44 had diverged from the Wave 4 canonical tree
(`wave4/task25-canonical-repo/repo`), which served as the merge base
for three-way merges. This tree: 125 files.

## What was merged

| Source | Into | Notes |
|---|---|---|
| Task 42 keep-alive fix | `gharbase/app.py`, `tests/test_keepalive.py` | 3-way merge; drain-or-close central in `_send`, JSON `send_error` |
| Task 43 board wiring | `gharbase/board.py`, `app.py`, `__main__.py` (`--public-dir`), dashboard board render, `tools/build_public.py`, `tests/test_board_task43.py` | 3-way merges; placeholder deleted, unavailable-with-nulls on missing/corrupt source |
| Task 48 weekly public set | `public/ledger.jsonl` + `open-books.jsonl` (through Task 40), `public/reports/`, `tools/generate_public.py` | Task 48 seed supersedes Task 43's ledger seed (see decision 3); generator adapted in-repo |
| Task 44 rehearsal doc fixes | `CONTRIBUTING.md`, `SECURITY.md`, `templates/README.md`, `docs/hi/02-backup.md`, SDK READMEs, `tools/README.md`, `README.md` | copy where v2 had not diverged, 3-way merge where it had |
| Task 45 contact pack | `docs/contact-routes/` (8 files) + pointers in `SECURITY.md`/`CODE_OF_CONDUCT.md` | draft only; no address invented, activation still owner-gated |
| Task 46 release pack | `CHANGELOG.md`, `VERSIONING.md`, `docs/RELEASE-NOTES-v0.3.0-DRAFT.md`, `docs/hi/07-upgrade.md`, `docs/RELEASE-PACK-README.md` | draft only; no release, version label unchanged |
| Task 37 dashboard QA | `tests/qa_dashboard_http.py` | shipped in-repo, board/message_hi checks updated to current truth |

## Conflict / integration decisions

1. **`app.py` (v2 + Task 42 + Task 43).** Signature union
   (`rate_rules`/`trusted_proxy`/`allowed_hosts`/
   `max_backup_upload_bytes`/`public_dir`); `_fail` keeps Task 33
   headers with Task 42's central drain-or-close (old `>=413` close
   deleted); `_dispatch` sets both the audit context and
   `_pending_body` tracking.
2. **Backup-upload streaming keeps `_pending_body` truthful.**
   Task 38's `_read_upload_to_tempfile` bypasses `_read_body`, so on
   the merged tree it now records full length → remaining → 0/None.
   Without this, a successful restore upload would leave the full
   length "unread" and `_send` would drain/close a healthy connection.
3. **One ledger seed wins: Task 48's.** Task 43 appended Tasks 25–40
   onto the Task 25 seed (Wave 1 uncategorised); Task 48 re-seeded
   Tasks 1–40 categorised with failure clauses in briefs. Shipping
   both was impossible (divergent hash chains); Task 48's is canonical
   per its merge notes, and `test_board_task43.py` was adapted to it
   (48 passed, 0 uncategorised). Pre-launch re-seed; corrections-only
   from here.
4. **Wave 6 recorded as ASSIGNED + PASS.** Tasks 41–48 appended via
   `ledger.append_entry` from the boss verdicts in `WAVE6-REPORT.md`
   (16 entries, ledger now 56 entries, head `6d05121042a8`), each PASS
   noting the assignment predates the entry. Categories follow seed
   precedent (merge/release = Deploy/ops, board = Dashboard, contact/
   release docs = Docs, load smoke = Tests/audits, weekly = Core).
   Board regenerated: **48/10,000 · 0 users · Revenue ₹0 · Cost ₹0**.
5. **One canonical generator.** `tools/generate_public.py` renders
   BOARD + LEDGER (via `build_public.generate`, money derived from
   books, typed values refused) + OPEN-BOOKS + weekly report, so
   `generate_public --check` and `build_public --check` agree.
   Weekly Report #1 regenerated through Wave 6 (same ISO week).
6. **Scanner union, no allowlist widening.** v2 scanner (Task 26/36)
   + Task 43 mobile-in-hash skip + Task 48 card-in-hash skip, unified
   behind one `_inside_hex_token` (bare digits inside a ≥32-char hex
   token containing a hex letter; standalone/spaced/dashed still
   block; all-digit tokens never exempt). `scanner.py --help` added
   (Task 44 carry item). Two new fixture findings in merged tests
   resolved by runtime assembly, as at Task 41.
7. **Conformance GAPs are now regression assertions.** Keep-alive
   poisoning prints FIXED and `message_hi` NOW PRESENT; either
   regressing fails the run. The JS SDK's per-request
   `Connection: close` workaround (Task 35) is dropped.
8. **Claims checker covers the whole tree.** `docs/hi/check_claims.py`
   accepts file/dir args (same 65-pattern ban list); one contact-pack
   file that quoted banned phrases inside a negation was paraphrased.
   Whole tree: 44 docs, 0 hits.
9. **CI extended** with dashboard live QA, generate verify/check, and
   whole-tree claims. Every step run locally green; first real GitHub
   Actions run still owed (no repo exists).
10. **Docs truth pass.** README/LAUNCH-GATE/tools README rewritten to
    v3 reality (generated board, keep-alive fixed, load-smoke caveats,
    contact/release packs prepared-not-activated). Launch gate:
    **NOT PASSED** (13 boxes ticked, 19 open by this file's count).

## Verification (all run locally on this tree, 2026-12-27)

| Suite | Result |
|---|---|
| App + module tests (`tests/`) | **231/231 OK** (209 v2 + 13 board + 9 keep-alive) |
| Dashboard static checks | ALL STATIC CHECKS PASSED; `node --check` OK |
| Dashboard live QA (`tests/qa_dashboard_http.py`) | **72/72 PASS** |
| Transparency tools tests (`tools/tests/`) | **104/104 OK** |
| Python SDK unit | **19/19 OK** |
| JS SDK unit | **32/32 pass** |
| SDK live conformance vs this server | **Python 56/56, JS 55/55**; GAP keep-alive **FIXED**, GAP message_hi **NOW PRESENT** |
| Templates validator | ALL VALID, 3 templates |
| Forbidden-claims check (whole tree) | PASS, 0 phrases in 44 docs, 65 patterns |
| Generate verify / check | OK, ledger 56 entries head `6d05121042a8`, board 48/10,000 |
| Ledger verify / generated-files check | OK, 56 entries, 48/10000 |
| Open-books verify | OK, 1 entry, revenue ₹0 · cost ₹0 · users 0 |
| Pilot tests + demo | **11/11 OK**; `pilot/demo.py` PASS end to end |
| Scanner / scanner `--no-exemptions` | **clean, exit 0 both** |

No red suite. Two merge-introduced test failures were found and fixed
during verification (scanner fixture shapes in merged tests; a header
assembly precedence bug in the keep-alive test edit); the final full
run above is green.

## Remaining launch blockers (see LAUNCH-GATE.md)

Identity under Kunal650 verified live (owner's one login step), repo
name + commit author + copyright holder confirmation, official IP
India trademark check for GharBase, contact-route activation (owner
email decision + enable private vulnerability reporting), privacy
page, decision-log generator sync, boss clean-clone re-run of this
merged tree, first GitHub Actions run, git-history scan once a repo
exists, launch decision entry. Launch gate: **NOT PASSED**.
