# v0.3.0 tag checklist — DO NOT TAG YET

Prepared 2026-12-27 (Task 176, Wave 22); refreshed 2026-12-28
(Task 328, Wave 41; synced at Task 645 merge) on canonical v107 (board 422/10,000 · 0 users ·
Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 24, after padding-audit
de-counts).
**No tag and no GitHub Release were created by this task.**
This checklist is the gate the boss/owner runs at tag time;
every box must be honestly ticked on the exact tree being tagged,
otherwise the ledger records BLOCKED and no tag is made.

## Identity and name

- [x] Repo live under verified identity: https://github.com/Kunal650/gharbase
      (owner instruction 2026-12-27; author Kunal Kumar Roshan with
      GitHub noreply email, verified before first push).
- [x] `LICENSE` copyright line confirmed as in repo (MIT, 2026 Kunal650);
      docs CC BY 4.0 (`LICENSE-DOCS`).
- [ ] Official IP India trademark/registry check for GharBase,
      Class 9/42 — still owed. Never shorten to "GBase".
- [ ] Domain/package/social handles checked at creation time if
      pursued; nothing bought/registered without owner approval.

## Contact routes

- [x] GitHub private vulnerability reporting enabled (2026-12-27).
- [ ] Dedicated project/contact email designated by owner —
      do not invent an address.
- [ ] Dedicated private code-of-conduct reporting email — still owed.

## Tree verification (exact tree to be tagged)

- [ ] Boss clean-clone of the final merged tree, stranger flow
      recorded (setup → login → table → row → upload → realtime →
      backup → restore → login).
- [ ] Full suites green on that exact tree: app, dashboard static,
      live QA, tools, pilot, SDK conformance; counts pasted into
      release notes from that run, not copied from an older tree.
- [ ] `python3 tools/generate_public.py --verify` OK and board
      numbers in release notes refreshed from generated
      `public/BOARD.md` (never hand-typed).
- [ ] Secret/PII scanner clean incl. `--no-exemptions` on tracked
      files on the exact tagged tree (formal git-history scan is
      recorded: 27/27 commits clean, Task 295; re-scan any commits
      added since).
- [ ] Forbidden-claims check 0 hits on the whole tree.
- [ ] GitHub Actions green on the exact commit to be tagged
      (an earlier green run on an older tree does not count).
- [ ] Version labels single-source: app `0.3.0`
      (`gharbase/__init__.py`), JS/Python SDKs `0.2.0`,
      Dart/Go/PHP/Ruby SDKs `0.1.0` (compile owed — stated in notes).

## Honesty gates

- [ ] Task 100 public MVP demo gate re-run; it is BLOCKED
      (17/24 criteria at Task 295) until criteria actually pass.
      A v0.3.0 tag must not imply the gate passed if it has not.
- [ ] Real-phone and screen-reader tests done, or their absence
      stated plainly in the release notes.
- [ ] Dart/Go/PHP/Ruby compile+run on real toolchains (a green CI
      compile run on the exact tagged tree counts), or stated as owed.
- [ ] Launch decision recorded as a new decision-log entry.
- [ ] Known issues / limits section current (plain backup not
      encrypted, single process/machine, no pilot yet, users 0).

## Tag mechanics (only after every box above)

- [ ] Annotated tag `v0.3.0` on the verified commit; tag message
      carries board line (passed/10,000 · users · ₹ revenue/cost).
- [ ] GitHub Release notes = finalised
      `docs/RELEASE-NOTES-v0.3.0-DRAFT.md` with DRAFT banner removed
      in the same commit that is tagged.
- [ ] CHANGELOG `[0.3.0]` section dated and promoted from
      "label applied, NOT released" only in that tagged commit.
- [ ] No package-registry publish (npm/PyPI/pub.dev) without a
      separate owner decision; SDKs ship in-repo for v0.3.0.
- [ ] Post-tag: verify tag/release pages show correct identity,
      board numbers, and licence; record result in ledger.
