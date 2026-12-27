# Pull request checklist — GharBase

Copy this into every pull request and tick honestly. An unticked box
with a stated reason is fine; a ticked box that is not true is a
REJECT. The reviewer re-runs your checks — write them so a stranger
can.

## What and why

- [ ] One checkable outcome, stated in one or two lines: what will
      exist, and how a reviewer verifies it.
- [ ] Linked issue or ledger task, or "small fix, no issue" stated.
- [ ] "What this does not do" section filled in — limits named, not
      hidden. If it touches a stated honest limit, say which one
      moves and which stay.

## Tests

- [ ] New behaviour has a test a stranger can run from a clean clone,
      no secret and no private file. Bug fixes include a
      failing-then-passing test where practical.
- [ ] Nearest suite run, exact command and result pasted.
- [ ] Full stranger check run before review (README "How to verify
      us" block): app tests, dashboard static + live QA, tools tests,
      pilot tests, generator verify/check, scanner, templates,
      claims, SDK conformance + unit tests. Paste results, including
      anything red and why.
- [ ] Fake data only in tests and fixtures, labelled fake.

## Claims and docs

- [ ] No marketing claim the code and tests do not prove. No invented
      user, revenue, star, or performance numbers; no comparison we
      cannot source; no feature implied before it passes tests.
- [ ] `python3 docs/hi/check_claims.py .` passes on the changed tree.
- [ ] Docs updated in the same change when behaviour or limits move,
      Hindi first for user-facing text; error messages trilingual
      (Devanagari, Hinglish, English).
- [ ] README honest lists ("What works today" / "What is not built
      yet") still true after this change.

## Scanner and secrets

- [ ] `python3 tools/scanner.py --no-exemptions .` clean on the tree.
- [ ] No passwords, tokens, keys, `.env` files, personal data, or
      real user data in code, tests, commits, or screenshots.
- [ ] No new scanner exemption added to make a finding disappear;
      fix the value or assemble fixtures at runtime instead.

## Ledger honesty

- [ ] Generated files (`public/BOARD.md`, `LEDGER.md`,
      `OPEN-BOOKS.md`, `DECISIONS.md`, weekly reports) not
      hand-edited; JSONL changed only through the tools, then
      regenerated, `--check` green.
- [ ] No number typed into docs that should be derived from the
      ledger or open books.
- [ ] Failures and corrections stay visible: a revert or a wrong
      claim gets a new entry explaining what changed, never a silent
      rewrite. No force-push (the one exception, removing a leaked
      credential or personal data, is itself logged).
- [ ] This change does not count itself toward the 10,000. Only a
      boss PASS in the ledger counts a task.

## Security-sensitive changes (auth, sessions, uploads, permissions,
rate limits, backup/restore, crypto)

- [ ] Deny-by-default preserved; owner filtering still in the query
      layer; paths jailed; tokens hashed; no default credentials.
- [ ] Cryptography not hand-rolled; any new dependency has a licence
      check and a public note before it lands.
- [ ] A denial test proves the refusal (unauthenticated, cross-owner,
      CSRF/Origin mismatch, tampered file), not only the happy path.
- [ ] Vulnerability details are not in this PR or a public issue;
      `SECURITY.md` route used instead.
