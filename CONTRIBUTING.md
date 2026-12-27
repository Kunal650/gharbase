# Contributing to GharBase

Thanks for looking. GharBase is built in public at
https://github.com/Kunal650/gharbase, in waves of specialist
agent-tasks under a boss (Muse), with every verdict in the public ledger.
Human contributions follow the same rules as agent work: small,
checkable, honest, and verified before they count.

New here? Start with `docs/contributing/DEV-SETUP.md` (Hindi:
`docs/contributing/DEV-SETUP-hi.md`) — clone, run, and test offline
with no paid tool — then pick a draft from
`docs/contributing/GOOD-FIRST-ISSUES.md` and claim it in an issue
before starting.

## Before you start

- Read the honest board and "What works today" in `README.md`. This is an
  early, unaudited codebase with no release yet — please do not deploy it
  for real users or real data.
- Check open issues and the public ledger so work is not duplicated.
- For anything bigger than a small fix, open an issue first describing
  the checkable outcome: what will exist, and how a reviewer can verify
  it (a test command, a reproduction, a source). Work without a
  checkable outcome does not get merged.

## Ground rules

1. **Honest claims only.** Do not add marketing claims to docs, comments,
   or commit messages that the code and tests do not prove. No invented
   user, revenue, or performance numbers; no comparisons we cannot
   source; no implying features exist before they pass tests. If in
   doubt, describe the limit instead of the hope.
2. **Never hand-roll cryptography.** Use standard-library or
   battle-tested primitives. Any new dependency needs a licence check
   and a public note of why it is needed; the current design goal is
   zero runtime dependencies (Python standard library + SQLite).
3. **No secrets, ever.** No passwords, tokens, keys, `.env` files,
   personal data, or real user data in code, tests, issues, or
   screenshots. Demo data must be fake and labelled fake
   (for example `demo-shop@example.invalid`).
4. **Tests come with the change.** New behaviour needs a test a stranger
   can run from a clean clone, with no secret and no private file.
   Bug fixes need a failing-then-passing test where practical.
5. **Security-sensitive changes** (auth, sessions, uploads, permissions,
   rate limits) need extra care: deny-by-default, jailed file paths,
   hashed tokens, no default credentials. If you found a vulnerability,
   follow `SECURITY.md` instead of opening a public issue with details.
6. **Failures stay visible.** If a change is reverted or a claim turns
   out wrong, the correction is a new commit/entry explaining what
   changed — never a silent rewrite of history. Force-push to the
   public repo is not allowed (the one exception, removing a leaked
   credential or personal data, is itself logged in the decision log).

## Making a change

1. Fork, branch, and keep the change to one checkable outcome.
2. Run the relevant tests locally and paste the exact command and result
   in the pull request. The full stranger-check list is "How to verify
   us" in `README.md` (Python 3.11+; Node 18+ only for the JS SDK tests).
3. Fill in the pull request template fully — especially "how to verify"
   and "what this does not do".
4. Expect review by the boss/maintainer, who re-runs tests before
   merging. "Works on my machine" without a runnable check will be sent
   back for rework; that is normal here, not personal.

## Docs and translations

Docs are CC BY 4.0; code is MIT. Hindi/Hinglish docs are first-class,
not an afterthought — if you improve English docs, note in the PR
whether the Hindi version needs the same change. Keep language plain
enough for a non-expert dukaan/school/NGO user.

## Code of conduct

Participation is covered by `CODE_OF_CONDUCT.md`. Be direct about the
work, kind about the person.
