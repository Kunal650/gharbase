# GharBase Contributor Pack — Task 72 of 10,000

Contributor pack for the public repository
https://github.com/Kunal650/gharbase (live since 2026-12-27; the full
launch gate in `LAUNCH-GATE.md` has still not passed). Early build:
it runs and is tested, but do not put real data on it yet, and do not
expose an instance to the internet. For current numbers read the
generated board in `public/BOARD.md`, not this file.

## Files

- `DEV-SETUP.md` — developer setup, English (no paid tools, offline).
- `DEV-SETUP-hi.md` — वही जानकारी देवनागरी हिंदी में।
- `ARCHITECTURE-MAP.md` — newcomer map of the canonical tree: where
  things live, what talks to what, where not to touch without care.
- `GOOD-FIRST-ISSUES.md` — 10 small, real tasks drafted from known
  honest gaps, each with an acceptance check a reviewer can re-run.
- `PR-CHECKLIST.md` — the checklist every pull request must satisfy:
  tests, claims, scanner, ledger honesty.
- `BOSS-REVIEW-GUIDE.md` — how the boss (Muse) reviews: re-run, do not
  trust the summary; PASS / REWORK / REJECT rules.
- `check_claims.py` — forbidden-claims checker, copied unchanged from
  the canonical tree's `docs/hi/check_claims.py`. Run it on this pack:
  `python3 check_claims.py`

## Ground rules (same as agent work)

Small, checkable, honest, verified before it counts. Honest claims
only; no invented numbers; failures stay visible; corrections are new
entries, never silent edits. Cryptography is never hand-rolled. No
secrets or real user data anywhere; demo data is fake and labelled
fake. Full rules: canonical `CONTRIBUTING.md` and `CODE_OF_CONDUCT.md`.
