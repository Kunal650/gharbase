# GharBase Contributor Pack — Task 72, refreshed Task 175

The repo is public: https://github.com/Kunal650/gharbase (owner
instruction 2026-12-27). Public is not a production release — the
launch gate (`LAUNCH-GATE.md`) has not fully passed, no release/tag
exists, and real user data does not belong on a dev instance.

Honest status (2026-12-28, canonical v35 tree): board generated
239/10,000 tasks passed, 0 users, revenue ₹0, cost ₹0, Blocked 1
(Task 100). Live numbers always come from `public/BOARD.md`, never
from this page. Early build: it runs and is tested, but do not put
real data on it yet, and do not expose it to the internet.

## Files

- `DEV-SETUP.md` — developer setup, English (no paid tools, offline).
- `DEV-SETUP-hi.md` — वही जानकारी देवनागरी हिंदी में।
- `ARCHITECTURE-MAP.md` — newcomer map of the canonical tree: where
  things live, what talks to what, where not to touch without care.
- `GOOD-FIRST-ISSUES.md` — v2: 10 small, real tasks from current
  stated gaps (closed v1 gaps retired visibly), each with an
  acceptance check a reviewer can re-run.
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
