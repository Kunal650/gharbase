# GharBase Contributor Pack — Task 72 of 10,000

Preparation pack only. Nothing here is published, and no public repo
exists yet (launch gate has not passed — see the canonical tree's
`LAUNCH-GATE.md`). When the repo goes public, these files move into it
(merge step, boss decision) and the clone placeholder in the setup
guides is replaced with the real URL. No URL is invented here.

Honest status at writing (2026-12-27): ledger 72/10,000 tasks passed,
0 users, revenue ₹0, cost ₹0. Canonical tree: merge v4 (board generated
56/10,000 in that tree; Wave 8 tasks 57–64 passed after it). Early
build: it runs and is tested, but do not put real data on it yet, and
do not expose it to the internet.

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
