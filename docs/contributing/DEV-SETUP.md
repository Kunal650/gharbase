# Developer setup — GharBase

Everything here works offline with tools you already have. No paid
tool, account, or service is needed to build, run, or test GharBase.
Licence: MIT for code, CC BY 4.0 for docs.

## What you need

- Python 3.11 or newer (standard library only — there is no install
  step and no dependency file to fetch).
- Node 18+ only if you want to run the JavaScript SDK tests. The
  server and dashboard do not need Node.
- Git.

Check your versions:

```bash
python3 --version
node --version   # optional, JS SDK tests only
```

## Get the code

The repo is public (owner instruction 2026-12-27). Note: public repo
is not a production release — the launch gate (`LAUNCH-GATE.md`) has
not fully passed, there is no release/tag yet, and real user data
does not belong on a dev instance.

```bash
git clone https://github.com/Kunal650/gharbase.git
cd gharbase
```

First contribution? `docs/contributing/GOOD-FIRST-ISSUES.md` lists
small tasks taken from real, stated gaps, each with an acceptance
check. Comment on the issue (or open one quoting the draft number)
before starting, so two people do not build the same thing.

## Run it

```bash
python3 -m gharbase doctor                  # checks Python/SQLite first
python3 -m gharbase serve --data ./data     # then open http://127.0.0.1:8765/
```

First run prints a one-time setup token on the local console (expires
after one hour). Use it in the dashboard setup page to create the
first admin; a strong password is required and there is no default
password. Stop the server with `Ctrl+C`. It binds `127.0.0.1` by
default — keep it that way while developing. Do not expose a dev
instance to the internet and do not put real data in it.

Fake-data demo (labelled fake, safe to delete afterwards):

```bash
python3 pilot/doctor.py
python3 pilot/demo.py
```

## Run the tests

Start with the suite nearest your change, then the full stranger
check before opening a pull request (same commands as CI and the
README "How to verify us" block):

```bash
python3 -m unittest discover -s tests -v        # app + modules end-to-end
python3 tests/test_dashboard_static.py          # dashboard static checks
python3 tests/qa_dashboard_http.py              # dashboard live QA
python3 -m unittest discover -s tools/tests -v  # ledger/generator/scanner/books
python3 -m unittest discover -s pilot/tests -v  # pilot doctor/demo loader
python3 tools/generate_public.py --verify       # both hash chains + scanners
python3 tools/generate_public.py --check        # generated files match JSONL
python3 tools/scanner.py --no-exemptions .      # secret/PII scan, launch mode
python3 templates/validate_templates.py         # templates vs real table API
python3 docs/hi/check_claims.py .               # forbidden-claims check
python3 sdk/conformance/run_conformance.py      # both SDKs vs live server
(cd sdk/js && node --test)                      # JS SDK (Node 18+)
(cd sdk/python && python3 -m unittest discover -s tests -v)
```

Paste the exact command and its result in your pull request. "Works
on my machine" without a runnable check will be sent back for rework;
that is normal here, not personal.

## Rules that bite newcomers

- Generated files (`public/BOARD.md`, `public/LEDGER.md`,
  `public/OPEN-BOOKS.md`, `public/DECISIONS.md`, weekly reports) are
  never hand-edited. Change the JSONL source through the tools, then
  regenerate; `--check` fails otherwise.
- Numbers (tasks, users, revenue, cost) are derived from data, never
  typed into docs. If a doc needs a number, link the generated board.
- No secrets, tokens, `.env` files, personal data, or real user data
  in code, tests, issues, or screenshots. Demo data must be fake and
  labelled fake (for example `demo-shop@example.invalid`).
- Cryptography is never hand-rolled: standard-library or
  battle-tested primitives only (for example `hashlib.scrypt`).
  A new dependency needs a licence check and a public note first;
  the design goal is zero runtime dependencies.
- Security-sensitive areas (auth, sessions, uploads, permissions,
  rate limits): deny-by-default, jailed paths, hashed tokens, no
  default credentials. Found a vulnerability? Follow `SECURITY.md`;
  do not open a public issue with exploit details before a fix.
- Hindi first: user-facing strings and errors are trilingual
  (Devanagari Hindi, Hinglish, English). A change that adds an
  English-only user message is incomplete.
