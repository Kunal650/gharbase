# Transparency Ledger Tooling (GharBase)

Built as Wave 2 Task 9 of 10,000 · Boss: Muse · Python stdlib only, zero
dependencies. Merged into this repo at Task 25 assembly; the ledger it
generates lives in `../public/`.

## What it does

- **`ledger.py`** — append-only JSONL ledger, one entry per event:
  `ASSIGNED / DELIVERED / PASS / REWORK / REJECT / BLOCKED / CORRECTION`.
  Each entry is SHA-256 hash-chained to the previous one (`prev_hash` +
  `hash` over canonical JSON), so editing, deleting, or reordering any line
  breaks verification. Task state and all counts are *folded* from entries,
  never stored. A task counts exactly once (second standing PASS is
  rejected); a `CORRECTION` entry referencing the entry it fixes can revise
  a verdict and move the passed count **down**. Appending onto a tampered
  ledger is refused. Entry text is secret/PII-scanned before append.
- **`build_public.py`** — generates `LEDGER.md` + `BOARD.md` from
  `ledger.jsonl` + `open-books.jsonl` (users/revenue/cost derived from
  the books via `gharbase/board.py`, the same folding behind
  `GET /api/v1/board`; typed `--users/--revenue-inr/--cost-inr` values
  are refused). No number is hand-typed; output is deterministic
  (Updated = latest entry date, not wall clock). `--verify` checks
  chain + scanner + semantics and writes nothing; `--check`
  regenerates in memory and fails if the files on disk differ
  (hand-edit detector for CI).
- **`scanner.py`** — secret/PII pattern scanner (known key/token shapes,
  private-key blocks, credential assignments, connection strings, JWT,
  PAN/Aadhaar/mobile/UPI/email shapes, Luhn-checked card numbers,
  high-entropy tokens; pure-hex SHA/git hashes exempt). Findings are
  reported redacted — the full value is never printed. Exit 1 blocks.
  Honest limit: pattern scanning catches known shapes, not every secret;
  it is one gate, not proof of cleanliness.
  Task 26 hardening (audit H3 + M1), integrated at Task 36: a
  `scan-allow:` marker exempts only ONE named pattern on ONE line, only
  matches before the marker, only with a recorded >= 3-word reason, and
  file scans honour it only in docs/test files — production code, JSON
  and JSONL can never exempt themselves; `--no-exemptions` disables it
  everywhere. Ledger entries are scanned per-field with exemptions
  disabled, so entry text can never exempt an entry. Fixture false
  positives use an exact-value allowlist (example-domain emails, exact
  labelled demo phones, exact fixture credential values, each with a
  recorded reason in `scanner.py`) that applies only to
  email/mobile/credential-assignment and can never hide a key/token
  shape. Task 36 result: this whole tree scans clean, including with
  `--no-exemptions` (was 23 findings at Task 25, all verified fake).
- **`generate_public.py`** — the canonical generator (Task 48, merged
  in-repo at Task 49): renders `BOARD.md`, `LEDGER.md`, `OPEN-BOOKS.md`,
  `DECISIONS.md`, `HEAD-ANCHORS.json` and the weekly report
  (`public/reports/<ISO>.md`) from the JSONL sources, validating every
  hash chain first. `--verify` also checks the shipped head anchors
  match; `--check` fails on any hand-edited/stale output. `build_public.py`
  remains the BOARD+LEDGER renderer it builds on.
- **Seeding note** — `../public/ledger.jsonl` holds Tasks 1–40 as
  seeded PASS events only (Task 48 re-seed from boss wave reports; no
  ASSIGNED/DELIVERED history invented, each entry says so, all carry
  locked-decomposition categories), then Wave 6 Tasks 41–48 as
  ASSIGNED + PASS appended at the Task 49 merge from boss verdicts.
  Seed scripts are not shipped: from here, fixes are CORRECTION
  entries, never re-seeds. `../public/open-books.jsonl` (Task 32
  opening entry: revenue ₹0, cost ₹0, users 0) is the only source for
  board users/revenue/cost.

- **`decisions.py`** — generates `../public/DECISIONS.md` from
  `../public/decisions.jsonl` (Task 55; before that the pair was
  hand-synced and the .md had grown richer than the .jsonl — the JSONL
  now carries the full text and is the single source of truth).
  Validation: sequential `D-0001…` ids with no gaps, dates never going
  backwards, exact field set, `boss: "Muse"` only, and every text field
  secret/PII-scanned with exemptions disabled. `--verify` validates and
  writes nothing; `--check` fails if the generated file was hand-edited.
  Since Task 78 (audit2 M8/M9) entries are hash-chained like the ledger
  (the shipped 9 were sealed once by `--migrate`, content preserved;
  appends go through `append_decision`), entry text is Markdown-escaped
  on render, and `generate_public.py` generates/checks `DECISIONS.md`
  plus `HEAD-ANCHORS.json` (audit2 M10: anchors detect tail truncation
  or whole-chain rewrite only against a previously committed copy).

## Boss re-run (from the repo root)

```sh
python3 -m unittest discover -s tools/tests -v    # full suite
python3 tools/generate_public.py --verify
python3 tools/generate_public.py --check
python3 tools/build_public.py --ledger public/ledger.jsonl --verify
python3 tools/build_public.py --ledger public/ledger.jsonl --out-dir public --check
python3 tools/scanner.py .                        # scan the whole tree (--help for usage; exit 0 clean / 1 findings / 2 usage error)
python3 tools/scanner.py --no-exemptions .        # launch-gate mode
python3 tools/decisions.py --decisions public/decisions.jsonl --verify
python3 tools/decisions.py --decisions public/decisions.jsonl --out public/DECISIONS.md --check
```

CI (`.github/workflows/ci.yml`, Task 36, extended Tasks 41+49) runs the
app/module, dashboard (static + live QA), tools, pilot and SDK tests,
SDK live conformance, the templates validator, the whole-tree claims
check, generate/ledger/books verify + generated-files check, and this
scanner (including `--no-exemptions`) on every push and pull request. No install step, no secrets needed (zero
dependencies). The repository is live at
https://github.com/Kunal650/gharbase, so this workflow runs on
GitHub Actions on push and pull request; check the Actions tab for
the current run status rather than trusting this file.

Regenerate after appending entries (append via `ledger.append_entry` only):

```sh
python3 tools/generate_public.py
```

## Open books + weekly report (Task 32, merged Task 41)

- **`chain.py`** — hash-chain primitives shared by books/report/board.
- **`open_books.py`** — append-only open-books ledger (`../public/open-books.jsonl`):
  allowlist schema, anonymised counterparties only, PII scanner blocks
  PAN/Aadhaar/mobile/UPI/email/card shapes from ever entering, cost
  entries require owner approval, corrections are new entries.
  CLI: `init` / `append` / `verify` / `totals` / `render`.
  `../public/OPEN-BOOKS.md` is generated from it — do not hand-edit.
- **`task_ledger.py`** — folds `../public/ledger.jsonl` with ledger semantics.
- **`board.py`** — honest-board renderer whose users/revenue/cost come
  from open-books data or nowhere (no such parameters exist). Wiring it
  as the board generator is Wave 6 Task 43; until then `build_public.py`
  still generates `BOARD.md`/`LEDGER.md` from the ledger snapshot.
- **`weekly_report.py`** — weekly public report generator: verdict
  counts, failures with reasons, money (week + cumulative), users,
  corrections, next wave. Zero hand-typed numbers. First real report:
  Wave 6 Task 48.

```sh
python3 tools/open_books.py verify --books public/open-books.jsonl
python3 tools/open_books.py totals --books public/open-books.jsonl
```

Users/revenue/cost are sourced from open-books data, never typed from
memory; today they are 0 / ₹0 / ₹0.

## Entry schema (summary)

Required: `task_id` 1–10000, `event`, `date_ist` (YYYY-MM-DD), `wave`,
`attempt`, `boss: "Muse"` (workers never self-pass). `ASSIGNED` also
requires `role`, `brief` (≤280 chars, checkable), `category` (locked
11-category decomposition). `DELIVERED`/`PASS` require `artifact`.
`REWORK`/`REJECT`/`BLOCKED`/`CORRECTION` require a specific `reason`.
`CORRECTION` requires `corrects` (existing same-task `entry_id`) and may set
`revised_verdict`. `seq`/`entry_id`/`prev_hash`/`hash` are assigned by
`append_entry` — callers cannot forge them.
