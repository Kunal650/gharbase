# Task 385 — Browser QA14: Audit11 Lows surface on canonical v43 (Wave 48)

Nothing pushed/published/spent. Not self-PASSed; boss verification
owed. Headless Chromium via CDP, stdlib only, real UI
clicks/typing, fake data, localhost only.

## Scope

Canonical v43 copy (`repo/`, product code diff-identical to
`wave47/task371-merge-v43/repo` — only `__pycache__` artefact
differs; board **288/10,000 · 0 users · ₹0/₹0 · Blocked 1 ·
Rejected 17**). New surface since QA13: Audit11 Lows canonical
in v43 — Devanagari admin-password header step-up via
`X-Admin-Password-B64` (auth L3), text active-HTML upload
refusal (data L4), PDF auto-action upload refusal (data L2).

**Result: 26/26 checks passed, exit 0, no product bug found.**
Harness `qa_browser14.py`, `results.json`, screenshots
`screenshots/` (5; download-dialog screenshot visually verified).

First run was 23/26: board data had not loaded within the 20s
wait under parallel Wave 48 shared-VM load (cards still "–",
screenshot verified). Harness board wait raised to 60s and
re-run passed 26/26 — harness timing, not a product bug; no
check weakened (same 288/valuetext/zeros assertions).

## Verified in real Chromium

- **Board canonical**: logged-out passed=288, progressbar
  `aria-valuetext` exactly "2.88% (288 / 10000)"; zeros/failures
  visible (0 users, rejected 17, blocked 1).
- **Devanagari admin (auth L3)**: admin created via setup UI
  with a Devanagari passphrase; password+token cleared.
- **Backup download step-up (header path)**: backup created via
  UI; download confirm + masked dialog; cancel → no blob;
  wrong password → refused, no blob, no `#/login` bounce;
  correct Devanagari password → backup blob downloaded
  (7,170 bytes) — the B64 header carries what a plain Latin-1
  header cannot.
- **Mechanism proof (page-context fetch)**: plain
  `X-Admin-Password` with the Devanagari password throws
  `TypeError` in fetch (unconstructable); `X-Admin-Password-B64`
  form returns 200 with the same byte count; malformed B64
  header refused 401.
- **Active-HTML text (data L4)**: iframe markdown and
  `javascript:`-link markdown uploads refused via real upload
  UI (Hindi error in place, files not listed); legit markdown
  (https link + `<details>`) uploaded and listed.
- **PDF auto-action (data L2)**: PDF with `/AA` URI action
  refused via upload UI, not listed.
- **Mobile 390px**: files view no h-overflow.
- Zero `window.prompt` (3 native confirms for download, expected);
  console errors zero.

## Supporting (worker-run)

- Dashboard static: **ALL STATIC CHECKS PASSED**
- `node --check` app.js OK
- Scanner `--no-exemptions` clean
- Claims **0 forbidden / 303 docs**
- Repo copy product-identical to canonical v43 (untouched)

## Honest limits

- Restore-upload B64 header path not re-exercised here (same
  helper/header as download; QA7 covered restore shape with an
  ASCII password). Encrypted-backup password header likewise.
- Other Audit11 Lows (eviction bucket, jobs-route judgement,
  duplicate headers, zip/OOXML part contents, delete visible
  count, surrogate/DAG/dead-letter/backup-verify) have no
  browser surface or were covered by Task 364 tests; not here.
- One admin; real phone/screen-reader still owed, gate C13
  open, no WCAG claim.
- Audit12 findings open in v43; not this QA's surface.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave48/task385-browser14
python3 qa_browser14.py   # 26/26, exit 0
```
