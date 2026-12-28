# Task 375 — Browser QA13: Audit11 Mediums surface on canonical v42 (Wave 47)

Nothing pushed/published/spent. Not self-PASSed; boss verification
owed. Headless Chromium via CDP, stdlib only, real UI
clicks/typing, fake data, localhost only.

## Scope

Canonical v42 copy (`repo/`, diff-verified identical to
`wave46/task362-merge-v42/repo`, board **281/10,000 · 0 users ·
₹0/₹0 · Blocked 1 · Rejected 17**). New surface since QA12:
Audit11 Mediums canonical in v42 — JSON depth cap (data M4),
permission-widening step-up (auth M1), namespace-prefixed OOXML
rels upload refusal (data M1).

**Result: 24/24 checks passed, exit 0, no product bug found.**
Harness `qa_browser13.py`, `results.json`, screenshots
`screenshots/` (5; deep-refused screenshot visually verified).

## Verified in real Chromium

- **Board canonical**: logged-out passed=281, progressbar
  `aria-valuetext` exactly "2.81% (281 / 10000)"; zeros/failures
  visible (0 users, rejected 17, blocked 1).
- **Setup + table via UI**: admin created (password+token cleared),
  table `qa375_items` created with `title` text + `payload` json
  columns through the real create-table form.
- **JSON depth (data M4)**: shallow `{"a":{"b":1}}` row saved and
  listed; depth-150 nested JSON row refused at write with Hindi
  error in place ("भरी गई जानकारी सही नहीं है।"), row did not
  land (still 1 row), no `#/login` bounce.
- **Permission widening (auth M1)**: no dashboard UI exists for
  table permissions, so page-context fetch with the real session
  + CSRF: widen `admin→member` without password **401**, wrong
  password **401**, correct password **200**, narrow back to
  `admin` session-only **200**, re-widen without password **401**,
  final `read_rule` = `admin`.
- **Prefixed rels (data M1)**: real file-upload UI — DOCX with
  `<r:Relationship>` external attachedTemplate refused, error
  shown, file not listed; DOCX with prefixed external hyperlink
  uploaded and listed.
- **Mobile 390px**: rows view no h-overflow.
- Zero `window.prompt`; console errors zero.

## Supporting (worker-run)

- Dashboard static: **ALL STATIC CHECKS PASSED**
- `node --check` app.js OK
- Scanner `--no-exemptions` clean
- Claims **0 forbidden / 292 docs**
- Repo copy diff-identical to canonical v42 (product code
  untouched; `__pycache__`/chrome-profile/data removed)

## Honest limits

- Permission widening has no dashboard UI; exercised via
  page-context fetch with real session/CSRF, not UI clicks. The
  race itself (spam vs narrowing) is covered by Task 356 tests,
  not re-proven here — sequential step-up shape only.
- Scan-budget weights (data M2), reference cache (data M3) and
  scanner encoding (platform M1/M2) have no browser surface;
  not covered here.
- One admin; real phone/screen-reader still owed, gate C13 open,
  no WCAG claim.
- Audit11 Lows open in v42; not this QA's surface.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave47/task375-browser13
python3 qa_browser13.py   # 24/24, exit 0
```
