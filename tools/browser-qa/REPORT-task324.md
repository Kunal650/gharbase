# Task 324 — Browser QA9: a11y dialog focus surface (Wave 41)

Nothing pushed/published/spent. Not self-PASSed; boss verification
owed. Headless Chromium via CDP, stdlib only, real UI
clicks/typing/keys, fake data, localhost only.

## Scope note (honest)

Canonical v36 (board **245/10,000 · 0 users · ₹0/₹0 · Blocked 1 ·
Rejected 17**) does **not** contain the Task 319 accessibility
fixes — they are in the Wave 40 Task 319 branch, merge v37
pending. Two phases, Task 271 pattern:

- **Phase A — pristine v36** (`repo/`, exact copy): **40/40**
  checks. Baseline recorded as absent-checks.
- **Phase B — merge preview** (`preview/`): v36 + Task 319
  dashboard files. `index.html`/`app.css` copied (unchanged
  v35→v36); `app.js` 3-way merged (`git merge-file`, base v35)
  **clean, 0 conflicts**. Diff vs `repo/` is exactly those 3
  dashboard files. **42/42** checks.

## Phase B verified in real Chromium

- **Dialog accessible name**: `aria-labelledby` → real
  `<label for>` matching the input id; label text = input
  aria-label (Hindi prompt); `type=password`,
  `autocomplete=current-password`, input focused on open.
- **Localised OK**: Hindi "ठीक है, आगे बढ़ो", English
  "OK, continue" after language switch; cancel localised;
  `secret-dialog` class; OK button rect does not overlap input
  rect (the QA-noted overlap is gone, screenshot-verified).
- **Keyboard**: Tab input→OK, Shift+Tab back to input; Escape
  removes dialog and focus returns to opener
  (`#webhook-submit`); cancel and wrong-password submit also
  return focus to opener; wrong step-up error in place, no
  `#/login` bounce; correct step-up creates the webhook.
- **Mobile 390px**: dialog within viewport, no h-overflow
  (screenshot-verified).
- **File preview focus**: seeded PNG (API seed only, preview
  claim is UI) — focus moves to `#file-preview-title`, img alt
  "फ़ाइल की झलक: qa324.png"; close returns focus to the preview
  button.
- **Live regions**: keys/schedules/webhooks lists, report
  `<pre>`, bottom ledger pager no longer `aria-live`; top pager
  and flash kept.
- **Progressbar**: board bar `aria-valuetext` "2.45% (245 /
  10000)".
- **Validation**: empty setup → `aria-invalid` + focus +
  `aria-describedby` merged with `error-box`; typing restores
  describedby (error-box removed).
- **Deliveries toggle**: `aria-expanded=true` +
  `aria-controls` pointing at a real panel after click.
- **Jobs table**: named keyboard scroll region
  (`tabindex=0`, `role=region`, `aria-labelledby=jobs-list-title`).
- No native `window.prompt`, wrong password not in DOM text,
  console errors zero, setup fields cleared.

## Phase A baseline (pristine v36)

All of the above absent as expected: no `aria-labelledby`,
prompt is `<p>`, hard-coded "OK" in both languages, no dialog
class, whole-list/report/bottom-pager live regions present, no
progressbar valuetext, no describedby association, preview focus
stays on the button and close drops focus to `<body>`, alt is
bare filename, no deliveries `aria-expanded`, jobs wrapper has
no tabindex/region.

**One Task 319 claim not reproduced in Chromium**: dialog
focus-drop. In pristine v36, Escape/cancel/wrong-submit all
returned focus to `#webhook-submit` anyway — native
`showModal()` restores focus to the opener on close in
Chromium even though the element is removed. Task 319's
explicit restore is therefore belt-and-braces in Chromium (and
the only restore in the non-modal fallback / other engines);
the preview-panel focus drop **was** reproduced in Phase A and
is fixed in Phase B. No product bug found in Phase B.

## Supporting (worker-run)

- Dashboard static (preview): **ALL STATIC CHECKS PASSED**
- `node --check` preview app.js OK
- Scanner `--no-exemptions` clean (preview)
- Claims **0/241 docs** (preview)
- Screenshots: `screenshots/{a,b}-1-dialog.png`,
  `{a,b}-2-mobile-dialog.png`, `{a,b}-3-file-preview.png`
  (b-1/b-2 visually verified: labelled dialog, Hindi buttons,
  no overlap)

## Honest limits

- Phase B tree is a merge preview, not canonical; merge v37
  must carry Task 319 and re-check if it conflicts.
- Real phone and screen reader (NVDA/JAWS/VoiceOver/TalkBack)
  still owed; gate C13 stays open. No WCAG conformance claim.
- Category/quota progressbar valuetext, CSV-mapping/reference
  control naming, and rendered-ledger table region were not
  browser-exercised here (static suite covers them); dialog +
  preview + jobs + board surfaces were.
- One admin, one webhook site (webhook create) for the dialog;
  other askSecret sites share the same function.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave41/task324-browser9
python3 qa_browser9.py b   # 42/42 merge preview
python3 qa_browser9.py a   # 40/40 pristine v36 baseline
```
