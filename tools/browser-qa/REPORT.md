# Task 168 — Browser click-through QA (headless Chromium)

Date: 2026-12-27 · Tree: canonical **v17** copy in `repo/`
(`wave21/task161-merge-v17/repo`, board 144/10,000 · 0 users · ₹0/₹0 ·
Blocked: 1). Nothing pushed/spent; fake data only, localhost only,
QA data dir + browser profile deleted after the run.

## Method

`qa_browser.py` — Python stdlib only. It starts the real server
(`python3 -m gharbase serve`, fresh data dir), launches the locally
cached headless Chromium (Chrome for Testing 161) and drives it over
CDP with **real mouse clicks and typing** (Input.dispatchMouseEvent /
insertText), not DOM shortcuts. `confirm()` dialogs are auto-accepted
via CDP and recorded. Console errors and page exceptions are captured.
Screenshots in `screenshots/ (task folder only, not merged into canonical tree)` (11 PNGs; the webhook secret in
`08-webhook-created.png` is redacted — it was a throwaway QA-server
secret and that data dir is deleted).

## Result: 35/35 checks PASS, exit 0

1. **Board logged out** — real count 144 shown; F1 regression holds
   (logout button hidden before login); admin nav (webhooks/reports)
   hidden.
2. **Setup UI** — first admin created through the form with the
   console setup token; admin nav + logout appear; user label shows
   the admin email.
3. **Tables UI** — `grahak` created; `orders` created with a
   `reference` column (reference fields appear on type change) plus a
   second column.
4. **Rows + picker** — Hindi row added; reference picker lists
   "राम कुमार (#1)"; order row saved with the reference.
5. **Force-delete UI (Task 156)** — admin sees the standalone
   ज़बरदस्ती मिटाओ button; normal delete of the referenced grahak row
   is refused (409), the force offer dialog appears, then warning +
   final confirmation (4 dialogs total, all recorded in
   `results.json`); row deleted; flash reports exactly
   "1 जुड़े संबंध खाली हुए (orders)। Audit log में दर्ज है।"
6. **Webhooks UI (Task 149)** — private URL `https://127.0.0.1/hook`
   refused with Hindi error ("Webhook किसी private/local address पर
   नहीं जाएगा…"); public https webhook created disabled, signing
   secret revealed once, hide clears the field, list shows the masked
   host and no secret.
7. **Reports UI (Task 150)** — "अभी एक रिपोर्ट बनाओ" generates a
   report; aggregate cards render (2 tables, 1 row after force-delete);
   history entry opens the full Hindi text; weekday select is
   disabled for daily cadence (visible in screenshot).
8. **Mobile 390px** — board and webhooks have zero horizontal
   overflow; nav wraps cleanly.
9. **Logout → login** — admin nav hides on logout; login again works.
10. **Console** — no JS console errors or page exceptions. Three
    expected HTTP-refusal resource log lines (401 logged-out `me`,
    409 restrict, 400 SSRF) are counted separately, not hidden.

## Bugs found

**None in the product.** Two failures in the first run were QA-script
errors, fixed in the script and re-run green: rows route is
`#/table/<name>` (singular), and the first input in the row form is
the picker search box, not the item field. An earlier run against
canonical v16 also correctly showed force-delete UI absent there —
it landed in v17 (Task 156 merge), which is the tree tested here.

Visual inspection of screenshots: Hindi rendering, cards, nav,
secret-reveal, reports aggregates and mobile layout all clean. No
layout bug seen.

## Honest limits

- Headless Chromium on this VM only — **real phone and screen-reader
  (NVDA/VoiceOver/TalkBack) tests still owed**; no accessibility
  claim is made from this run.
- Webhook was created **disabled**; no delivery was attempted and no
  external call was made. Live receiver/DNS/TLS still owed at pilot.
- Dialogs were auto-accepted by CDP; a human reading each Hindi
  warning is not simulated.
- MFA enrol/login, files upload, backup/restore and API-keys UI were
  not clicked in this run (covered by HTTP QA suites; browser pass
  focused on webhook/reports/force per brief).

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave21/task168-browser-qa
python3 qa_browser.py   # 35/35, exit 0; rewrites screenshots + results.json
```

Note: re-running regenerates `08-webhook-created.png` with that run's
throwaway secret visible — redact/delete it again before sharing.
