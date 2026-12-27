# Task 174 — Browser QA2: MFA / files / backup / keys / board

Date: 2026-12-27 · Tree: canonical **v17** copy in `repo/`
(`wave21/task161-merge-v17/repo`, board 144/10,000 · 0 users · ₹0/₹0 ·
Blocked: 1) — newest canonical available at run time; Wave 22 merge v18
was still in flight in parallel. Nothing pushed/spent; fake data only,
localhost only; QA data dir + browser profile deleted after the run;
secret-reveal screenshots deleted, never shared.

## Method

`qa_browser2.py` — Python stdlib only, CDP driver reused from Task 168.
Real server (`python3 -m gharbase serve`, fresh data dir), locally cached
headless Chromium, real mouse clicks + typing, file inputs set via CDP
`DOM.setFileInputFiles`, `confirm()` auto-accepted + recorded, console /
exception capture. Screenshots in the task folder only, not merged into canonical tree (9 PNGs kept there). Script merged into canonical v19 at Task 177 as `tools/browser-qa/qa_browser2.py`.

## Result: 44/44 checks PASS, exit 0

1. **Board logged out** — 144 shown, users/revenue/cost zeros visible,
   categories render; keys/account nav hidden (tables/files/backup nav
   is public by design in the HTML).
2. **Setup UI** — first admin created; keys/account nav appear.
3. **API keys** — read scope added, key revealed once, hide clears it,
   list shows name without raw secret, revoke (confirm dialog recorded)
   → "बंद कर दी गई" state.
4. **Files** — Hindi `.txt` uploaded + listed, preview opens/closes,
   `.exe` upload refused with Hindi error and not listed.
5. **Backup** — plain backup labelled "encrypted नहीं", create + list,
   schedule save status, restore-verify on the created zip shows Hindi
   summary (files/size/date); actual restore not run in browser.
6. **MFA** — enrol (password) → secret revealed once → hide clears →
   confirm with live TOTP → recovery codes revealed once → hide clears →
   disable form visible (MFA on).
7. **MFA login** — logout, password alone → challenge form, no session
   nav; wrong code refused; **recovery code logs in**; logout again,
   fresh-window **TOTP code logs in**.
8. **Mobile 390px** — account/files/backup zero horizontal overflow.
9. **Console** — no JS errors/exceptions (3 expected HTTP-refusal log
   lines counted separately).

## Bugs found

**None in the product; repo tree is byte-identical to canonical v17**
(diff clean apart from `__pycache__`). Two first-run failures were
QA-script expectations, fixed and re-run green:

- Files/backup nav is intentionally public; only keys/account (and
  jobs/reports/webhooks) hide logged out.
- Reusing the confirm TOTP code in the same 30s window at login is
  replay-refused by design (`last_counter`), with a clear Hindi error
  ("नया code डालो, या recovery code इस्तेमाल करो"). Script now tests
  recovery-code login plus fresh-window TOTP login.

Minor observation, not a bug: `.exe` refusal error is generic
("भरी गई जानकारी सही नहीं है।") rather than naming the file-type rule.

Scanner `--no-exemptions` clean on repo + script + results (binary
screenshots excluded — scanner false-positives on PNG bytes); claim
check 0/110 docs.

## Honest limits

- Headless Chromium on this VM only — real phone / screen-reader tests
  still owed; no accessibility claim.
- Board UI failure cards (Task 167) are not in v17, so not clicked here;
  they land with merge v18 and need a browser pass after that.
- Restore was verify-only in browser; full restore click-through owed.
- Encrypted backup UI not exercised (libsodium availability dependent).

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave22/task174-browser2
python3 qa_browser2.py   # 44/44, exit 0; rewrites screenshots + results.json
```

Note: re-running regenerates `02/08/09-*-REDACT.png` with that run's
throwaway key/secret/recovery codes visible — delete them again before
sharing, and delete `data-qa/` + `chrome-profile/`.
