# Task 296 — Browser QA7: Audit8 extended step-up sites (headless Chromium)

Date: 2026-12-28 · Worker report; boss verification owed. Kuch
push/publish/spend nahi hua. Fake data, localhost only.

## Scope

Canonical **v32** copy (`repo/`, board **230/10,000 · 0 users ·
₹0/₹0 · Blocked 1 · Rejected 9**), pristine. Audit8 M1 (Task 275)
ne step-up ko destructive/exfil admin acts tak badhaya tha; QA6
(Task 280) ne purane 6 sites chalaye the. Ye QA naye dashboard
sites real UI clicks/typing se chalata hai:

1. webhook create, 2. webhook edit (form hamesha
events/tables/fields bhejta hai), 3. webhook enable,
4. backup download, 5. backup restore-upload.

Permission-widening ka dashboard UI hi nahi hai (API/SDK-only
hai), isliye woh site browser mein nahi chal sakta — imaandaari
se note. Restore-by-name bhi dashboard UI mein nahi hai; upload
restore chalaya gaya. `window.prompt` code mein kahin nahi
(sirf 2 comments).

## Result: 45/45 checks passed, no product bug found

Har site par masked dialog ek jaisa verify hua: `<dialog open>`,
input `type=password`, `autocomplete=current-password`, Hindi
label "पुष्टि के लिए अपना admin password लिखो:", `aria-label` =
label, input focused, OK + "बदलाव रद्द करो" buttons.

1. **Webhook create** — cancel → webhook nahi bana. Galat
   password → refusal, webhook nahi bana (401 par `#/login`
   bounce — Task 271 wala known UX, session zinda verify).
   Sahi → webhook bana (disabled), secret reveal, hide par
   secret clear.
2. **Webhook edit** — naam badla, masked dialog, sahi password
   → save ho gaya.
3. **Webhook enable** — cancel → disabled raha; sahi → enabled.
   **Disable free hai**: sirf native confirm, koi masked dialog
   nahi, webhook band ho gaya.
4. **Backup download** — UI se backup bana. Download par pehle
   native confirm (not-encrypted warning), phir masked dialog.
   Cancel → koi download blob nahi. Galat password → refusal,
   blob nahi (is path par hash `#/backup` hi raha, bounce nahi
   hua). Sahi → 7,656-byte backup blob download hua
   (`URL.createObjectURL` par size record karke verify).
5. **Backup restore-upload** — file input mein wahi backup zip,
   verify bina step-up ke pass ("जाँच ठीक है"), RESTORE type
   karke restore → masked dialog. Cancel → logged-in bane rahe.
   Galat password → refusal (`#/login` bounce, session zinda).
   Sahi → restore ho gaya, `#/login` par logout, phir wahi
   admin password se login safal (backup wala admin intact).

Saath mein: board 230 logged-out; setup UI se admin, fields
clear; galat typed password DOM text mein kahin nahi; **native
`window.prompt` ek bhi nahi** — sirf 4 native confirm (webhook
disable + 3× backup download warning); mobile 390px par enable
dialog, h-overflow nahi, cancel saaf; console
errors/exceptions zero.

Screenshots `screenshots/` (4): webhook-create dialog, backup
download dialog, restore dialog, mobile dialog — create +
mobile visually verified (Hindi label, masked field, focus
ring; dialog par CSS nahi, buttons input se halka overlap —
Task 271 wala cosmetic, kaam sab karta hai).

## Supporting (v32 copy)

- Dashboard static ALL STATIC CHECKS PASSED · `node --check`
  OK · scanner `--no-exemptions` clean · claims 0 forbidden /
  209 docs.

## Seema

Real phone/screen-reader abhi owed (390px emulation + aria DOM
check hi hai). Permission-widening aur restore-by-name
dashboard UI mein nahi hain (API-only), browser claim nahi.
Webhook URL `hooks.example.com` fake hai, koi delivery/test
call nahi chalaya gaya. Download blob size se verify hua, file
disk par save karke hash nahi milaya. Encrypted (.gbenc)
download/restore is run mein nahi chalaya.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave37/task296-browser7
python3 qa_browser7.py   # 45/45
```
