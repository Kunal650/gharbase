# Task 271 — Browser QA: step-up masked dialog (headless Chromium)

Date: 2026-12-28 · Worker report; boss verification owed. Kuch
push/publish/spend nahi hua. Fake data, localhost only.

## Imaandaar scope note

Canonical **v29** (board 212/10,000 · 0 users · ₹0/₹0) mein masked
dialog **nahi hai** — woh Task 259 (Audit7 Lows batch 1, L3
`askSecret()`/`clearAllSecrets()`) branch mein hai, merge v30
(Task 265) pending. Isliye do phase, QA4/QA5 pattern par:

- **Phase A — pristine v29 copy, 12/12:** board 212 logged-out;
  setup admin UI se; account page par self MFA-reset click →
  native confirm + **native `window.prompt` (unmasked)** password +
  native prompt code — teeno Hindi messages record kiye; koi
  `<dialog>` element nahi, `askSecret` absent (check ke roop mein
  record, chhupaya nahi). Galat step-up server ne refuse kiya.
- **Phase B — merge preview, 29/29:** Task 259 ka `app.js` v29 copy
  mein 3-way merge (`git merge-file`, base v28) — **clean, 0
  conflicts**, `node --check` OK. Masked dialog end-to-end:
  - Dialog khulta hai, input `type=password`,
    `autocomplete=current-password`, Hindi label
    "पुष्टि के लिए अपना admin password लिखो:", `aria-label` = label,
    input focused, OK + "बदलाव रद्द करो" buttons.
  - Type karne par value masked rehti hai (type password hi).
  - **Cancel** → dialog DOM se remove (value uske saath gayi), koi
    reset nahi, account par logged-in.
  - **Escape** → dialog remove, koi reset nahi.
  - Galat password submit → doosra masked dialog own MFA code
    maangta hai (self reset), woh bhi `type=password`; submit ke
    baad dono dialog DOM se gayab; typed password DOM text mein
    kahin nahi.
  - Setup password+token fields submit ke baad clear (259 L3).
  - **Logout `clearAllSecrets()`**: planted key-raw /
    webhook-secret / login-password values clear, reveals hidden;
    phir re-login kaam karta hai.
  - Mobile 390px: dialog khulta hai, h-overflow nahi.
  - Console errors/exceptions: zero (dono phase).

Screenshots `screenshots/` (6): a1/b1 account, b2 dialog open,
b3 code dialog, b4 logged-out, b5 mobile dialog — b2/b5 visually
verified (Hindi label, masked field, focus ring).

## Findings (2, imaandari se)

1. **Merge v30 warning — 5 step-up sites ab bhi `window.prompt`
   par rahenge.** Task 259 v28 base par tha; usne sirf MFA-reset
   site ko `askSecret` par badla. Task 251 ke naye step-up sites
   (user-create, key mint/rotate/revoke, admin deactivate —
   merged tree mein lines ~3941/3960/4014/4207/4233) ab bhi native
   unmasked prompt use karte hain. Merge v30 ko inhe bhi
   `askSecret` par badalna hoga, warna Audit7 L3 aadha hi band
   hoga. Is task mein code nahi badla (QA task hai).
2. **401 step-up refusal = login bounce (dono phase).** Galat
   step-up password par server 401 deta hai aur dashboard use
   session-gone samajh kar `#/login` bhej deta hai, jabki session
   zinda hai (account bina re-login reload ho gaya — verify kiya).
   UX bug hai, security bug nahi; fix: step-up 401 ko
   `handleErr(e, true)` se alag rakho.

Cosmetic: dialog par koi CSS nahi — buttons input se halka
overlap karte hain (screenshots mein dikhta hai), kaam sab karta hai.

## Supporting (merge-preview tree)

- Dashboard static ALL PASSED · scanner `--no-exemptions` clean ·
  claims 0/183 docs · `node --check` OK.

## Seema

Real phone/screen-reader abhi owed (390px emulation + aria DOM
check hi hai). Sahi password + sahi code wala successful self-reset
browser mein nahi chalaya (MFA enrol is run mein nahi tha; wrong-
path + cancel/Escape paths chale). Phase B tree QA merge-preview
hai, canonical nahi — Phase A dobara chalane ke liye pristine v29
`repo/` par rsync karo.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave34/task271-dialog
python3 qa_dialog.py b   # 29/29, tree jaisa chhoda hai
# Phase A: pristine v29 copy repo/ par rsync karke: python3 qa_dialog.py a  # 12/12
```
