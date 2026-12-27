# Task 280 — Browser QA6: masked step-up, all sites (headless Chromium)

Date: 2026-12-28 · Worker report; boss verification owed. Kuch
push/publish/spend nahi hua. Fake data, localhost only.

## Scope

Canonical **v30** copy (`repo/`, board **218/10,000 · 0 users ·
₹0/₹0 · Blocked 1 · Rejected 9**), pristine — koi merge preview
nahi, kyunki merge v30 (Task 265) Task 251 ke paanch step-up sites
ko bhi `askSecret` par le aaya tha. Ye QA usi ka saboot hai:
dashboard ke **saare 6 `askSecret` sites** real UI clicks/typing se
chalaye gaye. `app.js` mein `window.prompt` sirf do comments mein
hai, code mein kahin nahi.

Seed data API se bana (UI claim nahi): dusra admin, ek member, aur
member-owned finite key (cross-owner revoke ke liye).

## Result: 34/34 checks passed, no product bug found

Har site par dialog ek jaisa verify hua: `<dialog open>`, input
`type=password`, `autocomplete=current-password`, Hindi label
"पुष्टि के लिए अपना admin password लिखो:", `aria-label` = label,
input focused, OK + "बदलाव रद्द करो" buttons.

1. **Key mint (never-expiry)** — cancel → dialog DOM se gaya, key
   nahi bani. Galat password → server refusal, key nahi bani
   (401 par `#/login` bounce — Task 271 wala known UX, session
   zinda verify kiya, keys page bina re-login reload hua). Sahi
   password → never key bani, raw key reveal hua.
2. **Key rotate (own never key)** — native confirm ke baad masked
   dialog; sahi password → rotate safal, nayi raw key reveal.
3. **Key revoke (cross-owner, member ki key)** — masked dialog;
   sahi password → revoke safal (buttons gayab).
4. **Admin deactivate (dusra admin)** — masked dialog; admin2
   "बंद है" ho gaya.
5. **Admin activate** — masked dialog; admin2 "चालू है" wapas.
6. **MFA reset (dusra user, member)** — masked dialog; reset ho
   gaya, doosra dialog nahi aaya, logged-in bane rahe.

Saath mein: board 218 logged-out; setup UI se admin bana, setup
password+token submit ke baad clear; galat typed password DOM text
mein kahin nahi; **native `window.prompt` ek bhi nahi** — sirf 5
native confirm aaye (rotate/revoke/deactivate/activate/MFA-reset);
mobile 390px par dialog khula, h-overflow nahi, cancel saaf;
console errors/exceptions zero.

Screenshots `screenshots/` (3): mint dialog, keys list, mobile
dialog — mint + mobile visually verified (Hindi label, masked
field, focus ring; dialog par CSS nahi, buttons input se halka
overlap — Task 271 wala cosmetic, kaam sab karta hai).

## Supporting (v30 copy)

- Dashboard static ALL PASSED · `node --check` OK · scanner
  `--no-exemptions` clean · claims 0 forbidden / 190 docs.

## Seema

Real phone/screen-reader abhi owed (390px emulation + aria DOM
check hi hai). User-create ka dashboard UI hi nahi hai (API-only
hai), isliye woh site browser mein nahi chal sakta — seed mein API
step-up se hi bana. Self MFA-reset ka code-dialog Task 271 mein
verify ho chuka tha; yahan dusre user ka reset chalaya. Escape path
bhi Task 271 mein tha; yahan cancel path chalaya.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud/wave35/task280-browser6
python3 qa_browser6.py   # 34/34
```
