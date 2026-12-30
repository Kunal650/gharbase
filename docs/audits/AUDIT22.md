# Audit22 — Task 523 (Wave 80)

Target: canonical v75 copy, board **358/10,000 · 0 users · ₹0 revenue · ₹0 cost · Blocked 1 · Rejected 24**.
Baseline (coordinator-run): scanner `--no-exemptions` clean, claims **0/383 docs**; repo copy diff-identical to v75 after probes.
Audits 1–21 not re-reported. Audit21 Mediums fixed canonical v75 (Task 515); Audit21 Lows fixed in parallel branch Task 519 (not in v75) — re-found items noted as known/parallel, not counted. No external network call; fake data/placeholder values only.

## Counts: 0 Critical · 0 High · 7 Medium · 11 Low

Slices: auth 0/0/3/1 · data 0/0/1/5 · platform 0/0/3/5.
Detail: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md` with runnable probes.

## Mediums (7)

- **Auth M1** (`auth.py:2079`): in-session password change clears the MFA attempt lock; password + stolen session can guess TOTP in batches of 5, alternating passwords to clear each cycle; successful change-password unrated, no cumulative cap (~20 guesses/4 cycles reproduced, clock never advanced). Regression/interaction of Task 515.
- **Auth M2** (`app.py:1332`, `backup.py:1150/1328`): backup create under `_backup_lock` only — file uploaded after payload walk but before metadata snapshot ships metadata without bytes in a verify-passing (`ok=True`) archive; ordinary delete in same window fails whole backup run (400), scheduled included.
- **Auth M3** (`app.py:2191-2240`): restore-from-upload staging accepts writes (201) that the swap silently discards; writer gets no error, restore response doesn't mention it (safety backup contains the lost write — mitigation).
- **Data M1** (`storage.py:6395`, `storage.py:4164`): zip inner-image geometry walk — 211 KB zip (10 inner JPEGs under 1 MiB per-entry ratio exemption + pad) takes 18.7 s CPU to validate and is stored (~170 s extrapolated at caps); inner images charged 512 B/entry against scanned-inner cap while walk reads whole entry in 1–2-byte reads, re-feeding/copying decompressor tail per read.
- **Platform M1** (`audit_log.py:817,958,162`): audit-log redaction stores bare prefixed core assignments verbatim (`db_password=`, `client_secret:`, `access_token=`; 25/25 leaked live into `details_json`), next provider set 17/17, dict keys 19/19 (`db_pass`, `dob`, `imei`, `pan`, `salary`, `phrase`…).
- **Platform M2** (`tools/scanner.py:1029,962`): scanner comment-strip quadratic on unterminated `/*` — 8 KB file 5.085 s, larger shapes didn't finish in 120 s; small crafted file hangs the publish gate.
- **Platform M3** (`sdk/js/src/index.js:414`; Go/Dart/Ruby/PHP SDK client files): JS SDK maps Kelvin sign to a different domain (`https://K.example.com` → `https://k.example.com`, live-probed); Go/Dart/Ruby/PHP SDKs neither punycode nor refuse IDN/deviation hosts (code-read, no runtimes on machine).

## Lows (11)

Auth 1: onboarding step 2 ticked by table existence alone, all-done possible with zero rows (`dashboard/app.js:2574`).
Data 5: CSV wide data-row materialises millions of cells (4 MiB commas → 115 MB RSS); CSV export render ~4 s/16 MiB per-char surrogate join; starter-pack name collision silently adopts pre-existing public/different-schema table while UI claims admin-only; delete with 50k `set_null` children holds writer lock 0.42 s; search_hi fold misses café/cafe, ॐ/ओम, Arabic-Indic digits.
Platform 5: scanner UTF-16/32 assignment/PII shapes scan clean (key shapes still block); soft-hyphen/CGJ IDNA collapse in webhook/proxy/Python SDK; encrypted-backup password not NFC-normalised (NFD spelling can't restore); pilot `prepare_pilot` follows symlinked data dir + chmods target; proxy allowlist accepts numeric-IP spellings (`2130706433`, `127.1`, `0x7f000001`).

## Known/parallel (not counted)

Audit21 Lows in Task 519 branch re-found: search_hi nukta ऩ/ऱ/ऴ miss; backup ships `.env`/`credentials.json`/`id_rsa`/editor-backup files; jobs credential-key next shapes enqueue; board clean on `db_password=`/`upi_pin=`/`dob=`/`seed_words:`/`1//0…`.

## Held (probed, no issue)

Auth held 15/15: onboarding starter tables admin-only, OTP single-use/purpose/replay, API-key scope + revoked-rotate refusal, password-change rotation + logout-all eviction, recovery code during TOTP lockout.
Data held: hidden/owner isolation, cursor/filter typing, search/sort budget charges, quota accounting, Audit21 upload-speed shapes linear, starter packs fresh install, SSE exposure, preview caps.
Platform held: webhook SSRF/IDNA-deviation/delivery pinning, proxy/config loopback, backup/restore symlink+AEAD, jobs/scheduler/hooks/reports, SDK redirect refusal (JS live) + API-key scoping, Audit21 redaction set.
Caveat: Dart/Go/PHP/Ruby SDK surfaces code-evidence only (runtimes unavailable); JS/Python live-probed.

Gate BLOCKED 17/24. Fix-first: Auth M1, Auth M2, Data M1, Platform M2, Auth M3, Platform M3, Platform M1.
