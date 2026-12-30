# Audit23 — Task 535 (Wave 83)

Target: canonical v78 copy, board **364/10,000 · 0 users · ₹0 revenue · ₹0 cost · Blocked 1 · Rejected 24**.
Baseline (coordinator-run): scanner `--no-exemptions` clean, claims **0/387 docs**; repo copy diff-identical to v78 after probes.
Audits 1–22 not re-reported. Audit22 Mediums fixed canonical v78 (Task 527); Audit22 Lows fixed in parallel branch Task 531 (not in v78) — re-found items noted as known/parallel, not counted. No external network call; fake data/placeholder values only.

## Counts: 0 Critical · 0 High · 9 Medium · 10 Low

Slices: auth 0/0/4/4 · data 0/0/2/3 · platform 0/0/3/3.
Detail: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md` with runnable probes.

## Mediums (9)

- **Auth M1** (`app.py:4238`): restore fence exempts eviction, but swap silently reverts acknowledged deactivate/password-change (same path MFA disable/reset) during staging — member active again on old password, both acts returned 200.
- **Auth M2** (`app.py:4244,4315,4390,1895`): fence is dispatch/write-lock only — slow-body login/MFA-login mints session during staging (throttle/audit discarded), GET backup download during staging leaves no live audit entry, scheduled-report job hits fence as raw ApiError failure instead of deferral.
- **Auth M3** (`backup.py:2564-2598,1029`): backup verify cross-check is presence-only — bytes contradicting metadata row sha256/size ship verify-passing; corrupt non-SQLite metadata.sqlite3 also ships verify-passing.
- **Auth M4** (`dashboard/app.js:4854,5452,5496,3961`): wizard/reports SPA state survives logout — next shared-browser user (anon/member) sees prior admin's CSV import preview sample (5 real rows), backup filenames, report text/counts; server 403s hold, client retention is the leak.
- **Data M1** (`storage.py:3001,6413`): shortest-tag (`<p>`)/entity-dense inner text — 128,776 B zip (8× ~1 MB inner `.txt` under per-entry ratio exemption + pad) takes 10.5–31.1 s CPU to validate and is stored, `extract_zip` re-pays 6.5–30.0 s; direct 9.9 MB `<p>` txt 17.8–18.7 s; ~50–160 s extrapolated at 40 MiB scanned-inner cap.
- **Data M2** (`storage.py:516,446`): GIF comment-extension-dense (5 B/unit) not covered by Task 527 sub-block run-skip — 132,760 B zip → 3.2–3.6 s, direct 8 MB → 4.4–4.7 s, ~16–18 s at cap (borderline Low if bundled with M1 fix).
- **Platform M1** (`audit_log.py`, `tools/scanner.py`, board, jobs): redaction/scanner/board/jobs next shapes leak verbatim — separators `password =>/->/:=/==/is …`, fullwidth `：＝`, `db[password]=`, YAML `password: >`/`!!str`; names `vpa`, `account_no`, `aadhar`, `mobile_no`, `residential_address`, `nonce_value` (bare + dict, live `AuditLog.append` confirmed); providers Telegram bot, Zapier/IFTTT webhook tokens, Discord bot/`mfa.`, AWS `AGPA/AIDA/…` prefixes. Scanner/board clean on most of same.
- **Platform M2** (`tools/scanner.py:1079`): scanner comment-strip still quadratic on line comments — `_before_context` unpacks `*reversed(out)` per `#`/`//` candidate; `_strip_comments("# "*16000)` (32 KB) 1.977 s, ~3–4×/doubling; Audit22 `/*` shape held linear.
- **Platform M3** (`sdk/js/src/index.js:444`): JS SDK IDNA bypass of Audit22 fix — label-count guard skipped with ideographic/fullwidth dot: `https://ｅｘａｍｐｌｅ。com` → `example.com`, `ﬀ。example.com` → `ff.example.com`, `①。example.com` → `1.example.com` (live node). Python/webhook/proxy refuse; Go/Dart/Ruby/PHP refuse non-ASCII (code-read).

## Lows (10)

Auth 4: poisoned MFA attempts shape raw TypeError + leaked BEGIN IMMEDIATE (`auth.py:3272,3738`); `skipped_changed_during_backup` never surfaces in API/dashboard/audit (`backup.py:1836`); API-key mint retry holds service lock blocking verifies (`api_keys.py:545,836,1018`); wizard import rides stale preview on mapping/mode change (`dashboard/app.js:5621`).
Data 3: zip inner denylist next shapes stored (`x.pif`, `.service/.timer/.socket`, `id_rsa`, `credentials.json`, `prod.env`, `.jks/.keystore/.kdbx`, `.sql/.dump/.bak`, `.ovf`); search_hi anusvara↔nasal-conjunct fold miss (संगीत/सङ्गीत etc.); hidden-column default charged to inserting member's quota + length oracle (`table_api.py:2009/2209`).
Platform 3: backup ships next secret files (`.git-credentials`, `.git/config`, `kubeconfig`, `terraform.tfstate`, `wallet.kdbx`, `client.ovpn`, `.htpasswd`, `service-account-key.json`, `deploy_key`, `cookies.txt`, `id_ed25519_sk`); reports `write_report` follows parent-component symlink + extra keys verbatim; jobs payload keys `nonce/password_hint/security_q/maiden_name/vpa/account_no` persist, result scrub leaves verbatim.

## Known/parallel (not counted)

Audit22 Lows in Task 531 branch re-found: onboarding step-2 tick; search_hi café/ॐ/Arabic-Indic fold; scanner UTF-16/32 clean; soft-hyphen/CGJ IDNA collapse; encrypted-backup NFC; pilot symlink; proxy numeric-IP allowlist.

## Held (probed, no issue)

Auth: Audit22 M1 fix (password change no longer clears MFA lock, recovery during lockout), fence core 503 + acting-admin eviction aborts swap + fence lowers, backup reconcile orphan/row-drop recorded, member reports/backup 403s, logout-all kills pending MFA enrolment.
Data: permissions/reference isolation, quota contributor model, search injection/budgets, CSV preview/formula/export, storage owner isolation + active-content refusals, preview caps, SSE caps/filter, Audit22 data-M1 regression held (inner-JPEG zip 0.013 s).
Platform: Audit22 Medium shapes, webhook SSRF/IDNA/IP-embedding, proxy IDNA, backup core excludes, encrypted wrong-password, JS/Python legit IDN + loopback gate, scheduler/hooks/report bounds.
Caveat: Dart/Go/PHP/Ruby SDK surfaces code-evidence only (runtimes unavailable); JS/Python live-probed.

Gate BLOCKED 17/24. Fix-first: Auth M1, Auth M4, Auth M2, Data M1, Platform M3, Platform M2, Auth M3, Data M2, Platform M1.
