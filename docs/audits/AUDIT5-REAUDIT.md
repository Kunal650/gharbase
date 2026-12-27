# Audit5 Re-audit — Task 206, Wave 26 (GharBase)

Boss: Muse. Internal re-audit, not external. Nothing pushed/spent (₹0).
Auditor does not pass this report; boss verification owed.
Snapshot: 2026-12-27, fix branches 203/204/205 in flight.

## Counts

- Audit5 (Task 195, target canonical v20 board 162):
  **Critical 0 · High 0 · Medium 16 · Low 22 = 38**
- Canonical v21 (board **168/10,000 · 0 users · ₹0/₹0 · Blocked 1**,
  pushed): **OPEN 0C · 0H · 16M · 22L — FIXED 0**
- Fix-branch snapshot (203 auth / 204 data / 205 platform): each
  `repo/` is a byte-identical v21 copy (diff = 0 files), no REPORT.md
  yet — **no fix code to verify at snapshot time**. This is a moving
  target; re-check after boss PASS on 203–205.

## Method / evidence

- Byte-compare v20 (Audit5 target) vs v21: `auth.py`, `api_keys.py`,
  `backup.py`, `jobs.py`, `csv_import.py`, `storage.py`,
  `email_otp.py`, `totp.py`, `hooks.py`, `realtime.py`, `board.py`,
  `encrypted_backup.py`, `backup_copy.py`, `hindi_search.py` identical.
- v21 diffs in `app.py`/`table_api.py`/`webhooks.py`/`reports.py`/
  `rate_limit.py` are Audit4-Lows (Task 187) changes — force preview,
  picker label cap, unicode-dot/masked-URL/bidi webhook checks, stored
  report rebuild, new rate rules. None addresses an Audit5 finding.
- Live spot probes on v21 (`probes/probe-output.txt`):
  NaN-ttl guard absent (no `isfinite`/`parse_constant`);
  `is_runtime_restore_path("./email.db")=False`;
  NAT64 local-use embedding judged public (`is_public_ip=True`).

## Per-finding state (canonical v21 / branches)

### Medium (16) — all OPEN, no branch fix yet
| # | Finding | State |
|---|---|---|
| Auth M1 | Member API key `ttl_seconds: NaN` never expires | OPEN (probe) |
| Auth M2 | No per-account MFA guess cap across challenges | OPEN (auth.py identical) |
| Auth M3 | Multi-instance MFA/OTP single-use races | OPEN (auth/email_otp identical) |
| Data M1 | search_hi global work / timing oracle | OPEN (hindi_search identical) |
| Data M2 | CSV import shape-error blowup | OPEN (csv_import identical) |
| Data M3 | Storage CSV validation memory | OPEN (storage identical) |
| Data M4 | Upload-jail formula check weaker than export | OPEN |
| Data M5 | API-key CSV import skips reference-target scope | OPEN |
| Plat M1 | `./` restore_path bypass (config/OTP/webhooks) | OPEN (probe) |
| Plat M2 | Public docs marker-substring verification | OPEN (board identical) |
| Plat M3 | Jobs stored rows never revalidated | OPEN (jobs identical) |
| Plat M4 | Webhook header-trickle deadline residual | OPEN |
| Plat M5 | Stale `sending` sent to NEW URL after narrowing | OPEN |
| Plat M6 | NAT64 `64:ff9b:1::/48` SSRF embedding bypass | OPEN (probe) |
| Plat M7 | Backup DB restore_path mismatch | OPEN (backup identical) |
| Plat M8 | create_backup FIFO/race/`--out`=live DB | OPEN (backup identical) |

### Low (22) — all OPEN, no branch fix yet
Auth L1 unicode-digit TOTP/CSRF 500 · L2 shared IP bucket NAT lockout ·
L3 trusted-proxy XFF any local process · L4 IPv6 allowed-host ·
L5 login_throttle unbounded · L6 key for future owner id ·
L7 config validation gaps · L8 admin self-reset MFA gate bypass.
Data L1 hidden unique column named · L2 `contains` needle unbounded ·
L3 extract raw OSError.
Platform L1 resolver thread accumulation · L2 poisoned webhook rows ·
L3 verify_signature crash/empty secret · L4 hooks unregister/generator/
aliasing · L5 realtime drain after close · L6 reports retention=0 ·
L7 board corrupt-source crash · L8 encrypted-backup KDF/decrypt cap ·
L9 verify_backup BadZipFile · L10 backup_copy keep+1 ·
L11 jobs owner lock symlink alias.

## Gate impact

Nothing unblocked. All 38 Audit5 findings are live in the pushed v21
repo until 203–205 fix + merge v22 + push. Task-100/launch remains
BLOCKED (gate 16/24: IP India, contact email, phone/screen-reader,
tag, launch decision owed). No regression of Audit4 High found in
this re-audit scope (SDK files unchanged by Audit5 slices; H1 probe
was clean in Audit5 and v21 merge).
