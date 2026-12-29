# Audit19 — GharBase (Task 479, Wave 69)

Date: 2026-12-29 · Target: canonical v64 copy, board **339/10,000 · 0 users ·
Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 22**. Report-only; repo copy
diff-identical to v64 after probes. Fake throwaway data, fake webhook
resolver/transport, no external network, no push/spend.

**Verdict: 0 Critical · 0 High · 7 Medium · 18 Low**
(auth 0/0/2/4 · data 0/0/3/8 · platform 0/0/2/6)

Baseline coordinator-run: scanner `--no-exemptions` clean, claims
**0/365 docs**. Audits 1–18 not re-reported; Audit18 Mediums v64 canonical
fixed and re-probed held; Audit18 Lows fix (Task 475, parallel branch) not
in v64 — overlaps flagged in slices, not re-counted. First auth worker
stopped before probing; a finisher completed the slice. Gate BLOCKED 17/24.

Slice detail + runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.

## Mediums (7)

### Auth
- **M1 Cross-instance stale step-up, next act set:** after proof completes,
  a second instance commits password change + session eviction + key
  revoke-all, yet admin-scoped never-expiring key mint still 201 with a
  verifying raw key, deactivate 200, audit export delivers 1,616 bytes
  (`app.py:3214/6443/4333/6753`; only user-create rechecks proof in the act
  transaction). Same root cause likely covers other step-up acts — flagged,
  not counted here.
- **M2 Cross-instance eviction vs non-step-up mutation:** row insert paused
  after Audit17 revalidation lands 201 after logout-all/key-revocation
  committed on another instance, session and revoked API-key callers both
  (`app.py:3161/5301`). Single process safe.

### Data
- **M1 OOXML DTD scan quadratic** (`storage.py:1702` `_OOXML_DTD_RE`):
  repeated `<!DOCTYPE` with no `>`/`[` rescans to part end per occurrence —
  50,500 chars 0.096s → 202,000 chars 2.516s; 16 MiB scanned-XML cap + high
  compression = one small crafted docx/xlsx burns minutes of upload CPU.
- **M2 PDF preview quadratic** (`preview.py:339/349`): dict-soup `<<`×n +
  `stream` superlinear toward the 512 KiB window (n=32000 9.0s, n=64000
  >30s); `1 0 obj`×n no `endobj` 0.003s→0.291s n=1000→4000. Crafted PDF
  passing upload scan hangs preview (60/min).
- **M3 `search_hi` short-Latin dense near-match** (`hindi_search.py:287`):
  100 rows of `"a"*10000`, member `search_hi "aaa"` = 2.501s, charged
  ≈2.1MB of 128MiB budget (control `contains` 0.010s); extrapolates to tens
  of seconds at quota-max rows, 30/min.

### Platform
- **M1 Audit-log redaction residual, next shape set**
  (`audit_log.py:162/226/329`): dict keys
  `passkey/keyfile/keystore/pepper/code_verifier/device_code/user_code/
  pairing_code/activation_code/saml_response/client_assertion/assertion/
  dek/kek` and free text `Authorization: Token/ApiKey/HMAC …`, Azure SAS
  `sig=`, `X-Amz-Credential=AKIA…`, `aws_access_key_id=`, bare
  `AKIA/ASIA/xoxb-/glpat-/AIza/hf_/ya29.` verbatim in `details_json` (live
  append confirmed). Audit18 shapes re-probed clean.
- **M2 `verify_backup` materialises all zip entries before the 100k cap**
  (`backup.py:1392`): 300k-entry/29MB archive 17.08s, maxrss 150→324MB
  before refusal; `_zipbound` not used on the untrusted-archive path
  (restore/encrypted-verify reach it too).

## Lows (18)

Auth (4): last-admin guard check-then-act cross-instance → 0 active admins;
API-key aggregate ceiling multiplies by scope class (3 keys 2/min → 6
verifies/window); password-guessing budget splits login vs step-up (10+10
vs 10); login throttle survives password change (9 pre + 1 post locks
correct new password 60s).

Data (8): OOXML active vocab next shapes (GOTOBUTTON, VML javascript: href,
`w:frame` external src, dataConsolidate, webPublishObjects, hyperlink
location javascript:); text active-scan next shapes (poster/cite/lowsrc
javascript:, style expression()/behavior/-moz-binding); zip dangerous inner
extensions next set (pkl/pt/ps/xsl/sct/cjs/php5/fish/cab/vmdk/emf/sqlite/
class/dex/svgz …); PDF next shapes (external stream `/F`, unbounded
MediaBox/UserUnit — reader behaviour not live-verified); image geometry
residual (GIF/JPEG-past-head/WebP frame vs canvas); quota physical
undercount (ratios 1.14–1.28, 45,793 B/empty searchable table uncharged, no
table-count cap, admin only); realtime trailing-newline topic/event_type
(`$` vs `\Z`, frame split); spoofing-char next set survives preview/CSV
header.

Platform (6): scanner+board next shapes (board misses
`pplx-/r8_/sb_secret_/ya29./EAA…`/quoted aws_secret; both miss
`dapi/HRKU-/gldt-`, presigned/SAS URLs, several `*_key` assignments); jobs
credential persistence next shapes (passkey/code_verifier keys, innocent-key
credential values, result/error verbatim); `verify_signature` unbounded
header (200k fields/1.9MB True in 0.798s) + leading-zero `t`; raw OSError
escapes (restore rmdir Errno 39, verify_encrypted missing-parent);
encrypted-backup deny-list evasion (`Password1234!`, `abcd1234!xyz`
accepted); backup-copy retention invalid-date stamp never pruned.

## Fix-first

Auth M1/M2 (cross-instance revalidation in act transaction), data M1/M2
(linear scans), platform M2 (`_zipbound` on verify path), data M3 (charge
verify cost honestly), platform M1 (redaction shape set). Lows next wave.
