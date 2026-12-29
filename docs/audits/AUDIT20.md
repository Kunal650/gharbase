# Audit20 — GharBase (Task 491, Wave 72)

Date: 2026-12-29 · Target: canonical v67 copy, board **345/10,000 · 0 users ·
Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 22**. Report-only; repo copy
diff-identical to v67 after probes (coordinator `diff -rq` clean). Fake
throwaway data, fake webhook resolver/transport, no external network,
no push/spend.

**Verdict: 0 Critical · 1 High · 8 Medium · 17 Low**
(auth 0/0/2/4 · data 0/1/4/5 · platform 0/0/2/8)

Baseline coordinator-run: scanner `--no-exemptions` clean, claims
**0/369 docs**. Audits 1–19 not re-reported; Audit19 Mediums v67 canonical
fixed; Audit19 Lows fix (Task 487, parallel branch) not in v67 — overlaps
flagged in slices, not re-counted. Gate BLOCKED 17/24.

Slice detail + runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.

## High (1)

### Data
- **H1 Lying zip declared size + unbounded bzip2/lzma decompression**
  (`storage.py:4405`): caps judge declared size only — 20 MiB actual in a
  158 B bzip2 zip (declared 100) accepted; GB-scale expansion from a
  sub-KiB authenticated upload.

## Mediums (8)

### Auth
- **M1 Guard blocks eviction:** `actor_write_guard` held across long
  acts/sends (export, backup download, audit export) blocks cross-instance
  eviction past the 5s busy_timeout — eviction fails `database is locked`
  (500), stolen session stays live (`auth.py:1497`,
  `app.py:5085/6531/7281`).
- **M2 Credential eviction is two commits:** auth act commits, then a
  separate API-key revoke; if revoke fails (locked/crash) password
  change/deactivation lands but keys stay live, and
  deactivate+reactivate revives them (`app.py:4018/4182/4302/4378/4489`).

### Data
- **M1 CSS comment-strip quadratic** (`storage.py:461`): one 16 KiB
  `style="/*a…"` tag ~2s, 4 tags ~7.9s, control 0.001s.
- **M2 PDF OpenAction obj/dict scan quadratic** (`storage.py:1256`):
  800 unclosed dicts / 24 KiB window 2.87s, window fed twice; distinct
  from the fixed Audit19 preview quadratics.
- **M3 Exact-FTS candidate probe burns before scan budget**
  (`table_api.py:4473`, public/admin actors): `contains` needle 500 over
  1,000×2,000-char rows 8.78s uncharged.
- **M4 `search_hi` FTS is global, charge per-partition**
  (`table_api.py:4186`): public 10-row query 0.001s → 0.14–0.19s with
  40k private shadow rows, total unchanged.

### Platform
- **M1 Audit-log redaction next shapes** (`audit_log.py:162`): live
  `append()` leaks 41/41 keys, 32/32 free-text incl. webhook URLs,
  provider tokens, compact Aadhaar/IBAN/PAN verbatim in `details_json`.
- **M2 IDNA2003 transitional mapping** (`webhooks.py:522`,
  `proxy.py:112`): `faß.example.com` delivered to `fass.example.com` —
  a different domain; proxy allowlist widens the same way.

## Lows (17)

Auth (4): plain reads disclose after cross-instance eviction (no
post-compute revalidation unlike exports); backup-create post-act guard
deletes the new file but retention prune + success audit already landed;
duplicate `X-Forwarded-For`/`-Proto` not refused, last instance wins
identity in trusted-proxy mode; locked `revoke_session(s)` leaks an open
transaction, next login/step-up 500s once.

Data (5): slash-separated handler/ping (`<img src="x"/onerror=…>`) passes
text scan; HYPERLINK `javascript:` via `CHAR`/`CONCAT`/`TEXTJOIN`/
`UNICHAR` passes formula scan; OOXML vocab next shapes (`PY`/`COPILOT`/
`FIELDVALUE`/`CELL("filename")`/`INFO`, `FILENAME \p`/`USERNAME`/
`USERADDRESS`, `hlinkMouseOver`, `updateFields` — reader behaviour not
live-verified); zip inner extensions next set accepted unscanned
(`iqy/oqy/dqy/odc/udl/dsn/xll/xlc/wsc/ahk/au3/msix/appx/qcow2/vdi/ova/
wim/webloc/pem/key/p12`); CSV header width cap after materialising cells
(2M cells/4 MB refused after 10.0s, RSS 71 MB).

Platform (8): scanner/board next secret shapes (`webhook_url`/`hmac`/
`key_blob` assignments, `shpss_`/`shpca_`/`ABIA`/`ACCA`; board-only
`GOCSPX-`, `sq0csp-`, dotted card); backup includes nested runtime/secret
trees + TLS key (`sub/outbox/otp.eml`, `sub/backups/old.zip`,
`sub/webhooks.db`, `key.pem`); crafted archive restores canonical
`jobs.db` without definition validation (poisoned system schedule breaks
`ensure_interval`, pending crafted job fires); webhook caps
check-then-insert across instances (21 vs cap 20, 1001 pending vs cap
1000); hook unregister/re-register runs new hook beside still-running old
same-name hook; poisoned webhook `enabled=2`/`'false'` sends on
test/manual paths while event/due paths skip; report-outbox retention
prunes non-report mail merely mentioning the marker; `canonical_ip`
doesn't fold IPv4-compatible/6to4/NAT64 embeddings (one IPv4, four
buckets).

## Fix-first

Data H1 (bound actual decompression, not declared size), auth M1/M2
(eviction must not be blockable or half-applied), data M1/M2 (linear
scans), data M3/M4 (charge FTS work honestly), platform M2 (IDNA2008
non-transitional / reject deviation chars), platform M1 (redaction shape
set). Lows next wave.
