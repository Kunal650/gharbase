# Audit34 — Task 667 (Wave 116)

Target: canonical v111 (`wave115/task661-merge-v111/repo`, board
**430 / 10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 24**),
copied to `wave116/task667-audit34/repo` and verified diff-identical after
probing (target tree unmodified). Baseline: claims **0/431 docs**.
Audits 1–33 not re-reported; Audit33 Medium verified fixed canonical v111,
Audit33 Lows fixed in parallel Task 663 branch (overlaps flagged, not
re-counted; platform Low survivors verified on both v111 and the 663 tree).
Fuzz48 parallel branch, not in v111. No external network call, fake data
only, nothing pushed/published/spent. Worker does not PASS itself; boss
verification owed.

## Verdict: 0 Critical · 0 High · 1 Medium · 9 Low

auth 0/0/0/0 · data 0/0/0/3 · platform 0/0/1/6

Slice reports with runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.

## Medium (1)

- **Platform M1** — Next leak shapes across audit/scanner/board/jobs mirrors:
  427 names 251 imperfect / 175 all-leak (e.g. `mri_scan`,
  `portfolio_value`, `puk2_code`, `diary_entry`, `will_content`, `ssh_keys`,
  `heartRate`); separators 423/74/71 all-leak (modifier/letterlike/
  CJK-bracket/invisible-math U+2061–2064, double-lock); paths 92/65/27;
  commands 65/10/7 (`cargo login`, `openssl aes -k`, `ccrypt -K`,
  `ldappasswd`, `rpcclient -U`, `pdfcpu -upw`, `gopass insert`); providers
  65/26/25 (`sq0idp-`, `shppa_`, `prj_live_sk_`, `fsq3`, `sgp_`, `alcht_`);
  i18n 520/185/166 plus held-name arrow/star/section tails 390/82 all-leak
  and `password.V/#V/@V/_V/-V`. **Live jobs 22/22 next payloads accepted and
  stored verbatim**, result + scheduler verbatim too. Audit33/32 controls
  refused on v111.

## Lows (9)

Auth — none. New webhook-health/report-health overviews, priv-esc/
mass-assign/IDOR, API keys, sessions/CSRF/cookies, step-up/password/
setup/OTP, stale-session cross-instance/restore shapes, body/email shapes
probed live clean. False alarms recorded with evidence in slice report
(step-up lockout is the documented shared guessing budget; Origin variants
still CSRF-gated; trailing-slash routes still gated; `X-Api-Key` intended;
MFA pending secret idempotent; `/health` counts are Audit2's).

Data:
- **L1** — Embedded-image geometry unjudged (`storage.py:188/765/2911/
  12925`): PDF image XObject/inline/SMask 100000×100000 (indirect +
  hex-escaped), docx/xlsx media PNG 100000×100000 / JPG+GIF 65535×65535,
  JPEG EXIF-thumbnail SOF 65535×65535 store, while direct/zip-inner twins
  refuse. Verdict gap only (dense 20k dicts 0.125s vs 0.181s control).
- **L2** — PNG compressed ancillary amplification (`storage.py:765`):
  `iCCP`/`zTXt`/compressed `iTXt` decompressing to 50 MiB store in a
  51,038 B file (~1000×; ~10 GiB at the 10 MiB file cap); 200×100 KB iCCP
  chunks in 27,445 B.
- **L3** — Zip-inner next container/macro/build set (`storage.py:1250`):
  `.ott/.ots/.fodt`, `.pages/.numbers`, `.cbz/.cbr`, `.blend/
  .unitypackage`, `.aar/.apks`, `.mobi/.azw3`, `.qcow/.box`, `.sqlite3`,
  `.pst/.ost`, source/build (`.ts/.tf/.nix/.gradle`, `Makefile`,
  `Dockerfile`, `package.json`, …) store+extract while
  `.odt/.epub/.apk/.sqlite/.msg/.js` twins refuse.

Platform:
- **L1** — Backup next secret files: 2,291/2,718 shipped v111, **2,177/
  2,718 after 663** (99 next apps × 4 roots `data.json`, 932 bare-secret
  next-extension files, 518 archive/disk-image files, health/legal docs);
  restore parity 1 disagreement on 663 (`Library/Cookies/
  Cookies.binarycookies`).
- **L2** — Webhook/SDK next: suffixes 194/263 accept (identical both
  trees), DDNS/tunnel 86/143 on 663 (dyndns-free/mail, noip.me, dedyn.io,
  ddns/dynu TLDs, devtunnels.ms, openvpn/twingate.io/zscaler), metadata
  410/434 (210 both), embedded `127.0.0.1.localho.st` accept-both.
- **L3** — Pilot combined assembly `safal` both trees (30d/20used/6help,
  failed demo before ok, feedback before demos, demos +2 after use,
  verdict +90d).
- **L4** — Report combined validates both trees (`period_hours=168` daily,
  `tables_skipped=1` = listed tables, 1024-byte backup beside 1e9 rows,
  `aggregates_only=False`, 100k `text_hi`).
- **L5** — Scrub CPU next shapes: name-dense/camel-next/quoted-JSON
  ~10–29 µs/char vs 0.3–2.2 control, both trees; merge note — v111 and
  663 are each slow where the other is fast, union must be re-timed.
- **L6** — IDNA: 693-host sweep, 71 divergent v111, **18 after 663**
  (Syriac/Thaana/NKo + Sunuwar/Todhri/Garay/Tulu-Tigalari/Tai Yo tails;
  Python/webhook accept, JS refuses).

Overlaps flagged, not counted: Audit33 data L1/L2/L3 still store on v111
(Task 663 branch); backup next secret names ship live (Audit33 platform-L1
class, 663 merge check); `vscode:`/`steam:` handler residual (Audit25).

Probed clean (data): PDF/OOXML active shapes + formulas/fields/external
rels, txt/md/csv formula leads + export quoting, CSV import bounds, image
frame geometry, zip traversal/symlink/ratio/declared-size/encrypted +
extract owner isolation, table owner filtering/hidden columns/relations/
search/search_hi, SSE hidden-column redaction live, preview escaping,
filename/magic. No new CPU/quadratic blowup in data slice.

Gate BLOCKED 17/24 unchanged. Fix-first: Platform M1, Data L2, Platform
L1, Data L1, Platform L2, Platform L6, Data L3, Platform L5, L3, L4.
