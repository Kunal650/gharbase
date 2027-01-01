# Audit33 — Task 655 (Wave 113)

Target: canonical v108 (`wave112/task649-merge-v108/repo`, board
**424 / 10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 24**),
copied to `wave113/task655-audit33/repo` and verified diff-identical after
probing (target tree unmodified). Baseline: claims **0/427 docs**.
Audits 1–32 not re-reported; Audit32 Mediums verified fixed canonical v108,
Audit32 Lows fixed in parallel Task 651 branch (overlaps flagged, not
re-counted). No external network call, fake data only, nothing
pushed/published/spent. Worker does not PASS itself; boss verification owed.

## Verdict: 0 Critical · 0 High · 1 Medium · 9 Low

auth 0/0/0/0 · data 0/0/0/3 · platform 0/0/1/6

Slice reports with runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.

## Medium (1)

- **Platform M1** — Next leak shapes across audit/scanner/board/jobs mirrors:
  286 names 123 imperfect / 67 all-leak (e.g. `emg_trace`, `blood_glucose`,
  `demat_account`, `puk1_code`, `cc_number`, `draft_messages`, plurals);
  separators 193/101/94 all-leak (supplemental/fullwidth punctuation, control
  chars); paths 79/59/27; commands 58/14/9; providers 90/36/33 (`glpat-`,
  `shpat_`, `sq0atp-`, `GOCSPX-`, `CFPAT-`, `ck_`/`cs_`); i18n 720/325/323
  plus held-name `! ? * + % $ &` tails 286/204 all-leak. **Live jobs 13/13
  next payloads stored verbatim**, result + scheduler verbatim too.
  Audit32 M1 controls hold on v108.

## Lows (9)

Auth — none. The `mfa_required` Set-Cookie anomaly from the interrupted
first attempt was re-probed and is a **false alarm**: empty clear-cookie
only (`app.py:4951`→`app.py:503`), sessions count unchanged, challenge
token refused as cookie/Bearer. MFA challenge/recovery/admin-reset,
setup-token, email-throttle/enumeration/timing (11.2–11.6 ms medians, no
oracle), CSRF, OTP, rate-limit and secure-cookie surfaces probed live clean.

Data:
- **L1** — `data:` active-document MIME types other than text/html
  (`data:image/svg+xml;base64,…`, `application/xhtml+xml`, `text/xhtml`,
  `application/xml`, `text/xml`) store as PDF annot `/URI`, OOXML
  `<a href>`/`<image href>`, docx hyperlink rel + `fldSimple HYPERLINK`,
  and txt/md markdown link, while every `data:text/html` twin refuses
  (`storage.py:1723/3546/7950`).
- **L2** — txt/md autolink `<data:text/html,…>` stores; md-link,
  reference-definition and `<javascript:>`/`<file:>` autolink twins refuse
  (`storage.py:1923` autolink alternative lacks `_DATA_HTML_SCHEME`).
- **L3** — PDF geometry cap bypass by digit shape: `/MediaBox` 16/20-digit,
  7-fraction-digit, `+`-16-digit and leading-zero coordinates store
  (15-digit/6-fraction twins refuse); `/UserUnit 0000000000000099999`
  stores (`storage.py:2910` `_PDF_NUMBER` `\d{1,15}`/`\.\d{1,6}`).

Platform:
- **L1** — Backup ships next secret files: 278/416 on v108, 272/416 after
  Task 651 (password-manager/authenticator/note/mail/chat/exchange
  `data.json`, `seed/mnemonic/totp.json`, `api-keys/key/auth.txt`,
  `.passage/identities`, rar/7z/tar archives); restore parity 2
  disagreements (`.age/key.txt`, kube cache).
- **L2** — Webhook/SDK accept next suffixes 203/292 (202 both), DDNS/tunnel
  30/84 (25 both, incl. `plex.direct` + embedded-IP accept-both), metadata
  28/79 (19 both); identical after 651; all 6 SDKs share lists.
- **L3** — Pilot combined next assembly `safal` on both trees (30d/20used/
  6help, demos final-week after use ended, feedback grace, verdict +180d;
  failed demo/feedback at started+38 ignored).
- **L4** — Report combined next validates on both trees (200 tables/1e12
  rows, users 20100/1000/110/500, files 1M/1TB/100100 new daily, jobs
  queued 900k/done 100k, backup age 192h/fail3/10GiB; weekly + disabled
  variants too).
- **L5** — Scrub/scanner slow-constant CPU next shapes on v108 (scanner
  password-repeat ~6.8, jobs fullwidth-punct ~4.9 µs/char vs 0.6 control;
  ~10× better than Audit32).
- **L6** — IDNA divergence next sweep, 714 hosts: 36 divergent on v108,
  20 after 651 (Arabic/NKo + newest-script tail codepoints Python/webhook
  accept, JS refuses).

## Overlaps / merge-blocker (flagged, not counted)

- Audit32 Low OOXML HTML-consumer shapes still store on canonical v108 —
  fixed in parallel Task 651 branch.
- **Task 651 jobs underscore-dense superlinear regression still present**
  (250 chars 223 ms → 2,000 chars 35.9 s, 4,000 timeout; fixed in v108) —
  bound the gate before merging 651.

## Probed clean (summary)

Auth: session fixation/duplicate-cookie/logout-reuse, password-change
revocation, API-key scope gates, step-up judgement shapes, MFA
challenge/recovery/reset survival, setup-token, enumeration/timing, CSRF,
OTP, rate limits, dashboard newer-overview 401 handling + per-user clears.
Data: PDF URI/OA next spellings, OOXML active shapes, CSV/txt formula +
export leads + import bounds, image frame geometry, zip
inner/traversal/duplicate, table owner filtering/hidden/relations/quota,
search/FTS literal terms, storage/extract quota, backup/restore tamper +
secret exclusion, preview escaping; Audit32 Medium dense shapes bulk-class
in paired timing, no new blowup. Platform: Audit32 M1/Low controls hold
(v108 / 651 as applicable); deliberate exclusions recorded in slice report.

Gate remains BLOCKED 17/24. Fix-first: Platform M1, Data L1, Data L2,
Platform L1, Data L3.
