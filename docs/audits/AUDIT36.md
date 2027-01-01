# Audit36 — Task 691 (Wave 122)

Target: canonical v117 (`wave121/task685-merge-v117/repo`, board
**442 / 10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 24**),
copied to `wave122/task691-audit36/repo` and verified diff-identical after
probing (target tree unmodified, pycache cleaned). Baseline: claims
**0/439 docs**. Audits 1–35 not re-reported; Audit35 Mediums verified
fixed canonical v117 (data embed CPU 0.186 s vs 6.575 s pre-fix tree;
platform leak controls 37/37 names + 16/16 shapes refused, live
pet-scan/passkey refused); Audit35 Lows fixed in parallel Task 687
branch (overlaps flagged, not re-counted; survivors verified on both
v117 and 687 trees). Fuzz50 parallel branch, not in v117. No external
network call, fake data only, nothing pushed/published/spent. Worker
does not PASS itself; boss verification owed.

## Verdict: 0 Critical · 0 High · 1 Medium · 8 Low

auth 0/0/0/1 · data 0/0/0/2 · platform 0/0/1/5

Slice reports with runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.
(Data slice: two delegated attempts stopped before probing; the
coordinator ran the data probes directly.)

## Medium (1)

- **Platform M1** — Next leak shapes across audit/scanner/board/jobs
  mirrors: names 353, **223 imperfect / 154 all-leak** (cone-beam/
  fluoroscopy/endoscopy-next, pathology/Gleason/TNM, EEG/MMSE/MELD/
  SOFA, ferritin/PSA/beta-hCG, ABHA/PMJAY/khasra/sale-deed,
  CIBIL/ESOP/cap-table, FIR/bail/custody, payslip/Form-16/
  certificates, search/call/chat history, TOTP-seed/recovery/
  unlock/seed-phrase/ICCID/IMEI); separators 500/143/**142**
  (combining/enclosing/CJK-symbol); phrasings 43/**33**; paths
  141/89/13, query 94/**54**, headers 94/56/54, CLI 141/86/**84**;
  commands 80/34/**33** (pass-show, keychain-find, vault-kv-get,
  curl-user, fly/railway/vercel/netlify/npm login class);
  providers 59/32/**29** distinct real prefixes (xAI/Groq/
  Replicate/Fly/DigitalOcean/Notion/Linear/Jira/Sentry/PostHog/
  Infisical/1Password/Pinecone/E2B/Firecrawl/Tavily/Docker-PAT
  class); i18n PIN/login/verification labels 972/812/**811**;
  held-name pin/ticket/shape tails 2,261/**1,288**. **Live jobs:
  21/38 accepted, 20 stored verbatim (11 keys + 9 values) + result
  verbatim; scheduler gleason/combining verbatim.**

## Lows (8)

Auth:
- **L1** — Identity-assertion header refusal (fuzz49,
  `app.py:4752-4805`) misses proxy/mTLS/OIDC next set on
  `/api/v1`: `Remote-User`, `X-User-Id`, `X-Forwarded-User/Email`,
  `X-Auth-User`, `X-Auth-Request-Email`,
  `Cf-Access-Jwt-Assertion`, `Cf-Access-Authenticated-User-Email`,
  `X-Amzn-Oidc-Identity/Data`,
  `X-Goog-Authenticated-User-Email`, `X-SSL-Client-Verify/DN`,
  `X-Client-Cert`, `Client-Cert`, `X-DPoP`, `X-Client-Id`,
  `X-Admin`, `X-Is-Admin`, `X-Impersonate`, `X-Act-As`,
  `X-Delegated-User` silently ignored (admin-me 200) while fuzz49
  names 400. No bypass; caller-belief ambiguity. Absent from
  v117/687/fuzz50 trees.

Data:
- **L1** — Zip-inner next set stores **and extracts** on both
  trees: `.bash_aliases`, `.inputrc`, `.screenrc`, `.direnvrc`,
  `.tool-versions`, `.nvmrc`/`.node-version`/`.python-version`/
  `.ruby-version`, `Brewfile`/`Podfile`/`Fastfile`, `.travis.yml`,
  `bitbucket-pipelines.yml`, `.drone.yml`, `appveyor.yml`,
  `.woodpecker.yml`, renovate configs, `.aws/config`,
  `.gradle/gradle.properties`, `Library/LaunchAgents/x.plist`,
  `.ics`/`.vcf`/`.eml`, `.duckdb`/`.parquet`/`.avro`,
  `.crt`/`.der`.
- **L2** — PDF RunLengthDecode amplification unjudged on both
  trees: 20 MiB zeros in a 327,681 B file (~64×; ~640 MiB at the
  10 MiB cap), while Flate/ASCII85/ASCIIHex twins refuse on 687.

Platform:
- **L1** — Backup next secret files: **4,029/5,090 shipped v117,
  4,000/5,090 on 687**; restore parity 1 disagreement on 687
  (`Library/Wallet/wallet2.db`).
- **L2** — Webhook/SDK next: suffixes **57/131 accept-both on
  687** (65 v117), DDNS/tunnel **46/97** (49 v117), metadata
  **191/565 accept-both** both trees, embedded-IP **10/42** on
  687; SDK-only accepts fritz.box/home/lan/local/internal/
  onion-class.
- **L3** — Pilot combined-next `safal` both trees (sparse odd-day
  recording 14/27 days, started-gap, used 10, help 2, demos last
  used day, feedback grace +7, verdict +30d).
- **L4** — Report combined-next validates both trees (200 tables
  ×1e9 rows, skipped n//40, text at 24,576 cap, queued
  501,000/done 50,000, backup 1B/100 rows; sparse twin too).
- **L5** — Scrub/scanner CPU command+credential-dense survives
  687: command scanner 5.73 v117/**6.23 µs/char 687**, credential
  jobs **5.02/5.57** (control ~0.33–0.36).

IDNA held, not counted: 1,181-host sweep, divergent 39 all
reverse (py-refuse/js-accept, deliberate fail-closed remainder).

Overlaps flagged, not counted: Audit35 auth L1 (header refusal
non-API routes) reproduces v117, fixed 687; fuzz50 header shapes
ignored v117, fixed parallel branch; Audit35 data L1–L5 +
platform L1–L5 shapes fixed on 687 (incl. `.zshenv`/`.zprofile`,
Crop/Trim/Bleed/ArtBox digit runs, pipe-delimiter CSV marking,
macro spellings, provider/passkey CPU gates).

Probed clean: overview aggregates server-enforced anon/member/
admin/key; keep-alive identity carry-over raw-socket shapes;
cookie/CSRF/Host/Bearer shapes; MFA/key/password/setup races;
md embed next dense shapes bulk-class; PNG/GIF geometry;
most separator families and many commands/providers held;
`is_public_ip` shorthand forms refused. Not completed: email-OTP
live (no HTTP route), board-ledger header row (cold-fold
timeout), timing/enumeration re-probe, hidden-column/SSE/preview/
quota data re-probe, Dart/Ruby SDK literal lists (no toolchains),
redirect live probe (no external network).

Merge note: union of v117 leak tables + 687 Lows/CPU gate needs
combined re-probe; auth L1 names belong in the hoisted 687 header
block. Gate BLOCKED 17/24 unchanged. Fix-first: Platform M1,
Platform L1, Data L1, Platform L2, Auth L1, Data L2, Platform
L5, L3, L4.
