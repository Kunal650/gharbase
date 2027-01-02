# Changelog — GharBase

All notable changes to GharBase are recorded here, including
failures, rejected work, and security-audit findings. Format follows
Keep a Changelog (Added / Changed / Fixed / Security / Breaking /
Known issues). Versioning rules: see `VERSIONING.md`.

Honesty notes that apply to every entry below:

- Everything so far happened on 2026-12-27 to 2026-12-30, in waves of
  specialist agent-tasks under boss Muse, who re-ran test suites
  before recording each PASS. The public ledger
  (`public/LEDGER.md`) is the source of truth; this file summarises
  it and must never contradict it.
- **No version below has been released.** The repo is LIVE at
  https://github.com/Kunal650/gharbase (owner instruction
  2026-12-27); no release/tag/package published. Users: 0.
  Revenue: ₹0. Cost: ₹0.
- Version labels `0.1.0` / `0.2.0` are the labels found in the code
  at those milestones (see `VERSIONING.md`). The `0.3.0` label was
  applied in Wave 11 Task 83 as the first public-release label;
  applying the label is not a release. The do-not-publish checklist
  in `docs/RELEASE-NOTES-v0.3.0-DRAFT.md` still gates any release.


## Wave 132 — Search-reach overview (Task 732, 2027-01-02)

### Added

- Hindi "खोज की पहुँच" (`#/search-reach-overview`, admin-only,
  counts/rates-only) over existing aggregates: audience reach
  (everyone/member/admin/own-rows searchable tables and
  columns), people who can search, row burden per searchable
  table, report cross-check and audit table events. Table/
  column names, row data and emails are never stored or
  rendered. Distinct from Task 600 search-overview totals and
  Task 668 search-health coverage rates. Zero backend changes.

## Wave 132 — Audit39 Medium fixed (Task 731, 2027-01-02)

### Security

- Audit39 platform Medium M1: next-next-next leak
  shapes across audit redaction, scanner, board and
  jobs are now refused/redacted — capillaroscopy/
  dermoscopy/fetoscopy-class, SOFA/MODS/PIM3/PRISM/
  PELOD/APGAR/RASS/FLACC/EQ5D/PHQ2-class scores,
  cystatin/zonulin/calprotectin-class labs,
  PM-Surya-Ghar/Ayushman/ABHA/Anganwadi/Nikshay/UDID
  identifiers, notification/call-recording/saved-
  passwords/passkey/clipboard/search-history class,
  first-car/favourite-colour/childhood-hero/wedding-
  song/lucky-number/zodiac/birth-time security
  answers, adoption/guardianship/divorce/prenuptial/
  restraining/foster-care/hospice/detox records;
  Arabic-Quranic/Devanagari-stress/Indic-sign/Vedic/
  Batak/Lepcha/Tai-Tham/Cyrillic-ext-A combining plus
  runic/ogham letters and keycap/ZWJ-sequence
  separators; show-me-the-code/burn-after-reading/
  safe-combination phrasings; matching URL paths,
  query, headers and CLI forms; next command forms
  (flyctl/aws-configure/nomad/docker-login/ssh-keygen
  class); distinct provider prefixes with a short
  tail (Voyage, Jina, fal, Telegram-bot, Facebook,
  Alibaba, Tencent, Oracle, AWS session, Roboflow,
  Typeform, Dropbox, Runway, BlackForest); next i18n
  secret-answer/access labels and held-name Grantha/
  runic/keycap/ZWJ tails. Live jobs had accepted
  74/121 such payloads (73 stored verbatim); enqueue
  and schedule now refuse and results are screened.
  Generic/invented brand_ provider shapes (dg_/aai_/
  msg91_/leo_/zoom_-class), KEY/eyJ/A and sk-/sk_
  generic shapes, and Twitter AAAA / Plivo MA generic
  heads stay unflagged as a deliberate remainder.
  Audit39 Lows (10) remain open.

## Wave 131 — Report-rhythm overview (Task 728, 2027-01-02)

### Added

- Hindi "रिपोर्ट की लय" (`#/report-rhythm-overview`,
  admin-only) from existing aggregates only — reports
  aggregate, admin health disk state and latest-50 audit
  report events. Counts/rates/sizes/times only: schedule
  and next/last run, history mix and span, reports-per-week
  rate, average/median/min/max gaps, rhythm swing,
  on-time/late gap shares, expected vs missed slots, size
  total/average/median/min/max, largest share, oldest vs
  newest size trend, retention fill and cover days at the
  observed rate, newest-report freshness, failures and
  failure rate, audit report ok/failed actors and
  last-event age, disk state. Report names and error text
  are never stored in state or rendered (audit actors
  counted transiently at load, then discarded); non-admins
  get an honest note and no fetch; logout/session-death
  clears state and DOM. Trilingual, textContent-only.
  Distinct from Task 596 totals and Task 660 health pages.
  Zero backend changes.

## Wave 131 — Audit39 recorded (Task 727, 2027-01-02)

### Security
- Audit39 recorded open: 0 Critical / 0 High / 1 Medium /
  10 Low (see `docs/audits/AUDIT39.md`). Medium: next-next-next
  leak shapes across the shared scrub table (names, combining
  separators, phrasings, paths, query/headers, CLI, commands,
  provider prefixes, i18n labels; live jobs stored payloads
  verbatim). Lows include identity-assertion header next set,
  zip-inner next set, handler-scheme next set, OOXML embedded
  parts, CSV space-delimiter formula segment, backup/webhook/
  SDK next candidates, pilot/report combined-next assemblies,
  provider-dense CPU. Findings open; fixes follow in later
  waves. Audit36, Audit37 and Audit38 fully fixed canonical.

## Wave 130 — Fuzz round 53 (Task 724, 2027-01-02)

### Security

- Translation / print-render / clone-merge / pin-favourite /
  reaction-rating / relation-link / order-position headers
  (49 names, e.g. `X-Language`, `X-Print`, `X-Clone`,
  `X-Pin`, `X-Reaction`, `X-Parent-Id`, `X-Order`) were
  silently ignored on every route; they are now refused
  with a typed 400 instead of pretending to translate,
  print, clone, pin, rate, link or reorder. Fuzz registry
  317 → 324 targets.

## Wave 130 — Audit38 Lows fixed (Task 723, 2027-01-02)

### Security
- Audit38 Lows 11/11 fixed (Medium M1 fixed Task 719;
  Audit38 fully fixed canonical). Auth: 134 next-next-next identity-assertion
  headers refused typed 400 on every route; setup/login/
  MFA-completion refuse cross-site `Sec-Fetch-Site` and
  cross-host `Referer` when Origin is absent (403 `csrf`, no
  session cookie). Data: PDF decompression judge covers
  dict-to-stream gap/comment, padded filter arrays, `/Length`
  lies and duplicate Length/Filter; zip-inner next-next set
  refused (494/594 stored to 2/594 deliberate); handler-scheme
  next set refused on md/docx/xlsx/PDF surfaces (98/98 to
  0/98); OOXML non-XML parts (`.svg/.emf/.wmf/.html/.bin`)
  refused. Platform: backup next secret set held (2,338/4,526
  shipped to 1/4,526 control only, restore parity 100 to 0);
  webhook/SDK next suffix/DDNS/metadata/embedded-IP sets
  refused in webhooks and all six SDKs; pilot weak stacking
  tightened (`<4` to `<3`); report near-extreme dimensions
  count half; scanner provider-dense CPU gated
  (~4.21 to ~1.21 µs/char x400, differential identical).

## Wave 129 — Webhook delivery-reach overview (Task 720, 2027-01-02)

### Added

- Hindi "सूचना पहुँच" (`#/webhook-delivery-overview`,
  admin-only) from existing aggregates only — webhook
  aggregate, table list, latest-50 audit webhook events and
  admin health disk state. Counts/rates/times only: table
  coverage and uncovered tables, all-tables vs scoped hooks,
  distinct/average/max fields, event-mix shares, deliveries
  and dead share, pending/delivered per enabled webhook,
  outbox per pending and headroom, thread headroom/trouble,
  enabled dead streaks, hook age shape, audit webhook
  ok/failed kinds and last-event age, disk state. Webhook
  names, addresses, hosts, table/field names and secrets are
  never stored in state or rendered (names counted
  transiently at load, then discarded); non-admins get an
  honest note and no fetch; logout/session-death clears
  state and DOM. Trilingual, textContent-only. Distinct from
  Task 588 totals and Task 656 health pages. Zero backend
  changes.

## Wave 129 — Audit38 platform Medium (Task 719, 2027-01-02)

### Security

- Audit38 Platform Medium M1 fixed: next-next leak
  shapes (amnioscopy/electro-next, qSOFA/NEWS2/
  Rankin scores, suPAR/copeptin labs, APAAR/eShram/
  PM-KISAN/MGNREGA/DigiLocker, browsing/incognito/
  autofill/EXIF/healthkit, magic-link/trusted-device/
  captcha-answer, security-answer favourites,
  nominee/biometric-template names; Coptic/Grantha/
  Newa/Zanabazar-class combining and currency/
  Latin-1 symbol separators; tap-to-reveal/
  captcha-answer phrasings; amnioscopy/qSOFA-class
  paths/query/headers/CLI; helm/oras/pulumi/oc/
  auth0/stripe-login-class commands; SendGrid/
  Resend/PubNub/Grafana/HubSpot/Slack-config/
  GitLab-CI/WakaTime/WooCommerce/GitHub-user
  provider prefixes; next i18n secret-answer/access
  labels) now refused/screened on audit, scanner,
  board and jobs surfaces (probe sections to 0;
  providers 52: 15 imperfect / 14 all-leak -> 3/3
  deliberate generic/public site-key remainder).
  Live jobs 60/92 accepted, 59 stored verbatim ->
  91/92 refused at enqueue, innocent accepted and
  result screened.

## Wave 128 — Backup restore-readiness overview (Task 716, 2027-01-02)

### Added

- Hindi backup restore-readiness overview
  (`#/backup-readiness-overview`, admin-only) over the existing
  backup aggregate, admin health disk state, latest report backup
  figures and latest-50 audit backup/restore events: copy mix
  (plain/encrypted/scheduled/manual shares), retention fill and
  days of cover, newest scheduled copy age vs cadence, next-copy
  timing/overdue hours, scheduled failure burden, backup success
  rate, restore events on record, report difference. Counts,
  rates, sizes and times only — backup names and error text are
  never stored or rendered. Distinct from Task 584
  `#/backups-overview` and Task 648 `#/backup-health-overview`.
  Non-admins get an honest note and no fetch; state clears on
  logout/session-death/user-switch/non-admin.

## Wave 128 — Audit38 recorded (Task 715, 2027-01-02)

### Security
- Audit38 recorded open: 0 Critical / 0 High / 1 Medium /
  11 Low (see `docs/audits/AUDIT38.md`). Medium: next-next
  leak shapes across the shared scrub table (names,
  Coptic/Grantha/Newa/Zanabazar combining separators,
  phrasings, paths, query/headers, CLI, commands, distinct
  provider prefixes, i18n labels; live jobs stored next-next
  payloads verbatim). Lows include identity-assertion header
  next-next-next set, login cross-site fetch metadata, PDF
  decompression next shapes, zip-inner next-next set,
  handler-scheme next set, OOXML non-XML parts, backup/
  webhook/SDK next candidates, pilot/report combined-next
  assemblies, provider-dense scanner CPU. Findings open;
  fixes follow in later waves. Audit36 and Audit37 fully
  fixed canonical.

## Wave 127 — Fuzz round 52 (Task 712, 2027-01-02)

### Security

- Visibility-share / money-payment / geo-device /
  import-export / tags-labels / notify-channel /
  attribution-source headers (49 names, e.g.
  `X-Visibility`, `X-Share-With`, `X-Amount`,
  `X-Payment`, `X-Latitude`, `X-Device-Id`,
  `X-Export`, `X-Snapshot`, `X-Tags`, `X-Channel`,
  `X-Email-To`, `X-Source`, `X-Campaign`) were
  silently ignored on every route (pre-fix probe:
  49/49 accepted, 49 rows landed — nothing was
  shared, charged, located, exported, tagged, sent
  or attributed). They are now refused with a typed
  400 in the hoisted fuzz48–51 refusal block, on
  every route and method. Advisory `Accept` /
  `Cache-Control` / `Priority` stay. Fuzz registry
  310 → 317.

## Wave 127 — Audit37 platform Lows (Task 711 platform slice, 2027-01-02)

### Security

- Audit37 platform L1-L5 fixed: backup next secret
  files held (probe 2857/2858 held, notes.txt ships,
  restore parity 0 disagreements); webhook/SDK
  suffix, DDNS TLD-variant, metadata and embedded-IP
  sets refused in webhooks and all six SDKs
  (registrable-label matching); pilot combined-next
  assembly reads beech-ka, genuine weekday safal
  kept; report combined-next refused by extremity
  stacking, individual boundaries still valid;
  credential/provider-dense scrub CPU gated
  (jobs ~0.7-1.2 us/char, differential 0 diffs).

## Wave 127 — Audit37 data Lows (Task 711 data slice, 2027-01-02)

### Security

- Audit37 data L1 fixed, together with the still-open
  Audit36 data L2: PDF stream decompression judging
  now arms for every amplifying filter chain, not
  only Flate -- LZWDecode is decoded (EarlyChange
  from direct/indirect DecodeParms), RunLength and
  LZW chains without Flate, [/Crypt/RunLengthDecode],
  /RL and /LZW abbreviations, escaped spellings and
  indirect /Filter objects (before or after the
  stream; unresolved references judged under each
  amplifying hypothesis) are bounded by the same
  16 MiB per stream / 64 MiB per file caps, with
  every amplifying stage's output counted. Legit
  small Flate/LZW/RunLength/image-filter PDFs still
  store.
- Audit37 data L2 fixed, together with Audit36 data
  L1 names: the zip-inner refusal sets now cover the
  next shell-startup/editor/mail-forward/CI/build/
  credential/launch/script-extension/data-leak
  groups (424/424 candidate names refused, was
  419/424 stored; OOXML templates .dotx/.xltx refuse
  like .pptx rather than storing unscanned inner
  macro/DDE). notes.txt and generic config/settings/
  tasks JSON still store and extract.
- Audit37 data L3 fixed: a CSV cell with an embedded
  pipe-formula segment (`x;|2+2`) now exports
  quote-marked (`x;'|2+2`) like the `x;=2+2` twin;
  legit pipes (`a|b`, `a||b`) stay byte-identical.

## Wave 127 — Audit37 auth Low (Task 711 auth slice, 2027-01-02)

### Security

- Audit37 auth L1 fixed, together with the still-open
  Audit36 auth L1: the next-next proxy/IdP/mTLS
  identity-assertion headers (Authentik, Authelia,
  oauth2-proxy, Keycloak gatekeeper, Pomerium, ALB,
  GCP IAP, Azure EasyAuth, Cloudflare service tokens,
  Envoy XFCC, plus generic `X-User` / `X-Roles` /
  `X-Groups` / `X-Jwt` / `X-Session-Id` / `X-Otp`
  spellings) are now typed-refused 400 `bad_request`
  on every route (hoisted refusal block) instead of
  silently ignored. All 126 Audit37 spellings and all
  22 Audit36 spellings refuse (148 total;
  `X-Actor`/`X-Actor-Id` already refused via fuzz51,
  `X-Auth-Token`/`Api-Key` hoisted from the
  `/api/v1`-only fuzz46 block). No bypass existed
  (anon 401 / member 403 pre-fix); anon/member now
  get the same typed 400. Behaviour change for API
  callers sending those headers; dashboard/SDKs send
  none of them (dashboard CSRF is `X-CSRF-Token`,
  not the refused `X-Csrf`/`X-Xsrf`). `Accept`,
  forwarding, tracing and SSE `Last-Event-ID` stay
  advisory/held.

## Wave 126 — Jobs-queue overview (Task 708, 2027-01-02)

### Added

- Hindi jobs-queue overview (`#/jobs-queue-overview`,
  admin-only) over the existing jobs aggregate (latest 50),
  admin health detail and latest report job totals: due-now
  backlog, wait age, finish pace (1h/24h and per-day
  estimate), duration shape, retry burden, kind
  concentration and schedule cadence ahead. Counts, rates
  and times only; job and schedule names and error text are
  never stored or rendered. Distinct from Task 576
  `#/jobs-overview` and Task 644 `#/jobs-health-overview`.
  Non-admins get an honest note and no fetch; state clears
  on logout, session death, user switch and non-admin
  sessions. Zero backend changes.

## Wave 126 — Audit37 platform Medium M1 fix (Task 707, 2027-01-02)

### Security

- Audit37 platform Medium M1 next leak shapes fixed in
  the shared audit/scanner/board/jobs shape table:
  elastography/fibroscan/physio-next, liquid-biopsy/
  germline, Charlson/Braden/Centor-class scores,
  cystatin/NGAL-class labs, ration-card and
  driving-licence/vehicle-RC/FASTag/e-way/Form-26AS,
  girdawari/khewat, Experian/NACH/CKYC, affidavit/
  arbitration/parole, marksheet/transcript, location/
  login/session history and security-key/YubiKey/
  duress/decoy/MAC/Android-ID names (238 probe names,
  158 imperfect / 97 all-leak → 0/0), IPA/Hebrew/
  Arabic/Syriac/Tibetan/Indic combining, format and
  tag separators (277 → 0), entry-code and security-
  answer/access-number phrasings (48 → 0),
  fibroscan/experian-class URL paths (174 → 0) plus
  query/header/CLI forms (116/116/174 → 0), next
  command forms (bw/op/doppler/infisical/chamber/
  heroku/gh/glab login class; 100 → 0), distinct
  provider prefixes with a short tail (Google API/
  OAuth, Slack/Discord webhooks, AWS, GitHub, GitLab,
  npm, PyPI, NuGet, Buildkite, Harness, Brevo; 24
  distinct → 0), next i18n hint/answer/access labels
  (648 → 0; capitalised labels now judge on every
  tail) and held-name tails (3,451 + 4,930 → 0).
  Live jobs: 41/64 next payloads accepted, 40 stored
  verbatim → 63/64 refused at enqueue, innocent
  accepted, result screened, scheduler refused.
  Deliberate exclusions unchanged (invented brand-
  underscore provider shapes with no distinct real
  prefix, survey_number, bare discord
  token.token.token, router/modem/set_top_box/dth,
  emp_id/badge_number, library_fine/meter_reading,
  utility bills, sb_publishable_, publishable pk
  keys, metadata tails, boarding_pass, generic
  supplier/vendor/mentor/intern-class, public-
  geography and court/judge labels). Audit37 Lows (9)
  and Audit36 Auth/Data Lows (3) untouched. Worker
  branch only; boss verification and merge owed,
  board unchanged.
## Wave 125 — Storage-health overview (Task 704, 2027-01-02)

### Added

- Hindi storage-health overview (`#/storage-health-overview`,
  admin-only, counts/rates-only) over the existing aggregates:
  quota, own file list (first 100), backup aggregate, admin
  health disk state and latest report file totals. Shows cap
  fill, largest-table concentration, empty-table share, file
  size/age shape, backup safety shares and report freshness,
  with plain-language warnings. Table, file and backup names
  are never stored or rendered; missing data says so honestly.
  Distinct from the Task 636 storage overview (totals/posture).
  Zero backend changes.

## Wave 125 — Audit37 recorded (Task 703, 2027-01-02)

### Security
- Audit37 recorded open: 0 Critical / 0 High / 1 Medium /
  9 Low (see `docs/audits/AUDIT37.md`). Medium: next leak
  shapes across the shared scrub table (names, IPA/Hebrew/
  Arabic/Syriac/Tibetan combining separators, phrasings,
  paths, query/headers, CLI, commands, distinct provider
  prefixes, i18n hint/answer/access labels; live jobs stored
  next payloads verbatim). Lows include identity-assertion
  header next-next set, PDF decompression next chains,
  zip-inner next set, CSV pipe-formula, backup/webhook/SDK
  next candidates, pilot/report combined-next assemblies,
  credential-dense scrub CPU. Findings open; fixes follow
  in later waves. Audit36 Medium + Platform Lows fixed
  canonical; Auth+Data Lows (3) remain open.

## Wave 124 — Fuzz round 51 (Task 700, 2027-01-01)

### Security

- Search-page / ownership / priority-SLA / workflow-
  approval / plan-quota / feature-flag / cache-semantic
  request headers are now typed-refused on every route
  (hoisted fuzz48/49/50 refusal block) (400
  `bad_request`) instead of silently ignored:
  `X-Search` / `X-Page` searched and paged nothing,
  `X-Owner` / `X-Created-By` assigned nobody (the row
  still belongs to the session user), `X-Priority` /
  `X-Deadline` queued and escalated nothing,
  `X-Approval` / `X-State` approved and transitioned
  nothing, `X-Plan` / `X-Quota` raised no limit,
  `X-Feature-Flag` / `X-Variant` enabled no variant,
  and `X-No-Cache` / `X-Refresh` revalidated nothing.
  Fuzz registry 303 → 310. Behaviour change for API
  callers sending those headers; no SDK/dashboard sends
  any of them. Plain `Cache-Control` / `Pragma` /
  `Priority` / `X-Timezone` / `X-Locale` stay advisory.

## Wave 124 — Audit36 platform Lows (Task 699, 2027-01-01)

### Security

- Audit36 Platform L1-L5 fixed in branch: backup next secret
  excludes + restore parity (probe 1/5,090 shipped, notes.txt
  only); webhook + six SDK next suffix/DDNS/metadata refusals;
  pilot sparse-recording verdict tightening; report combined
  aggregate caps tightened; scrub/scanner dense-shape CPU gates.
  Auth L1 and Data L1-L2 remain open in this branch.

## Wave 123 — Schema-health overview (Task 696, 2027-01-01)

### Added

- Hindi schema-health overview (`#/schema-health-overview`,
  admin-only, counts/rates-only) over the existing aggregates:
  table list, per-table describe (first 50), quota aggregate
  and latest report totals. Shows checked coverage,
  required/unique/indexed/searchable/hidden shares, linked-table
  and set-null shares, warning density, wide/narrow shares,
  table-limit use and report freshness, with plain-language
  warnings. Table and column names and row data are never
  stored or rendered; missing data says so honestly. Distinct
  from the Task 632 schema overview (kind/posture totals).
  Zero backend changes.

## Wave 123 — Audit36 platform Medium M1 fix (Task 695, 2027-01-01)

### Security

- Audit36 platform Medium M1 next leak shapes fixed in
  the shared audit/scanner/board/jobs shape table:
  cone-beam/fluoroscopy/endoscopy-next, pathology/
  oncology markers, neuro scores, lab-next, ABHA/
  PMJAY/land-record, CIBIL/ESOP/cap-table, FIR/bail/
  custody, payslip and Form-16 certificates, search/call/
  chat history and TOTP-seed/recovery/unlock/seed-
  phrase/ICCID/IMEI names (353 probe names, 223
  imperfect / 154 all-leak → 1/1, survey_number only,
  a public land-parcel id), combining/enclosing/CJK-
  symbol/fullwidth/pictograph/emoticon/transport/
  supplemental/VS-supplement separators (500 → 0),
  your-code/unlock-with/PIN phrasings (43 → 0),
  gleason/cibil-class URL paths (141 → 0) plus query/
  header/CLI forms (94/94/141 → 0), next command
  forms (80 → 0), distinct provider prefixes (xAI/
  Groq/Replicate/Fly/DigitalOcean/Notion/Linear/Jira/
  Sentry/PostHog/Infisical/1Password/Pinecone/E2B/
  Firecrawl/Tavily/Docker-PAT class; 59 → 1, the bare
  discord token.token.token shape only, no distinct
  prefix), next i18n PIN/login/verification labels
  (972 → 0) and held-name pin/ticket/shape emoji
  tails (2,261 → 0). Live jobs: 21/38 next payloads
  accepted, 20 stored verbatim → 37/38 refused at
  enqueue, innocent accepted, result screened,
  scheduler refused. Deliberate exclusions unchanged
  (router/modem/set_top_box/dth, emp_id/badge_number,
  library_fine/meter_reading, utility bills,
  sb_publishable_, metadata tails, boarding_pass,
  generic supplier/vendor/mentor/intern-class,
  public-geography and court/judge labels). Audit36
  Lows (8) untouched. Worker branch only; boss
  verification and merge owed, board unchanged.

## Wave 122 — People-health overview (Task 692, 2027-01-01)

### Added

- Hindi people-health overview (`#/people-health-overview`,
  admin-only, counts/rates-only) over the existing aggregates:
  users list, own API keys, the latest 50 audit events and reports
  aggregate. Shows active/admin/member shares, account-age
  shape, login success rate, actor concentration, key-hygiene
  shares and report freshness, with plain-language warnings.
  Names and emails are never stored or rendered; actor names
  are transient-counted and discarded; missing data says so
  honestly. Distinct from the Task 624 people overview
  (totals). Zero backend changes.

## Wave 122 — Audit36 recorded (Task 691, 2027-01-01)

### Security
- Audit36 recorded open: 0 Critical / 0 High / 1 Medium /
  8 Low (see `docs/audits/AUDIT36.md`). Medium: next leak
  shapes across the shared scrub table (names, separators,
  phrasings, paths, query/headers, CLI, commands, provider
  prefixes, i18n PIN/login/verification labels, held-name
  tails; live jobs stored next payloads verbatim). Lows
  include identity-assertion header next set, zip-inner
  next set, PDF RunLengthDecode amplification, backup/
  webhook/SDK next candidates, pilot/report combined-next
  assemblies, scrub CPU constants. Findings open; fixes
  follow in later waves. Audit35 is fully fixed canonical.

## Wave 121 — Fuzz round 50 (Task 688, 2027-01-01)

### Security

- Async-schedule / retention-TTL / privacy-encrypt /
  callback-notify / concurrency-lock / audit-reason /
  force-bypass request headers are now
  typed-refused on every route (landed in the hoisted
  fuzz48/49 refusal block at merge v118, Task 689) (400 `bad_request`) instead of silently
  ignored: `X-Async` / `X-Run-At` still landed the row
  immediately, `X-TTL` / `X-Auto-Delete` never expired
  anything, `X-Encrypt` / `X-Redact` stored the plain
  value, `X-Callback-Url` was never called,
  `X-Expected-Version` checked nothing, `X-Audit-Reason`
  was recorded nowhere, `X-Consistency` / `X-Region`
  pinned nothing, and `X-Soft-Delete` /
  `X-Skip-Validation` / `X-Force` changed no semantics.
  Fuzz registry 296 → 303. Behaviour change for API
  callers sending those headers; no SDK/dashboard sends
  any of them. `Cache-Control` / `Pragma` / `Priority` /
  `X-Timezone` / `X-Locale` stay advisory.

## Wave 121 — Audit35 Lows fix (Task 687, 2027-01-01)

### Security

- Audit35 Lows 11/11 fixed in branch (Task 687): fuzz48/49
  header refusal hoisted above static/health/public dispatch
  (admin `/health` no longer serves detail under an unchecked
  `Signature` header); PDF FlateDecode streams bounded-
  decompressed (16 MiB/stream, 64 MiB/file), zip-inner
  execution-by-position basenames/paths/extensions refused,
  PDF page-box digit-run scan-window evasion fails closed,
  CSV export delimiter-embedded formula segments quote-marked,
  XLSX form-control `macro=`/`FmlaMacro` refused; backup next
  secret files excluded with restore parity (probe shipped
  3,114/3,635 → 1/3,635, only notes.txt), webhook/SDK next
  suffix/DDNS/metadata refused across all six SDKs (suffix
  121/157 → 4/157 appliance remainders, DDNS 77/108 → 0,
  metadata 418/635 → 0 accept-both); pilot combined-next
  assembly no longer `safal`, report cross-field validation
  tightened (jobs pending vs done/dead magnitude), jobs/
  scanner passkey-dense scrub CPU gated (differential 0
  diffs). Audit35 Mediums fixed canonical in v117;
  with these Lows, Audit35 is fully fixed canonical
  in v118. Gate still BLOCKED 17/24.

## Wave 120 — Settings-health overview (Task 684, 2027-01-01)

### Added

- Hindi settings-health overview (`#/settings-health-overview`,
  admin-only, counts/rates/posture-only) over the existing
  aggregates: admin health detail, users list, own API keys,
  backup aggregate + schedule, report schedule, table rules
  (first 50) and webhooks list. Shows how many safety settings
  are on, schedule failure counts, key/webhook pressure and
  table-openness shares, with plain-language warnings. Names,
  emails, addresses and row data are never stored or rendered;
  missing data says so honestly. Distinct from the Task 620
  security-settings overview (posture totals). Zero backend
  changes.


## Wave 120 — Audit35 Mediums fix (Task 683, 2027-01-01)

### Security

- Audit35 data Medium M1 fixed: markdown/txt
  `data:image/svg+xml` image-embed scan no longer
  tokenises the full 8192-char bound per embed
  (64,000 embeds 45.2 s -> 0.4 s measured); clean-label
  fast path plus backward chunk scan, 8192 fail-closed
  bound kept, verdict differential 0 mismatches.

- Audit35 platform Medium M1 next leak shapes fixed in
  the shared audit/scanner/board/jobs shape table:
  PET/DEXA/endoscopy/genomic/fertility/mental-health/
  lab, scheme/licence, pension/tax-notice, history/
  discharge, legal/family and passkey/WebAuthn/FIDO/
  PUK3 names (836 probe names, 723 imperfect / 431
  all-leak → 44/35, deliberate generic supplier/
  vendor/mentor/intern-class, public-geography and
  court/judge labels only), variation-
  selector/musical/Braille/CJK-stroke/enclosed-
  ideographic and double-emoji/spaced/repeated-symbol
  separators (323 → 0), the-code/key-is and value-is-
  the-passkey/auth-code phrasings with core ++/--/__/??
  tails, /pet-scan/-class URL paths (263 → 14
  deliberate generic paths) plus query/header/CLI
  forms (85/85/255 → 0), next command forms
  (77 → 0), distinct provider prefixes dp.sa./hvb./
  pul-/sqa_/squ_/ico- (invented brand_ shapes remain
  unflagged, 90/98 probe cases by design), next i18n
  secret-code/access-code labels (2,392 → 0) and
  held-name emoji/dingbat/star/section/supplemental
  tails (2,040 → 0). Live jobs: 17 next payloads
  accepted / 15 stored verbatim → refused at enqueue
  or screened, scheduler refused, innocent accepted.
  Deliberate exclusions unchanged (router/modem/
  set_top_box/dth, emp_id/badge_number, library_fine/
  meter_reading, utility bills, sb_publishable_,
  metadata tails, boarding_pass). Worker branch only;
  boss verification and merge owed, board unchanged.


## Wave 119 — Machine-health overview (Task 680, 2027-01-01)

### Added

- Hindi machine-health overview (`#/machine-health-overview`,
  admin-only, counts/rates/times only) over the admin health
  detail + backup aggregate + reports aggregate: uptime and
  restart recency, job and webhook-delivery success rates,
  outbox fill, backup freshness/encrypted share, report
  freshness. Distinct from Task 612 `#/health-overview` (raw
  counts). Names, hosts and addresses are never stored or
  rendered; non-admins get an honest note and no fetch;
  missing data renders "could not tell", never an invented
  number. Zero backend changes.

## Wave 119 — Audit35 recorded (Task 679, 2027-01-01)

### Security
- Audit35 recorded open: 0 Critical / 0 High / 2 Medium /
  11 Low (see `docs/audits/AUDIT35.md`). Mediums: md/txt
  `data:image/svg+xml` image-embed scan CPU (64,000 embeds
  45.9s), and next leak shapes across the shared scrub
  table (names, separators, paths, commands, provider
  prefixes, i18n tails; live jobs stored next payloads
  verbatim). Lows include PDF Flate amplification,
  zip-inner execution-by-position next set, CSV export
  delimiter-embedded formula, backup/webhook/SDK next
  candidates, pilot/report combined assemblies, scrub CPU
  constants. Findings open; fixes follow in later waves.
  Audit34 is fully fixed canonical.

## Wave 118 — Fuzz round 49 (Task 676, 2027-01-01)

### Security

- Dry-run / tenant-scope / identity-assertion /
  alternate-token / field-filter / transfer-semantic
  request headers on API routes are now typed-refused
  (400 `bad_request`) instead of silently ignored:
  `X-Dry-Run: true` still landed the row, `X-Tenant-Id`
  scoped nothing, junk `X-Remote-User` / `X-On-Behalf-Of`
  / `X-User-Role` identity claims were dropped, `apikey`
  / `X-Access-Token` / `DPoP` / `X-Signature` beside a
  session was never checked, `X-Filter` / `X-Limit` /
  `X-Fields` / `X-Format` shaped nothing, and
  `Content-Transfer-Encoding: base64` on a plain body
  was parsed as-is while `Early-Data` marked a
  replayable 0-RTT write. Fuzz registry 290 → 296.
  Behaviour change for API callers sending those
  headers; no SDK/dashboard sends any of them.

## Wave 118 — Audit34 Lows fix (Task 675, 2027-01-01)

### Security

- Audit34 Lows 9/9 fixed canonical (Task 675): embedded-image geometry judged
  (PDF XObject/inline/SMask, OOXML media by magic, JPEG EXIF
  thumbnail), PNG compressed ancillary bounded (1 MiB/chunk,
  4 MiB total), zip-inner next container/build set refused;
  backup next secret files excluded with restore parity
  (probe shipped 2,177/2,718 → 1/2,718, only notes.txt),
  webhook/SDK next suffix/DDNS/metadata refused across all six
  SDKs; pilot combined assembly no longer `safal`, report
  cross-field validation tightened, jobs/scanner dense-shape CPU
  gated (differential 25,781 texts, 0 diffs), IDNA divergence
  18 → 0 (fail-closed Cn refusal, `xn--` works).

## Wave 117 — Activity-health overview (Task 672, 2027-01-01)

### Added

- Hindi activity-health overview (`#/activity-health-overview`,
  admin-only, counts/rates/times only) over the latest-50 audit
  events + reports aggregate + admin health disk state:
  success/failure rates, newest-event freshness, actor/kind
  concentration, login failures, consecutive-failure streak.
  Distinct from Task 608 `#/activity-overview` (totals/kinds).
  Actor/target names are counted transiently and never stored
  or rendered; non-admins get an honest note and no fetch;
  missing data renders "could not tell", never an invented
  number. Zero backend changes.

## Wave 117 — Audit34 Medium fix (Task 671, 2027-01-01)

### Security

- Next leak shapes across audit redaction, scanner,
  board and jobs are now redacted/refused: imaging/
  lab-hormone/fertility/STD/addiction, scheme-loan/
  licence, portfolio/tax, history/diary, payslip/
  marks, deed/custody and PUK2/plural/camel credential
  names (285 names added to the shared shape table,
  1228 -> 1513), CJK-bracket/modifier-letter/
  letterlike/invisible-math separators, secret/auth/
  license-key code-is and value-is-the-password
  phrasings, . # @ _ - core-name tails, /mri/-class
  URL paths, next command forms (openssl -k, cargo
  login, mosquitto_sub/mqttx -P, ccrypt -K,
  ldappasswd, rpcclient -U, pdfcpu -upw, bw login,
  gopass insert echo pipe, authkey), distinct
  provider prefixes with a short tail (sq0idp-/
  shppa_/prj_live_sk_/fsq3/sgp_/alcht_/doo1_/AWS
  key-id prefixes) and structured Plivo/Intercom/
  DeepL/Salesforce/Asana/OVH shapes, next i18n
  password names (308 -> 334) and the arrow/star/
  section class tails for every i18n name. Audit34
  probe1: names 251 imperfect -> 13 (deliberate
  lower-weight labels only), separators/phrasings/
  paths/query/headers/CLI/commands/i18n -> 0,
  providers 26 -> 3 (publishable/generic only).
  Live jobs 22/22 verbatim -> refused/screened,
  scheduler refused. Audit34 Lows 9 fixed Task 675 (Wave 118).

## Wave 116 — Search-health overview (Task 668, 2027-01-01)

### Added

- Hindi "खोज की सेहत" (`#/search-health-overview`,
  admin-only) over the existing table list + describe
  (first 50), latest report totals, admin health disk
  state and latest-50 audit table events: search
  coverage/readiness rates, hidden/indexed posture,
  public-read exposure share, rows-per-searchable-table
  estimate. Counts/rates only — table/column names and
  row data are never stored or rendered; non-admins get
  an honest note and no fetch. Distinct from Task 600
  `#/search-overview`. Zero backend changes.

## Wave 116 — Audit34 recorded (Task 667, 2027-01-01)

### Security
- Audit34 recorded open: 0 Critical / 0 High / 1 Medium /
  9 Low (see `docs/audits/AUDIT34.md`). Medium: next leak
  shapes across the shared scrub table (names, separators,
  paths, commands, provider prefixes, i18n tails; live jobs
  stored next payloads verbatim). Lows include embedded-image
  geometry unjudged, PNG compressed ancillary amplification,
  zip-inner next container/macro/build set, backup/webhook/SDK
  next candidates, pilot/report combined assemblies, scrub
  CPU constants, IDNA divergence. Findings open; fixes follow
  in later waves. Audit33 is fully fixed canonical.

## Wave 115 — Fuzz round 48 (Task 664, 2027-01-01)

### Security

- Version / signature / representation-metadata /
  negotiation / preflight headers on API routes are now
  typed-refused instead of silently ignored:
  `X-API-Version` / `API-Version` / `Accept-Version` /
  `X-Version` / `Content-Version` / `Version` (999 still
  got the v1 shape), `Signature` / `Signature-Input` /
  `Proxy-Authorization` / `X-Authorization` /
  `X-CSRFToken` / `X-XSRF-Token` (junk beside a session
  was never checked), `Content-Language` /
  `Content-Location` / `Content-Disposition` (declared
  representation was not stored), `Accept-Datetime` /
  `Accept-Patch` / `Accept-Post` / `A-IM` / `IM` /
  `Delta-Base` (negotiation never ran), and
  `Access-Control-Request-*` / `Sec-WebSocket-*`
  handshake headers on plain requests. Underscore header
  names (`X_Api_Key`) are refused too: proxies/CGI layers
  drop or hyphen-normalise them, so the app and the layer
  in front disagree on which credential was sent.
  `Accept` / `Accept-Encoding` / `Accept-Language` stay
  advisory. Six new fuzz targets (registry 284 → 290).

## Wave 115 — Audit33 data Lows L1–L3 (Task 663, 2027-01-01)

### Security

- Audit33 data L1: a `data:` link/navigation target
  carrying a script-bearing document under a MIME type
  other than `text/html` (`image/svg+xml`,
  `application/xhtml+xml`, `text/xhtml`,
  `application/xml`, `text/xml`) stored on every surface
  its `text/html` twin refused (PDF `/URI`, OOXML link
  href / hyperlink relationship / HYPERLINK field and
  formula, txt/md markdown link). Those targets now
  refuse everywhere the `text/html` rule ran, including
  the inert/bulk/trigger proofs that mirror it.
  Image-context uses keep `data:image/svg+xml` allowed
  exactly as before (img src/srcset/poster, style
  `url()`, OOXML image/use/feImage href, markdown image
  embed); the non-image document types refuse there too.
  A markdown reference definition refuses fail-closed
  even for svg, since the definition alone does not say
  whether a link or an image use consumes it.
- Audit33 data L2: the txt/md autolink spelling
  `<data:...>` stored while the inline-link twin
  refused; the autolink branch (literal and entity
  passes) now judges the same `data:` document set.
- Audit33 data L3: PDF page-geometry numbers spelled
  past the old digit-shape cap (16+ integer digits, 7+
  fraction digits, leading zeros, trailing-dot reals)
  never matched the box/UserUnit patterns and were never
  judged. Every PDF number spelling now matches and is
  judged in bounded form, so no digit run bypasses the
  geometry cap or reaches `float()` unbounded.

## Wave 115 — Audit33 Platform Lows L1/L2/L6 fixed (Task 663 slice platform-a, 2027-01-01)

### Security
- L1: plain backup no longer ships the next secret files
  (272/416 probed candidates shipped -> 25/416, only
  notes.txt + generic data-export .csv deliberate
  remainders; restore-path parity disagreements 2 -> 0,
  closing `.age/key.txt` and `.kube/cache/...`).
  Password-manager/authenticator/note/mail/chat/exchange
  `data.json` paths, health/lab + Indian scheme/legal
  document names, seed/mnemonic/recovery/totp/otp/pin/
  passwords.json, api-keys/key/keys/credential/
  credentials/auth/history/bookmarks text+json (the
  credentials.txt/history.txt/keys.txt neighbours flip
  to secret), `.passage/identities`, Firefox
  addons/extensions/prefs, package-manager caches,
  gcloud configuration, `*.rar` and data/files/
  documents/photos/videos/music archives (data.tar.gz
  flips to secret), backup.tbz2/.txz/.tzst.
- L2: webhook + all six SDKs refuse the next service/
  device suffixes (203/292 accept-either -> 44/292,
  CMS/brand ghost..hisense + zoom/webex/whereby
  deliberate legal), FreeDNS/No-IP-legacy/Dynu DDNS and
  tunnel suffixes incl. plex.direct embedded-IP forms
  (30/84 -> 5/84 SDK-LAN .example lookalikes;
  embedded-IP 4/22 -> 0/22), and metadata.<cloud>.com +
  metadata.aws/ec2/oci (28/79 -> 9/79 SDK-LAN private
  metadata IPs). example.com stays legal.
- L6: IDNA divergence closed (20/714 -> 0/714): Arabic
  U+0620, NKo U+07CA-CC tail and newest-script tail
  ranges pinned in Python/webhook/JS (typed refuse,
  xn-- still works) with vectors in all six SDK suites.

## Wave 115 — Audit33 platform Lows L3/L4/L5 (Task 663 slice B, 2027-01-01)

### Security
- Audit33 platform L3/L4/L5 addressed on this branch
  (board unchanged at 428/10,000; other Audit33
  findings are sibling slices). L3 pilot tracker:
  positive demos count only on/near a used day
  (within 2 din), feedback grace only while use ran
  into the final recorded week, help after a demo
  must not outnumber unaided use after it, a failed
  demo/feedback is the latest word whenever dated
  (started+38 no longer ignored), and verdict
  freshness tightens 180 → 90 din; the combined next
  assembly and each individual shape now read
  `beech-ka`, genuine paths still `safal`. L4 report
  validation: each Audit32 boundary tightens a notch
  with producer caps to match — user total ≤10×
  active, admins ≤5+active/20, new users ≤active/4,
  files new ≤50/day+total/20, row churn ≤500,000/day,
  completed jobs ≤50,000, skipped ≤tables/20, backup
  size within 10× of file bytes, age beside ≥3
  failures bounded; combined daily/weekly/disabled
  shapes refuse, while queued=1,000,000 alone, age
  144h/failures=5 alone, a 10 GiB backup beside small
  files and huge consistent row totals stay valid by
  design. L5 scrub/scanner CPU: memoised name
  verdicts, exact gate prefilters, shared candidate
  tokenisation, a pattern-5 candidate-name gate
  (extraction cut at the name boundary so core/i18n
  names are covered; glued-prefix names judged by
  anchor suffix), and bounded candidate windows so
  underscore-dense text is linear again; gated vs
  ungated differential is 0 diffs on the pinned
  corpora. No caps changed.

## Wave 114 — Report-health overview (Task 660, 2027-01-01)

### Added

- Hindi "रिपोर्ट की सेहत" (`#/report-health-overview`,
  admin-only) over the existing reports aggregate, admin
  health disk state and latest-50 audit report events:
  freshness age vs cadence, schedule timeliness/overdue,
  retention fill, failure rate, latest-figure completeness
  shares (skipped tables, new rows, active users, dead
  jobs). Counts/sizes/times only — report names and error
  text are never stored or rendered; non-admins get an
  honest note and no fetch. Distinct from Task 596
  `#/reports-overview`. Zero backend changes.


## Wave 114 — Audit33 Medium fixed (Task 659, 2027-01-01)

### Security

- Audit33 Medium 1/1 fixed canonical (Lows 9
  remain open, a later task).
  The shared leak-shape table across audit redaction,
  scanner, board and jobs now covers lab-value /
  health-score / Indian-scheme / demat / PUK / CC /
  draft-message and plural credential names,
  supplemental / fullwidth punctuation, guillemet /
  curly-quote, control-char and next-emoji separators,
  bare symbol tails, password-slash and short
  api-key/token assignments, /eeg/-class URL paths,
  next command forms (doctl, sqlplus, mosquitto_pub,
  plink/pscp, ssh-keygen -N, rclone obscure, pdftk,
  xfreerdp, gpg passphrase, mount_smbfs, kinit echo
  pipe, net use), distinct provider prefixes with a
  short tail and generic-ish prefixes only with a
  long token tail, next i18n password names and the
  ! ? * + % $ & class tails for every i18n name.
  Live jobs payloads that stored 13/13 of these
  verbatim now refuse at enqueue/schedule and results
  are screened. Deliberate exclusions stay visible:
  public social lists, public exam/patent/land-parcel
  labels, bare generic provider tokens, and a one-char
  secret value in scanner/board free text.


## Wave 113 — Webhook-health overview (Task 656, 2027-01-01)

### Added

- Hindi webhook-health overview (`#/webhook-health-overview`,
  admin-only, counts-only) over the existing webhook aggregate,
  admin health disk state and latest-50 audit webhook events:
  delivery success rate, pending share, outbox fill, sender
  thread saturation, auto-disable risk (failure streak 10+ of
  20), wide-scope share, audit posture. Names, hosts and error
  text are never stored or rendered. Distinct from Task 588
  `#/webhooks-overview`. Zero backend changes.

## Wave 113 — Audit33 recorded (Task 655, 2027-01-01)

### Security
- Audit33 recorded open: 0 Critical / 0 High / 1 Medium /
  9 Low (see `docs/audits/AUDIT33.md`). Medium: next leak
  shapes across the shared scrub table (names, separators,
  paths, commands, provider prefixes, i18n tails; live jobs
  stored next payloads verbatim). Lows include `data:`
  active-document MIME types, txt/md autolink, PDF geometry
  cap digit shapes, backup/webhook/SDK next candidates,
  pilot/report combined assemblies, scrub CPU constants,
  IDNA divergence. Findings open; fixes follow in later
  waves. Audit32 is fully fixed canonical.

## Wave 112 — Fuzz round 47 (Task 652, 2027-01-01)

### Security

- Integrity / precondition / protocol-negotiation headers
  on API routes are now typed-refused instead of silently
  ignored: `Content-Digest` / `Repr-Digest` / `Digest` /
  `Content-MD5` / `Want-*-Digest` (a wrong digest still
  landed the row), WebDAV `If` / `Lock-Token` /
  `Destination` / `Depth` / `Overwrite` / `Timeout`
  (preconditions never ran), `Upgrade` / `TE` / `Trailer`
  (nothing negotiated), and `Expect` values other than
  `100-continue`. Junk `Authorization` beside a session
  is now refused on session-only routes too (auth/me,
  api-keys answered 200); keys work on table routes only.
  Six new fuzz targets (registry 278 → 284).

## Wave 112 — Audit32 Lows fixed (Task 651, 2027-01-01)

### Security
- Audit32 Lows 9/9 addressed on this branch (board unchanged
  at 422/10,000; Mediums are Task 647). Auth L1
  (`clearSchOv()` in `clearPerUserState()`) was already fixed
  canonical by Task 639 and is pinned live. Auth L2:
  secondary/describe session death in the older overview
  loaders now clears identity and redirects to login instead
  of rendering partial counts under a zombie session. Data
  L1: OOXML HTML-consumer shapes refuse — HTML
  named-reference / semicolon-less / unquoted href spellings
  and external `src`/`srcset` loads on image-like elements.
  Platform L1: backup secret excludes extended (shipped
  probe candidates 116/276 to 10/276, deliberate remainders
  only, restore parity kept). Platform L2: webhook and all
  six SDKs refuse next service/device suffixes, router/NAS/
  No-IP-legacy DDNS and tunnel suffixes, bare wildcard-DNS
  names and cloud metadata hostnames at config time.
  Platform L3: pilot positive events count only in the
  final portion of the window; stale verdicts read
  beech-ka. Platform L4: report cross-field plausibility
  validation, producer-normalised. Platform L5:
  jobs/scanner scrub CPU gates, differential verdicts
  identical, caps unchanged. Platform L6: Devanagari
  Extended-B, Gurung Khema, Sidetic, Beria Erfe and Khitan
  Small IDNA labels typed-refused consistently (divergent
  12/184 to 0/184).

## Wave 111 — Backup-health overview (Task 648, 2026-12-31)

### Added

- Hindi backup-health overview (`#/backup-health-overview`,
  admin-only, counts-only) over the existing backup aggregate,
  admin health disk state, latest report backup figures and
  latest-50 audit backup events: freshness age vs cadence,
  schedule timeliness/overdue, retention fill, encrypted share,
  manual-backup estimate and failure counts. Backup names and
  error text are never stored or rendered; non-admins get an
  honest note and no fetch. Distinct from Task 584
  `#/backups-overview`. Zero backend changes.

## Wave 111 — Audit32 data Mediums fix (Task 647, data slice, 2026-12-31)

### Security

- PDF hex-string `/URI` uppercase-scheme bypass fixed:
  Javascript:/JAVASCRIPT:/DATA:TEXT/HTML/FILE:/MS-WORD:
  hex spellings now refuse like their lowercase-hex and
  uppercase-literal twins (each scheme letter byte
  alternates its two hex spellings in the safe-shape
  lookahead); benign https/mailto hex targets still store.
- PDF NUL separator fixed: NUL is spec whitespace and
  now joins every separator class, so NUL-only
  `/OpenAction`, header, `/S`, `/Next` and annot-`/URI`
  separator spellings refuse like their TAB/FF twins;
  VT stays a separator fail-closed, and benign
  NUL-separated GoTo/page dictionaries still store.
- PDF bulk proofs: ordinary `(an object)` /
  `(my object file)` titles, `% an object` comments and
  fake headers in titles no longer re-arm the exact
  walks (cover proof plus obj-token accounting), and a
  plain comment inside a dense OpenAction dict
  bulk-judges; overlong OpenAction dicts take the
  exact walk's capped refusal.
- OOXML entity hyphen/letter hrefs (`page&#45;1.html`,
  `p&#97;ge.html`, image/animate twins) bulk-judge;
  entity-split dangerous schemes and handler smuggling
  after an inner quote still refuse.

## Wave 111 — Audit32 Mediums fix, platform slice (Task 647, 2026-12-31)

### Security

- Platform M1: the shared redaction shape table (audit
  log, scanner, board, jobs scrub, mirrored identically)
  now covers the Audit32 next leak shapes —
  biometric/health-score/Indian-scheme/UTR-RRN/passkey
  names, hyphenation-point/tag/deprecated-format/
  eye-shield-emoji separators, `/pmjay/`-class URL
  paths, next command forms, distinct provider prefixes
  (PlanetScale/Stytch/Together), next i18n password
  names and the `- . / | # @ ~ ;` tails for every i18n
  name. Probe leak counts: names 109 imperfect / 56
  all-leak of 192 to 7/5 (deliberate business/dimension/
  public-handle labels only), separators/phrasings/
  paths/query/headers/CLI/commands/i18n to zero,
  providers to deliberate generic prefixes only; live
  job payloads that stored verbatim are now refused,
  results screened, scheduler refused. The jobs
  candidate-name gate is bounded (window + anchor
  segments, same verdicts): underscore-dense scrub was
  superlinear (992 chars ~4 s), now linear. Boss
  verification owed; not a PASS claim.

## Wave 110 — Jobs-health overview milestone (Task 644, 2026-12-31)

### Added
- Hindi "काम की सेहत" (`#/jobs-health-overview`, admin-only,
  counts-only) over the existing aggregates: jobs aggregate
  (latest 50), admin health detail and latest report job totals
  — success/failure rate, retry depth, queue wait age,
  distinct/unregistered kinds and schedule overdue/invalid
  posture. Job/schedule names and error text are never stored
  in state or rendered; non-admins get an honest note and no
  fetch. Distinct from the Task 576 jobs overview. Zero backend
  changes.

## Wave 110 — Audit32 recorded (Task 643, 2026-12-31)

### Security
- Audit32 recorded open: 0 Critical / 0 High / 5 Medium /
  9 Low (auth 0/0/0/2, data 0/0/4/1, platform 0/0/1/6) on
  canonical v105, see `docs/audits/AUDIT32.md`. Findings
  open; Mediums fix is Wave 111 Task 647. Audit31 is fully
  fixed canonical.

## Wave 109 — Fuzz round 46 (Task 640, 2026-12-31)

### Security

- Preference / idempotency / range / alternate-credential
  headers on API routes are now typed-refused instead of
  silently ignored: `Prefer` (tx=rollback still landed the
  row), `Idempotency-Key` on mutating routes (the same key
  inserted twice), `Range` (full 200 returned), and
  `X-Api-Key` / `Api-Key` / `X-Auth-Token` (only
  `Authorization: Bearer` is honoured). Six new fuzz targets
  (registry 272 → 278).

## Wave 109 — Audit31 Lows fix (Task 639, 2026-12-31)

### Security

- Audit31 Lows 9/9 fixed canonical (Audit31 now fully fixed
  canonical). Auth: settings-overview describe chain stops on
  session death and clears/redirects instead of firing up to 50
  doomed describes; `clearUsOv()` added to `clearPerUserState()`
  so a direct admin-to-admin switch no longer carries the previous
  admin's people-overview counts (identical-shape `clearSchOv()`
  swept too, flagged). Data: OOXML duplicate attributes are judged
  per occurrence — a dangerous first `href`/`src`/`values` hidden
  behind a benign duplicate now refuses in both orders. Platform:
  backup secret excludes extended (next candidates shipped
  129/267 to 16/267, deliberate remainders only, restore parity
  kept); webhook and all six SDKs refuse next service/DDNS/tunnel
  suffixes and metadata hostnames at config time; pilot verdict
  counts positive demo/feedback events only on/after the 7th used
  day; report validation refuses implausible users-total/active
  and backup-age/failure combinations; jobs scrub and scanner
  candidate-name gates cut next-shape CPU constants with identical
  verdicts; Hanifi Rohingya IDNA labels are typed-refused
  consistently in Python, webhooks and the JS SDK.

## Wave 108 — Storage overview milestone (Task 636, 2026-12-31)

### Added
- Hindi "जगह का हाल" (`#/storage-overview`, admin-only,
  counts/sizes only) over the existing aggregates: table-data
  quota usage and caps with percentages, largest-table share,
  own file size/age shape (first 100), backup aggregate, disk
  state and latest report file totals. Table, file and backup
  names are never stored or rendered; non-admins get an honest
  note and no fetch. Distinct from the Task 572 files overview.
  Zero backend changes.

## Wave 108 — Audit31 Mediums fix (Task 635, 2026-12-31)

### Security
- Audit31 Mediums 4/4 fixed canonical (Lows 9 open): PDF
  comment-hidden `>>` OpenAction bypass closed (comment-aware
  dict span/segment proof); PDF segment count proof no longer
  defeated by ordinary `(object)` title/name/comment; OOXML
  inner-quote/entity href shapes bulk-judged; next leak shapes
  closed across audit/scanner/board/jobs (live jobs payloads
  refused). Deliberate exclusions recorded in the task report.

## Wave 107 — Schema overview milestone (Task 632, 2026-12-31)

### Added

- Hindi table-schema overview (`#/schema-overview`, admin-only,
  counts-only) over the existing table list + per-table describe
  (first 50) + latest report table total: column kinds
  (text/number/bool/datetime/JSON/reference), required/unique/
  indexed/searchable/hidden/server-managed/default posture,
  widest/narrowest/average table width, reference-link shape
  (linked and self-linked tables, set-null vs restrict) and
  plain-language warnings. Distinct from Task 564
  `#/tables-overview` rules/totals. Describe payloads are reduced
  to counts at load; table/column names and row data are never
  stored or rendered; a failed source reads unknown and a 401
  session death is handed to the error handler, never swallowed.
  Zero backend changes.

## Wave 107 — Audit31 recorded (Task 631, 2026-12-31)

### Security
- Audit31 recorded open: 0 Critical / 0 High / 4 Medium /
  9 Low (auth 0/0/0/2, data 0/0/3/1, platform 0/0/1/6) on
  canonical v102, see `docs/audits/AUDIT31.md`. Findings
  open; Mediums fix is Wave 108 Task 635. Audit30 is fully
  fixed canonical.

## Wave 106 — Fuzz round 45 (Task 628, 2026-12-31)

### Security
- Semantic request headers on API routes are refused instead
  of silently ignored: non-identity `Content-Encoding`
  (415), method-override / rewrite-URL headers (400), and
  conditional headers (`If-Match` and friends) on mutating
  routes (400). Identity encoding and GET/HEAD ETag
  revalidation keep working. Fuzz registry 266 -> 272
  targets. Behaviour change for callers sending those
  headers: they now get a typed refusal.

## Wave 106 — Audit30 auth Low L1 fix (Task 627 slice, 2026-12-31)

### Security
- Audit30 auth Low L1 fixed in branch: the dashboard
  health-overview (`loadHealthOv`) and settings (`loadSettings`)
  loaders had no primary fetch, so a dead session's 401
  `unauthenticated` from backup/reports was swallowed as
  "source failed → unknown" and identity/per-user state was
  never cleared or redirected to `#/login`. Both now route
  catches through a shared handler: a current-sequence
  session-death 401 goes to `handleErr(e, true)` (clear +
  redirect, like every sibling admin loader); any other
  failure still renders unknown and stale completions still
  drop whole. The Task 620 security-settings overview
  (`loadSetOv`, in canonical v101) had copied the identical
  no-primary-fetch shape and is fixed in the same change;
  secondary-fetch swallow precedents (activity/search/tables
  overviews) are untouched. Regression:
  `tests/test_audit30_auth_lows_task627.py` (stub-DOM, real
  `app.js`); Audit30 probe2 scenarios 1–2 now end
  `user=null hash=#/login` with mains hidden.

## Wave 106 — Audit30 data Low L1 fix (Task 627, 2026-12-31)

### Security
- PDF hex-string `/URI` C0-split scheme bypass closed:
  `_PDF_SAFE_HEX` judged only the control pairs
  `00|09|0a|0c|0d|20|7f`, so hex strings split by e.g.
  0x01, 0x08, 0x0b, 0x0e or 0x1f (leading, inside the
  scheme, or before the colon — `javascript:` and
  `ms-word:` included) safe-shaped past the exact judge
  and stored while their literal twins refused. The hex
  control pair is now every C0 pair (00–1f) plus space
  (20) and DEL (7f) in both lookaheads, matching the
  literal shape and the exact judge's strip set.
  Differential regression pin
  `tests/test_audit30_data_lows_task627.py`: every strip
  byte 0x00–0x20 and 0x7f × leading/inside/before-colon
  × literal/hex/indirect spellings refuses for dangerous
  schemes; ordinary https still stores in literal, hex
  and indirect spellings.

## Wave 106 — Audit30 platform Lows fix (Task 627 platform slice, 2026-12-31)

### Security
- Audit30 platform Lows L1–L5 fixed in this slice (Mediums
  are a parallel branch): backup secret-file set extended
  to the 615-surviving shipped shapes (password-manager,
  wallet/chain, messenger, Indian legal/financial
  documents, browser stores, compressed dumps, datastore
  files, named plain databases, `.aws/config`; probe
  428 candidates now ships only the `notes.txt` control,
  restore parity disagreements 0); webhook + all six SDKs
  refuse the next alt-root/service final labels, DDNS/
  tunnel suffixes, `metadata.*` hostnames and embedded-IP
  suffix-label spellings (real gTLDs/ccTLDs, plausible
  public names and public embedded IPs stay legal);
  pilot verdict no longer reads "safal" for the combined
  assembly (help on >1/3 of used days fails, restore/
  export demos count only on/before the last recorded
  day, grace week is feedback-only); report validation
  refuses the combined boundary inconsistencies (jobs
  total ceiling, file bytes plausibility, tighter
  tables-skipped/backup-age/scheduled-count/size bounds,
  disabled-schedule field agreement) while generated
  reports still round-trip; jobs scrub and scanner gain
  exact value-shape gates for dense XML-attr/quoted-JSON,
  keycap-flag, i18n-name and name-sep near-miss shapes
  (differential verdicts identical, caps unchanged).
  Superseded legit pins: `.aws/config`, `other/vault.json`,
  `other/data.sqlite`, bare `id.json`, and the Audit27
  grace-week pilot pin.

## Wave 105 — People overview milestone (Task 624, 2026-12-31)

### Added

- Hindi people overview (`#/users-overview`, admin-only,
  counts-only) over the existing admin users list + own API keys
  + latest-50 audit events + latest report user totals:
  account-age buckets (30/31-90/90+ days), inactive split by
  role, API-key posture (live/revoked/never-expire/admin-scope/
  never-used), recent login/user activity counts and plain-
  language warnings. Distinct from Task 560 `#/users` totals.
  Payloads are reduced to counts at load; names/emails/actors
  are never stored or rendered; a failed source reads unknown
  and a 401 session death is handed to the error handler, never
  swallowed. Zero backend changes.

## Wave 105 — Audit30 Data Mediums fix (Task 623, 2026-12-31)

### Security

- Audit30 Data M1/M2 fixed in branch: the PDF
  simple-dict proof is span-bounded instead of
  cap-bounded (grammar atom counts unbounded, numbers
  to the int() conversion limit, and a one-pass
  segment proof whose spans are the exact walk's
  spans for arbitrary dict/paren nesting and malformed
  /Next arrays), so 33 sibling nested dicts/strings,
  depth-7 nesting, paren-5 strings and 129-digit
  object numbers no longer re-arm the per-object walk
  at ~30-45 s per zip4 store/extract. The OOXML bulk
  link grammar is judgement-shaped instead of
  charset-shaped (query-amp/entity-amp, https, paren,
  bracket, space, unquoted and colon-in-path hrefs
  are bulk where the decoded value provably cannot
  fire the dangerous-scheme or image/use external
  judgement; animate values judge segment by segment;
  a benign inner name='value' shape after an inner
  quote is bulk), so ordinary href spellings no
  longer pay the per-tag walk, while handler
  smuggling (title="x' onload = 'evil"), entity/tab-
  split schemes and external image/use targets still
  refuse exactly as the walks judge them.

## Wave 105 — Audit30 Platform Medium M1 fix (Task 623, 2026-12-31)

### Security

- Audit30 Platform M1 fixed in branch: next leak shapes
  across audit redaction, scanner, board and jobs are
  refused/redacted — biometric/health/Indian-ID/lightning/
  sensitive names (voiceprint, gait_pattern, pregnancy_test,
  suicide_risk, donor_id, csc_id, descriptor, cosigner,
  lnurl, bolt11, preimage, channel_id, gotra, patient_id,
  exchange_api, kyc_document, history/menstrual names,
  pronouns, deadname, children_names, eps/gratuity/pension,
  branch_code, customer_id, joint_holder, household/census/
  beneficiary/student ids, cgpa/sgpa, toll/parking tags and
  the board/jobs tail), dash-variant/ZWSP/BOM/middle-dot/
  repeated-symbol and bracketed/quoted-holder separators,
  is-dash and ^~/` phrasings, XML element form, /claim/-
  class URL paths, query/header/CLI next sets, next command
  forms (psql, Redis ACL, mongo changeUserPassword,
  chpasswd, net user, dscl, security add-generic-password,
  keytool, vercel herestring, npm _authToken, consul,
  etcdctl, terraform login, cmdkey, ipmitool), distinct
  provider prefixes (SG./AKIA/ASIA/lsv2_/secret-token-/AC/
  shpat_/shpss_/xkeysib-/ghp_/CFPAT-) and next i18n
  password names. Probe re-measured on v100 then after the
  fix: names 92 all-leak -> 6 deliberate workplace labels
  (school/college/employer/job_title/designation/
  department; reporting_manager audit/board/jobs only),
  separators 16 -> 0, phrasings 4 -> 0, paths 48 -> 0,
  query 10 -> 0, headers 5 -> 0, CLI 28 -> 0, commands
  13 -> 0, i18n 152 -> 0, provider distinct all-leak ->
  0 (29 invented/generic prefixes remain deliberate
  exclusions); live jobs 12/12 payloads refused, result
  redacted, scheduler 2/2 refused. One shared shape table,
  mirrored across the four surfaces. No check weakened.

## Wave 104 — Security-settings overview (Task 620, 2026-12-31)

### Added
- Hindi "सुरक्षा-सेटिंग का हाल" (`#/settings-overview`,
  admin-only, counts-only) over existing aggregates: admin
  health detail (bind/trusted-proxy/setup), admin users list
  (active/admin/member counts), table list + describe first 50
  (public/member read, public write, owner-only, hidden
  columns), webhooks list (on/total, all-tables/fields scope),
  backup aggregate (schedule, encryption, plain/encrypted
  counts) and report schedule. Payloads are reduced to counts
  on load — names, emails, addresses and row data are never
  stored or rendered. Plain-language warnings (setup pending,
  public bind, one/no active admin, public-write tables,
  schedules off, plain-only backups, all-tables webhooks,
  partial table check); missing data says unknown, never
  invented. Trilingual, textContent-only. Non-admins get an
  honest note and no fetch; state/DOM clear on
  logout/session-death/user-switch/non-admin, sequence guard
  drops pre-logout responses. Zero backend changes.

## Wave 104 — Audit30 recorded (Task 619, 2026-12-31)

### Security
- Audit30 (`docs/audits/AUDIT30.md`): 0 Critical / 0 High /
  3 Medium / 7 Low, findings open. Mediums: PDF simple-dict
  caps one past re-arm exact walk (33 sibling nested dicts/
  strings, depth-7, paren-5, 129-digit objnum — cap widening
  only moves the cliff, span-bounded proof owed); OOXML
  ordinary href spellings (query-amp/https/paren/brackets/
  space/unquoted/colon/entity) slow; next leak shapes across
  audit/scanner/board/jobs with live jobs storing next payloads
  verbatim. Fix in Wave 105 Task 623; Lows open.

## Wave 103 — Fuzzing round 44 (Task 616, 2026-12-31)

### Fixed

- Content-Type parameters are judged, not silently ignored:
  `application/json; charset=utf-16` was accepted with the
  body decoded as UTF-8 anyway, and duplicate/unknown/
  malformed parameters (charset twice, `foo=bar`, trailing
  `;`) passed on JSON routes and the backup zip upload.
  Only the bare media type, plus one `charset=utf-8` on
  JSON (quoted/case variants kept), is honoured; the rest
  refuse typed 415 `bad_content_type`.

## Wave 103 — Audit29 Lows fix (Task 615, 2026-12-31)

### Security

- Audit29 Lows 8/8 fixed in branch: enabled backup/report schedule
  postponement by weekday/daily_at now needs step-up when the next
  run moves later; txt/md many-column formula judging is
  lead-anchored like CSV (verdicts identical, refusal no longer
  7-10x benign); backup secret excludes extended (probe: 6/503
  deliberate benign files ship, strong subset held, restore parity);
  webhook + all six SDKs refuse next alternative-root/DDNS/tunnel
  suffixes, metadata.goog, and non-canonical embedded-IP wildcard
  spellings (.ar/.box gTLD/ccTLD stay legal); typed IDN labels in
  ancient-RTL/Cyrillic-Ext-C/Mende ranges refused on webhook/Python
  (xn-- form works); pilot verdict requires events on/after first
  used day, latest demo decides, help judged over used days; report
  validation cross-checks skipped/jobs/files/users/backup-age/
  schedule cadence; jobs scrub + scanner prefilters cut script/URL
  CPU with identical verdicts.

## Wave 102 — Health overview (Task 612, 2026-12-31)

### Added
- Hindi "सेहत का हाल" (`#/health-overview`, admin-only,
  counts-only) over the existing admin health detail
  (`GET /health`) + backup aggregate (`GET /api/v1/backup`) +
  report schedule/latest (`GET /api/v1/reports`): server,
  version, uptime, bind, disk, jobs queued/running/done/dead,
  stuck threads, registered job/hook kinds, activity events,
  webhooks, backup/report schedules, backup total and age,
  last report and totals. Plain-language warnings (setup
  pending, low disk, dead/stuck jobs, public bind, schedules
  off, no/stale backup, backup failures); missing data says
  unknown, never invented. Trilingual, textContent-only.
  Non-admins get an honest note and no fetch; state/DOM clear
  on logout/session-death/user-switch/non-admin, sequence
  guard drops stale responses. Zero backend changes.

## Wave 102 — Audit29 Mediums fix, data slice (Task 611, 2026-12-31)

### Security
- Data M1: PDF simple-dict proof exclusions no longer
  re-arm the exact per-object walk — 17 sibling nested
  dicts, 33-digit object/generation numbers, a
  nested-paren title string, depth-3 nesting and a
  multi-reference /Next array now judge through the
  bulk count proof (63 body atoms, six nested dict
  levels, four string paren levels, 128-digit numbers,
  plain-reference /Next arrays captured whole), with
  the span-cap body-length guard unchanged.
- Data M2: OOXML bulk grammar now admits relative
  href/src/location values (no colon/entity/leading
  "//"), spaced equals after an inner quote where no
  quote follows, and multi-colon attribute names judged
  by local name; the handler-smuggling guard
  (title="x' onload = 'evil" refuses) holds. Verdicts
  differentially unchanged; no bound raised.

## Wave 102 — Audit29 Mediums fix, platform slice (Task 611, 2026-12-31)

### Security
- Next leak shapes closed across audit/scanner/board/jobs
  (one shared shape table, mirrored in all four surfaces):
  nostr nsec, `*_macaroon`, channel_backup, health names
  (rh_factor/cd4/viral_load/hba1c/genotype), Indian-ID next
  set (apaar/samagra/parivar), whistleblower/witness/
  victim, keytab, snmp_community and the wider name tail;
  word + CSV/semicolon/pipe and unicode colon-like
  separators; `/login/`-class URL paths; query/header/CLI
  next sets; command forms (htpasswd, openssl passwd,
  rabbitmqctl, echo-pipe secret/sudo, ansible-vault,
  herestring, az keyvault, bw, redis-cli -a, uppercase
  PASS/LOGIN, smbclient, net use, runas); distinct provider
  prefixes; next i18n password names in space/underscore/
  joined spellings. Live jobs/scheduler payloads with these
  shapes now refuse and results are screened. Deliberate
  exclusions recorded in the shape table (denomination,
  npub, generic provider prefixes, lowercase pass/login
  prose); legit prose stays visible, redaction idempotent.

## Wave 101 — Activity overview milestone (Task 608, 2026-12-31)

### Added

- Hindi "गतिविधि का हाल" (`#/activity-overview`, admin-only,
  counts-only) over the existing admin audit query (latest 50)
  + report history: total/checked/ok/failed, distinct
  actor/kind counts, last-24h/7d, newest/oldest, counts by
  kind (auth/backup/data/file/user/report/webhook/other),
  reports kept + latest report time, plain-language warnings.
  Actor/target names are never stored in state or rendered;
  non-admins get an honest note and no fetch; state/DOM clear
  on logout/session-death/user-switch with a sequence guard.
  Trilingual (35 keys x hi/hinglish/en), textContent-only.
  Zero backend changes. Read-only; counts cover the latest-50
  window (partial warning when the log is longer).

## Wave 101 — Audit29 recorded (Task 607, 2026-12-31)

### Security
- Audit29 (`docs/audits/AUDIT29.md`): 0 Critical / 0 High /
  3 Medium / 8 Low, findings open. Mediums: PDF simple-dict
  proof exclusions re-arm exact walk (nested dicts, long
  objnums, nested-paren strings, multi-ref Next); OOXML bulk
  grammar (relative hrefs, apostrophe+spaced-equals title,
  two-colon attr names); next leak shapes across
  audit/scanner/board/jobs with live jobs storing next shapes
  verbatim. Fix in Wave 102 Task 611; Lows open.

## Wave 100 — Fuzzing round 43 (Task 604, 2026-12-31)

### Fixed
- Query parameters on API routes that take none were silently
  ignored (`?status=dead` on jobs, `?enabled=true` on webhooks,
  `?limt=` on tables/backup/reports, `?role=` on users,
  `?bogus=` on me/quota/health, `?next=` on login) and empty
  query segments (`&&`, trailing `&`) were dropped. All now
  refuse typed 400; only routes that really read query
  parameters (rows, reference-options, files, events,
  api-keys, audit, row-delete force) keep them, with their
  existing unknown-parameter checks. Six new fuzz targets
  (registry 254 -> 260).

## Wave 100 — Audit28 Lows fixed (Task 603, 2026-12-31)

### Security
- Audit28 Lows 9/9 fixed in branch: clipboard-copy and
  reference-picker debounce epoch guards; txt/md comma/semicolon/
  pipe-cell formula refusal with prose preserved and arithmetic
  near-miss bulk strip; backup next secret-file excludes with
  restore parity; webhook/SDK next suffix, embedded-private-IP
  resolver-name and punctuation-label refusal; markdown
  private-use/noncharacter/enclosing-mark strip in both twins;
  pilot window anchored to start date; report duplicate/schedule
  cross-checks; scanner/jobs scrub CPU prefilters with identical
  verdicts. Audit28 now fully fixed canonical.

## Wave 99 — Search overview milestone (Task 600, 2026-12-31)

### Added

- Hindi "खोज का हाल" (`#/search-overview`, admin-only,
  counts-only) over the existing table list + per-table describe
  (first 50) + latest report totals: tables with/without
  searchable columns, searchable/text/hidden/indexed column
  counts, read-rule and owner-only counts, latest report rows.
  Table/column names and row data are never rendered; non-admins
  get an honest note and no fetch; state/DOM clear on logout,
  session death, user switch and non-admin, with a sequence
  guard. Zero backend changes. Read-only; detail covers the
  first 50 tables only; real phone/screen-reader test still
  owed, launch gate still BLOCKED 17/24.

## Wave 99 — Audit28 Mediums fix (Task 599, 2026-12-31)

### Security

- Keep-alive API-key identity (`_key_scopes`/`_key_id`) is reset
  per request; a member key on a pooled connection no longer
  poisons later session API-key acts (mint/revoke/rotate).
- Next leak shapes closed across audit/scanner/board/jobs
  (names, word separators, path/query/CLI/provider/i18n forms);
  IDNA divergence classes (Cherokee/Adlam/Old-Hungarian,
  format/tag chars, leading combining mark, RTL+ASCII,
  non-ASCII digits) typed-refused in JS/Python SDKs + webhooks.
- PDF/OOXML/CSV dense-shape validation is bulk/linear again
  (non-simple PDF dicts, OOXML attr grammar, many-column CSV);
  verdicts unchanged, differential-tested.

## Wave 98 — Reports overview milestone (Task 596, 2026-12-31)

### Added
- Hindi "Report ka haal" dashboard page (`#/reports-overview`,
  admin-only) over the existing admin reports status: schedule
  on/off, cadence/time, retention, outbox copy, next/last run,
  kept-report counts by cadence with total size and oldest/
  newest, last report totals (tables/rows/new/updated/skipped,
  users, files, jobs, backup aggregates) and recent failure
  counts. Counts only -- no report name or error text is
  rendered; missing data says "pata nahi chala". Plain-language
  warnings (no report yet, schedule off, on but none made,
  failures, latest-20 partial count, retention full).
  Trilingual, textContent-only, cleared on logout/non-admin
  with a sequence guard. Zero backend changes.

## Wave 98 — Security audit 28 (Task 595, 2026-12-31)

### Security
- Audit28 recorded open (`docs/audits/AUDIT28.md`):
  0 Critical / 0 High / 6 Medium / 9 Low on canonical
  v93. Mediums: keep-alive API-key scope carry-over
  poisons session acts; PDF non-simple dicts, OOXML
  bulk grammar and CSV many-cols long-line CPU; next
  leak shapes on audit/scanner/board/jobs; IDNA
  divergence next class. Fix Wave 99 Task 599.

## Wave 97 — Fuzzing round 42 (Task 592, 2026-12-31)

### Security

- Duplicate JSON keys (any nesting level) now refuse typed
  `bad_json` instead of last-wins; duplicate query parameters
  refuse typed 400 instead of first-wins (`filter` excepted);
  blank query values (`?limit=`) are no longer dropped to
  defaults. Files list/upload/download/preview and table
  export/export.csv refuse unknown query parameters
  (`?limt=`, `?overwrite=true`, `?limit=` on export silently
  exported everything); file delete refuses any body/query.
  Six new fuzz targets (registry 248 -> 254), reachable
  surface only. Behaviour change for callers sending
  duplicate/blank/extra parameters: now typed 400.


## Wave 97 — Audit27 platform Lows fixed (Task 591 platform slice, 2026-12-31)

### Security
- Audit27 platform Lows L1–L6 fixed (canonical v94): backup secret-file excludes
  extended to the next credential/PII set (cloud SSO/
  kube/helm/op stores, password-manager exports, browser
  session/leveldb stores, remote-access/VPN/network
  configs, DB/service configs, HF/Kaggle/Jupyter tokens,
  package-manager and shell rc files, ssh/gpg stores,
  plain-text secret/PII names; bare gradle.properties/
  NuGet.Config now exclude, weak neighbours like
  notes.txt/credentials.txt/settings.json still ship);
  webhook + all six SDKs refuse next alternative-root
  suffixes and binary/octal/scientific/plus numeric
  final labels, non-canonical IP spellings refuse
  (JS raw-host judged), webhook also refuses embedded-
  private-IP resolver names (nip.io/sslip.io), router/
  loopback-resolver hosts and cluster-service suffixes;
  markdown twins strip every Unicode format (Cf) char
  plus the tag plane; pilot restore/export/feedback
  events after the last pilot day + 7-day grace no
  longer read safal (hard-fail events still fail
  whenever dated); stored-report validation refuses
  epoch/pre-2020 generated_at, absurd tz offsets,
  next_run before generated_at and schedule-
  inconsistent backup fields (producer normalises the
  same edges, own reports round-trip); scanner/jobs
  scrub exact necessary-condition gates cut the
  combining/RTL/i18n/NFKC/control slow-constant shapes
  with differential-identical verdicts/redactions.
  Audit27 is now fully fixed canonical.


## Wave 96 — Webhooks overview milestone (Task 588, 2026-12-31)

### Added
- Hindi "Webhook ka haal" dashboard page (`#/webhooks-overview`,
  admin-only) over the existing admin webhooks list: service
  on/off, total/enabled/disabled webhooks, delivery counts
  (queued/delivered/dead), all-tables vs scoped and only-id vs
  with-fields counts, event coverage, dead-streak counts,
  outbox size/budget and attempt-thread counts, newest webhook.
  Counts only -- no name, address, host or secret is rendered;
  missing data says "pata nahi chala". Plain-language warnings
  (no webhook, none enabled, service off, dead deliveries,
  dead streaks, outbox near budget). Trilingual, textContent-
  only, cleared on logout/non-admin with a sequence guard.
  Zero backend changes.

## Wave 96 — Audit27 Mediums fix (Task 587, 2026-12-31)

### Security
- Audit27 Mediums 7/7 fixed (canonical v93): schedule-save epoch guards
  (dashboard), CSV/PDF/OOXML dense-shape linear paths (storage),
  next leak shapes closed on audit/scanner/board/jobs, IDNA NFKC
  collapse refused in JS/Python SDKs and webhooks. Audit27 Lows 12
  fixed in Wave 97 Task 591 (canonical v94). Gate BLOCKED 17/24; users 0; revenue/cost ₹0/₹0.

## Wave 95 — Backups overview milestone (Task 584, 2026-12-30)

### Added

- Hindi backups overview (`#/backups-overview`, admin-only,
  counts-only) over the existing admin backup list + schedule
  status: total / plain / encrypted counts, scheduled
  count/size, schedule on/off, cadence, retention, next run,
  last scheduled backup, last attempt, recent failure count
  and encryption availability, with plain-language warnings
  for no backups, schedule off, enabled-but-none-yet, recent
  failures and plain-only backups. Backup names and error
  text are never rendered; missing data says "unknown"
  honestly. Non-admins get an honest note and no fetch;
  state/DOM clear on logout and a sequence guard drops
  pre-logout responses. Zero backend changes; trilingual
  (hi/hinglish/en), textContent-only. Also fixes the merge-v90
  jobs-overview i18n hi/en segment swap (Hindi block held the
  English strings and vice versa).

## Wave 95 — Security audit 27 (Task 583, 2026-12-30)

### Security
- Audit27 recorded (`docs/audits/AUDIT27.md`): 0 Critical,
  0 High, 7 Medium, 12 Low. Findings open; Mediums fix is
  Wave 96 Task 587. Audit26 is fully fixed canonical.


## Wave 94 — Fuzzing round 41 (Task 580, 2026-12-30)

### Security
- Reachable-surface fuzzing (6 new targets, registry 242 -> 248):
  schedule-run bodies, auth actions, user admin actions,
  row-delete query, audit/list query parameters. Finding:
  unknown JSON keys / query parameters were still silently
  ignored on the remaining semantic routes -- logout
  `{"all": true}` killed only the current session, backup
  schedule run `{"retention": 1}` pruned at the stored
  retention, report schedule run `{"deliver_outbox": false}`
  ran the stored schedule, audit `?actoin=...` returned the
  unfiltered log and audit export `?action=...` exported
  everything (export takes no filter), row delete `?forc=true`
  / `?force=yes` / a JSON force body ran a normal delete.
  All now refuse typed 400 without echoing the key/parameter;
  legit dashboard/SDK shapes unchanged.

## Wave 94 — Audit26 auth Lows fixed (Task 579 auth slice, 2026-12-30)

### Security
- Audit26 auth Lows 6/6 fixed in branch (merge + boss
  verification owed): identity-rotating stale successes
  (login/MFA-login/setup overwriting a newer SPA identity;
  stale logout/change-password/MFA self-reset clearing the
  new user) now drop stale completions whole, CSRF included;
  stale restore-verify/backup-create (x4)/deactivate-activate
  completions no longer flash or render into the next session;
  per-user clear resets dynamic select options, start
  link/note, jobs warnings, schedule/key form defaults,
  column draft and flash/error banners; an open askSecret
  dialog is cancelled (typed password cleared) on
  logout/session-death; CSV/JSON/audit export audit rows
  survive a restore swap; admin-act user-id and jobs id path
  segments refuse non-canonical aliases (`+2`, ` 2`,
  Devanagari digit, `02`) with typed 404.

## Wave 94 — Audit26 data Low L1 (Task 579 slice, 2026-12-30)

### Security
- `.txt`/`.md` first-cell `+`/`-` formula shapes are now
  refused (`+2+2`, `-2+3`, the DDE shape
  `+2+2+cmd|' /C calc'!A0`, function/cell/external
  references, percent, over-64-digit numbers), on direct
  upload and inner-zip text-shaped entries alike; the
  tab-cell and `.csv` twins already refused. The first
  cell is judged by formula shape, not the full
  `cell_is_formula` predicate, so ordinary prose stays
  stored (bullet lists `- item`, `-5 degrees`, phone
  numbers) — deliberately narrower than `.csv`, which
  refuses that prose outright, and than tab cells in the
  same file (full predicate, unchanged). Documented
  tradeoffs: a hyphenated phone/date arithmetic shape at
  line start (`+91-9876543210`, `-2026-12-30`) now
  refuses, and bare-name first cells (`-foo`) still store
  in `.txt`/`.md` while `.csv` refuses them.

## Wave 94 — Audit26 platform Lows fixed (Task 579 platform slice, 2026-12-30)

### Security
- Audit26 platform Lows L1–L6 fixed in branch: backup
  secret-file excludes extended to the next credential
  set (DB/cloud CLI rc files, browser Local State/cert9,
  wallet/key extensions, history basename shape; weak
  names like .gitconfig still ship); markdown twins strip
  the next invisible/format set (visible-width spaces stay
  for legit Hindi text); webhook + all six SDKs refuse
  alternative-root suffixes (.gnu/.zkey/.bazar/.coin/.emc/
  .lib/.ncp/.root) and hex-numeric TLDs; pilot tracker
  days/events before started_on cannot read safal and
  refuse at write time; stored-report validation bounds
  generated_at freshness, cadence period span, next_run
  horizon and backup age (own reports round-trip, poisoned
  status values normalise to unknown); scanner/jobs scrub
  trigger prefilters cut the slow-constant CPU shapes
  (QP-byte, grouped-encoded, dot-chain/email/xml/innocent
  long text) with differential-identical verdicts and
  redactions on the leak/innocent corpus. Audit26 Mediums
  are the parallel Task 575 branch.

## Wave 93 — Jobs overview milestone (Task 576, 2026-12-30)

### Added

- Hindi jobs overview (`#/jobs-overview`, admin-only,
  counts-only) over the existing admin jobs list: total /
  queued / running / done / dead, stuck (zombie) threads,
  error and retry counts over recent jobs, registered job
  types, scheduled jobs (enabled, next/last run) and
  startup-recovery count, with plain-language warnings for
  dead jobs, stuck threads, a queue with nothing running and
  schedules all disabled. Job payloads, results and error
  text are never rendered; missing data says "unknown"
  honestly. Non-admins get an honest note and no fetch;
  state/DOM clear on logout and a sequence guard drops
  pre-logout responses. Zero backend changes; trilingual
  (hi/hinglish/en), textContent-only.

## Wave 93 — Audit26 platform Mediums (Task 575 platform slice, 2026-12-30)

### Security

- Platform M1: the next credential/PII leak shapes are
  closed consistently across audit redaction, the tooling
  scanner, the board secret shapes and the jobs result
  scrub — the next names (github_pat, creds, mother_name,
  hiv_status, mnemonic_phrase, pan_no, ifsc, mac_addr and
  the rest of the Audit26 strong set), compound/bare-symbol/
  bracket/quote separators, leet/homoglyph/encoded/spaced
  name disguises, query/fragment params, signature headers,
  CLI flag space forms, connection-string forms,
  provider/hash bare tokens and grouped-encoded values.
  Live jobs/scheduler payloads carrying those shapes are
  refused at enqueue/schedule time and handler results are
  screened. Legit values stay visible (username CLI forms
  and the public pk_live_ key are deliberate limits);
  redaction stays idempotent and scanner prefilters are
  differential-tested. Audit26 platform Lows are not
  claimed by this slice.
- Platform M2: the JS SDK typed-refuses base URLs whose
  host contains U+1BCA0-U+1BCA3 or U+1D173-U+1D17A, which
  previously collapsed onto the plain punycode host; legit
  IDN/ASCII/xn-- hosts still work. The Python SDK and
  webhooks were checked and do not collapse those
  codepoints, so they are unchanged. Boss verification
  owed; this entry does not PASS itself.

## Wave 93 — Audit26 auth Medium (Task 575 auth slice, 2026-12-30)

### Security

- Auth M1: CSV preview/import (rows page + data wizard, incl.
  the upload -> preview chain) and the starter-pack table-create
  chain in `dashboard/app.js` now capture the per-user epoch and
  discard stale completions whole — sample row values no longer
  render after logout/user switch, and the chain stops between
  steps instead of POSTing further table-creates under the newer
  session. Audit26 auth Lows are not claimed by this slice.


## Wave 93 — Audit26 data Mediums fixed (Task 575, 2026-12-30)

### Security

- Audit26 data M1/M2/M3 fixed in branch (upload validation
  in `gharbase/storage.py`): nested OOXML paragraph XML is
  gated by a letter-trie bulk proof instead of ~60 regex
  alternatives per tag, and the expanded inner part total
  is charged against the scanned-inner cap before scanning
  (a 3,958 B outer zip presenting ~15.2 MiB of inner XML
  no longer escapes that accounting); a quoted-cells CSV
  line with a formula at the end is judged through the
  bulk suppression transform instead of a per-span walk;
  distinct-object PDF `/Next` dicts are proved complete
  by count and their edges materialised only when an
  OpenAction target can actually be reached. Refusal
  verdicts are unchanged apart from the M1 accounting
  charge refusing combined scanned content past the cap.
  Boss verification owed; this entry does not PASS itself.

## Wave 92 — Files overview milestone (Task 572, 2026-12-30)

### Added
- Hindi files overview (`#/files-overview`, admin-only nav,
  read-only, counts-only) over the admin's own file list (first
  100; file names/hashes never rendered) + latest report file
  aggregates (all users): own count/total size, images/documents/
  other, largest, newest, report total files/bytes/new/when.
  Plain-language warnings (no own files, 100-cap partial, no
  report yet); missing data says unknown, never invented.
  Non-admins get an honest note and no fetch; state/DOM cleared
  on logout/non-admin, sequence guard drops pre-logout
  responses. Trilingual 25 new keys. Zero backend changes.

## Wave 92 — Security audit 26 (Task 571, 2026-12-30)

### Security
- Audit26 recorded open in `docs/audits/AUDIT26.md`:
  0 Critical, 0 High, 6 Medium, 13 Low (auth 1M/6L,
  data 3M/1L, platform 2M/6L). Mediums fix is Wave 93
  Task 575. Audit25 is fully fixed canonical.

## Wave 91 — Fuzzing round 40 (Task 568, 2026-12-30)

### Security

- Unknown JSON keys on the remaining action routes are now
  refused typed (400, key never echoed) instead of silently
  ignored: jobs enqueue payloads (`{"encrypt": true}` on
  `backup.create` made a PLAIN backup; a `retension` typo
  pruned at the default count), API-key rotate/revoke
  (`{"ttl_seconds": 60}` preserved the old expiry), webhook
  delete/rotate-secret/test, and backup verify/restore
  bodies. Internal scheduler/run-now payloads carry only
  the allowed keys and keep working.


## Wave 91 — Audit25 Lows fixed (Task 567, 2026-12-30)

### Security

- Audit25 Lows 15/15 fixed in branch (auth 2, data 5, platform 8;
  webhook unknown-keys Low already fixed by fuzz39 Task 556,
  regression-pinned, not double-counted). Audit25 Mediums
  were fixed by Task 563 (canonical v87); Audit25 is now
  fully fixed canonical.


## Wave 90 — Tables overview milestone (Task 564, 2026-12-30)

### Added
- Hindi tables overview (`#/tables-overview`, admin-only nav,
  read-only, counts-only) over the existing table list +
  per-table describe (schema counts/rules, first 50 tables) +
  latest report totals: total/described tables, columns incl.
  hidden, public-read/write, member-read, owner-only, schema
  warnings, latest report rows/when. Plain-language warnings
  (no tables, public-write, schema warnings, unread tables);
  missing data says unknown, never invented. No row data is
  fetched or rendered. Non-admins get an honest note and no
  fetch; state/DOM cleared on logout/non-admin, sequence guard
  drops pre-logout responses. Trilingual 26 new keys.
  Zero backend changes.

## Wave 90 — Audit25 platform Mediums (Task 563 platform slice, 2026-12-30)

### Security
- M1 prefilter weakening: the Task 552 prefilter tightening
  left dlno/simnumber/taxnumber (incl. camelCase), the Latin
  pin arms and "backup words is …" with no trigger, so the
  board was clean always and the scanner clean on lines of
  128+ chars (a padded PIN brief entered a temp ledger).
  Triggers/guards restored in `gharbase/board.py` and
  `tools/scanner.py` without giving back the perf; verdicts
  differential-tested raw-vs-prefiltered on long texts,
  legit prose stays clean.
- M2 next leak shapes closed across audit redaction,
  scanner, board and jobs: attached MySQL `-p` values and
  generic attached `-p` tokens, invisible/small-caps/IPA/
  Indic-script/Hinglish password names,
  office/billing/street address names, `?sid=` and the other
  session/auth query params, unquoted alpha/numeric/symbol
  passwords, otp/pin/mpin/cvv assignments, Indian ID names
  (aadhaar_number, passport_no, gstin, …), the
  decryption_key/password_hash class, HTML input values,
  markdown/backtick assignments, Argon2/crypt/Django
  password hashes, the next provider token shapes,
  base32hex-encoded assignments and quoted-printable
  soft-break names. Live jobs no longer store
  mpin/aadhaar_number/office_address or an attached MySQL
  password verbatim: enqueue refuses, handler results are
  screened. Legit values stay visible, redaction stays
  idempotent, scanner stays linear on the Audit24 shapes.
  Patterns widened in place (scanner 75, board 77, indexes
  unchanged).
- M3 JS SDK IDNA collapse: invisible math operators
  U+2061–U+2064 and Hangul fillers U+115F/U+1160/U+FFA0/
  U+3164 in a host normalised onto the plain punycode host;
  now typed-refused (`invalid_base_url`) on the raw
  authority like the prior IDNA fixes, legit
  IDN/ASCII/`xn--` hosts unaffected. Python SDK and
  webhooks checked: they refuse U+2061–U+2063 and
  distinct-encode the rest, so no collapse gap there and
  no change was needed.

## Wave 90 — Audit25 data Mediums (Task 563 data slice, 2026-12-30)

### Security
- M1 dense PDF `/Next` dicts: simple flat object dicts
  (and dense `/OpenAction` references/dicts) are now
  judged in bulk regex passes proved complete by header
  counts, with the original per-object graph walk kept
  for complex/truncated suffixes and every proof
  failure; the graph BFS no longer re-validates every
  edge per window, and dense dict windows skip the
  string-object candidate walk on a necessary-condition
  gate. Measured on the shared VM: the 141,016 B zip of
  eight ~1 MB inner `/Next` PDFs stored in ~1.6 s and
  extracted in ~1.6 s (audit: 6.494 s / 6.998 s; this
  slice's pre-fix run: 10.118 s / 7.906 s). OpenAction
  URI/Named refusals, escaped-name chains and
  click-only URI allowances are unchanged (differential
  fuzz vs the canonical walk).
- M2 short-line txt formula check: a candidate-anchored
  bulk verdict now serves inner-zip text and direct
  `.txt`/`.md`/`.csv` streaming alike -- tab/quote per
  line no longer defeats the bulk path, and direct
  streaming is no longer a Python call per short line.
  Candidate lines take the exact per-line check and the
  quote state is summarised in bulk, so formula
  refusals are unchanged (differential fuzz vs the
  per-line checks). Measured: 2 MB empty-line txt
  ~0.09 s (audit 1.788 s), the 136,600 B delim-tab zip
  ~1.0 s store / ~0.9 s extract (audit 3.093 s /
  2.766 s). Inner delim-tab/quotes zips remain ~3x the
  plain-line control on the remaining active-content
  scan; that residual is recorded, not hidden.

## Wave 90 — Audit25 auth Medium fix (Task 563 auth slice, 2026-12-30)

### Security
- Auth M1: the Task 551 per-user generation (epoch) guard covered
  GET loaders and CSRF adoption, but no secret-revealing or
  downloading mutation handler captured the epoch, so a response
  landing after logout / user switch still revealed the raw API
  key, MFA enrol secret, recovery codes or webhook signing secret
  into the cleared SPA, auto-clicked a backup/CSV download, or
  (stale 401 via `handleErr`) cleared a newer user's SPA. Those
  handlers (key create/rotate, MFA enrol/confirm/regen, webhook
  create/rotate-secret, backup download, both CSV exports) now
  capture the epoch before the await, re-check after the admin-
  password dialog so a stale act is never sent under a new
  session, and discard a stale completion whole — no reveal, no
  download click, no flash, no error. `api()`/`restoreApi()` mark
  an error `stalePerUser` when the epoch moved in flight and
  `handleErr` drops it, covering stale mutation errors generally.
  Identity-rotating acts (login, setup, logout, change-password,
  MFA session rotation) still apply their own handling; only
  their reveal payloads are stale-checked. Audit25 auth Lows are
  not part of this slice (the stale-error drop also covers a late
  health-page *error* as a side effect; the health/`loadMe`
  success paths remain for the Lows task).
## Wave 89 — Users overview (Task 560, 2026-12-30)

### Added

- Hindi users overview page (`#/users`, admin only): counts-only
  summary over the existing admin users list — total/active/
  inactive, admins and members (active/total), new users in
  30 days, newest user date — with plain-language warnings
  (single active admin, inactive users, no members). No email
  is rendered on this page; managing users stays on the
  Account page. Non-admins get an honest note and no fetch;
  state/DOM clear on logout/non-admin, sequence guard drops
  pre-logout responses. Zero backend changes.

## Wave 89 — Security audit 25 (Task 559, 2026-12-30)

### Security
- Audit25 recorded (`docs/audits/AUDIT25.md`): 0 Critical /
  0 High / 6 Medium / 15 Low on canonical v84. Findings are
  **open** here (Mediums fix Wave 90 Task 563); Audit24 is
  fully fixed canonical. No code changed by the audit itself.


## Wave 88 — Fuzzing round 39 (Task 556, 2026-12-30)

### Security
- Unknown JSON keys on the remaining security-shaped admin
  routes are now refused typed 400 (key never echoed), instead
  of silently saving defaults/no-ops: webhook create/PATCH
  ("event" typo saved with ALL events; "enable": false saved /
  stayed ENABLED), table permissions PATCH ("readrule" was a
  no-op 200 with a permission.change audit row), backup create
  ({"encrypt": true} created a PLAIN backup) and encrypted
  backup, and CSV import/preview ("mod"/"mappng" fell back to
  default mode / auto mapping). Six new reachable-surface fuzz
  targets (registry 230 -> 236): webhook_unknown_keys,
  permissions_patch_shapes, backup_create_unknown_keys,
  csv_import_unknown_keys, sort_shapes, user_action_shapes.
  Sort absurd shapes and user admin-action absurd ids already
  refused typed/bounded (held, now pinned).

## Wave 88 — Audit24 platform Lows (Task 555 platform slice, 2026-12-30)

### Security
- L1 backup: next secret files (`.pypirc`, gcloud/Azure/
  kube/gnupg/gh credential stores, wallet/seed/recovery,
  browser `logins.json`/`key4.db`/`Login Data`, `wg0.conf`,
  `private_key`, `secrets.yaml`, `production.env`, …) and
  editor/runtime copies (`config.json.old`/`.swp`,
  `id_rsa.old`/`.txt`, `email.db.bak`, `webhooks.db.bak`,
  `outbox.bak/…`) no longer ship in a plain backup and
  classify the same on restore; legit neighbours
  (`notes.txt`, `id_rsa.pub`, `.aws/config`,
  `config.example.json`, `cert.der`, `app.example.env`)
  still ship.
- L2 scheduler: a poisoned `enabled=2` (or -1/text) row
  now lists `enabled: False, invalid: True`, matching
  `tick()` which never fired it.
- L3 pilot tracker: duplicate days and `ok: "false"` no
  longer produce a safal verdict; poisoned schema refuses
  typed `TrackerError` instead of raw crashes.
- L4 generated Markdown: escapers (chain + board mirror)
  strip ANSI/C0/C1 controls, tag characters and the wider
  invisible set (U+061C, U+00AD, U+FE0F, U+3164, …) and
  escape `$` math delimiters; the ledger refuses
  ANSI/control/tag briefs at append.
- L5 webhooks: `host.home.arpa`, `host.alt`,
  `host.localdomain`, `x.consul` and `x.docker` refuse at
  config time, not only at delivery.
- L6 Go/Dart/PHP/Ruby SDKs: underscore hosts refuse in
  all four; Ruby port-0 and Dart/Ruby empty userinfo
  refuse; parity vectors added to each SDK suite
  (code-evidence here — no Go/Dart/PHP/Ruby runtime on
  this machine; CI runs them).

## Wave 88 — Audit24 auth Low (Task 555 auth slice, 2026-12-30)

### Security
- L1: the encrypted-backup restore password, the row
  create/edit form draft values, the MFA status DOM text and
  the activity filter text/result no longer survive logout,
  session-death or login as a different user on a shared
  browser; they clear with the neighbouring secret inputs and
  per-user state (`clearAllSecrets` / `clearPerUserState` /
  `clearActivity` in the dashboard).

## Wave 88 — Audit24 data Lows (Task 555 data slice, 2026-12-30)

### Security
- L1: slash-separator handler/ping shapes that stored
  (`<p //onclick=…>`, `<details/open/ontoggle=…>`,
  `<p a=b //onclick=…>`, `<img /src=x /onerror=…>`, direct
  and zip-inner) refuse; slash-bearing tags are judged by
  HTML attribute tokenisation beside the existing regexes,
  so a slash inside an unquoted value stays value text.
- L2: PDF click-only `/URI` targets are scheme-judged --
  `javascript:`/`vbscript:`/`data:text/html`/`file:` refuse
  in literal, hex-string, escaped-name, escape-spelled,
  UTF-16 and indirect string-object forms; safe click
  links (https/mailto/relative) still store.
- L3: CSV preview NFC-normalises text cells and judges the
  normalised length, so NFC-expanding text (U+0344×6,000)
  is a preview row error instead of blessing a row the
  atomic insert then refuses.
- L4: `search_hi` plural/oblique stems (किताबें/दुकानें/
  लड़कियाँ/लड़कियों/गाड़ियों/माताओं/घरों, plus synonym
  groups of stems) and Bengali/Punjabi/other Indic +
  fullwidth digit folds meet singular/ASCII stored text;
  exact `contains` unchanged. Limit: folded shadows
  written before the fold keep the old form until the row
  is rewritten or the shadow rebuilt.
- L5: APNG `fcTL` frame width/height/x/y are judged
  against the IHDR canvas and the global dimension/pixel
  caps (head walk and whole-stream chunk walk), so a
  40,000×40,000 frame over a 1×1 canvas refuses direct
  and zip-inner like the GIF twin; fitting APNG frames
  and plain PNGs still store.

## Wave 87 — Board perf + settings overview (Task 552, 2026-12-30)

### Fixed

- Board cold fold: credential-shape prefilters tightened to
  substrings every core name contains one of (loose "pass"/"api"
  fragments ran the two most expensive secret shapes on every
  PASS ledger entry), extra necessary-condition guards for the
  YAML/prose/assignment credential shapes, and bounded verdict
  caches for decoded plains. Cold-fold CPU ~2.1s -> ~1.4s
  measured interleaved against canonical v82 on the shared VM;
  detection semantics unchanged (differential verdicts identical
  on shipped ledger texts + every core name in every arm).

### Added

- Hindi settings overview (`#/settings`, admin, read-only):
  language, account, version, bind, trusted proxy, disk,
  automatic backup/report schedules and encrypted-backup
  availability from the existing admin health detail and
  schedule aggregates. Missing data says unknown; nothing is
  changed here, links go to the pages that change it.
  Trilingual, textContent-only, cleared on logout/non-admin,
  sequence-guarded against pre-logout responses.


## Wave 87 — Audit24 auth M1 fix (Task 551 auth slice, 2026-12-30)

### Security

- Search-everywhere results, query text and summary are now
  per-user state on the clear path: they clear on logout,
  session death, restore and login as a different user, and when
  an anonymous visitor reaches the search view, so the next
  person on a shared browser no longer reads the previous
  user's rendered row values.
- A per-user generation (epoch) guard discards stale per-user
  fetch responses and errors landing after a clear or user
  switch (search, activity, reports, wizard, tables, rows,
  files, backups, keys, jobs, webhooks, users, account, quota,
  start, reference options, file preview, report viewer,
  webhook deliveries, force-delete preview, table route), and a
  stale response can no longer re-adopt the previous session
  CSRF token. Public board/ledger/health are not per-user and
  stay unguarded.
- Same clear path, tested: the restore-password input and the
  activity filter text/result now clear on logout. The rest of
  Audit24 auth L1 (row-form draft, MFA status text) is not
  claimed fixed by this slice.

## Wave 87 — Audit24 Mediums fix, data slice (Task 551, 2026-12-30)

### Security

- Audit24 data M1: distinct numeric entities defeated the
  Audit23 distinct-reference bulk decoder and its bare-digit
  gates (1,227,112 B zip of 4x ~1 MB distinct-entity inner
  text: 12.088 s store, 11.578 s extract, vs 0.227 s for the
  same-entity control). The entity-decoded markdown-link rule
  is now judged on the raw spelling in anchor-anchored passes
  gated on exact ingredient references, never by decoding the
  whole window; sprinkling the ingredients into the soup does
  not bring the decode back. Differential-tested against the
  decoded-window oracle on a structured/random corpus.
- Audit24 data M2: dense attribute-bearing tags paid the
  inert-run regex at ~0.4 s/MB, zip-amplified (136,616 B
  `<p a=b>` zip: 3.520 s store, 4.302 s extract). A window
  with no handler/ping/scheme/style-danger trigger shape, no
  active-tag candidate, no over-long candidate and no long
  quoted string is now proved inert as a whole, skipping the
  per-tag regex; windows that fail the proof keep the exact
  inert-run/slow-judge path. The proof spells trigger letters
  in both cases, also closing the Audit23 adaptive proof's
  blind spot for capital references (`&#79;nclick=`,
  `&#74;avascript:`) after many slow tags, which now refuse.
  No bound was raised and no active-content check weakened.
  Limits: benign dense shapes carrying a trigger shape in
  inert positions (a quoted `javascript:` caption, a CSS
  escape/comment spelling, a name ending in `onclick=`) fall
  back to the inert-run/slow path at the old cost.

## Wave 87 — Audit24 platform Mediums (Task 551 slice, 2026-12-30)

### Security
- M1: redaction/scanner/board/jobs next shapes closed —
  CLI `--password`/`-p`, quoted/prose and Hindi/Hinglish/
  Devanagari name forms, `curl -u`, OAuth `?code=`,
  triple-quote/YAML-anchor/brace values, homoglyph/
  invisible/math names, percent/entity/escape/base64/
  base32/hex encoded assignments, provider shapes
  (bcrypt, sha512crypt, xprv, Brevo, Mailgun, Instagram,
  Teams webhook, Google refresh, Shopify `shppa_`) and
  the next sensitive names (psk, iccid, msisdn,
  national_id, loan_account, uan_number, `*_value`, …),
  mirrored across all four surfaces; ledger append and
  jobs payload/result persistence refuse/scrub them.
  Legit values stay visible; redaction stays idempotent.
- M2: scanner superlinear blow-up on repeated shapes
  (`QUJD-`/`4111-`/`password=` repeats, seconds at
  5–36 KB) made linear/bounded via long-line prefilters,
  bounded regex prefixes/lookaheads, merged-interval
  overlap checks and encoded-run dedup; verdicts
  differential-tested against the no-prefilter scan.
- M3: JS SDK IDNA ignored-character collapse refused
  typed on the raw authority (soft hyphen, CGJ, ZWSP,
  word joiner, U+206A–206F, Mongolian/Khmer, variation
  selectors); Python SDK and webhooks aligned
  (U+180B/U+FE0F and neighbours). Legit IDN/ASCII/`xn--`
  hosts still work.


## Wave 86 — Machine health page (Task 548, 2026-12-30)

### Added
- Hindi "मशीन की हालत" dashboard page (`#/health`, admin only) over
  the existing admin health detail (`GET /health` detail is
  admin-only server-side) plus report aggregates: server/version/
  uptime/bind/disk, jobs, audit count, webhooks, backup age, report
  schedule, table/row/user/file totals, and plain-language warnings
  (disk low, dead/stuck jobs, public bind, backup none/stale/
  failures, reports off). Counts only; non-admins get an honest
  note and no fetch, and the page is cleared from state/DOM on
  logout or a non-admin session. Zero backend changes.

## Wave 86 — Security audit 24 (Task 547, 2026-12-30)

### Security
- Audit24 recorded (`docs/audits/AUDIT24.md`): 0 Critical /
  0 High / 6 Medium / 12 Low on canonical v81. Findings are
  **open** here (Mediums fix Wave 87 Task 551); Audit23 is
  fully fixed canonical. No code changed by the audit itself.

## Wave 85 — Fuzzing round 38 (Task 544, 2026-12-30)

Reachable-surface only; registry 224 -> 230 targets.

### Fixed

- Unknown JSON keys on security-shaped creates (setup, table
  create, api-key create, user create) were silently ignored, so
  a typo ("ttl" for "ttl_seconds", "rol" for "role") saved with
  defaults the caller never chose. Now refused typed 400; the
  key is never echoed. Setup judges unknown keys only for the
  real setup token (no junk oracle, token not burned).
- Jobs list/dead-letter limit error echoed the caller value
  unbounded; the value is no longer echoed.

## Wave 85 — Audit23 auth Lows (Task 543 auth slice, 2026-12-30)

### Security
- L1: poisoned MFA attempts counters (pending enrolment +
  login challenge) count as a full budget instead of raising a
  raw TypeError; confirm/challenge roll back on any failure
  shape, so no leaked transaction breaks later auth acts.
- L2: backup create result + `backup.create` audit details now
  carry bounded skipped-file counts/names
  (`skipped_changed_during_backup`, `skipped_non_regular`);
  dashboard/wizard warn (Hindi/hinglish/English) instead of
  plain success when files were skipped.
- L3: API-key mint/rotate/revoke/revoke-all retry on a writer
  connection outside the service lock (file DB), and verify's
  own write wait is bounded (~1 s, typed RateLimited), so a
  locked DB no longer queues authentication behind a mint.
- L4: wizard (and the older CSV panel) mapping/mode changes
  drop the dry-run preview and disable import until re-check.

## Wave 85 — Audit23 Lows fix, data slice (Task 543, 2026-12-30)

### Security

- Audit23 data L1: zip inner denylist next shapes refused --
  `.pif`, systemd units (`.service`/`.timer`/`.socket`/
  `.mount`/`.path`), credential stores (`.jks`/`.keystore`/
  `.kdbx`), `.ovf`, dumps/backups (`.sql`/`.dump`/`.bak`),
  env suffixes (`prod.env`, `.env.local`) and secret-carrier
  basenames (`id_rsa*`, `credentials.json*`). `id_rsa.pub`
  was already refused via the `.pub` segment and stays
  refused; legit neighbours (`notes.txt`) still ship.
- Audit23 data L2: `search_hi` fold now meets anusvara and
  homorganic nasal-conjunct spellings both ways (संगीत =
  सङ्गीत, मुंबई = मुम्बई, कंप्यूटर = कम्प्यूटर, पंजाब =
  पञ्जाब); geminate/non-homorganic nasals and exact
  `contains` unchanged. Limit: folded shadows written before
  this fold keep the old form until the row is rewritten or
  the shadow rebuilt.
- Audit23 data L3: hidden-column bytes charge a reserved
  sentinel contributor instead of the inserting member, so
  member quota/usage no longer burns for (or reveals the
  length of) an admin-set hidden default; hidden bytes still
  count toward the per-table cap and admin totals, visible
  data still charges the member, and pre-fix rows are
  re-split on open.

## Wave 85 — Audit23 platform Lows L1–L3 (Task 543, 2026-12-30)

### Security
- L1: backup secret excludes + restore classifier cover the
  next generic secret files both sides (`.git-credentials`,
  `.git/config`, `kubeconfig`, `*.tfstate`/`*.tfvars`,
  `*.kdbx`, `*.ovpn`, `.htpasswd`, service-account/private-key/
  secret(s)/session/auth JSON, bare `credentials` +
  `credentials.yaml`, `deploy_key`, `ssh_key`, `cookies.txt`,
  FIDO `id_*_sk`, `.azure/accessTokens.json`,
  `.config/gcloud/credentials.db`, `api-keys.json`,
  `vault.yml`), plus the Audit21-known leftovers
  (`secrets.yaml`, `token.txt`, `passwords.txt`, `.pypirc`,
  `wp-config.php`, `backup.sql`, `*.swp`). Legit neighbours
  (`id_rsa.pub`, `notes.txt`, `credentials.txt`, `.aws/config`,
  `other/config`) still ship; `include_secrets=True` unchanged.
- L2: reports `write_report` refuses any symlinked path
  component (not just the final dir) before mkdir/chmod, and
  serialises `validate_report()` output only — extra keys are
  dropped and `text_hi` regenerated, like `outbox_message`.
- L3: jobs payload keys `nonce`/`nonce_value`,
  `password_hint`, `security_q`, `maiden_name`, `vpa`,
  `account_no`, `mobile_no` (plus `account_number`/`acct_*`/
  `mobile_number` shapes and the Audit21-known `db_pass`
  class) refuse at enqueue and scrub in results; metadata
  neighbours (`account_name`, `nonce_count`, `boarding_pass`)
  stay allowed.
- Tests: `tests/test_audit23_platform_lows_task543.py`
  (9 tests). Audit23 Mediums are Task 539, not this entry.

## Wave 84 — Recent activity feed (Task 540, 2026-12-30)

### Added
- Hindi "हाल की गतिविधि" dashboard page (`#/activity`, admin only)
  over the existing admin-only audit query (latest 50 events) plus a
  report-aggregates strip: plain-language action labels, who/when/
  result, word + result filters, failure count. Event details are
  never rendered; non-admins get an honest note and no fetch, and
  the feed is cleared from state/DOM on logout or a non-admin
  session. Zero backend changes.

## Wave 84 -- Audit23 Medium fix (Task 539, 2026-12-30)

### Security
- Audit23 Mediums 9/9 fixed. Auth: eviction-shaped acts
  (deactivate / password change / MFA disable+reset) during
  restore staging refuse typed 503 instead of 200-then-
  reverted (restoring-admin acts still abort the swap);
  slow-body login/MFA-login cannot mint a session mid-staging;
  backup-download audit entries queue and replay into the
  restored audit log; scheduled reports defer instead of
  dead-lettering on the fence; backup verify now compares
  metadata sha256/size against the bytes and refuses corrupt
  metadata.sqlite3; dashboard per-user SPA state (wizard
  preview, backup names, report text) clears on logout.
  Data: shortest-tag/entity-dense inner text and GIF
  comment-extension-dense validation are linear run-skips
  (audit zip shapes 18.8s -> 0.8s, 3.7s -> 0.4s) with
  active-content refusals preserved. Platform: redaction /
  scanner / board / jobs cover the next separator, name and
  provider shapes (idempotent); scanner comment-strip is
  linear on line comments too (32 KB shape 1.977s -> 0.079s);
  JS SDK refuses ideographic/fullwidth-dot IDNA collapse.
- Coordinator integration also fixed the three deterministic
  failures clean-clone found on v78: stale Audit21 pin
  (in-session password change no longer clears the MFA lock,
  Audit22 M1), stale Audit9 pin (inner images charge full
  size, Audit22 data-M1), and redact idempotence when an
  innocent outer value truncates an inner [REDACTED] marker.
  Audit23 Lows 10 were fixed in Wave 85 Task 543.

## Wave 83 — Search everywhere milestone (Task 536, 2026-12-30)

Dashboard-only user milestone (non-audit/non-fuzz per Padding
Audit 5); zero backend changes.

### Added

- Hindi "सब खोजो" (`#/search`): one query searches every table
  the signed-in user can see, Hindi-aware (`search_hi`, so kitab
  finds पुस्तक), grouped result cards with table links, honest
  summary, aria-live. Permission-safe by construction: the table
  list is server-filtered, hidden columns are never searched or
  shown. Bounded: first 20 tables, first 4 text columns each,
  5 rows per column, deduped; caps stated in the summary.

## Wave 83 — Security audit 23 (Task 535, 2026-12-30)

### Security
- Audit23 recorded (`docs/audits/AUDIT23.md`): 0 Critical /
  0 High / 9 Medium / 10 Low on canonical v78. Findings are
  **open** here (Mediums fix Wave 84 Task 539); Audit22 is
  fully fixed canonical. No code changed by the audit itself.

## Wave 82 — Fuzzing round 37 (Task 532, 2026-12-30)

### Security
- Reachable-surface fuzz (SDK base_url, admin schedule settings,
  admin user create, member row-id, admin audit query, raw HTTP
  headers). Two finding classes fixed: (1) every SDK accepted a
  50k-char base_url host whole over https and Python/JS/Ruby
  echoed it twice into the plain-http refusal (100k error) --
  DNS names are now bounded (total <=253, label 1..63, no
  leading/trailing hyphen; IPv6 literals exempt) in all six
  SDKs; (2) backup/report schedule settings silently ignored
  unknown keys, so a typo ("time" for "daily_at") saved at the
  default time -- unknown keys now refuse typed, never echoed.
  Other surfaces held. Registry 218 -> 224 targets.
## Wave 82 — Audit22 auth Low fix (Task 531 auth slice, 2026-12-30)

### Fixed
- Audit22 auth L1: onboarding step 2 ("first row") ticked on table
  existence alone, so an empty starter pack plus any backup showed
  all three steps done with zero rows. Step 2 is now judged by a
  bounded `rows?limit=1` probe over the tables the user may already
  see (first 20, stops at the first row, a refused/failed probe
  counts as not done); no new server surface and no string change
  — the label now matches what is measured.
## Wave 82 — Audit22 Lows, data slice (Task 531, 2026-12-30)

### Fixed
- Audit22 data-L1: CSV import scanned logical records before
  materialising cells, so a wide data row (or a wide header
  behind a leading blank row) is refused/skipped from the
  delimiter count past 64 columns instead of building millions
  of cells; quoted commas/newlines and empty/shape accounting
  unchanged (wide-row message now says "more than 64").
- Audit22 data-L2: CSV export `formula_safe_cell` no longer
  joins every cell character by character; clean cells take a
  regex fast path, surrogate-poisoned cells are still cleaned
  to U+FFFD, formula-safety unchanged.
- Audit22 data-L3: starter-pack name collision now describes
  the pre-existing table and warns (hi/hinglish/en) when its
  schema or permissions differ from the pack — esp. non-admin
  read/write — instead of plain "already exists, skipped";
  nothing is widened or overwritten.
- Audit22 data-L4: a delete that would nullify more than
  10,000 linked rows in total (set_null + force-nullified) is
  refused before any mutation with a typed message (no table/
  exact-count leak to non-admins; force preview mirrors the
  budget); restrict behaviour unchanged.
- Audit22 data-L5: `search_hi` fold now equates café/cafe
  (Latin diacritics only; Devanagari marks untouched), ॐ/ओम,
  and Arabic-Indic/Eastern Arabic-Indic digits with ASCII.
  Old folded shadow rows keep the old form until rewritten or
  rebuilt; exact `contains` untouched.
## Wave 82 — Audit22 platform Lows L1–L5 (Task 531, 2026-12-30)

### Security
- L1: scanner sniffs UTF-16/32 (BOM or NUL lanes) and scans
  the real decoding plus the lossy UTF-8 reading (NUL-stripped
  fallback when the sniff is inconclusive), so assignment/PII
  shapes in wide-encoded files block like UTF-8.
- L2: nameprep-ignored characters (soft hyphen, CGJ, U+1806,
  U+200B, U+2060, U+FEFF) refuse in webhook, proxy-allowlist
  and Python-SDK hosts alongside the IDNA deviation set;
  legit IDN (münchen) unchanged.
- L3: encrypted-backup password is NFC-normalised before
  scrypt; decrypt falls back to the exact raw spelling so
  pre-fix `.gbenc` files made with a non-NFC password open.
- L4: pilot `prepare_pilot` (and same-shape `load_demo` /
  doctor data-dir check) refuses a symlinked data dir
  instead of chmodding/filling its target.
- L5: proxy allowlist refuses numeric-IP spellings
  (`2130706433`, `127.1`, `0x7f000001`, `0177.0.0.1`);
  canonical dotted-quad/IPv6 literals stay allowed.
- Tests: `tests/test_audit22_platform_lows_task531.py`
  (18 tests). Audit22 Mediums were fixed in Wave 81 Task 527; Audit22 is now fully fixed canonical.
## Wave 81 — Reports dashboard milestone (Task 528, 2026-12-30)

Dashboard-only user milestone (non-audit/non-fuzz per Padding
Audit 5); zero backend changes, every number from the existing
aggregates-only reports payload.

### Added

- Health strip on the reports page: schedule on/off, next report,
  last report ("... ago"), reports kept, plus plain-language
  warnings (schedule off, no report yet, backup missing or older
  than 48 hours, recent backup failures, dead jobs) — or an honest
  "all looks well" when there are none.
- Live plain-language schedule preview ("every day at 08:00,
  keeping the last 30 reports") that updates as the form changes,
  before saving.
- Per-table activity bars sorted by new+changed rows (bars are
  decoration, `aria-hidden`; counts stay in text), relative
  made-at time, a copy-report button with manual fallback, history
  search by date + cadence filter with a showing count, and
  empty-state steps when no report exists yet. Trilingual
  (hi/hinglish/en), textContent-only.
## Wave 81 — Audit22 Mediums fix (Task 527, 2026-12-30)

### Security
- Auth: password change no longer clears the MFA attempt lock
  (recovery code during lockout still works); backup snapshot
  reconciles storage metadata with payload bytes (late upload /
  delete during backup recorded in `skipped_changed_during_backup`,
  verify refuses metadata without bytes); restore-from-upload
  staging refuses mutating writes with typed 503
  `restore_in_progress` instead of silently discarding them.
- Data: zip inner-image geometry walk buffered/linear with honest
  full-size charge against the scanned-inner cap (audit shape
  18.7 s -> ~0.5 s).
- Platform: audit-log redaction covers bare prefixed assignments,
  next provider shapes and Audit22 dict keys; scanner comment-strip
  linear on unterminated comments; JS/Go/Dart/Ruby/PHP SDKs refuse
  IDN/deviation hosts typed (ASCII and xn-- still work).

Audit22 Lows 11 fixed in Wave 82 Task 531. Gate BLOCKED 17/24.

## Wave 80 — Export/import wizard milestone (Task 524, 2026-12-30)

### Added
- Hindi dashboard wizard (`#/data`, nav "डेटा लाओ/ले जाओ"): three
  steps — pick CSV import / CSV export / full-backup download, pick
  the table or backup, then check and do it. Import keeps the
  dry-run-first rule (mapping, bad rows, sample, mode, confirm;
  changing task/table/file drops the preview), export states
  exported/total/truncated honestly, backup download reuses the
  not-encrypted warning + admin-password step. Existing APIs only,
  no new server surface; trilingual, labelled radio cards,
  aria-live results. Real-phone test still owed (gate 17/24).

## Wave 80 — Security audit 22 (Task 523, 2026-12-30)

### Security
- Audit22 recorded (`docs/audits/AUDIT22.md`): 0 Critical /
  0 High / 7 Medium / 11 Low on canonical v75. Findings are
  **open** here (Mediums fix Wave 81 Task 527); Audit21 is
  fully fixed canonical. No code changed by the audit itself.

## Wave 79 — Fuzzing round 36 (Task 520, 2026-12-30)

Reachable-surface only per Padding Audit 5: crafted backup
manifest, admin webhook create, admin job enqueue, admin
permission rules, CSV import mapping, member filter list
(registry 218 targets).

### Fixed

- Crafted backup-manifest shapes echoed whole into refusal
  messages: a 50k manifest file entry or duplicate manifest key
  (admin restore upload) made a ~50k error response. Manifest /
  archive error echoes in `gharbase/backup.py` are now capped
  (`_short_repr`, 80 chars); short names keep their exact repr.
  Refusals themselves unchanged; no check weakened.
- Oversize job payloads burned credential-scrub CPU before the
  size cap refused them (10,000 small keys: ~2.4 s). Payload
  validation now judges the size estimate first and scrubs only
  payloads already known to fit; credential refusals unchanged.

## Wave 79 — Audit21 auth Lows fix (Task 519 slice, 2026-12-30)

### Fixed
- Audit21 auth Lows L1–L8 fixed in this slice (auth slice of
  Task 519; coordinator integrates): MFA disable revokes API
  keys in its transaction like confirm/regenerate; logout-all
  deletes a pending MFA enrolment; an NFD-spelling login against
  an already-canonical hash no longer rotates `password_hash`
  (legacy raw hashes still migrate once, outdated scrypt
  parameters still upgrade); a poisoned sibling key with
  `expires_at='never'` neither lifts aggregate rate ceilings
  nor consumes the active-key cap (expiry type-checked in
  Python); API-key create/rotate retry past a long
  cross-instance writer and fail typed `ServerBusy` (503)
  instead of a raw locked error; a mid-send role change aborts
  a chunked export cleanly with no second response appended;
  poisoned MFA lock/throttle-count/key-expiry rows fail closed
  typed with no transaction leak or exponent blowup; JSON
  Content-Type matching is case-insensitive and a bodyless
  DELETE (`Content-Length: 0`, no Content-Type) is accepted.
  Dashboard MFA-disable copy now says API keys close too.
  Regressions: `tests/test_audit21_auth_lows_task519.py`.
  Audit21 Mediums were fixed in Task 515 (canonical since
  v75); with this task Audit21 is fully fixed.

## Wave 79 — Audit21 data Lows fix (Task 519, 2026-12-30)

### Security
- Audit21 data L1: CSV preview's JSON cell walk now refuses the
  table API's forbidden Cc controls (all but tab/CR/LF/FF) in
  keys and values, so preview blesses exactly what import
  accepts; a literal backslash-u0001 string stays data.
- Audit21 data L2: CSV datetime coercion keeps fractional
  seconds at microseconds precision instead of silently
  truncating them; whole-second shapes are unchanged.
- Audit21 data L3: `search_hi` nukta fold covers precomposed
  ऩ/ऱ/ऴ (U+0929/U+0931/U+0934), so ऩगर/नगर and ऱाम/राम match
  both ways; exact search is unchanged.
- Audit21 data L4: zip inner dangerous extensions add
  .vsix/.whl/.gem/.nupkg/.egg/.snap/.flatpak/.msixbundle/
  .ovpn/.pfx/.themepack, and every dotted suffix is judged,
  not only the last (x.so.1, x.php.123, x.html.bak refuse);
  ordinary dotted names (notes.v2.txt, data.backup.csv) stay
  stored. A benign name carrying a dangerous inner suffix
  (notes.html.txt) is refused fail-closed, like the earlier
  inner-extension sets.

## Wave 79 — Audit21 platform Lows fix (Task 519, 2026-12-30)

### Security
- L1: backups exclude editor-backup copies of secret files
  (`config.json.bak`/`~`, `key.pem.bak`) and generic secret
  files (`.config.json`, `.env*`, `id_rsa`/`id_ed25519`,
  `.ssh/`, `.aws/credentials`, `credentials.json`,
  `service-account.json`, `firebase-adminsdk-*.json`,
  `.netrc`, `.npmrc`, `*.jks`, `*.keystore`, `*.ppk`,
  `private.der`) at any depth; the restore classifier strips
  editor suffixes (`.bak`/`~`/`.orig`/`.save`) and catches the
  same shapes in old/hand-made archives. Legit neighbours
  (`myconfig.json`, `id_rsa.pub`, `notes.txt.bak`,
  `.aws/config`) still back up and restore;
  `include_secrets=True` remains the explicit opt-in.
- L2: scanner and board gain 14 provider token shapes
  (`csk-`, `tvly-`, `fc-`, `lsv2_pt_`, `pa-`, `jina_`,
  `apify_api_`, `pcsk_`, `sntrys_`, `phx_`, `CFPAT-`,
  `pscale_tkn_`, `rnd_`, `npg_`) at realistic body lengths,
  mirrored at the same index with prefilters (board
  email/digit indexes moved +14); the board email extra now
  also blocks IDN/EAI addresses. Short lookalike identifiers
  stay clean.
- L3: jobs payload keys `keyfile`/`passcode`/`keystore`/
  `seed_words`/`mnemonic_words`/`recovery_words`/
  `secret_key_bytes`/`password_bytes`/`token_bytes`/
  `auth_header`/`cookie_header`/`password_file`/
  `credentials_file`/`token_file`/`secret_path`/
  `private_key_pem`/`key_pem`/`credential_json`/
  `service_account_json`/`keypair`/`pin_number` (plus
  camelCase/separator-free spellings) are refused at enqueue;
  the result scrubber redacts quoted-JSON credential values
  and the L2 provider shapes. Audit-log redaction itself is
  Audit21 M1 (Task 515), untouched here.
- L4: `canonical_ip` folds ISATAP (`::5efe:a.b.c.d`, any
  prefix) and NAT64 local-use `64:ff9b:1::/48` embeddings to
  the embedded IPv4; legit IPv6 is unchanged.

## Wave 78 — Mobile dashboard milestone (Task 516, 2026-12-30)

### Changed
- Phone-first dashboard (<=640px): bottom thumb nav with safe-area
  padding, 48px touch targets, 16px inputs (no focus zoom), rows
  table becomes labelled cards (data-label per column). Desktop
  unchanged. Real-phone test still owed (gate 17/24).

## Wave 78 — Audit21 Mediums fix (Task 515, 2026-12-30)

### Fixed
- Audit21 Mediums 5/5: backup family dedicated lock (eviction no
  longer queues behind snapshot), MFA recovery codes work during
  TOTP lockout (no renewal), upload validation speed (CSV/TXT/PDF
  quote/tag-dense shapes), audit-log redaction core quoted/XML/
  provider shapes, IDNA2003 transitional refusal in Python SDK +
  SMTP host. Audit21 Lows 16 open.

## Wave 77 — Hindi onboarding milestone (Task 512, 2026-12-30)

Non-audit/non-fuzz user milestone per Padding Audit 5.

### Added

- Dashboard first-run flow (`#/start`, nav "शुरुआत"): three Hindi
  steps — pick a starter pack (kirana / chai / tailor / salon /
  coaching / repair), add the first row, make a backup. Starter
  tables are created empty through the normal table API, so they
  start admin-only (deny-by-default), with no seed rows and no
  permission widening; money columns are integer paise. Re-running
  a pack skips existing tables, never overwrites.
- A brand-new admin with no tables lands on `#/start` after
  setup/login (dismissible; anyone with tables goes to `#/tables`).
- Step state is read from the server (tables + backups), never a
  remembered flag. Backup reminder shows the real backup count.
- Accessibility: labelled radio group, `aria-current="step"`,
  aria-live result, tick-in-text done state (never colour-only),
  forced-colors outline, big touch targets. Trilingual
  (hi/hinglish/en, 47 new keys each).

## Wave 77 — Security Audit21 (Task 511, 2026-12-30)

### Security
- Audit21 recorded (`docs/audits/AUDIT21.md`): 0 Critical /
  0 High / 5 Medium / 16 Low on canonical v72 (auth 0/0/2/8,
  data 0/0/1/4, platform 0/0/2/4). Findings are **open** in
  this tree; Mediums fix is Wave 78 Task 515. Audit20 is fully
  fixed canonical. Highlights: backup snapshot holds the write
  lock against eviction; MFA code-gate lockout also refuses
  recovery codes; upload validation is slow on quote/tag-dense
  shapes; audit-log redaction quoted-name/XML/token shapes;
  IDNA2003 transitional mapping left in the Python SDK and
  SMTP host.

## Wave 76 — Fuzzing round 35 (Task 508, 2026-12-30)

### Fixed
- Reachable-surface fuzz only (Padding Audit 5 cap): admin table
  schema, member row write, member cursor token, unauthenticated
  auth codes, admin API-key create, unauthenticated HTTP path/query.
  A huge client-supplied table/column/row-key/sort name (or unknown
  column-definition key) was echoed whole into the refusal message,
  so the error response was as large as the request; name echoes in
  `table_api` refusals are now bounded (`_short_echo`). Refusals
  themselves unchanged; legit flows pinned.

## Wave 76 — CI green fix (Task 507, uncounted, 2026-12-30)

### Fixed
- `normalise_loopback_host` no longer delegates to
  `ipaddress.is_loopback`, whose answer for IPv4-mapped forms
  (`::ffff:127.0.0.1`) flipped between Python 3.12.3 (False) and
  CI's 3.12.16 (True) — HEAD CI red from v52, bind/Host gate
  silently wider than its fail-closed docstring (found Task 504).
  Explicit allowlist now: IPv4 127/8 and exactly `::1`; every
  IPv4-embedding IPv6 form is non-loopback on every Python
  version. Peer checks still fold mapped forms where wanted.
  Uncounted small fix per Padding Audit 5.

## Wave 75 — Gate milestone (Task 504, 2026-12-29)

Non-audit/non-fuzz milestone per Padding Audit 5. Gate abhi bhi
BLOCKED 17/24, koi criterion band nahi hua; imaandaar findings
record hue.

### Added
- `docs/gate-prep/PHONE-SCREENREADER-10MIN-HI.md`: owner ke 10
  minute phone + TalkBack test ke Hindi steps (sirf fake data).
  Test abhi hua NAHI hai.
- `docs/gate-prep/IP-INDIA-CHECK-PREP.md`: IP India trademark
  search ki taiyaari (Class 9+42 matrix); search OTP-gated hai,
  owner ka step, abhi hui NAHI hai. Koi registration/spend nahi.

### Known issues
- HEAD CI v52 se red hai (19 runs; chaaron SDK jobs green, sirf
  `test` job ke 2 tests): Python 3.12.16 me
  `ipaddress.is_loopback` IPv4-mapped form par True ho gaya,
  jabki `normalise_loopback_host` ka iraada mapped forms ko
  loopback NA manna hai (fail closed). Fix Wave 76 Task 507
  (uncounted small fix). Pehli fully-green CI v48 thi — Ruby/SDK
  compile proof ho chuka hai; "awaits green CI" purani line thi.

## Wave 75 — Pilot-start milestone (Task 503, 2026-12-29)

Non-audit/non-fuzz milestone per Padding Audit 5. Pilot ab ek command
se taiyaar ho sakta hai; pilot shuru NAHI hua, koi outreach nahi,
users 0, revenue ₹0.

### Added
- `pilot/start_pilot.py`: doctor, bhara-folder refusal (overwrite
  kabhi nahi), template schema+permission bina seed rows, khaali +
  private-table verify, backup→restore proof, Hindi agle kadam,
  `pilot-manifest.json` (status prepared_not_started).
- `pilot/CONSENT-AND-CHECKLIST-hi.md`: chhapne layak Hindi consent +
  checklist (muft 14–30 din, parallel register, sensitive data mana,
  kabhi bhi chhod sakte ho, testimonial alag likhit permission).
- `pilot/restore_proof.py`: nakli demo backup→restore proof dobara,
  count + udhaar-privacy verify.
- `pilot/tracker.py`: success tracker, sirf ginati/haan-na, tay
  mapdand; natija safal/beech-ka/asafal/adhura imaandaari se.

## Wave 74 — Padding Audit 5 (Task 500, 2026-12-29)

### Changed
- Padding Audit 5 (Tasks 395-499): audit+fuzz was 94% of counted
  progress; gate stuck 17/24, users 0. Boss accepted 2 de-counts
  (Task 404 split Mediums, Task 408 one-field gemspec fix) as
  CORRECTION entries — Rejected 22 to 24, board stays 351 after
  Tasks 499+500 PASS. New caps: fuzz counted at most 1 per
  2 waves and only on a reachable-surface bug; no new audit until
  the previous is fully canonical plus a non-audit milestone;
  audit cycle at most 3 counted, Mediums never split; at least
  1 of every 4 counted non-audit/non-fuzz; small config fixes
  uncounted by default; next padding audit Task 600 (550 if the
  gate is still 17/24). Full report:
  `docs/audits/PADDING-AUDIT-5-task500.md`.

## Wave 74 — Audit20 Lows fix (Task 499, 2026-12-29)

### Security
- Audit20 Lows 17/17 fixed (auth 4, data 5, platform 8):
  plain reads revalidate after cross-instance eviction; backup-create
  prune/audit deferred inside actor guard; duplicate
  X-Forwarded-For/-Proto refused; locked revoke rolls back; slash
  handler/ping refused; HYPERLINK javascript: via CHAR/CONCAT/
  TEXTJOIN/UNICHAR statically evaluated; OOXML vocab next shapes;
  zip inner extensions next set; CSV header width cap during scan;
  scanner/board next secret shapes; backup nested secret trees + TLS
  keys excluded any-depth; crafted jobs.db restore neutralised;
  webhook caps atomic cross-instance; hook re-register waits for
  predecessor; poisoned enabled never sends; report-outbox marker
  header-parsed; canonical_ip folds IPv4 embeddings.
  Audit20 is now fully fixed canonical (High+Mediums v70 Task 495, Lows here).

## Wave 73 — Fuzzing round 34 (Task 496, 2026-12-29)

Target registry unioned with rounds 12-33 at merge
(206 targets).

### Fixed
- Six new seeded fuzz targets (scheduler/reports stamp evil,
  webhook retry/secret evil, CSV export evil iterable,
  TOTP/preview evil text, Hindi search evil text, email/auth
  evil text). Hostile str/list/dict/int subclasses whose
  __len__/__iter__/get/comparisons raise leaked raw RuntimeError
  from stored-time/report-stamp parsing, report validation,
  Retry-After and webhook-secret parsing, hidden-field sets,
  CSV export columns/rows, TOTP secret decoding, preview safe
  text, Hindi fold/expand/word-boundary, email template
  code/app, and password policy. They now refuse typed or fail
  closed (evil hidden flag drops the column for members; evil
  Hindi text/needle never matches; evil email contributes no
  local-part). No check weakened; legit shapes pinned.

## Wave 73 — Audit20 data fix (Task 495, 2026-12-29)

### Security
- Audit20 data High H1 + Mediums M1–M4 fixed (Lows remain for
  a later wave). H1: archive caps judged declared entry size
  while bzip2/lzma decompression was unbounded — a 158-byte
  zip declaring 100 bytes expanded to 20 MiB during the inner
  scan. Every entry read now goes through a bounded reader
  with our own decompressors (stored/deflate/bzip2/lzma,
  hard cap at declared size + 1 byte, LZMA dictionary capped
  at 64 MiB); actual size, CRC, stream end and local/central
  header agreement are verified, and entries the content
  scans do not read to EOF (images, unknown binary,
  directories) are verified actual-vs-declared before the
  archive stores, so a lying archive refuses typed at store
  instead of expanding. Legit archives in all four methods
  and bzip2/lzma docx still store and extract. Trade: one
  bounded decompression pass over entries not already
  scanned to EOF, bounded by the declared-total cap.
- M1: CSS comment stripping in the style scan was quadratic
  on unterminated comments (one 16 KiB tag ~2 s); the linear
  strip is fuzz-identical to the old regex. M2: PDF
  OpenAction object/dict scanning rescanned up to 16 KiB per
  object on unclosed dict soup (800 objects, 2.87 s) and fed
  each window to the action graph twice; a per-window
  span-work budget (twice the window plus one capped span)
  refuses soup fail-closed, each window is fed once, and
  nested /Next array scans no longer rescan. Legit PDFs
  (many closed objects, click-only URI links, OpenAction
  page destinations) are unchanged.
- M3: the exact-FTS candidate probe ran a phrase MATCH
  before the scan budget (contains needle 500 over
  1,000×2,000-char rows burned 8.78 s uncharged). The probe
  now uses one single trigram — bounded doclist work,
  candidates still a superset, instr still verifies exactly,
  and the fallback instr scan stays charged. Trade: a needle
  whose every trigram is common may fall back to the charged
  scan (and refuse past the budget) where phrase narrowing
  would have succeeded. M4: search_hi's FTS index is global
  while its charge was per-partition, so private shadow rows
  slowed a public query unboundedly; small partitions
  (≤10,000 rows and ≤8 MiB folded) now verify on their own
  shadow rows and never touch the global postings, larger
  partitions charge global matches honestly via a
  LIMIT-capped probe, and search_hi needles contribute one
  trigram each instead of a phrase. New suite
  `tests/test_audit20_data_task495.py` (25 tests); two older
  expectations updated to the stricter behaviour (lying .bin
  refuses at store, small search_hi partition uses the
  shadow branch).

## Wave 73 — Audit20 auth Mediums fix (Task 495, 2026-12-29)

### Security
- Audit20 auth M1 (guard held across long acts/sends made
  cross-instance eviction fail `database is locked` past the 5 s
  busy_timeout, stolen session still live): table export
  (JSON/CSV), backup download, audit export, import-plan and
  backup-verify disclosures now send in bounded 64 KiB chunks
  with fresh cross-instance actor revalidation (session/key,
  active, admin, proved password hash, export role) before the
  headers and every chunk, holding no write lock/guard across
  the send — a slow reader cannot block eviction and an
  eviction mid-send aborts the body short of Content-Length.
  Webhook test delivery and restore-from-file likewise run
  outside the guard (enqueue/pre-check under it; result
  disclosed only after fresh revalidation). Brief guard acts
  still serialise. Eviction/credential `BEGIN IMMEDIATE`s retry
  past brief cross-instance writers and fail typed
  (`ServerBusy` 503 / key `RateLimited`), never raw locked,
  never leaking an open transaction. Audit19 cross-instance
  revalidation semantics preserved: an evicted actor's act or
  disclosure still refuses.
- Audit20 auth M2 (credential eviction was two commits; a failed
  API-key revoke left the password change/deactivation landed
  with keys live, and deactivate+reactivate revived them): API
  keys now revoke inside the act transaction on the same DB
  file for change-password, MFA confirm, recovery-code
  regeneration, admin MFA reset, and deactivation — hook
  failure rolls the whole act back. Reactivation
  (inactive-to-active) also kills surviving keys in its
  transaction, so pre-fix half-applied deactivations cannot
  revive keys; activating an already-active user revokes
  nothing. Library acts revoke keys atomically too, superseding
  two older tests that pinned library deactivate/reactivate key
  revival (updated to the new semantics, coverage preserved).
  No check weakened; Audit20 Lows are not in this slice.

## Wave 73 — Audit20 platform Mediums fix (Task 495, 2026-12-29)

### Security
- Audit20 platform Mediums M1–M2 fixed in this slice
  (Lows are a later wave). M2: webhook and trusted-
  proxy hostname handling no longer uses IDNA2003
  transitional mapping silently — deviation characters
  (sharp s, final sigma, ZWJ/ZWNJ) and non-ASCII labels
  that would collapse onto a plain ASCII domain
  (ligatures, fullwidth, Kelvin sign) refuse fail-closed
  typed instead of delivering to / admitting a different
  domain; the punycode (xn--) spelling and legit IDN
  labels (umlauts, Devanagari, uppercase Greek sigma)
  still work, and webhook SSRF checks are unchanged.
  A stored pre-fix deviation endpoint now refuses at
  delivery-time revalidation rather than sending to the
  wrong host. M1: audit-log redaction covers the next
  credential/PII shape set — key/auth material tails,
  ticket/hmac/mac/vault/webhook/signed-URL/link names,
  bank/identity-document names (segment-aware, legit
  metadata keys stay visible), any *_key assignment or
  header, Discord/Slack webhook URLs, the next provider
  token prefixes, Hawk/OAuth credential params, PASETO
  and five-segment JWE tokens, and compact Aadhaar,
  lowercase PAN, GSTIN, checksum-judged IBAN, SSN,
  dotted card and grouped +91 mobile in free text —
  verified through live append() into stored
  details_json/target and the admin export. No check
  weakened.

## Wave 72 — Fuzzing round 33 (Task 492, 2026-12-29)

Target registry unioned with rounds 12-32 at merge
(200 targets).
Six new targets: `app_header_query_evil_text`,
`api_key_scopes_evil_iterable`, `hooks_materialise_evil_iterable`,
`sdk_cookie_bounded_lines_absurd`,
`task_ledger_absurd_entries_path`, `identity_config_evil_text`.
Pre-fix: 120/120 crashes (seed 492 x20 each). Hostile
str/dict/list subclasses and raising generators leaked raw
`RuntimeError` out of the app header/query helpers, API-key
scope normalisation, hook registration (including inside its
own refusal message), SDK cookie-path matching, the task-ledger
fold, and identity/config gates; an empty/relative stored
cookie path matched every request, an absurd filename fallback
was returned verbatim, an absurd SSE cap/chunk crashed or
buffered unbounded, an overlong API-key secret parsed as
lookup-shaped, and an absurd ledger path leaked raw/bare errors
or read as an empty ledger. All now fail closed typed, with
legit pins unchanged.

## Wave 72 — Security Audit20 recorded (Task 491, 2026-12-29)

### Security
- Audit20 recorded (`docs/audits/AUDIT20.md`): 0 Critical /
  1 High / 8 Medium / 17 Low. Findings were OPEN in that tree
  (High + Mediums fixed Wave 73 Task 495, canonical v70; Lows
  open); High is lying-zip declared size + bzip2/lzma
  unbounded decompression. Audit19 is fully fixed canonical.

## Wave 71 — Fuzzing round 32 (Task 488, 2026-12-29)

### Fixed
- Six new seeded fuzz targets (ledger field-texts DAG, pilot
  load-demo absurd paths, SDK secret/id bound, audit
  metadata-tail absurd, jobs scrub-result-string absurd, app
  etag / CSV shown evil str). The ledger field-text walk had no
  visit budget: a shared-reference DAG expanded exponentially
  (depth 24 OOM-killed the process) and a cycle recursed
  forever; over-budget/over-deep/absurd-key/surrogate shapes now
  refuse typed, never scanned as clean on a partial walk. Pilot
  load-demo absurd repo/template/data paths are the typed Hindi
  DemoLoadError instead of raw TypeError/OSError/
  UnicodeEncodeError echoing a 100k path, and a falsy absurd
  explicit repo no longer falls through to the candidates. The
  Python SDK refuses a >4096-char or lone-surrogate secret value
  and a negative / past-2^63 int id instead of accepting them
  whole. Absurd audit metadata-tail segment shapes judge
  not-a-tail (credential judgement still applies) instead of
  crashing raw. A non-text job result string redacts whole and
  long text caps at 65536 chars before the scrub patterns. An
  evil str subclass whose __len__/__repr__ raises no longer
  crashes If-None-Match matching (it simply does not match) or
  the CSV error echo (its type name shows instead). No check
  weakened.

## Wave 71 — Audit19 auth Lows fix (Task 487, 2026-12-29)

### Security
- Audit19 auth Lows L1–L4 fixed (Mediums fixed canonical
  in v67, Task 483). L1: the
  last-admin guard now judges and deactivates in one
  `BEGIN IMMEDIATE` inside `set_user_active`, so two instances
  cannot deactivate both admins and leave zero active admins
  (stale act refuses 409). L2: API-key aggregate rate ceiling
  no longer multiplies by scope class — an owner-total window
  (highest live same-environment key rate, all classes
  together; scope-denied probes exempt so they cannot burn
  legitimate throughput) caps read+write+admin combined; two
  Audit13 expectations updated to the stricter total. L3:
  login and step-up share one password-guessing budget —
  step-up failures spend the row login admission judges and
  record on the account/IP+account keys, step-up admission
  judges account/IP+account (client IP plumbed through HTTP
  step-up/MFA/change-password), and a correct proof on either
  surface clears the shared rows; login failures deliberately
  never spend the shared row, so an unauthenticated burn from
  one IP still cannot lock the owner's step-up or login from
  elsewhere (Audit2 M3). L4: a password change clears every
  account-scoped login-throttle row (account, all IP+account
  rows via a new account tag column, shared row) inside the
  change transaction, so failures against the old password
  cannot lock the correct new password out; the pure-IP row
  and other accounts' rows stay, and the new password keeps
  full brute-force protection. New suite
  `tests/test_audit19_auth_lows_task487.py` (21 tests).

## Wave 71 — Audit19 data Lows fix (Task 487, 2026-12-29)

### Security
- Audit19 data Lows L1–L8 fixed (Audit19 Mediums
  fixed canonical in v67, Task 483): OOXML GOTOBUTTON
  fields, VML shape javascript: href, frameset frame src,
  external dataConsolidate dataRef, webPublishItem
  destinationFile and worksheet hyperlink location schemes
  refuse (internal/https spellings still store); text scan
  refuses style behavior:/-moz-binding beside expression()
  and poster/cite/lowsrc/usemap active schemes; zip inner
  entries refuse the next dangerous-extension set (pickle
  family, PostScript, XSLT, scriptlets/Windows launchers,
  more script languages, nested archives/disk images,
  metafiles, sqlite/db, bytecode/native modules, HTML/XML
  kin, fonts); PDFs refuse external-stream /F + /FFilter /
  /FDecodeParms and absurd MediaBox/CropBox/UserUnit
  geometry (20,000 pt side, 100M pt², UserUnit 100,
  effective size judged); image geometry judges GIF frame
  and WebP VP8/VP8L/ANMF frame size against canvas and caps
  and walks JPEG segments to SOF past APP padding (direct
  and inner-zip, seek-skipped); table quota charges plain
  text/json/datetime at 5/4x + 16 bytes per cell (measured
  physical ratio back under 1.0) and caps table creation
  (admin-only) at 1024 tables plus a 128 MiB empty-table
  schema budget; realtime topic/event_type validation uses
  \Z so a trailing newline no longer splits SSE frames;
  the spoofing-character set gains deprecated format
  controls, interlinear annotation, invisible fillers and
  shorthand/musical format controls in preview, filename,
  CSV header and formula-lead handling. Legitimate
  docx/xlsx/pdf/csv/zip/images pinned stored by
  `tests/test_audit19_data_lows_task487.py` (30 tests).

## Wave 71 — Audit19 platform Lows fix (Task 487, 2026-12-29)

### Security
- Audit19 platform Lows L1-L6 fixed (Mediums fixed canonical in v67,
  Task 483). Scanner and board secret shapes gained the
  next provider set (Perplexity, Replicate, Supabase secret
  key, Google OAuth, Meta, Databricks, Heroku), presigned-URL
  and Azure SAS signature arms, and credential-assignment
  cores for encryption/master/license/signing/recovery key
  names, recovery code, magic link and the AWS secret key
  name, mirrored with prefilters at the same position. Jobs
  refuse passkey / code-verifier payload fields and
  innocent-key credential values before persisting, and
  result/error screening covers every Authorization scheme.
  Webhook signature verification requires the canonical
  timestamp spelling the signer emits (the header was already
  length/field bounded). Restore re-checks its destination
  at swap time and encrypted-backup verify of a missing file
  both fail with typed backup errors instead of raw OSError.
  The encrypted-backup common-password floor normalises
  punctuation/leet variants and chunk-built passwords before
  judging, while real passphrases still pass. Backup-copy
  retention parses copy-name stamps as real dates: an
  invalid-date stamp is prunable (sorted oldest) instead of
  future-protected forever, and legit dated copies are
  untouched.
## Wave 70 — Fuzzing round 31 (Task 484, 2026-12-29)

### Fixed
- Fuzz round 31 (6 new targets: enc_backup_absurd_paths,
  preview_pdf_object_helpers, app_dict_sanitise_cap,
  jobs_result_screen_depth, realtime_expansion_cap_absurd,
  storage_style_srcset_scan): typed-error leaks (absurd
  encrypted-backup path/password shapes leaked raw
  TypeError/OSError, a lone-surrogate path echoed unencodable
  and a 100k path unbounded in the refusal, and verify created
  its temp dir before validating either; PDF preview object
  helpers crashed raw on absurd data/key/number and compiled a
  regex-shaped key as a pattern; app dict sanitisers crashed
  raw on an absurd cap and an evil scopes list crashed the key
  response; jobs result screening crashed raw on an absurd
  depth and in the string scrub; the realtime payload-expansion
  judge crashed raw on an absurd cap; the CSS-unescape scan
  helper crashed raw on non-text) and nonsense acceptance
  (poisoned job-result keys -- surrogate/non-text -- persisted
  verbatim; one unterminated PDF object body blew the preview
  objects scope past its scan cap). All typed/fail-closed, no
  check weakened: encrypted-backup paths validate shape first
  (encodable, <=4096, type-name-only refusal, bounded path
  echo) and verify/restore validate before any temp creation;
  PDF names are short ASCII tokens matched literally and the
  objects scope is cap-bounded per body; absurd dict caps
  sanitise to None; absurd screen depth redacts and poisoned
  result keys drop; an absurd expansion cap fails closed;
  CSS unescape returns bounded encodable text. 

## Wave 70 — Audit19 Mediums fix (Task 483, 2026-12-29)

### Security
- Audit19 Mediums 7/7 fixed canonical (merged at Task 485):
  cross-instance step-up/mutation revalidation inside the act
  transaction (auth M1/M2, incl. last-admin judged in-txn); OOXML DTD
  scan and PDF preview made linear (data M1/M2); `search_hi`
  short-Latin verify charged honestly (data M3); audit-log redaction
  next shape set (platform M1); backup verify/restore bounded zip
  count before materialisation via `_zipbound` (platform M2).
  Audit19 Lows 18 fixed
  in v68 (Task 487). Gate BLOCKED 17/24. Merge fix (Task 485):
  write acts on a closed table API refuse typed `GharBaseError`
  again (the new `_begin_write` checked the connection first);
  encrypted-backup fixtures create the `.gbenc` file fuzz
  round 31 now validates before decrypt/temp creation.

## Wave 69 — Fuzzing round 30 (Task 480, 2026-12-29)

### Fixed
- Six new seeded fuzz targets (Python SDK SSE parse, SDK error
  envelope, SDK validation echo bound, pilot doctor absurd
  checks, template type/validate absurd, TOTP otpauth control
  label). Absurd SSE line containers/items are a typed
  ProtocolError instead of leaking raw TypeError/AttributeError
  into the SSE loop. The SDK error envelope sanitises absurd
  status/code/message/retry-after shapes into a bounded,
  encodable typed error instead of crashing on a non-int status
  or echoing a 100k-char server message verbatim. SDK
  validation refusals never echo an unbounded caller value, a
  non-text route never receives the API key (and never crashes
  the route regex), and a byte cap past 1 GiB refuses instead
  of silently disabling the memory bound. The pilot doctor
  returns a FAIL check with bounded detail for absurd
  version/host/port/data-dir/free-space shapes instead of a raw
  traceback, and never PASSes an empty/surrogate/overlong data
  folder it cannot actually use (an IPv6 loopback host now gets
  an IPv6 port check). Template seed type checks mirror strict
  server coercion: NaN/infinity and lone surrogates are not
  JSON/text, a shared-reference DAG cannot expand
  exponentially in the validator, ids stay in SQLite range,
  and an absurd template directory is a bounded validation
  error instead of a raw AttributeError/OSError. TOTP otpauth
  account/issuer labels with control characters or padding
  spaces refuse typed instead of percent-encoding into a URI
  an authenticator may render as a different account.

## Wave 69 — Security audit 19 (Task 479, 2026-12-29)

### Security
- Audit19 recorded (`docs/audits/AUDIT19.md`): 0 Critical /
  0 High / 7 Medium / 18 Low on canonical v64. Findings are
  **open** in this tree (Mediums fix is Wave 70 Task 483).
  Mediums: cross-instance stale step-up, next act set (admin
  key mint, deactivate and audit export still act after
  password change + eviction + revoke-all on another
  instance); cross-instance eviction vs non-step-up mutation
  (row insert paused after revalidation lands after
  logout-all/key-revocation elsewhere); OOXML DTD scan
  quadratic on repeated `<!DOCTYPE` with no `>`/`[`;
  PDF preview quadratic on dict-soup `<<` + `stream`;
  `search_hi` short-Latin dense near-match under-charged
  against the scan budget; audit-log redaction residual,
  next shape set (passkey/keyfile/pepper/code_verifier/
  device_code/assertion/dek/kek keys, Authorization
  Token/ApiKey/HMAC, Azure SAS `sig=`, bare provider key
  shapes stored verbatim); `verify_backup` materialises all
  zip entries before the 100k cap instead of using
  `_zipbound` on the untrusted-archive path. Audit18 is
  fully fixed canonical (Mediums v64, Lows v65).

## Wave 68 — Fuzzing round 29 (Task 476, 2026-12-29)

### Fixed
- Fuzz round 29 (6 new targets: proxy_allowed_hosts_echo,
  decisions_poisoned_entries, board_chain_md_escape_bound,
  storage_char_ref_strip, reports_dir_human_bytes,
  hindi_expand_fold_surrogate):
  typed-error leaks (absurd char-ref match object raw
  AttributeError in the upload scan; evil allowed-host repr
  raising inside the refusal) and nonsense acceptance /
  unbounded echoes (100k/surrogate allowed host echoed verbatim
  in the startup refusal and a 100k-entry allowlist validated
  entry by entry; 100k decision title/alternatives/task_refs
  rendered unbounded into DECISIONS.md with 100k-char refusal
  echoes; board/chain Markdown escape twins rendered a 100k
  field unbounded; surrogate URL-control strip passed through
  unencodable; surrogate/100k reports dir accepted then crashed
  at first use and a fractional byte count rendered as a whole
  number; a surrogate-only Hindi search term folded to the
  needle "?" and matched literal question marks). All
  typed/fail-closed, no check weakened: refusal echoes bounded
  encodable, allowlist capped at 1000 entries, decision text
  fields capped at 8192 chars (alternatives 50, task_refs
  1000), Markdown escape output capped at 8192 in both twins,
  reports dir must be encodable and at most 4096 chars,
  fractional byte sizes render "?", surrogates drop at Hindi
  fold time as the comment always said.

## Wave 68 — Audit18 Lows fix (Task 475, 2026-12-29)

### Security
- Audit18 Lows 20/20 fixed (auth 5, data 4, platform
  11; Mediums fixed in Wave 67 Task 471): CSV import
  error returns revalidate before disclosing the plan; MFA
  confirm/regenerate/disable rotate the acting session token;
  SSE streams close on eviction instead of waiting for the 30 s
  reauth; backup/report cadence weakening needs step-up;
  API-key/OTP expiry judged on a post-lock clock; text scan
  covers background/dynsrc/srcset/style-url() javascript:
  targets; Word HYPERLINK javascript: fields refused; formula
  lead-junk covers U+034F/U+061C/tag chars; JSON DAG budget
  charges string bytes; backup scrub sniffs SQLite by header at
  any name/depth and excludes config.json anywhere; incident
  card filters in SQL with truncation labelled; checkpoint hash
  covers reason/created_ts; jobs payload/result credential
  screening widened; scanner+board provider/assignment shapes
  widened (prefilters pinned equal); webhook zone-id answers
  refused and signature fields exact; ensure_interval
  re-enables disabled system schedules; hooks flush() waits
  for zombies; config reload tightens data-dir to 0700 and
  data_dir-as-file is a typed ConfigError; open-books dates
  monotonic; report outbox takes one bare address only.
## Wave 67 — Fuzzing round 28 (Task 472, 2026-12-29)

### Fixed
- Six new seeded fuzz targets (CSV export hidden columns,
  ledger/open-books counts+totals, build-public board line +
  books path, jobs DB-file identity, backup restore-path fold,
  chain Markdown escape bound). A described column flagged
  hidden in any truthy shape no longer reaches a non-admin CSV
  export header even if describe_table failed to drop it, and
  duplicate/system export column names refuse instead of
  shadowing id/owner/timestamp columns. `ledger.counts` mirrors
  `task_ledger.counts` typed validation instead of leaking
  AttributeError/KeyError, and `open_books.totals` refuses
  missing/unknown entry types, amounts past the board sanity
  cap, non-zero opening/user amounts and uncorrected negative
  movements instead of leaking KeyError or totalling absurd
  amounts verbatim. The build-public board line and default
  books path refuse absurd shapes typed (an empty ledger path
  no longer silently resolves against the caller's cwd). Jobs
  DB-file identity returns no identity for absurd path shapes
  instead of leaking TypeError/UnicodeEncodeError. The backup
  restore-path fold treats backslash as a separator, so
  Windows spellings (`outbox\x.eml`) cannot smuggle runtime/
  secret paths past the protected-path checks, and absurd string
  path shapes judge protected (fail closed) with a bounded fold.
  Chain Markdown escaping truncates absurd fields at 8192
  chars instead of rendering them unbounded into generated
  public Markdown (upstream field caps are far below this).

## Wave 67 — Audit18 Mediums fix (Task 471, 2026-12-29)

### Fixed
- Audit18 Mediums 5/5 fixed (branch on canonical v62). Table
  export (JSON+CSV) and file download/preview revalidate the
  session/API key during the read — logout-all eviction or
  key revocation mid-read aborts instead of completing.
  Change-password, user-create and MFA acts recheck the
  acting session/admin/password hash inside the act
  transaction, so cross-instance eviction cannot be raced.
  API-key rotation claim+mint is one transaction; a
  revoke-all serialises wholly before or after and the old
  key is never resurrected by an un-claim. Audit-log
  redaction covers the next shape set (csrf/xsrf/2fa_code/
  seed/private/jwt/refresh/magic_link/backup_phrase/
  invite_code/one_time_code keys; session_id=/Cookie:/
  Digest/Negotiate/private_key:/aws_secret_access_key=/PEM
  free text). Claimed webhook deliveries re-read the
  endpoint immediately before transport — disable, delete,
  URL change or secret rotation during DNS drops the
  delivery typed instead of sending to the old host with
  the old secret. Audit18 Lows fixed in Wave 68 Task 475.
## Wave 66 — Fuzzing round 27 (Task 468, 2026-12-29)

### Fixed
- Fuzz round 27 (6 new targets: zipbound_evil_stream,
  email_template_outbox, webhook_iso_verify_clock,
  public_relpath_books_path, realtime_sse_format_cap,
  board_format_inr_error): typed-error leaks (evil zip stream
  seek/tell/read raising raw RuntimeError and an over-long read
  chunk joined whole before refusal; evil template-name repr
  raising inside the refusal; surrogate/overlong outbox dir raw
  UnicodeEncodeError/OSError; absurd prune age/clock raw
  TypeError; webhook `_iso` absurd epoch raw
  TypeError/OverflowError and huge-int verify now/tolerance
  OverflowError in `math.isfinite`; absurd report week_start
  raw AttributeError and ledger path raw TypeError) and
  nonsense acceptance (negative outbox prune age deleted fresh
  mail; absurd zip cap accepted; directly-built realtime Event
  rendered an unbounded SSE frame past the publish payload cap;
  board `format_inr` refusal echoed the whole absurd value)
  now refuse typed or fail closed, deleting nothing. Legit zip
  counts, templates, prune, signatures, paths, frames and
  amounts unchanged. No check weakened.

## Wave 66 — Security audit 18 (Task 467, 2026-12-29)

### Security
- Audit18 recorded (`docs/audits/AUDIT18.md`): 0 Critical /
  0 High / 5 Medium / 20 Low on canonical v61. Mediums fixed in Wave 67 Task 471; Lows 20 remain open.
  Mediums: read-side eviction residual (table export and file
  download run to completion after logout-all); cross-instance
  stale proof (change-password, user-create and MFA confirm
  after eviction on another instance); cross-instance
  `rotate_key` non-atomicity (new key survives a mid-rotation
  revoke-all, un-claim resurrects the old key); audit-log
  redaction residual, next shape set (csrf/2fa/jwt/refresh/
  magic-link keys, Cookie/Set-Cookie/Digest/Negotiate,
  private_key, aws_secret_access_key, PEM body stored
  verbatim); claimed webhook delivery still sends after
  disable/rotate/delete/URL-change while in DNS. Audit17 is
  fully fixed canonical (Mediums v61, Lows v62).

## Wave 65 — Fuzzing round 26 (Task 464, 2026-12-29)

### Fixed
- Six new seeded fuzz targets (table JSON forbidden-control
  walk, auth base64 segment helpers, CSV formula-cell render,
  weekly-report entry helpers, board percentage render, open-
  books redact/counterparty). The JSON control walk is now
  node-budget-bounded like the round-24 depth twin — a cyclic
  value no longer loops forever and a shared-reference DAG
  cannot expand exponentially; over-budget judges
  control-bearing (refused). Absurd base64 encode/decode
  shapes refuse typed ValueError instead of raw TypeError /
  UnicodeEncodeError. CSV formula cells budget their JSON
  expansion before dumps, and non-serialisable or
  >4300-digit poisoned cells export empty instead of crashing
  the download. Weekly-report helpers judge absurd entries
  as no-date/no-reason/not-in-week instead of AttributeError /
  TypeError or verbatim poisoned dates. Board percentage
  mirrors build_public (round 7): absurd counts refuse typed
  instead of nonsense percentages. Open-books redaction never
  crashes on absurd shapes, and empty/multi-line/huge
  counterparty refuses typed (the User #<digits> shape stays
  encodable per round 7).

## Wave 65 — Audit17 auth Lows (Task 463, 2026-12-29)

### Security
- Audit17 auth Lows 4/4 fixed (auth slice; Mediums fixed Task 459, canonical v61). L1: MFA enrolment confirm now
  revokes all of the user's API keys in the same write-lock hold
  (response/audit carry `api_keys_revoked`; dashboard + Hindi MFA doc
  warn before the act), and recovery-code regeneration — the same
  eviction question — does the same; a failed confirm revokes
  nothing. Legit integrations must mint fresh keys afterwards, as
  with password change. L2: public `create_key` honours
  `_replacing_key_id` only for the owner's own already-revoked key
  (rotation claims first); naming a live/foreign/unknown/expired key
  is a typed refusal, so the active-key cap can no longer be bypassed
  by one. L3: a verified password on a deactivated account records
  no login-throttle failure (generic refusal unchanged, nothing
  cleared either), so it cannot lock the account past reactivation;
  wrong passwords while deactivated still count and lock. L4: email
  OTP issue has a commit-order guard — a slow first send whose newer
  code already committed is refused with the existing "code will not
  work, request a new one" error instead of superseding the
  newest-requested code (used-or-not; sequential supersede
  unchanged). No check weakened.

## Wave 65 — Audit17 Lows, data slice (Task 463, 2026-12-29)

### Security
- The 14 Audit17 data Lows (Task 455) addressed in this slice;
  the data Medium (zip `infolist()` materialisation) was
  fixed Task 459, canonical v61. L2 (markdown
  reference-definition destination on the next line) was
  already fixed in canonical v60 and is pinned by test. The
  other thirteen: a text tag that does not close within the
  16 KiB scan window now refuses fail-closed (padding a
  handler/`javascript:` href/`ping` past the window stored;
  trade: a legitimate single tag over 16 KiB, e.g. a long
  data-URI image, is refused); SVG-shaped OOXML parts refuse
  `on*` handlers, active-scheme links, external image/use
  references, style imports and `foreignObject`, and a
  `javascript:` relationship target refuses under any type;
  OOXML DTD internal subsets/`ENTITY` declarations, external
  DTDs and XInclude elements refuse; Word `DATABASE`,
  `MACROBUTTON` and `PRINT` fields refuse always and
  forward-slash UNC / `data:` include targets refuse; PDF
  `/Collection`, `/Subtype/3D` and `/OpenAction` `/Named`
  actions (flat, nested, indirect, hex-escaped) refuse while
  click-only Named links stay allowed; CR-only CSV imports
  and previews parse with physical line numbers; CSV
  duplicate headers are NFC-aware; preview-sample JSON keys
  cap like string values; PDF preview metadata strips
  streams, prefers the trailer `/Info` object and the
  `/Root` → `/Pages` count, labels unverified declared
  counts, decodes octal/hex strings, and JPEG EXIF
  orientation reads only from an APP1 segment; realtime
  publish racing `close()` no longer counts a delivery into
  the closed queue or retains the payload, and a
  non-callable transform/clock refuses at subscribe/
  construction; a poisoned table registry (bogus rule,
  non-0/1 `owner_only`/column flags) no longer leaks table
  names, coerces the owner filter off, or bricks startup;
  `delete(effects_out=<non-list>)` refuses typed before any
  mutation instead of crashing after commit; absurd inputs
  (`reference_options` unhashable column, `insert_many`
  non-iterable rows, huge filter generators capped at
  cap+1 consumption, huge ints in `fold_text`/
  `formula_safe_cell`, preview on a closed handle) refuse
  typed or fail closed. No check weakened; legitimate
  docx/xlsx/pdf/csv/zip/text fixtures keep passing.

## Wave 65 — Audit17 platform Lows (Task 463, 2026-12-29)

### Fixed
- The nine Audit17 platform Lows: board fixture-phone and
  example-domain exemptions are shape-scoped (a credential or
  connection string built around a fixture phone no longer
  enters the ledger); board and scanner both run one bounded
  second base64 decode pass, so a double-encoded key blocks;
  board entry scanning has a per-entry text/node budget checked
  before any shape scan (a list-typed field no longer costs
  ~25.9s); the scheduler uses per-generation stop events with
  a pending-restart slot, so stop(timeout)+start never revives
  the old loop into a second cron thread and never loses the
  restart; webhooks validate the embedder clock typed
  (NaN/inf/huge/non-number refuse before any write or claim,
  verify fails closed, enqueue_event still never raises into
  the write path); report outbox pruning excludes future-dated
  plants like report pruning already did; prune/list/read
  reports accept a str path and refuse absurd paths typed;
  backup copy refuses an empty/dot/current-folder destination
  (retention no longer deletes pattern files in the CWD); and
  config refuses an empty/dot or symlinked data_dir and reads
  config.json non-blocking with a regular-file check (a FIFO
  no longer blocks startup). Platform Mediums were fixed Task 459,
  canonical v61. No check weakened.

## Wave 64 — Fuzzing round 25 (Task 460, 2026-12-29)

### Fixed
- Fuzz round 25 (6 new targets: backup_trigger_sql,
  jobs_credential_key, audit_hash_eq_consistent,
  scanner_decode_helpers, reports_aggregate_connect,
  identity_sqlite_path): typed-error leaks (non-text/surrogate/
  overlong stored trigger SQL, non-ASCII poisoned audit hash
  crashing verify_chain via compare_digest, huge-int ts_epoch
  OverflowError, poisoned checkpoint fields, absurd scanner
  decode/hex-span/entropy/scan-text shapes, absurd report
  aggregate cap and db path, evil PathLike sqlite path) and
  nonsense acceptance (jobs credential-key check truncated at
  256 chars so a padded "password" key enqueued into jobs.db;
  fullwidth/confusable spellings segmented harmless) now refuse
  typed or fail closed. Legit triggers, payload keys, audit
  verification, scanning, reports and sqlite paths unchanged.
  No check weakened.

## Wave 64 — Audit17 Mediums (Task 459, 2026-12-29)

### Fixed
- Audit17 Mediums 5/5 fixed (Lows 27 fixed Task 463, canonical v62).
  Auth: non-step-up mutating routes revalidate the session or
  API key inside the write lock after the body read, across the
  act — change-password, table create, row insert/patch/delete,
  CSV import, file upload commit/delete, schedule-run, backup
  create and backup verify no longer act after eviction or key
  revocation, and an evicted upload leaves no stored file.
  Cross-instance API-key verify re-reads under `BEGIN IMMEDIATE`
  through rate-consume and the last-used stamp with a busy
  timeout (contention past it is a typed rate-limit refusal,
  never a raw sqlite lock error), and session validation
  re-reads after the policy check so a cross-instance revoke
  cannot return a user. Data: the zip entry-count cap is now
  enforced before materialising entries — EOCD/ZIP64 declared
  counts plus a bounded central-directory walk that stops at
  cap+1 and refuses lying counts either direction — at upload
  validation, inner-OOXML and archive preview. Platform:
  audit-log redaction covers passphrase/mnemonic, verification/
  reset/string code shapes, connection-string and URI-userinfo
  passwords, and Basic authorization values, while innocuous
  fields stay visible; jobs close/reopen adopts a still-running
  in-process attempt instead of crash-recovering and executing
  it concurrently, and the finishing attempt records its outcome
  exactly once. No check weakened.

## Wave 63 — Fuzzing round 24 (Task 456, 2026-12-29)

### Fixed
- Six new seeded fuzz targets (table JSON depth/constant,
  storage image dimensions, audit sensitive-key judge, CSV
  columns/fatal error, webhook json-safe depth, auth policy
  variants/user-id). Absurd shapes now refuse typed or fail
  closed: the JSON depth walk is node-budget-bounded so a
  shared-reference DAG cannot expand exponentially (and the
  dumps after it is protected), absurd JSON constant names
  echo bounded/encodable, absurd image heads judge too large
  and declared zero geometry yields no dimensions (zero/
  truncated headers keep the documented magic-only limit),
  absurd audit keys judge
  sensitive, surrogate/overlong CSV column names and non-bool
  writable/hidden flags refuse typed, absurd CSV fatal fields
  sanitise to bounded fallbacks, absurd/negative webhook
  json-safe depths sanitise to None instead of bypassing the
  budget, and password policy variants are encodable only.
  No check weakened.

## Wave 63 — Audit17 (Task 455, 2026-12-29)

### Security
- Audit17 recorded in `docs/audits/AUDIT17.md`: Critical 0,
  High 0, Medium 5, Low 27 (auth 0/0/2/4, data 0/0/1/14,
  platform 0/0/2/9), target canonical v58. Mediums: mutations
  authenticated before body read act after eviction (slow-body
  insert/change-password after password-change/logout-all/API-key
  revocation); cross-instance credential verify stale read + raw
  lock error; zip entry cap fires only after `infolist()`
  materialises all entries (archive preview has no cap);
  audit-log redaction residual (passphrase, verification/reset
  codes, mnemonic, connection-string passwords, Basic auth);
  jobs close/reopen concurrent duplicate execution. Findings
  are **open**; fixes are Wave 64 Task 459 (Mediums) and the
  following Lows task. Audit16 is fully fixed canonical.
  No check weakened.

## Wave 62 — Fuzzing round 23 (Task 452, 2026-12-29)

### Fixed
- Fuzz round 23 (6 new targets: totp_counter_generate,
  config_save_repr, rate_session_stored, backup_manifest_shape,
  board_verified_doc_dir, preview_pdf_size_handle): typed-error
  leaks (huge-int TOTP time OverflowError, absurd config save,
  poisoned stored session expires_at/clock/token, absurd archive
  object, absurd public-doc dir despite the never-raises contract,
  absurd pdf preview size/handle) and nonsense acceptance
  (manifest version True/1.0 as version 1, unbounded manifest
  format/version echoes, unbounded config repr, surrogate/100k
  config values written verbatim) now refuse typed or fail closed.
  Legit TOTP, config save, sessions, manifests, docs and pdf
  previews unchanged. No check weakened.

## Wave 62 — Audit16 Lows (Task 451, 2026-12-29)

### Fixed
- Audit16 Lows 22/22 fixed (auth 4, data 12, platform 6;
  overlaps with Audit15 Lows already canonical pinned, not re-fixed:
  PDF /EF, zip .shtml/.htaccess, IMAGE/STOCKHISTORY/TRANSLATE,
  Airtable/Square scanner shapes, huge owner_id mint). Auth:
  report.scheduled retention judgement counts history; logout-all
  cutoff spares post-authentication sessions; poisoned credential
  rows fail closed typed, never raw 500; absurd policy/SMTP inputs
  typed. Data: stemless-dotfile zip scan + dangerous inner names,
  PDF /AF shapes, entity-C0 scheme evasion, unhashable filter typed,
  csv_export header truncation honest, spoofing charset completed,
  poisoned storage metadata/registry defaults fail closed,
  remote-fetch IMPORT* formulas refused, storage ctor caps validated,
  nested-JSON controls refused, dangerous inner extensions widened.
  Platform: jobs payload credential keys separator/case-insensitive
  at any depth (stored payloads dead-letter unrun), audit chain
  hashes ts_epoch with legacy consistency check and poisoned
  details read fail-closed, report aggregates bounded, scheduler
  start_at typed, config patterned secrets regenerate, scanner+board
  provider shapes (Resend/Mailchimp/Docker/Vault/Azure) and bare
  lowercase-prefixed credential assignments. Audit16 now fully fixed canonical
  (Mediums Wave 61 Task 447, Lows here). No check weakened.

## Wave 61 — Fuzzing round 22 (Task 448, 2026-12-29)

### Fixed
- Six new seeded fuzz targets (proxy port/forwarded values,
  CSV header scan/validate, OOXML helper judges, app
  chain/key/file dicts, report prune/clean-int, board
  encoded-segment/error shape). Absurd shapes now refuse
  typed or fail closed: non-text ports and zone-id hostnames
  refuse, absurd/unbounded forwarded header values are not
  trusted, non-text CSV header text/start and surrogate or
  bare-string headers refuse typed, absurd OOXML declared
  types judge active/XML and absurd part bytes judge active,
  poisoned key/file record fields sanitise to bounded
  JSON-safe dicts, absurd report outbox dirs prune nothing
  and absurd clean-int caps are not honoured, and board
  encoded-segment scans, shape prefilters and the
  unavailable-error shape survive absurd inputs bounded and
  encodable (scanner mirror updated). No check weakened.
  Merge v58 fix: the key-dict sanitiser judged id/owner_id
  int-only and timestamps text-only, but real ApiKeyInfo
  carries 32-hex ids, digit-string owner ids and float timestamps, so every
  minted key id nulled (404 on rotate/revoke; caught by the
  full app suite, 2107 tests, 11 failures + 1 error).
  Bounded text ids, digit-string owner ids within cap and
  finite bounded timestamps
  pass through; absurd shapes still sanitise to None, pin
  added to the round-22 suite.

## Wave 61 — Audit16 Mediums fixed (Task 447, 2026-12-29)

### Fixed
- Auth M1: API-key verify no longer leaks an open write
  transaction on malformed action/table — every exit commits
  (denied-class slot still charged) or rolls back; next mint
  no longer 500s.
- Auth M2: report/backup schedule and jobs routes now hold
  the write lock across actor revalidation, destructive
  judgement, step-up and apply/enqueue (Audit15 pattern);
  judgement and eviction races closed.
- Auth M3: authenticate phase 3 runs under BEGIN IMMEDIATE
  through mint/challenge; MFA acts recheck password hash and
  active state inside their transaction, so an old-password
  proof on another instance cannot mint a session or strip MFA.
- Platform M1: encrypted restore (and the app restore path)
  validates the destination before decrypt/restore and clears
  only a tree this call extracted — wrong password no longer
  empties a pre-existing non-empty destination.
- Platform M2: audit-log redaction covers the own whsec_
  shape, separator-insensitive credential keys
  (recovery_code, mfa_code, pass_word, seed_phrase, auth/key
  as last segment) and credential query params; legit keys
  (author, monkey, key_id, auth_method) stay visible.
- Platform M3: scanner and board fold recognise the own
  gb_live_/gb_test_ API-key and whsec_ webhook-secret shapes
  (prefilter table kept in step, lengths pinned equal).
- Audit16 Lows 22 fixed in Wave 62 Task 451.

## Wave 60 — Fuzzing round 21 (Task 444, 2026-12-29)

### Fixed
- Fuzz round 21 (6 new targets: enc_pattern_password,
  realtime_topic_event, hooks_register_name, jobs_register_name,
  backup_copy_retention, email_smtp_env_config): typed-error leaks
  (patterned-password non-text, backup-copy retention/future/
  symlink/sha absurd shapes, realtime close-prefix/subscriber-count
  absurd shapes) and nonsense acceptance (absurd owner_key/audit_fn,
  retention keep=0/-1/True still deleting, unbounded topic/hook/job/
  event-type error echoes, unbounded SMTP config repr) now refuse
  typed or fail closed. Legit passwords, topics, hooks, jobs,
  retention and SMTP config unchanged. No check weakened.

## Wave 60 — Audit16 (Task 443, 2026-12-29)

### Security
- Audit16 recorded in `docs/audits/AUDIT16.md`: Critical 0,
  High 0, Medium 6, Low 22 = 28 new findings (auth 0/0/3/4,
  data 0/0/0/12, platform 0/0/3/6) on canonical v55. Findings
  are open; fixes are Wave 61 work. Fix-first: platform M1
  (encrypted restore empties a pre-existing destination on a
  wrong password), auth M1/M2 (API-key verify write-transaction
  leak; schedule/job step-up acts outside revalidation),
  platform M2/M3 (audit redaction and scanner/board miss the
  product's own `whsec_` / `gb_live_` / `gb_test_` shapes).
  Audit15 is fully fixed canonical (Mediums v55, Lows v56).

## Wave 59 — Fuzzing round 20 (Task 440, 2026-12-28)

### Fixed
- Six new seeded fuzz targets (scheduler stored times/names,
  hooks materialise/payload, rate-limit Decision headers +
  forwarded-IP list, jobs backoff/enqueue names, table
  coerce/decode helpers, identity canonical IP). Absurd shapes
  now refuse typed or fail closed: poisoned year-9999 stored
  schedule times read as not-armed, absurd schedule/job names
  refuse with bounded encodable errors instead of raw sqlite
  binding errors, absurd hook caps/row-ids/depths refuse or
  truncate clean, poisoned rate-limit Decisions emit bounded
  non-negative headers and oversized forwarded lists are not
  trusted, poisoned job attempts fail safe at the backoff cap,
  absurd JSON floats and stored datetimes refuse typed, and
  IP-shaped garbage / zone ids no longer split rate-limit
  buckets. No check weakened. Merge v56 fix: the round-20
  datetime "T" requirement broke documented date-only and
  space-separator inputs (caught by the full app suite,
  2050 tests, 1 error); input coercion accepts those forms
  again, stored-form decode stays strict, pin added.

## Wave 59 — Audit15 auth Low L1 (Task 439, 2026-12-28)

### Fixed
- Audit15 auth Low L1 fixed: `POST /api/v1/auth/users/<id>/`
  `deactivate|activate|reset-mfa` with a 30-digit id overflowed
  the SQLite bind in `auth.get_user` (500) instead of the
  unknown-user 404. User ids are now judged before binding
  (`_valid_user_id`: a real signed-64-bit AUTOINCREMENT shape;
  bool/str/float no longer alias a user), so an absurd id behaves
  exactly like an unknown one at every auth entry point
  (get/set-active, session mint/revoke-all, MFA status/reset,
  step-up proof — step-up still judged first on admin MFA
  reset). Same shape on the API-key mint `owner_id`: an admin
  minting for a digit owner past the user-id range now gets the
  existing unknown-owner 400 instead of a 500, after step-up;
  member cross-owner refusal unchanged. Real and zero-padded
  ids act as before. No check weakened.

## Wave 59 — Audit15 Data Lows (Task 439, 2026-12-28)

### Security
- Audit15 data Lows L1–L6 fixed: remote-fetch spreadsheet formulas
  IMAGE/STOCKHISTORY/TRANSLATE refused like WEBSERVICE; PDF
  FileAttachment annotations and /EF embedded-file dicts
  refused like /EmbeddedFiles, including hex-escaped names;
  zip inner .shtml/.htaccess refused like other active inner
  entries; file preview reports the real 32-hex record id
  instead of always 0; CSV JSON cells with duplicate object
  keys refused typed instead of silently keeping the last
  value; text `<a ping>` beacons refused like on* handlers.
  Legitimate formulas, benign PDFs/zips/text and distinct-key
  JSON still pass. No check weakened.

## Wave 59 — Audit15 platform Lows (Task 439, 2026-12-28)

### Security
- Platform L1–L7 fixed (Mediums fixed in v55, Task 435): auxiliary
  DB snapshots in `create_backup` now scrub the whole credential
  set (sessions, API keys, TOTP, recovery/OTP tables) instead of
  shipping live rows — aux DBs have no restore-revocation path, so
  they scrub more than the main snapshot, whose contract is
  unchanged; scanner and board mirror both block YAML block-scalar
  credential values, Basic-auth headers, and Airtable/Square token
  shapes (prefilter parity kept); ledger wave can no longer regress
  in append, the tools fold or the board fold (shipped ledger
  verified non-decreasing); a hook no longer runs concurrently
  with its own timed-out zombie (next event skip-recorded
  `skipped_busy`, FIFO preserved); JS+Python SDKs refuse port 0,
  underscore and double-dot hosts (Python punycodes IDN origins
  like JS; JS refuses empty-authority URLs); webhook validation
  refuses empty userinfo and IPvFuture hosts, and the proxy no
  longer allowlists double-dot Hosts (single trailing dot still
  allowed); `backup_copy` lands manual-named sources under the
  canonical pattern name (source-mtime stamp) so keep-N retention
  counts and prunes them. No check weakened.
## Wave 58 — Fuzzing round 19 (Task 436, 2026-12-28)

### Fixed
- Fuzz round 19 (6 new targets: totp_code_normalize,
  preview_archive_text, webhook_retry_after, api_key_scope_hash,
  app_disk_full_chain, realtime_cap_name): typed-error leaks
  (preview orientation/archive/text helpers, webhook retry-after
  huge-int/clock, api-key scope/hash helpers, disk-full cause
  chain recursion on cyclic/deep chains, realtime cap error
  name) and nonsense acceptance (totp digits=True/6.0/huge,
  absurd realtime caps) now refuse typed or fail closed. Legit
  codes, previews, retry-after, scopes, disk-full verdicts and
  caps unchanged. No check weakened.

## Wave 58 — Audit15 Mediums fix (Task 435, 2026-12-28)

### Security

- Auth M1: duplicate user-create no longer leaks open write transaction (rollback; BEGIN inside try).
- Auth M2: step-up acts (webhooks, deactivate/activate, MFA, backup restore/download, audit export, table widening, cross-owner revoke) hold write lock across session revalidation + step-up + act.
- Data M1: OOXML active scan extension-agnostic (content-type/rel/sniff/marker), renamed .dat DDE/DDEAUTO refused.
- Platform M1: non-database entry restoring to gharbase.db refused in verify (CLI/encrypted/app).
- Platform M2: credential-trigger detection normalises SQL comments + OR-clause forms.
## Wave 57 — Fuzzing round 18 (Task 432, 2026-12-28)

### Fixed
- Six new seeded fuzz targets (config secret/validate, CSV
  number/JSON/sample helpers, storage PDF graph helpers,
  build_public render inputs, identity sqlite file helpers,
  backup aux/sqlite classify). Absurd shapes now refuse typed
  or fail closed: non-text/surrogate/overlong config secrets
  count as weak and regenerate, absurd config shapes refuse
  with bounded errors, deep/cyclic poisoned JSON cells sanitise
  to a bounded strict form instead of recursing, PDF graph
  helpers refuse non-bytes/absurd bounds, impossible board
  dates and nonsense totals refuse typed, absurd sqlite paths
  are a silent no-op instead of creating files named after
  `str(value)` in the cwd, and backup classify helpers refuse
  non-text names/paths typed. No check weakened.

## Wave 57 — Audit15 (Task 431, 2026-12-28)

### Security
- Audit15 recorded in `docs/audits/AUDIT15.md`: Critical 0,
  High 0, Medium 5, Low 14 = 19 new findings (auth 0/0/2/1,
  data 0/0/1/6, platform 0/0/2/7) on canonical v52. Findings
  are open; fixes are Wave 58 work. Fix-first: auth M1
  (duplicate user-create 409 leaks an open write transaction,
  login/step-up/MFA/API-key mint 500 until a committing write,
  cleanup or restart), platform M1/M2 (auxiliary DB landing at
  canonical `gharbase.db` evades restore revocation;
  credential-write trigger detection evaded by SQL comments /
  OR-clause, delete resurrects a live session post-restore),
  auth M2 (step-up acts outside Audit14 revalidation complete
  after eviction). Audit14 is fully fixed canonical (Mediums
  v51, Lows v52).

## Wave 56 — Fuzzing round 17 (Task 428, 2026-12-28)

### Fixed
- Fuzz round 17 (6 new targets: app_etag_query,
  backup_path_classify, webhook_secret_derive,
  report_render_helpers, audit_redact_helpers,
  auth_policy_helpers): typed-error leaks (etag hashlib,
  backup classify/quoted-ident/recordable-path, webhook secret
  display, report section/stamp/future-dated, audit
  flatten/redact helpers, auth policy helpers) and nonsense
  acceptance (unbounded b64 password/header lists, str() of
  absurd webhook secret/IP, surrogate/huge error messages,
  empty-string common-password hit, absurd redact depth) now
  refuse typed or fail closed. Legit etags, backup paths,
  webhook signing, reports, redaction and passwords unchanged.
  No check weakened.

## Wave 56 — Board cold-fold performance (Task 427, 2026-12-28)

### Fixed
- Board cold fold crossed the 10s board-HTTP test client timeout
  under shared-VM load (measured ~26s in merge v51, 15.5s
  isolated): every entry re-scanned repeated keys/values and ran
  all 27 secret shapes over every unique text. Exact-semantics
  speedups only -- plain-ASCII normalize fast path,
  necessary-condition shape prefilters, bounded cache of
  successful scans (failures never cached), cheaper encoded-run
  bookkeeping, no duplicate base64url variant scan. Differential
  check against the v51 module: identical verdicts on shape
  examples, encoded secrets, ledger texts and fuzz mutations;
  identical board. No check weakened, no timeout raised.

## Wave 55 — Fuzzing round 16 (Task 424, 2026-12-28)

### Fixed
- Six new seeded fuzz targets (storage active-scan helpers,
  webhook stored lists/attempts, board normalize/canonical,
  realtime payload freeze, jobs path/error text, chain anchor
  render). Absurd shapes now refuse typed or fail closed: a
  5000-digit decimal character reference no longer crashes the
  upload active scan, non-text scan input is judged active,
  poisoned webhook attempts/hidden fields/stored lists count as
  spent or fail closed to id-only, board canonical/normalize
  refuse non-encodable shapes, deep realtime payloads refuse
  typed, empty/bytes/surrogate jobs paths refuse instead of
  canonicalising to the cwd, and anchor heads/chain names must
  be valid hex/names. No check weakened.

## Wave 55 — Audit14 AUTH Lows (Task 423, 2026-12-28)

### Fixed
- Audit14 AUTH Lows 3/3 fixed: (L1) delete-effects
  counts now judge `actor.is_admin`, not the account role, so an
  admin-owned write-only API key gets only visible-children counts
  (admin session / admin-scoped key keep exact totals); (L2)
  `change_password` refuses new == current (NFC-compared) with a
  typed `PasswordPolicyError` before any revocation, so sessions
  and API keys survive the refusal; (L3) password policy deny
  checks run against alnum-only folded variants with `1`/`!`/`|`
  folded as both `i` and `l` (plus `2`/`6`/`9` leet), refusing
  separator/leet evasions of common/project/admin words and the
  email local-part in both member and strong policies, while real
  passphrases containing those words among others still pass.
  Regression suite `tests/test_audit14_auth_lows_task423.py` (6
  tests). No check weakened.

## Wave 55 — Audit14 data Lows (Task 423, 2026-12-28)

### Fixed
- Audit14 data Lows L1–L4 (recorded on v48, before the Audit13
  Lows branch landed, so the headline shapes were already closed
  in canonical; residual evasions confirmed on v50 are fixed):
  L1 PDF /OpenAction URI — comments now parse as token
  separators, hex-escaped /OpenAction and /Next names are
  followed, long object-dict gaps and /Next arrays past 1024
  bytes are judged, and an OpenAction-reachable action dict
  padded past the 16 KiB span cap (or behind a separator gap
  over 4 KiB) is refused fail-closed; plain page destinations,
  GoTo dicts, click-only URI links and unreachable large dicts
  stay allowed. L2 text active content — tab/CR/LF inside an
  href or markdown scheme (literal or entity-encoded) is
  refused; the tag scan now decodes/compacts before its
  fast-path checks, and marquee onstart/onfinish/onbounce are
  pinned under the generic on* handler rule; legit text and
  markdown still pass. L3 reference picker limit+selected pin
  and L4 export total recount were already fixed by Task 411
  (pin inside the limit, skip_total export paging) and are now
  pinned by regression tests, including picker visibility and a
  one-COUNT export proof. No check weakened; trade: a legitimate
  OpenAction/Next action dict over 16 KiB, or behind a separator
  gap over 4 KiB, is refused.

## Wave 55 — Audit14 platform Lows (Task 423, 2026-12-28)

### Fixed
- Audit14 platform Lows 5/5 fixed:
  realtime/SSE caps and timing knobs refuse NaN/inf/float/bool
  typed (EventBus incl. max_payload_bytes, Subscription,
  app heartbeat/reauthorize/per-user cap, before disk is
  touched); webhook test ping to a disabled endpoint refuses
  `webhook_disabled` at enqueue instead of queueing then
  silently dropping, and Retry-After HTTP-date form is parsed
  and clamped like delay-seconds (past date keeps the backoff
  floor); ledger fold (tools + runtime board) refuses per-task
  attempt regression and global date_ist regression — the
  shipped 652-entry ledger still verifies/checks clean
  (311/10,000, 0 users, ₹0/₹0); one shared loopback normaliser
  (localhost., expanded ::1, 127/8) for bind gate, Host and
  Origin checks, and XFF zone ids distrust the whole header;
  scanner + board gain Hugging Face / DigitalOcean / Shopify /
  Groq / xAI / Supabase token shapes at realistic lengths.
  Regression suite `tests/test_audit14_platform_lows_task423.py`
  (19 tests) plus related realtime/webhook/ledger/board/proxy/
  scanner suites green; scanner `--no-exemptions` clean on
  changed files. No check weakened, no income claim.

## Wave 54 — Fuzzing round 15 (Task 420, 2026-12-28)

### Fixed
- Fuzz round 15 (6 new targets: hindi_search_helpers,
  proxy_forwarded, preview_image_dims, webhook_json_safe,
  email_address_validate, backup_copy_names): typed-error leaks
  (stem variants, forwarded-header parsing, image-dimension/head
  parsers, PDF literal, safe-text cap, webhook clean-str, email
  address/header-cap, backup-copy name stamp) and nonsense
  acceptance (fold_text str() of blobs/lists/bool/NaN, unbounded
  search term, truthiness proxy settings, width=True dims) now
  refuse typed or fail closed. Numeric SQLite values still fold
  to searchable text; legit forwarded headers, dims, email and
  backup names unchanged. No check weakened.

## Wave 54 — Audit14 Mediums (Task 419, 2026-12-28)

### Fixed
- Audit14 Mediums 6/6 fixed canonical (auth 1, data 2, platform 3):
  step-up credential mint/rotate/user-create serialised under
  _write_lock with session revalidation (mint after password-change
  eviction refused); descending-sort scan charge direction-aware;
  OOXML active-element vocabulary + external-formula shapes widened
  fail-closed; credential-table triggers/views refused in backup
  scrub/restore with zero-live-rows verification; auxiliary SQLite
  DBs snapshotted via backup API (WAL no longer silently lost);
  scanner/board quoted-key/XML/:= credential assignments caught.
  Audit14 Lows 12 fixed in Wave 55 (Task 423).

## Wave 53 — Audit14 (Task 415, 2026-12-28)

### Security
- Audit14 recorded in `docs/audits/AUDIT14.md`: Critical 0,
  High 0, Medium 6, Low 12 = 18 new findings (auth 0/0/1/3,
  data 0/0/2/4, platform 0/0/3/5) on canonical v48. Findings
  Mediums fixed canonical in v51 (Task 419); Lows 12 open. Fix-first: platform M1
  (resurrect-trigger/view credential tables evade backup scrub
  and restore revocation), auth M1 (step-up credential mint
  check-then-act race), platform M2 (auxiliary DB WAL silently
  lost in plain copy), data M2 (OOXML active-element vocabulary
  narrower than part-name fragments). Audit13 is fully fixed
  canonical (Mediums v48, Lows v49).

## Wave 53 — Fuzzing round 14 (Task 416, 2026-12-28)

### Fixed
- Six new seeded fuzz targets (audit hash/timestamp, encrypted-
  backup header parse, storage display name/owner/file-id, table
  identifier/quote/needle factor, scanner exemption helpers, auth
  stored-hash/token). Absurd shapes now refuse typed or fail
  closed: audit `_iso`/`_entry_hash` validate epoch/prev-hash/
  fields (verify reports mismatch, never crashes), encrypted-
  backup headers refuse duplicate keys and non-24-byte stream
  headers and `_derive_key` validates password/salt/params,
  lone-surrogate filenames refuse, identifier refusal messages
  are always UTF-8 encodable and `_quote` validates its input,
  scanner luhn/entropy/allowlist/exemption helpers fail closed
  on absurd shapes, and auth base64/token helpers refuse
  non-text/overlong input. No check weakened.

## Wave 52 — Audit13 Lows (Task 411, 2026-12-28)

### Fixed
- Audit13 Lows 27/27 fixed (auth 4, data 13, platform 10):
  charge-after-proof incident acts, nested admin_password refusal,
  rated/audited cross-origin refusals, API-key name controls; PDF
  OpenAction indirect/nested, text/md entity+handler scan, inner-zip
  extensions, NUL refusal, JSON sort_keys, NFC text, insert_many
  self-reference, export recount, formula-scan linearity, scan-budget
  early stop, CSV sample truncation, image dimension caps, picker
  limit; scanner/board base32/octal/quoted-printable/PGP/age shapes,
  backup odd-filename skip+record, webhook deadline/jitter, job
  surrogate error, hooks never-raises, list truncation, NaN timing
  refusal, SDK header validation, md_escape www., patterned
  encrypted-backup password refusal. Audit13 Mediums were fixed
  canonical in v48 (Tasks 404-405); with these Lows, Audit13 is
  now fully fixed canonical.

## Wave 52 — Fuzzing round 13 (Task 412, 2026-12-28)

### Security
- Six new seeded fuzz targets (password_policy, cookie_build,
  backup_relpath, ledger_entry_id, csv_header_helpers,
  report_helpers); first run 1,200 cases, 356 crashes, two finding
  classes. Fixes: cookie secure must be bool and max_age
  non-negative; ledger entry_id/canonical refuse absurd seq,
  non-dict/non-text keys, NaN and lone surrogates typed; CSV
  delimiter/header helpers refuse non-text/surrogate typed and
  formula-safe cells render surrogates as U+FFFD; backup relpath
  fold/check refuse lone surrogates; report human-bytes caps
  absurd sizes (TB/PB units added) and retention caps at 10000.
  No check weakened. Merge v49 correction: negative cookie
  max_age clamps to Max-Age=0 again (round 8 pin) — the shipped
  login caller computes a remaining ttl that can go negative
  against a moved clock, and refusing it turned logins into
  500s; secure-bool and absurd-type refusals stay.

## Wave 51 — Ruby gemspec authors fix (Task 408, 2026-12-28)

### Fixed
- `sdk/ruby/gharbase.gemspec` now declares
  `spec.authors = ["Kunal650"]` (matching the LICENSE copyright
  line). Without it, CI's "Build the gem" step failed with
  `Gem::InvalidSpecificationException: authors may not be empty`
  even though Ruby syntax-check and unit tests passed — the last
  known blocker to a fully green CI run. The Ruby conformance
  harness now statically checks authors is non-empty so this
  cannot regress silently. No email invented, nothing published
  to RubyGems; compile/run proof still awaits the first green
  CI run after merge + push.

## Wave 51 — Fuzzing round 12 (Task 407, 2026-12-28)

### Fixed
- Six new seeded fuzz targets (email template/message, proxy host
  parsing, rate-limit keys, CSV cell coercion, config bind shape,
  board rendering). Absurd shapes now refuse typed or fail closed:
  template code/minutes validated (surrogate/CR-LF code crashed
  utf-8 encode), non-string Host/allowlist entries no longer crash
  or coerce to host "none", rate-limit surfaces/users/routes are
  bounded (no colliding/unbounded bucket keys), non-string or
  lone-surrogate CSV cells refuse as row errors, absurd bind
  config shapes refuse before the public-bind gate, and a
  non-dict/absurd "ok" board refuses instead of crashing.
  Behaviour change: rate-limit key helpers raise ValueError on
  absurd surface/user/route; shipped callers pass fixed surfaces.
  Merge fix (Task 409): the denied-audit caller charged a
  colon surface (`denied_audit:<action>`) the new validation
  refused, silently skipping denied-audit appends; renamed to
  `denied_audit.<action>` so the cap and audit trail work again.

## Wave 51 — Audit13 platform Mediums (Task 405, 2026-12-28)

### Security
- Audit13 platform M1: backup scrub and restore credential
  revocation now match credential tables case-insensitively
  (`Sessions`, `Api_Keys`, `Mfa_Totp`, ...), including
  case-variant columns; ordinary data and the live DB are
  untouched by the scrub.
- Audit13 platform M2: scanner and board now flag env-style
  prefixed credential assignments (`MY_PASSWORD=`,
  `DATABASE_PASSWORD=`, `APP_API_KEY=`, `SECRET_KEY=`,
  `export ...`) via an ALL-CAPS/no-spaces arm. Documented
  tradeoff: spaced/lowercase prefixed names stay clean so
  code fixtures are not flagged; controls (secretary,
  tokenizer, monkey, token_count) stay clean.
- Audit13 platform M3: board normalisation now matches the
  scanner step-for-step (HTML-entity and percent decode,
  escapes, NFD/combining-strip, NFKC, invisible-strip,
  Devanagari-digit translation), so encoded secrets no
  longer pass the board fold; plain Hindi prose stays clean.
- First delivery was sent back REWORK (one scanner finding in
  its own new test file); fixed on attempt 2, recorded in the
  ledger as REWORK then PASS.

## Wave 51 — Audit13 data Mediums M1–M5 fix (Task 404, 2026-12-28)

### Security
- M1: real .docx/.xlsx uploads work again — dotfile entry
  components (the package root `_rels/.rels`, a plain zip's
  `.gitignore`) are allowed, while leading-space, trailing
  dot/space and `.`/`..` components still refuse. Root
  package relationships are now scanned like every other
  `.rels` part, so an external attachedTemplate in
  `_rels/.rels` refuses.
- M2: the OOXML active-content scan covers every `*.xml`
  part under the existing 16 MiB scanned-XML budget, not
  only conventional paths — DDE fields/formulas in
  `custom/main.xml`, `word/sub/`, `xl/custom/` or
  `xl/worksheets/sub/` refuse. Mail-merge `connectString`,
  `customUI` (ribbon macro callbacks), web-extension task
  panes, pivot tables/caches and `attachedTemplate`
  elements refuse fail-closed by part name and by element,
  so renamed parts cannot dodge. Legitimate packages
  (styles/settings/sharedStrings, DDE as document prose,
  structured references) still pass; a very large
  sharedStrings part now counts against the XML budget.
- M3: formula bracket scan is linear (single span pass;
  the `'a|b'!` sheet-name strip too) — a 60,000-`[` formula
  validates in milliseconds instead of 7.6 s, and
  external-workbook references still refuse.
- M4: contains/search/search_hi scan charges multiply by
  a per-needle length factor `1 + len(needle)//64`
  (reference-picker query too). Needles under 64 chars
  charge exactly as before; a 1,000-char needle charges
  16x and the Audit13 probe shape is refused. The Audit9
  long-needle test shape was shrunk honestly to stay
  inside the factored budget.
- M5: reference columns are always indexed — exempt from
  the 8-column auto-index budget, the explicit-index cap
  and an `indexed=False` opt-out (hidden references too) —
  so delete/force-delete-preview probes seek instead of
  scanning child tables under the writer lock. Existing
  databases migrate on open: the registry flag flips and
  the indexes build once, idempotently, including for
  restored backups.
- Tests: `test_audit13_data_task404` (25). No check
  weakened; refusals stay typed with the same Hindi
  budget-error shape. Merged into canonical v48 at Task 409;
  users 0, revenue ₹0, cost ₹0.

## Wave 51 — Audit13 auth M1 fix (Task 404, 2026-12-28)

### Security
- API-key aggregate rate ceiling is now scope-aware (Audit13 auth
  M1): it was MAX(rate) over all live keys regardless of scope, so
  an unused high-rate read key lifted write throughput past the
  authorised write ceiling (member shape ~6,000 write/min, no
  step-up). Per-owner class (read/write/admin) and table-reach
  windows are now capped at the highest rate among live
  same-environment keys authorised for that class/reach; one event
  row charges per-key + class + reach windows. Hierarchy is
  preserved (write implies read, admin implies both, same reach),
  so a write/admin key's rate still counts toward the read
  ceiling, while a read key's never counts toward write/admin and
  a per-table key never lifts another table's reach. Scope-denied
  probes charge the strongest class the presenting key could
  exercise on that reach (never the target class), authenticate-
  only verify charges the key's strongest scope, and a `gb_test_`
  key no longer lifts live ceilings. Pre-existing rate-event rows
  gain scope tags by in-place migration; legacy untagged rows
  count against every window until they age out (<=60s,
  fail-closed). Audit12 M1 behaviour (>600/min mint/rotate
  step-up, per-owner aggregate) is preserved.

## Wave 50 — Padding Audit 4 (Task 401, 2026-12-28)

### Changed
- Padding audit of Tasks 301-394 (`docs/audits/PADDING-AUDIT-4-task401.md`):
  uncounted discipline held, audit-cycle share fell to 27.1%, but
  formula classes (docs/load/browser/templates) ran against caps.
  Five de-counts accepted by boss and applied at the Task 402 merge
  as CORRECTION entries (Tasks 309, 328, 340, 358, 383 — snapshot
  re-audits under a "final" label and a docs-only release-pack
  refresh); board moved down honestly. Formula cap from Wave 50:
  docs/load/browser/templates at most 1 counted per 3 waves;
  re-audits count only on canonical closure.

## Wave 50 — Load v19 (Task 400, 2026-12-28, UNCOUNTED formula cap)

### Added
- Load harness/report in `tools/load-v19/`, measured on canonical
  v45: 2,455 phased requests x2, zero 5xx; Audit12 Medium shapes
  under load. Uncounted per Padding Audit 4 formula cap.

## Wave 50 — Browser QA16 (Task 399, 2026-12-28, UNCOUNTED formula cap)

### Added
- Browser QA harness/report in `tools/browser-qa/` (31/31 on
  canonical v45: high-rate API-key step-up dialog, UTF-16 rels
  refusal). Uncounted per Padding Audit 4 formula cap.

## Wave 50 — Hindi guides 89-92 (Task 398, 2026-12-28, UNCOUNTED formula cap)

### Added
- Hindi guides 89-92: Audit12 closure (Mediums canonical v45,
  Lows canonical v46 — fully closed), SDK compile CI Ruby fix
  canonical since v43 (compile still not claimed; first green CI
  run is the proof), templates 78 canonical, pilot status (not
  started, users 0, no outreach). Uncounted per Padding Audit 4
  formula cap. **92 Hindi guides.**

## Wave 50 — Audit13 (Task 397, 2026-12-28)

### Security
- Thirteenth internal audit on canonical v45
  (`docs/audits/AUDIT13.md`): **0 Critical / 0 High / 9 Medium /
  27 Low**, findings open, fixes Wave 51. Mediums: scope-blind
  API-key aggregate ceiling; every real .docx/.xlsx refused
  (root `_rels/.rels` dotfile check) and OOXML active scan keyed
  to conventional part paths only; quadratic `[`-run formula
  scan; needle-length-blind contains/search charge; unindexed
  reference-column scans under writer lock; case-variant
  credential tables surviving backup scrub/restore revocation;
  scanner+board missing env-style prefixed credential
  assignments; board normalisation diverging from scanner.
  Gate unchanged: Task 100 BLOCKED (17/24).

## Wave 49 — Templates batch 16 (Task 394, 2026-12-28)

### Added
- Four India-shaped templates (78 total): kite-shop,
  soap-shop-safe, towel-shop, rope-shop. Each
  has categories (member-read), a public item/price list,
  admin-only suppliers (phone only there), stock, orders by code
  and daily counter totals, with restrict relations, integer
  paise, fake-labelled seed and a Hindi guide. No customer
  table and no customer name/phone/address, child/event/guest,
  health/allergy/skin, household or body-measurement record by
  design; orders are identified by code only.

## Wave 49 — Fuzzing round 11 (Task 393, 2026-12-28)

### Fixed
- Six new seeded fuzz targets (http_parse, schedule_summary,
  api_key_lifecycle, auth_config_policy, task_ledger_fold,
  sdk_client_parse); first run 895 crashes / 1,200. Typed/fail-closed
  fixes: huge/non-string Content-Length and plain-digit-only int
  query/row-id parsing, If-None-Match shape, report-schedule
  `daily_at` type, poisoned backup-manifest summary, API-key
  expiry/ttl/prune/list-offset bounds and poisoned-expiry
  fail-closed, AuthConfig tunable shape checks, ledger fold/counts
  absurd containers (incl. missing `entry_id` KeyError), and Python
  SDK retry/timeout/id/filename/cookie-path absurd shapes. No check
  weakened; int query/row-id spellings like `1_0`/`+5`/`-3` are now
  refused like Content-Length already was.

## Wave 49 — Load v18 milestone (Task 392, 2026-12-28)

### Added
- Load v18 on canonical v44 (`tools/load-v18/`): 2,395
  phased requests each run (full + repeat), 0 errors, zero
  5xx; search totals, scan budget, quota race
  (50x201 + 200x413), extended step-up and lockout
  (10x401 + 40x429) exact; fuzz10 preview metadata 20/20
  and table-coerce refusals 20/20 under load.

## Wave 49 — Browser QA15 (Task 391, 2026-12-28)

### Added
- Browser QA15 (`tools/browser-qa/qa_browser15.py` +
  REPORT-task391.md): 24/24 on canonical v44 — Audit12
  recorded in the rendered ledger, file preview panel,
  typed-table valid row plus absurd-value refusals at the
  API layer, board 294, mobile 390px. No product bug found.

## Wave 49 — Hindi guides 85-88 (Task 390, 2026-12-28)

### Added
- Hindi guides 85-88: Audit12 fix status (6 Mediums
  canonical since v45, 18 Lows canonical in v46 — Audit12
  fully fixed in canonical), SDK CI Ruby IPv6 loopback fix
  canonical since v43 with green-CI compile proof still
  owed, templates 74 canonical in v44 and 78 in v46 with
  the same no-customer-data rule, and pilot status (not
  started, users 0, no outreach). Index rows 85-88 unioned
  after 81-84 at merge; **88 Hindi guides**.

## Wave 49 — Audit12 Lows 18/18 (Task 389, 2026-12-28)

### Security
- Merged into canonical v46 at Task 395; with the Mediums
  canonical since v45, Audit12 is fully fixed in canonical.
  Auth L1–L11: weak-password
  setup attempts no longer burn the signup bucket; denied
  API-key exports no longer burn the owner's session export
  bucket; recovery-code regeneration evicts other sessions and
  pending MFA challenges; pending MFA enrolment dies on password
  change/deactivation; password policy folds leet/digit-tail
  common variants and refuses control/format characters
  (ZWJ/ZWNJ exempt); passwords NFC-normalised at hash/verify
  with legacy exact-spelling fallback + migration rehash;
  member can rotate own admin-scoped key with scopes preserved
  (no widening); failing API-key audit hook no longer orphans
  or double-lives keys; malformed-email logins throttled in the
  library; SMTP/OTP-secret/API-key-verify/RateLimiter typed
  validation; jobs deliver/prune/cleanup kinds need step-up and
  the password never rides into the job payload.
- Data L1–L6: unique-but-not-indexed columns scan-exempt only
  for eq/in/is_null (range/sort charge unless indexed);
  txt/md/csv formula scans share one lead-junk class;
  bidi/zero-width spoofing characters stripped from
  display/download filenames and refused in zip entry names
  and CSV headers (ZWNJ/ZWJ kept); CSV preview rejects
  lone-surrogate JSON cells matching import; CSV delimiter
  detection quotes only at cell start over the first logical
  header record; PDF active-content scan matches hex-escaped
  markers with an escape-tolerant regex instead of per-`#XX`
  Python normalisation (refusals preserved).
- Platform L1: the secret scanner's joined re-scan also runs
  on comment-stripped variants (block comments under
  first-close and nested readings; `//`/`#` line comments in
  token-glued or quoted-concatenation position) in addition to
  the original text, so comment-split secrets no longer scan
  clean and secrets inside comments still block.
- New regression suites: `test_audit12_auth_lows_task389`
  (23 tests), `test_audit12_data_lows_task389` (20),
  `test_audit12_platform_lows_task389` (14). Audit12 Mediums
  are separate branch work (Tasks 381–382), not in this tree.

## Wave 48 — Load v17 milestone (Task 386, 2026-12-28)

### Added
- Load v17 on canonical v43 (`tools/load-v17/`): 2,355
  phased requests each run (full + repeat), 0 errors, zero
  5xx; search totals, scan budget, quota race
  (50x201 + 200x413), extended step-up and lockout
  (10x401 + 40x429) exact; Audit11 Low shapes (PDF /AA,
  active-HTML text) refused 20/20 each under load.

## Wave 48 — Browser QA14 (Task 385, 2026-12-28)

### Added
- Browser QA14 (`tools/browser-qa/qa_browser14.py` +
  REPORT-task385.md): 26/26 on canonical v43 — Devanagari
  admin passphrase through the B64 step-up header (plain header
  unconstructable), active-HTML text and PDF auto-action
  uploads refused in the real UI, board 288, mobile 390px.

## Wave 48 — Hindi guides 81-84 (Task 384, 2026-12-28)

### Added
- Hindi guides 81-84: Audit12 transparency (0C/0H/6M/18L,
  Medium fixes canonical v45, Lows open, platform
  scope narrower stated), SDK compile CI Ruby fix canonical
  since v43 (compile still not claimed; first green CI run
  is the proof), templates 74 in branch vs 70 canonical,
  pilot status (not started, users 0, no outreach).
  Guides 77-80 are in the Wave 47 Task 374 branch; index
  union on merge.

## Wave 48 — Audit12 final re-audit (Task 383, 2026-12-28)

### Added
- Audit12 final re-audit (`docs/audits/AUDIT12-FINAL-REAUDIT.md`):
  Mediums 6/6 branch-verified by re-running the Task 381/382
  suites; Lows 0/18 then. Canonical closure happens at this
  merge (v45); Lows remain open.

## Wave 48 — Audit12 data Mediums fix (Task 382, 2026-12-28)

### Fixed
- Audit12 data-M1: OOXML external-relationship scan evaded by
  XML NameChar namespace prefixes (U+00B7, combining marks)
  and by prolog-less UTF-16/32 `.rels` parts. Prefix class now
  accepts every valid NCName prefix; leading-"<" null-byte
  patterns select UTF-16/32 with or without a prolog.
  Hyperlink rels in those spellings stay allowed.
- Audit12 data-M2: search_hi over many small rows was charged
  by bytes only (100k rows x 20-byte shadow, 5-14 s inside
  budget). Every scan charge now also pays a per-row term
  (search_hi 1024 scan-bytes/row/term subquery, contains/
  search/picker 128/row/term); exact-charge tests updated.
- Audit12 data-M3: inner-zip text validation was quadratic in
  short lines and the total compression-ratio check ran after
  inner scans. Lines now split in one pass with a bulk
  multiline-regex fast path for quote-free segments, and the
  total ratio is refused from the central directory before
  any inner content scan.

## Wave 48 — Audit12 auth Mediums fix (Task 381, 2026-12-28)

### Security
- Audit12 auth M1: minting or rotating an API key with a rate past
  the member ceiling (600/min) now needs step-up password proof
  (admin actor; members still get the caps refusal, member rotation
  still clamps). An owner's keys also share one aggregate rate
  window capped at the highest live key rate, so key count cannot
  multiply throughput (was member 10 x 600/min, admin-actor
  50 x 10,000/min with no aggregate ceiling). Dashboard prompts
  for the password on high-rate create/rotate.
- Audit12 auth M2: junk/expired/wrong-IP MFA challenges spend a
  separate per-IP `mfa_junk` probing bucket; only a live challenge
  spends the per-user `mfa` budget. A NAT-mate can no longer lock
  a victim out of MFA completion with unauthenticated junk.
- Audit12 auth M3: authenticated admin-gate and CSRF (origin +
  token) refusals spend a per-user `authz_failure` bucket
  (30/min, then 429) and leave capped denied-audit rows; they were
  unrated and unaudited.

## Wave 47 — Templates batch 15 (Task 378, 2026-12-28)

### Added
- Four India-shaped templates (74 total): papad-shop,
  pickle-shop-safe, balloon-shop, basket-shop. Each
  has categories (member-read), a public item/price list,
  admin-only suppliers (phone only there), stock, orders by code
  and daily counter totals, with restrict relations, integer
  paise, fake-labelled seed and a Hindi guide. No customer
  table and no customer name/phone/address, health/allergy,
  child/event/guest or household record by
  design; orders are identified by code only.

## Wave 47 — Fuzzing round 10 (Task 377, 2026-12-28)

### Fixed
- Six new seeded fuzz targets (preview metadata, jobs enqueue,
  scheduler daily, identity IP, report outbox, table coerce/decode).
  Typed-error leaks and nonsense acceptance fixed: poisoned preview
  record fields sanitised, surrogate job payloads and huge
  delay/prune/process numbers refuse as `JobError`, poisoned stored
  schedule times read as unarmed, absurd IP labels fold to "",
  report render/outbox validate (outbox body is regenerated, never
  caller text), and poisoned stored column values fail clean on
  decode instead of decoding nonsense. Seed 377 x200/target:
  1,200 runs, 767 crashes before fixes; 6,000/0 after
  (seeds 377 and 42), rounds 1-9 regression in the branch.

## Wave 47 — Load v16 milestone (Task 376, 2026-12-28)

### Added
- Load v16 on canonical v42 (`tools/load-v16/`): 2,315
  phased requests each run (full + repeat), 0 errors, zero
  5xx; search totals, scan budget, quota race
  (50x201 + 200x413), extended step-up and lockout
  (10x401 + 40x429) exact. Audit11 data Mediums measured
  under load: depth-500 JSON and namespace-prefixed
  external-rel DOCX refused 20/20. Shared-VM absolutes
  not quotable.

## Wave 47 — Browser QA13 (Task 375, 2026-12-28)

### Added
- Browser QA13 (`tools/browser-qa/qa_browser13.py`):
  headless Chromium 24/24 on canonical v42 — Audit11
  Mediums in the real UI (depth-150 JSON row refused
  with Hindi error in place, permission widening
  step-up 401/401/200, prefixed-rel DOCX refused,
  mobile 390px). No product bug found.

## Wave 47 — Hindi guides 77-80 (Task 374, 2026-12-28)

### Added
- Hindi guides 77-80 (`docs/hi/`): Audit11 closure state
  (7 Mediums canonical v42, 16 Lows canonical since
  v43 — Audit11 fully fixed), SDK compile CI Ruby
  IPv6-loopback fix canonical since v43 (compile still
  unproven until first green CI run), templates 70
  canonical since v43 (74 here), pilot status (not
  started, users 0, no outreach). Index rows 77-80
  unioned after 73-76. **80 Hindi guides.**
  Merge-pending wording synced at merge.

## Wave 47 — Audit12 (Task 373, 2026-12-28)

### Security
- Audit12 on canonical v42 (`docs/audits/AUDIT12.md`):
  **0 Critical, 0 High, 6 Medium, 18 Low** new findings,
  recorded open. Mediums: API-key rate ceiling per-key
  only with step-up judgement ignoring rate, MFA
  second-step IP bucket burnable by unauthenticated junk,
  authenticated 403/CSRF failures unrated and unaudited;
  OOXML external-rel scan evaded by further valid XML
  spellings, `search_hi` many-small-rows per-row cost
  uncharged, inner-zip text validation quadratic on
  short lines. Fixes are Wave 48 work; nothing here
  unblocks the launch gate (17/24, Task 100 BLOCKED).

## Wave 46 — Ruby IPv6 loopback CI fix (Task 370, 2026-12-28)

### Fixed
- Ruby SDK rejected `http://[::1]` as non-loopback (CI run
  52205792459): Ruby `URI#host` keeps IPv6 brackets, so the
  loopback comparison never matched. Host is now normalised via
  `URI#hostname`/bracket-strip in base-URL parsing, the loopback
  check, and the Net::HTTP address; expanded
  `0:0:0:0:0:0:0:1` also counts as loopback (PHP parity).
  Non-loopback IPv6 http still refused. Other SDKs checked:
  JS/PHP already strip brackets, Dart/Go/Python hosts come
  bracket-free — Ruby was the only broken one. CI not weakened;
  compile proof still awaits the first green CI run after merge.

## Wave 46 — Templates batch 14 (Task 369, 2026-12-28)

### Added
- Four India-shaped templates (70 total): masala-shop,
  candle-shop-safe, yarn-shop, earthen-pot-shop. Each
  has categories (member-read), a public item/price list,
  admin-only suppliers (phone only there), stock, orders by code
  and daily counter totals, with restrict relations, integer
  paise, fake-labelled seed and a Hindi guide. No customer
  table and no customer name/phone/address, health/allergy,
  religious-belief, body-measurement or household record by
  design; orders are identified by code only.

## Wave 46 — Fuzzing round 9 (Task 368, 2026-12-28)

### Fixed
- Six new seeded fuzz targets (TOTP URI/HOTP, SMTP config, session
  policy, scope parsing, audit query, CSV render). Seed 368
  x200/target: 1,200 runs, 740 crashes before fixes; 6,000/0 after
  (seeds 368 and 42), rounds 1-8 regression 11,200/0.
- TOTP: absurd digits/counter/digest/secret/period/time refused
  typed, match window bounded (was an effective hang), otpauth URI
  validates secret/account/issuer, decoded secret capped.
- SMTP: port/timeout/username/TLS-flag types validated, env mapping
  and non-string values refuse as EmailConfigError.
- Session policy: finite bounded durations; NaN/future/huge times
  evaluate invalid (fail closed) instead of valid.
- Scopes: table reach capped at 63 chars, dict/non-iterable scopes
  refused typed.
- Audit: non-string/oversized filters and NaN/inf/huge timestamps
  refused typed, offset bounded, surrogate actor/details flattened
  instead of crashing utf-8 encode, details must be a dict.
- CSV render: columns/rows/caps validated typed (columns="title"
  no longer renders one column per char), surrogate cells export
  as replacement instead of crashing.

## Wave 46 — Load v15 milestone (Task 367, 2026-12-28)

### Added
- Load v15 on canonical v41 (`tools/load-v15/`): 2,275
  phased requests each run (full + repeat), 0 errors, zero
  5xx; search/scan/quota/step-up/lockout exact. Cold
  stampede shape gone: 25 simultaneous cold BOARD.md
  requests all 200 in ~4.6/~3.3s shape (v12 smoke ~108s).
  Shared-VM absolutes not quotable.

## Wave 46 — Browser QA12 (Task 366, 2026-12-28)

### Added
- Browser QA12 (`tools/browser-qa/qa_browser12.py`):
  headless Chromium 22/22 on canonical v41 — board
  single-flight/rendered ledger, search, doc switch,
  concurrent board/docs burst byte-identical, mobile
  390px. No product bug found.

## Wave 46 — Hindi guides 73-76 (Task 365, 2026-12-28)

### Added
- Hindi guides 73-76: Audit11 fixes (Mediums canonical since v42, Lows canonical here in v43), SDK compile CI Ruby IPv6 loopback failure and fix canonical here (compile still not proven, first green run is the proof), board single-flight canonical in
  v41, pilot status (not started, users 0). Index rows 73-76 unioned after 69-72. **76 Hindi guides.**

## Wave 46 — Audit11 Lows (Task 364, 2026-12-28)

### Security
- Audit11 Lows 16/16 fixed (canonical here in v43; **Audit11 now fully fixed canonical**)  (Auth 6, Data 6, Platform 4):
  defensive eviction cannot be blocked by a burned credential
  bucket; jobs-route backup acts mirror schedule judgements;
  Devanagari passwords pass header step-up via base64url header;
  last-admin guard atomic; duplicate step-up headers refused;
  scrypt config cap consistent. Zip inner macro/exec formats,
  PDF auto-action keys, OOXML part contents (DDE/connections/
  fields) and text active-HTML shapes refused; datetime overflow
  typed; delete counts only visible children. Lone surrogates
  typed/sanitised (poisoned webhook delivery drops); webhook
  DAG budget; dead-letter bounded; backup verify refuses
  unlisted/symlink directory entries.

## Wave 45 — Load v14 milestone (Task 361, 2026-12-28)

### Added
- Load v14 on canonical v40 (`tools/load-v14/`): 2,250
  phased requests each run (full + repeat), 0 errors, zero
  5xx; search totals, scan budget, quota race
  (50x201 + 200x413), extended step-up and lockout
  (10x401 + 40x429) exact. Audit10 Lows measured under
  load: report-schedule disable step-up, comparison/sort
  scan charges. Shared-VM absolutes not quotable.

## Wave 45 — Browser QA11 (Task 360, 2026-12-28)

### Added
- Browser QA11 (`tools/browser-qa/qa_browser11.py`):
  headless Chromium 32/32 on canonical v40 — Audit10
  auth L1 report-schedule step-up in the real UI
  (enable/raise session-only; retention lowering and
  disable masked-dialog, cancel/wrong/success, no login
  bounce, mobile 390px). No product bug found.

## Wave 45 — Hindi guides 69–72 (Task 359, 2026-12-28)

### Added
- Hindi guides 69–72 (Devanagari): Audit11 transparency
  (0C/0H/7M/16L on canonical v39; Medium fixes canonical
  here in v42, 16 Lows open, gate 17/24 BLOCKED), SDK
  compile CI fixes canonical since v40 (green run still
  the proof, compile not yet proven), templates 66
  (canonical since v41, no customer data), pilot status
  (ready, not started, users 0, outreach none). Index
  rows 69–72 unioned after 65–68. **72 Hindi guides.**
  Docs-only in the branch; merge-pending wording synced
  at merge.

## Wave 45 — Audit11 final re-audit (Task 358, 2026-12-28)

### Security
- Audit11 final re-audit (`docs/audits/AUDIT11-FINAL-REAUDIT.md`):
  canonical v40 still open 0C/0H/7M/16L at snapshot;
  Medium fix branches verified by re-running their suites
  (Task 356 11/11, Task 357 + Audit10 platform 20/20) —
  **Mediums 7/7 branch-verified**, Lows 0/16 (no Lows
  batch yet). Mediums are canonical here in v42.

## Wave 45 — Audit11 platform Mediums fix (Task 357, 2026-12-28)

### Security
- Scanner/board encoded-key pass widened (Audit11 platform M1):
  wrapped/grouped hex (newline/space/colon groups) and
  non-uniform, short-group (2-3 char) and punctuation/QP
  separator wrapped base64 of a key shape are now caught by
  both `tools/scanner.py` and the runtime board mirror, under
  the same printable-segment + key-shape gate. Prose and hash
  fixtures stay clean.
- Encoded candidate generation is linear (Audit11 platform
  M2): squashed runs are decoded at every offset instead of
  materialising every sub-sequence, so repeated equal chunks
  (125 KB of `Aa1B `) scan in well under a second of CPU
  instead of seconds growing with the chunk window. Scanner
  file reads are capped at 16 MiB and fail closed
  (`file-too-large-to-scan`) past it instead of reading
  unbounded.

## Wave 45 — Audit11 auth+data Medium fixes (Task 356, 2026-12-28)

### Security
- Auth M1: table-permission widening is now judged and applied
  atomically under the write lock (password proof outside the
  lock, then re-judged). A session-only no-op PATCH can no
  longer land after a concurrent narrowing and silently
  re-widen a table with no password.
- Data M1: OOXML external-relationship scan now matches
  namespace-prefixed `<r:Relationship>` tags (and prefixed
  attribute spellings); external attachedTemplate refused
  however spelled, external hyperlink still allowed.
- Data M2: contains/search scan charges weigh 4x visible
  bytes (lower() copy + count/page double evaluation),
  search_hi shadow verify 2x, and reference-picker `q` now
  charges visible label bytes against the same aggregate
  budget instead of only a row cap.
- Data M3: `insert_many` reference validation memoises
  target meta + per-(column, target) verdicts across the
  batch instead of re-loading the registry per cell under
  the writer lock.
- Data M4: JSON column values nested deeper than 100 levels
  are refused at write time (CSV preview mirrors the cap);
  realtime publish converts deep-payload RecursionError to a
  typed refusal so the row-event stub fallback runs and
  hooks/webhooks are never skipped after commit.

## Wave 44 — Templates batch 13 (Task 353, 2026-12-28)

### Added
- Four India-shaped templates (66 total): bangle-shop,
  agarbatti-shop, plastic-goods-shop, umbrella-shop-safe. Each
  has categories (member-read), a public item/price list,
  admin-only suppliers (phone only there), stock, orders by code
  and daily counter totals, with restrict relations, integer
  paise, fake-labelled seed and a Hindi guide. No customer
  table and no customer name/phone/address, wrist-size,
  religious-belief, household or travel/whereabouts record by
  design; orders are identified by code only.

## Wave 44 — Fuzzing round 8 (Task 352, 2026-12-28)

### Fixed
- Fuzzing round 8: six new seeded targets (cookie header,
  recovery codes, CSV mapping, webhook config, auth session,
  backup schedule; registry unioned with round 7 at merge). First run
  1,200 runs / 549 crashes; after fixes seed 352 and seed 42
  x1000/target both 6,000 runs / 0 crashes. Findings: session
  cookie token interpolated raw (';' / CR-LF attribute and header
  injection, surrogate crash, absurd Max-Age); recovery-code
  generation unbounded/absurd counts; CSV mapping absurd shapes
  crashed untyped; webhook name accepted lone surrogates and
  config errors repr-ed unbounded items; surrogate session tokens
  crashed validate/revoke and absurd user_id crashed revoke-all;
  non-string backup-schedule daily_at crashed the regex instead
  of the typed 400. All refuse typed or answer None/False now;
  legit token hashing is byte-identical to before. The harness
  itself had a late-binding closure bug (earlier targets ran
  against later targets' objects when all ran together); every
  target lambda is now default-arg bound.

## Wave 44 — Load v13 milestone (Task 351, 2026-12-28)

### Added
- Load v13 on canonical v39 (`tools/load-v13/`): 2,050
  phased requests each run (full + repeat), 0 errors, zero
  5xx; search totals, scan budget, quota race
  (50x201 + 200x413), extended step-up and lockout
  (10x401 + 40x429) exact. Audit10 data fixes measured
  under load: id-eq search_hi ~19/12ms shape (was
  ~10.2/8.4s open on v38), hex-escaped PDF uploads refused
  20/20, quote-dense CSV accepted. Shared-VM absolutes not
  quotable.

## Wave 44 — Board cold-cache single-flight (Task 350, 2026-12-28)

### Fixed
- Load v12 stampede: concurrent cold public-doc requests each
  regenerated (25 cold BOARD.md ~108s wall). Verified docs now
  single-flight per (dir, doc) — one regeneration, waiters
  re-verify against the content-key cache — and one regeneration
  caches all three sibling docs. `build_board` (previously
  uncached, re-folding both chains per request) is now
  content-key cached + single-flight with deep-copy returns;
  unavailable boards are never cached. Any source byte change
  still forces a fresh fold/verification.

## Wave 44 — Hindi guides 65–68 (Task 349, 2026-12-28)

### Added
- Hindi guides 65–68 (Devanagari): Audit10 fix status
  (fully fixed canonical since v40), SDK compile CI red run
  and Task 345 fixes (canonical since v40; green run still
  the proof), board cold-cache stampede and the
  single-flight fix (canonical here in v41), pilot status
  (ready, not started, users 0). Index rows 65–68 unioned
  after 61–64. **68 Hindi guides.** Docs-only in the
  branch; merge-pending wording synced at merge.

## Wave 44 — Audit11 (Task 348, 2026-12-28)

### Security
- Audit11 on canonical v39 (`docs/audits/AUDIT11.md`):
  **Critical 0 · High 0 · Medium 7 · Low 16 = 23 new
  findings**, live-probed. Mediums: permission-widening
  step-up check-then-act race; OOXML namespace-prefixed
  external-rel evasion; scan-budget under-charge +
  reference_options q byte budget; insert_many reference
  re-validation under writer lock; depth-500 nested JSON
  SSE RecursionError post-commit; scanner/board
  encoded-key evasion remains; wrapped-base64 candidate
  generation DoS. Findings were **open** in that tree;
  Medium fixes merged in canonical v42 (Tasks 356-357),
  16 Lows still open. Gate unchanged: Task 100
  BLOCKED (17/24).

## Wave 43 — SDK compile CI fix (Task 345, 2026-12-28)

### Fixed
- CI run 52192902743 (first run of the Task 315 SDK compile
  jobs) failed in three SDKs; all fixed without weakening CI:
  Ruby `errors.rb` used `retry` as a local variable (keyword —
  syntax error), renamed `retry_secs`; Dart test declared
  `final server` twice in one scope, second renamed `server2`,
  and an always-true `is AuthError` check widened to avoid the
  analyzer warning; Go typed wrappers embedded `*Error`, whose
  field name shadowed the `Error()` method so wrappers did not
  implement `error` — base type is now `APIError` with
  `type Error = APIError` alias, wrappers embed `*APIError` and
  unwrap to it. Static audits of all four SDKs also fixed:
  Ruby API key not cleared on logout/MFA (local/method shadow),
  Ruby userinfo error message, Ruby fake-server EPIPE; Go test
  struct/string comparison; PHP `importCsvFile` file-id cast.
  Compile proof still awaits the first green CI run after the
  boss push of this tree; no toolchain on the build machine,
  nothing claimed yet.

## Wave 43 — Fuzzing round 7 (Task 344, 2026-12-28)

### Security
- Six new seeded fuzz targets (weekly-report generation,
  open-books calculation, hash-chain anchors, Hindi
  fold/expand, SSE frame formatting, public board/ledger
  rendering); harness registry unioned with round 6 at merge.
  First run 1,200 runs, 978 crashes; after fixes seed 344
  and seed 42 each 6,000 runs, 0 crashes, rounds 1-5
  regression 6,400 runs, 0 crashes.
- Typed-error leaks on absurd in-memory shapes now refuse with
  ChainError/BooksError/RealtimeError/ValueError (error
  messages no longer repr huge ints past the 4300-digit
  limit).
- Lone surrogates no longer pass through canonical JSON,
  Markdown escaping, Hindi folding or counterparty names into
  generated files; SSE frames refuse NaN/Infinity and other
  non-strict JSON.

## Wave 43 — Load v12 milestone (Task 343, 2026-12-28)

### Added
- Load v12 on canonical v38 (`tools/load-v12/`): 1,910 phased
  requests each run (full + repeat), 0 errors, zero 5xx;
  search totals, scan budget, quota race (50x201 + 200x413),
  extended step-up and lockout (10x401 + 40x429) exact.
  Recorded honestly: cold-cache public board/docs stampede
  shape (25 concurrent cold misses all regenerate, all
  eventually 200, no single-flight guard — candidate fix in
  a later task) and the then-open Audit10 data M1 shape
  measured live (fix canonical since v39). Shared-VM
  absolutes not quotable.

## Wave 43 — Browser QA10 (Task 342, 2026-12-28)

### Added
- Browser QA10 (`tools/browser-qa/qa_browser10.py` +
  `REPORT-task342.md`): 42/42 headless-Chromium checks on
  canonical v38, no product bug — Audit9 L6 extended step-up
  sites (any-user deactivate/activate, webhook
  create/rotate/delete, test-ping cancel with no external
  call) and the canonical accessibility dialog exercised
  through real UI clicks/typing, mobile 390px included.
  Real phone/screen-reader still owed.

## Wave 43 — Hindi guides 61-64 (Task 341, 2026-12-28)

### Added
- Hindi guides 61-64 (`docs/hi/`): Audit10 treatment
  (Mediums canonical since v39, Lows canonical here in v40),
  templates 62 (canonical since v39), SDK compile CI first
  run red with real Ruby/Dart/Go errors recorded (fixes
  canonical here, compile still not proven until a green
  run), pilot status (not started, users 0). Index rows
  61-64 unioned after 57-60. **64 Hindi guides.**

## Wave 43 — Audit10 final re-audit (Task 340, 2026-12-28)

### Added
- Audit10 final re-audit (`docs/audits/AUDIT10-FINAL-REAUDIT.md`):
  Medium fix branches 331/332 re-run and verified 7/7
  (data 8/8, platform 15/15) while canonical v38 still
  showed all 21 findings open; Lows were parallel Task 339
  work, verified at this merge. Gate unchanged: Task 100
  BLOCKED (17/24).

## Wave 43 — Audit10 Lows (Task 339, 2026-12-28)

### Security
- Audit10 14/14 Lows fixed: report-schedule step-up;
  comparison/sort scan budget; quota identity charges; SSE
  shared frozen payload + per-event user memo; delete touch
  threshold; coerced datetime defaults; webhook DNS
  all-answers validation; jobs/hooks DAG estimate before
  serialisation; config size cap + duplicate-key refusal;
  scheduler explicit columns; generator symlink-safe writes;
  encrypted temp beside destination; SDK pagination bounds +
  Ruby repeat-cursor guard; JS upload cap. **Audit10 is now
  fully fixed in canonical (7 Mediums since v39, 14 Lows
  here in v40).**

## Wave 42 — Fuzzing round 6 (Task 336, 2026-12-28)

### Fixed
- Fuzzing round 6: six new seeded targets (backup copy, report
  IO, table schema, decisions chain, OTP verify, template
  validation). First run 1,200 runs / 685 crashes; after fixes
  seed 336 and seed 42 x1,000/target both 6,000 runs / 0
  crashes, rounds 1-5 regression 6,400 / 0. Typed-error leaks
  fixed across backup_copy, reports, table_api, decisions,
  email_otp and the template validator; a lone-surrogate OTP
  verify no longer poisons the service connection, and a
  refused report write leaves no partial file pair.

## Wave 42 — Hindi guides 57-60 (Task 335, 2026-12-28)

### Added
- Hindi guides 57-60 (`docs/hi/`): Audit10 transparency
  (0C/0H/7M/14L on v36, Medium fixes canonical in v39,
  Lows canonical in v40), SDK compile CI (four jobs canonical since v37;
  first CI run failed on Ruby/Dart/Go compile errors, fixes
  canonical in v40, green run still owed), FIFO timing-flake fix (canonical since v38),
  pilot next steps (rehearsal PASS, pilot not started,
  users 0). Index rows 57-60 added.

## Wave 42 — templates batch of four (Task 334, 2026-12-28)

### Added

- Dry-fruit-shop, namkeen-shop, icecream-shop-safe and
  key-making-shop-safe templates (Task 334), 6 tables each with
  restrict relations, integer-paise money, fake-labelled seed and
  Hindi guides; 62 templates total. No customer table in any of
  them; supplier phone only in admin-only supplier tables.

## Wave 42 — Audit10 platform Mediums fix (Task 332, 2026-12-28)

### Fixed
- Restore credential revocation is schema-variant safe on every
  path (app upload/by-name, CLI, encrypted): one shared
  existence-checked revocation in `gharbase/backup.py` replaces
  unconditional `DELETE FROM sessions/setup_tokens`, so a
  hand-made/legacy DB without those tables restores with its API
  keys revoked instead of crashing raw and leaving them live.
  Any revocation failure (e.g. a `RAISE(ABORT)` trigger) refuses
  as a clean `BackupError` and removes/empties the destination
  tree; staging cleanup now runs on any exception, not only
  `BackupError`. Backup creation likewise refuses cleanly if the
  snapshot credential scrub is blocked.
- Standalone board/weekly tooling (`tools/task_ledger.py`) now
  folds through the strict ledger rules instead of a looser
  duplicate: PASS without ASSIGNED, over-budget categories,
  unknown fields, absurd wave/attempt/date and `boss != "Muse"`
  are refused, so the standalone CLIs cannot render inflated
  counts that diverge from the runtime board.
- Wrapped/grouped base64 key shapes (16-column wrap, 8-char
  space groups) are caught by the secret scanner and the board
  shape scan, behind the same printable-ASCII + key-shape gate;
  ordinary prose and hashes stay clean.
- Webhook SSRF: Teredo (`2001::/32`) and ISATAP-embedded
  (`::5efe:a.b.c.d`) addresses are refused whole — the Teredo
  server half and ISATAP embedded IPv4 were previously unjudged.

## Wave 42 — Audit10 data Mediums fix (Task 331, 2026-12-28)

### Security
- Audit10 data Mediums M1-M3 fixed (canonical since v39). M1: an `id eq` filter is now pushed
  into the search_hi fallback fold subquery and the shadow
  lookup (`s."row_id" = ?`), and the un-narrowable FTS MATCH
  branch is skipped when id equality is present -- the scan
  budgets already credited the narrowing, but the subqueries
  folded/verified the whole visible set, so a refused
  ~10-100 s query became allowed by adding `("id", "eq", 1)`.
  M2: `_suppress_safe_quoted` is linear in line length (last
  emitted character tracked, segment ends at the first stop
  character, closing-quote/other-delimiter lookups bisect
  position indexes); semantics unchanged, a 32 KB quote-dense
  CSV/TXT line drops from ~6 s validation to milliseconds.
  M3: PDF active-content scan normalises name hex-escapes
  (`/Java#53cript`, `/J#53`, `#2FJavaScript` refused, direct
  and inner-zip; compressed object streams remain unscanned),
  and OOXML `.rels` parts are decoded honouring UTF-16/32
  encodings with XML entity decoding of attribute values, so
  entity-encoded `TargetMode="Exter&#110;al"` and UTF-16
  attached-template relationships are refused; external
  hyperlinks stay allowed.

## Wave 41 — release pack refresh (Task 328, 2026-12-28)

### Changed
- v0.3.0 release pack synced from canonical v19/v21-era wording
  to canonical v36 truth (board 245/10,000, 0 users, ₹0/₹0,
  Blocked 1, Rejected 17): release-notes suite counts, six SDKs
  (Dart/Go/PHP/Ruby compile owed), 58 templates, 48 Hindi guides,
  nine audits with Audit9 fully fixed, gate 17/24 BLOCKED,
  history scan 27/27 clean; tag checklist and VERSIONING table
  refreshed. Docs only. **No tag, no release, nothing published.**

## Wave 41 — Load v11 milestone (Task 327, 2026-12-28)

### Changed
- Load v11 on canonical v36 (`tools/load-v11/`): 1,690 phased
  requests per run (full + repeat), 0 errors, zero 5xx;
  search/quota totals exact; aggregate scan budget and extended
  step-up shapes proven under load; shared step-up lockout exact
  (50 concurrent wrong guesses admit 10 x 401 + 40 x 429).
  Shared-VM absolutes are not quotable.

## Wave 41 — FIFO timing flake fix (Task 326, 2026-12-28)

### Fixed
- `verified_public_doc` now reads the doc file before regenerating:
  a symlink/FIFO/oversized/missing public doc is refused by lstat
  alone instead of after a full ledger fold, so refusal latency no
  longer grows with ledger size. Served bytes must still be
  byte-identical to a fresh regeneration; no check weakened. The
  Audit4 M3 test now proves regeneration is never reached for a
  refused doc, instead of relying on wall-clock alone.

## Wave 41 — Hindi guides 53-56 (Task 325, 2026-12-28)

### Added
- Hindi guides 53-56: Audit9 closure (30/30 fixes canonical
  v36), accessibility fixes (canonical since v37),
  SDK compile CI (canonical since v37, CI proof pending), pilot
  next steps (not started, users 0). Claim check clean.

## Wave 41 — Browser QA9 accessibility surface (Task 324, 2026-12-28)

### Changed
- Browser QA9 (`tools/browser-qa/qa_browser9.py`): Phase A
  pristine v36 baseline 40/40, Phase B merge preview with the
  Task 319 accessibility fixes 42/42 in real Chromium (dialog
  accessible name/label/localised OK, focus return on
  Escape/cancel/wrong-submit, preview focus, live-region trim,
  progress-bar valuetext). No product bug found in Phase B;
  real phone/screen-reader still owed, no WCAG claim.

## Wave 41 — Audit10 (Task 323, 2026-12-28)

### Security
- Audit10 on canonical v36 (`docs/audits/AUDIT10.md`):
  0 Critical / 0 High / 7 Medium / 14 Low. Findings are
  **open** in canonical v38; fixes are Wave 42 Tasks 331-332.
  Audits 1-9 are fully fixed in canonical and were not
  re-reported.

## Wave 40 — Load v10 milestone (Task 320, 2026-12-28)

### Changed
- Load v10 on canonical v35 (`tools/load-v10/`): 1,555 phased
  requests per run (full + repeat), 0 errors, zero 5xx;
  search/quota totals exact; step-up lockout milestone shape
  proven under load (50 concurrent wrong guesses admit exactly
  10 x 401 + 40 x 429, correct password locked with
  Retry-After, session and login unaffected).
  Shared-VM absolutes are not quotable.

## Wave 40 — Accessibility audit (Task 319, 2026-12-28)

### Fixed
- Dashboard accessibility audit on canonical v35. The masked
  step-up dialog now has an accessible name (its visible prompt is
  a real `<label>`), a localised OK button, layout CSS (it had
  none; buttons sat against the input and a long prompt could
  overflow a phone), and focus returns to the opening control on
  submit/cancel/Escape instead of dropping to `<body>`. Whole-list
  live regions (API keys, schedules, webhooks), the full report
  `<pre>`, and the duplicate bottom ledger pager no longer
  announce entire re-renders; action results still announce via
  the flash/error regions. Board/category/quota progress bars
  carry `aria-valuetext` with the visible figures, and the board
  bar label follows the chosen language. Context-less repeated
  buttons (report history, reference clear, CSV mapping) are
  named with their row/column/header; the webhook deliveries
  toggle reports `aria-expanded`/`aria-controls`. File preview
  moves focus to its heading and returns it on close; jobs and
  rendered-ledger tables are keyboard-scrollable named regions;
  validation errors associate the field with the error banner via
  `aria-describedby`; board links and `<summary>` get real target
  heights; numeric code/rate/retention fields get
  `inputmode="numeric"`; the board heading precedes the status
  card in reading order. Contrast was re-measured, including
  pairs the Task 70 suite does not cover: all text pairs meet
  WCAG AA 4.5:1 in both themes, so no palette change was needed.
  Real phone and screen-reader testing is still owed; no
  accessibility conformance claim is made.

## Wave 40 — Hindi guides 49-52 (Task 318, 2026-12-28)

### Added
- Hindi guides 49-52: SDK compile CI status (Python/JS
  proven, Dart/Go/PHP/Ruby compile still owed), accessibility
  status (labels built, real phone/screen-reader owed), pilot
  consent, and Audit9 transparency. Index rows added;
  merge-pending wording synced at merge (Audit9 fully fixed
  since v36, SDK compile CI jobs and accessibility fixes
  canonical in this tree; compile still CI-pending).

## Wave 40 — Fuzzing round 5 (Task 317, 2026-12-28)

### Security
- Fuzz round 5: six new seeded targets (config load/bind gate,
  webhook signing + payload sanitiser, hooks dispatch,
  encrypted-backup decrypt, restore-path classification,
  password policy/hash). Two finding classes fixed: typed-error
  leaks on absurd/non-string inputs (config invalid UTF-8 and
  huge-int timeout, hook timeout float overflow, webhook
  sign_payload NaN/inf/huge timestamp, _json_safe huge-int
  keys/values, fold_restore_path huge int, encrypted-backup
  surrogate password, password policy non-string email,
  hash_password absurd scrypt parameters, email template
  unhashable name / surrogate body) and alias/control
  acceptance (config host DEL/C1/zero-width/bidi characters,
  archive restore paths with C0/C1/DEL controls,
  fold_restore_path non-idempotence for empty-folding segments,
  email header non-CRLF controls).

## Wave 40 — Browser QA8 (Task 316, 2026-12-28)

### Changed
- Browser QA8 (`tools/browser-qa/qa_browser8.py`, 30/30,
  headless Chromium, measured on canonical v35): login-bounce
  fix both halves, backup-schedule disable step-up, and the
  step-up lockout (10 wrong attempts in place, 11th correct
  password refused 429 with Retry-After, session alive).
  No product bug found; real phone/screen-reader still owed.

## Wave 40 — SDK compile CI milestone (Task 315, 2026-12-28)

### Added
- GitHub Actions jobs `sdk-dart`, `sdk-go`, `sdk-php`, `sdk-ruby`
  in `.github/workflows/ci.yml`: Dart analyse + unit tests +
  native compile of the example, Go vet/build/test, PHP lint +
  unit tests, Ruby syntax check + minitest + gem build. All four
  SDKs stay zero-dependency; no package download beyond the
  toolchain setup actions, no secrets, read-only permissions.
- Honest limit: the build machine has no Dart/Go/PHP/Ruby
  toolchain, so these jobs were not run locally. Until their
  first green CI run, Dart/Go/PHP/Ruby compile is CI-pending,
  not proven; wire shapes remain conformance-proven as before.

## Wave 39 — load v9 (Task 312, 2026-12-28)

### Changed
- Load v9 on canonical v34 (`tools/load-v9/`): 1,535 phased
  requests per run (full + repeat), 0 errors, zero 5xx;
  search/quota totals exact; pre-fix step-up bucket shape
  recorded (Task 299 lockout supersedes it in v35+).
  Shared-VM absolutes are not quotable.

## Wave 39 — Hindi guides 45-48 (Task 311, 2026-12-28)

### Added
- Hindi guides 45-48: pilot status (not started, users 0),
  step-up lockout, quota NULL charges, Audit9 transparency.
  Claim check clean; merge-pending wording synced at merge.

## Wave 39 — pilot readiness milestone (Task 310, 2026-12-28)

### Changed
- Pilot pack synced from v15 wording to v34 truth (gate 17/24,
  Audit8 fully fixed, Audit9 Medium fixes canonical since v35, identity/CI
  verified). End-to-end rehearsal re-run on v34: doctor PASS,
  demo PASS, timed rehearsal all segments PASS, pilot tests 11/11.
  Pilot still not started; no outreach; users 0, revenue ₹0.

## Wave 39 — Audit9 final re-audit (Task 309, 2026-12-28)

### Changed
- Final re-audit merged as `docs/audits/AUDIT9-FINAL-REAUDIT.md`
  (canonical v34 snapshot kept historical): Audit9 Mediums
  12/12 branch-verified by re-running Tasks 299-301 suites
  (7/7, 17/17, 8/8); Lows were still in Wave 39 batches at
  that snapshot and are fixed in this tree. Gate unchanged
  17/24 BLOCKED.

## Wave 39 — Audit9 platform Lows (Task 308, 2026-12-28)

### Security
- Audit9 platform Lows L1-L8 fixed:
  scanner + board decode hex-of-key shapes (L2; L1 symlinked
  dir and L3 proxy port were already fixed by Tasks 284/294
  and are pinned by tests); backup excludes hardlink aliases
  of excluded/secret files and records them in the manifest,
  unsafe/colliding directories no longer fail the whole
  backup (recorded as skipped_unsafe_paths), corrupt DB is a
  clean BackupError (L4/L5); Python/Dart/Ruby SSE line
  splitters are offset-based, not quadratic on tiny lines
  (L6); Dart/Go/PHP/Ruby upload-from-path refuse over the
  10 MiB cap before reading the file (L7); JS SDK refuses
  timeoutMs above 2^31-1 instead of overflowing setTimeout
  (L8; 0 still means no timeout).

## Wave 39 — Audit9 Lows batch 1 (Task 307, 2026-12-28)

### Security
- Auth L4–L8: MFA completion mints session atomically with challenge
  consumption; enrolment refuses future-window TOTP; step-up now
  covers any-user deactivate/activate, webhook delete/rotate/test
  and audit export; login-failure audit actor is anonymous (capped
  appends); API-key verify checks owner exists/active.
- Data L1–L5: owner-scoped contains/search skip the global FTS probe
  (timing oracle closed, scan cap applies); aggregate filter scan
  budget 128 MiB with dedupe; inner-zip image/PDF/text content
  checks under the scanned cap; deep-path zip trie (no O(depth²));
  startup committed-file orphan reconciliation (1 h grace).

## Wave 38 — Padding Audit 3 (Task 304, 2026-12-28)

### Changed
- Third anti-padding audit (Tasks 187-296): work is real and
  merge/clean-clone uncounted discipline held, but the audit
  cycle was 42.9% of counted tasks and the Task 224 rule
  against counting snapshot re-audits was broken four times.
  Eight de-counts accepted by the boss (Tasks 206, 215, 230,
  231, 254, 272, 278, 295) recorded as CORRECTION entries in
  this tree; the board drops accordingly. Snapshot re-audits,
  weekly drafts, correction-applying and no-change gate
  re-checks are uncounted from now on; templates slow down.

## Wave 38 — templates batch of four (Task 303, 2026-12-28)

### Added

- Chai-stall, juice-shop-safe, photo-studio-safe and
  computer-shop-safe templates (Task 303), 6 tables each with
  real `restrict` relations, fake labelled seed data and Hindi
  guides — fifty-eight templates total. None has a customer
  table: orders are identified by code only (no customer
  name, phone, address, health/allergy, photo/face/identity
  or serial-number/password/data record by design); supplier
  phone, stock and orders stay admin-only, and none sends
  reminders.

## Wave 38 — Audit9 platform Mediums (Task 301, 2026-12-28)

### Security
- Audit9 platform Mediums M1-M4 fixed (canonical since v35): jobs claim selects id only with a
  registered-name SQL filter and LIMIT 1 (payload fetched for the
  one claimed row; list/dead-letter/get omit payload columns
  unless explicitly requested), tools board folds
  (`tools/ledger.py`, `tools/task_ledger.py`) now match runtime
  `gharbase/board.py` correction semantics (superseded-verdict
  corrections do not flip standing state; correction-created PASS
  refused everywhere), JSONL append writes the missing trailing
  newline instead of merging entries and corrupting the chain
  (single append path via `tools/chain.py`), and the JS SDK SSE
  reconnect budget resets only after a stable connection, not on
  first event (event-then-close servers exhaust maxReconnects).

## Wave 38 — Audit9 data Mediums (Task 300, 2026-12-28)

### Security
- Audit9 data Mediums M1-M5 fixed: `search_hi` verification is
  linear (`instr` + a whole-word UDF for short Latin needles;
  the quadratic LIKE/GLOB shapes took 47 s at 300 rows);
  quota now charges NULL, reference and unique values (32
  searchable+indexed NULL columns accounted 128 B/row against
  3,607 B/row physical before; reference charges are identical
  set or NULL so set_null cannot drift accounting, and every
  column pays an 8-byte minimum); `gb_charge(seq)` and
  `gb_usage(table_name)` indexes end the per-insert full scans,
  and `insert_many` quota-checks once per chunk instead of per
  row; OOXML relationship parts are scanned with a bounded,
  quote-aware tag walk (unclosed/oversized tags refuse, total
  rels bytes per archive capped at 1 MiB; a crafted 205 KB
  .docx took 57 s before); zip inner PDF/DOCX/XLSX scans count
  against the scanned-inner-bytes cap and the running
  uncompressed total refuses before the next inner scan (a
  327 KB zip forced ~300 MB of decompress+scan before).
  Behaviour changes, honestly: a relationship tag over 4 KiB
  or a document with over 1 MiB of relationship parts is now
  refused, and wide/empty rows account more quota than before.

## Wave 38 — Audit9 auth Mediums (Task 299, 2026-12-28)

### Security
- Audit9 auth M1-M3 fixed. M1: API-key step-up now judges the
  canonical scopes (`admin` / `ADMIN:*` / padded spellings no
  longer slip past), and a finite TTL past 365 days needs step-up
  like never-expiring (create and rotate). M2: every in-session
  password proof (step-up acts, MFA enrol/disable/regenerate,
  admin MFA reset, password change) shares one per-account
  failure budget with the login threshold/window/backoff,
  reserved in-flight so parallel guesses cannot burst past it;
  locked proofs return 429 even with the right password until
  the lock expires. M3: disabling the backup schedule or
  lowering retention (immediate prune) needs step-up, including
  via `backup.scheduled` job enqueue with lowered retention;
  enabling/raising stays session-only, and the dashboard asks
  via the masked dialog for the destructive shape.

## Wave 37 — browser QA7 (Task 296, 2026-12-28)

### Changed
- Headless-Chromium QA of the Audit8 extended step-up sites
  on canonical v32 (`tools/browser-qa/qa_browser7.py`,
  report `tools/browser-qa/REPORT-task296.md`): **45/45
  checks passed, no product bug found** — webhook
  create/edit/enable, backup download and restore-upload all
  prompt via the masked dialog; disable stays free; no native
  `window.prompt`. The wrong-step-up login bounce it recorded
  is fixed by Task 293 in this tree. Real phone and
  screen-reader tests are still owed.

## Wave 37 — gate re-check 4 (Task 295, 2026-12-28)

### Changed
- Gate re-check 4 on canonical v32 / pushed HEAD, merged as
  `docs/audits/GATE-RECHECK4-task295.md`: Task 100 criteria
  remain **17 PASS / 7 OPEN**, still BLOCKED — no criterion
  closed, no regression. Fresh evidence then: HEAD CI green,
  full 27-commit history scanned clean, commit identity
  27/27. The seven open items are owner/boss steps, not code.
  Kept historical; this tree supersedes its board number.

## Wave 37 — fuzzing round 4 (Task 294, 2026-12-28)

### Security
- Fuzz harness round 4: six new seeded targets (proxy
  Host/forwarded headers, API-key parse/scopes, scheduler
  specs, SSE bus/frame, audit redaction, identity
  canonicalisation). 6000 runs seed 294 found 1692 crashes in
  two classes, both fixed; post-fix seed 294 + seed 42
  (6000 runs each) and round 1-3 regression (4000 runs) clean.
- **F1:** proxy port parsing used `str.isdigit()` — a malformed
  Host header (`127.0.0.1:²`) crashed `int()` and reached
  HTTP 500 live; Arabic/fullwidth digits parsed as a port, and
  a 5000-digit port crashed on the int-conversion limit.
  Ports are now ASCII-only and length-bounded; malformed Host
  is a clean 403.
- **F2:** typed-error leaks on absurd/non-string inputs
  (scheduler name/`daily_at`, realtime `event_type`, API-key
  `has_scope` action/table raised raw `TypeError`;
  `format_sse` let a newline in a directly-built Event type
  inject SSE fields; audit `redact()` and
  `canonical_owner_id()` crashed `str()` on >4300-digit ints).
  All refuse with their typed error (or redact) cleanly.

## Wave 37 — Login-bounce UX fix (Task 293, 2026-12-28)

### Fixed
- Wrong step-up (confirmation) password no longer bounces a
  logged-in admin to the login page (bug found in browser QA
  Tasks 271/280). In-session password-proof failure is now
  HTTP 401 with the distinct code `step_up_failed` and a
  "you are still logged in" message in Hindi/Hinglish/English;
  a dead session stays 401 `unauthenticated` and a wrong login
  stays 401 `invalid_credentials`. The dashboard redirects to
  `#/login` only for a dead session; step-up/MFA-code failures
  show the error in place. All six SDKs map `step_up_failed`
  to their auth error type (JS by 401 status, code preserved).

## Wave 37 — templates batch of four (Task 292, 2026-12-28)

### Added

- Mithai-shop, dairy-shop-safe, tent-shop and
  sanitary-shop templates (Task 292), 6 tables each with
  real `restrict` relations, fake labelled seed data and Hindi
  guides — fifty-four templates total. None has a customer
  table: orders are identified by code only (no customer
  name, phone, address, health/allergy, event/venue/guest or
  home-layout/measurement record by design); supplier phone,
  stock and orders stay admin-only, and none sends reminders.

## Wave 37 — Audit9 (Task 291, 2026-12-28)

### Security
- Ninth internal audit on canonical v32, merged as
  `docs/audits/AUDIT9.md` (probe reports stay in the task
  folder): **0 Critical / 0 High / 12 Medium / 18 Low** = 30
  new findings. Audit8 High+Mediums were fixed in v32 and are
  not re-reported; Audit8 Lows (Wave 36 branches then) are not
  counted as new. Fix-first: API-key step-up bypass via scope
  spelling, board/ledger fold integrity, upload/search
  quadratic shapes. Findings were open in v34; Mediums fixed in v35
  (Wave 38 Tasks 299-301), Lows fixed in v36
  (Wave 39 Tasks 307-308). Nothing here unblocks the launch
  gate (17/24, Task 295).

## Wave 36 — Audit8 Lows batch 1 (Task 283, 2026-12-28)

### Security
- Audit8 data Lows L1-L6 fixed: quote-aware CSV
  formula scan (benign `"a,=b"` allowed, cross-delimiter formula
  shapes still refused), `search_hi` identical-filter dedupe +
  id-equality budget narrowing, bounded SSE topic sequence ids,
  `AUTOINCREMENT` row ids on new tables (existing tables keep
  plain INTEGER PRIMARY KEY until recreated), sparse CSV preview
  plan rows, and `.md` uploads (direct and inside zip) get the
  `.txt` formula scan. Audit8 auth L1/L2 were already fixed in
  Task 275 (canonical v32) and are not duplicated here.

## Wave 36 — Audit8 platform Lows (Task 284, 2026-12-28)

### Security
- Audit8 platform Lows L1-L11 fixed: scanner exemption tracking by exact value, nested
  symlinked dirs scanned (cycles reported), `tests/../` exemption
  path normalised, hex-padding mobile exemption narrowed to hash
  lengths; RecursionError contained in scheduler listing/tick
  (poisoned schedule disabled once), hooks dispatch, and the Python
  SDK JSON boundaries; jobs `process_due` finite-clock check,
  shared-subdict DAG payload bound, non-string payload keys refused;
  hooks `flush` timeout validation, unhashable unregister,
  fractional/negative depth fails closed; webhook delivery listing
  typed limit + poisoned timestamps render as null; backup-copy
  already-present permissions tightened to 0600, uppercase suffix
  retention, never-overwrite link/O_EXCL placement; board cache
  singleflight; scheduler shape validation typed; manual-backup and
  report retention ignore future-dated plants (name-stamp order);
  Python SDK upload cap (default 10 MiB, checked before reading) and
  `iter_rows` page bound; decisions migrate via unpredictable temp,
  symlinked path refused. Audit8 High/Mediums and auth/data Lows are
  sibling tasks; nothing here unblocks the launch gate.

## Wave 36 — Audit8 final re-audit (Task 285, 2026-12-28)

### Security
- Final re-audit snapshot on canonical v31, merged as
  `docs/audits/AUDIT8-FINAL-REAUDIT.md`: all 35 Audit8 findings
  open in v31; High+Medium fix branches 275-277 re-run and
  verified 16/16; Lows batches 283/284 still parallel then.
  Kept historical; v32 (High+Mediums) and v33 (Lows) supersede
  it — Audit8 is fully fixed in canonical v33.

## Wave 36 — templates batch of four (Task 286, 2026-12-28)

### Added

- Tile-shop, plywood-shop, glass-shop-safe and
  crockery-shop templates (Task 286), 6 tables each with
  real `restrict` relations, fake labelled seed data and Hindi
  guides — fifty templates total. None has a customer
  table: orders are identified by code only (no customer
  name, phone, address, home-layout/measurement or
  event/guest record by design); supplier phone, stock and
  orders stay admin-only, and none sends reminders.

## Wave 36 — Hindi guides 41-44 (Task 287, 2026-12-28)

### Added
- Hindi guides 41-44 (`docs/hi/`): step-up extension
  (restore/download/webhook/permission-widening), spreadsheet-
  formula safety incl. the Audit8 High and its fix, templates
  (50 at v33; guide synced at merge), and Audit8 transparency
  (0C/1H/15M/19L; all fixed in canonical by v33, gate still
  17/24). Index rows added; guide 37 now points to guide 41.
  Docs only, no code change.

## Wave 36 — Load v8 (Task 288, 2026-12-28)

### Added
- Load v8 harness + results in `tools/load-v8/`, measured on
  canonical v31: 1,498 phased requests per run, 0 connection
  errors, zero 5xx; CSV preview/import/export, search and
  quota shapes exact. Honest finding kept: the Audit8 High was
  still live in v31 then (bounded probe, superlinear shape);
  fixed in canonical v32. Shared-VM absolutes not quotable.

## Wave 35 — Audit8 High + auth Medium (Task 275, 2026-12-28)

### Security
- **Audit8 High (data) fixed:** quadratic regex `_REAL_RE` — one
  crafted CSV cell (`+111…z`) hung upload/export/import (50k
  digits = 65 s storage scan). Single-digit-run regex (linear)
  plus `cell_is_formula` never runs a numeric test over a
  >64-char signed token (quoted on export, refused on upload).
- **Audit8 auth M1 fixed:** step-up (acting admin's own password)
  now also covers backup restore-from-upload
  (`X-Admin-Password` header, checked before the upload body is
  read), backup restore-by-name, backup download
  (`X-Admin-Password` header + `backup_manage` bucket; closes
  auth L1 Lax top-level trigger), webhook create and
  url/scope-change or re-enable, and table-permission
  **widening**. Narrowing, rename-only and disable stay
  session-only. Dashboard prompts via the masked dialog;
  all six SDKs accept `admin_password`/`adminPassword` on
  set-table-permissions and webhook create/update.
- Auth L2: step-up failure audit appends go through the
  denied-audit cap.

### Breaking
- API callers must send `admin_password` (JSON body) for webhook
  create, webhook url/scope/enable PATCH, permission widening
  and restore-by-name, and the `X-Admin-Password` header for
  backup download and restore-from-upload.

## Wave 35 — Audit8 data Mediums (Task 276, 2026-12-28)

### Security
- Data M1-M7 fixed: contains/search uses linear instr(lower())
  instead of quadratic LIKE; insert_many prepares/inserts in
  bounded chunks with cumulative quota checks; quota charges a
  fixed indexed/searchable entry cost (small values no longer
  understate physical DB); hidden column named "truncated" no
  longer leaks via SSE (stub shape only); wide-sort cursors are
  usable (cap 256 KiB); page byte budget charges real JSON
  escaping; shrink credits the most recent grower first
  (gb_charge seq).

## Wave 35 — Audit8 platform Mediums (Task 277, 2026-12-28)

### Security
- M1: backup verify directory/file collision check is a trie walk
  (linear), not dirs x files quadratic inside the stated caps.
- M2: case/Windows-variant secret and runtime paths
  (CONFIG.JSON, Email.db, OUTBOX/, Backups/, trailing dot/space,
  ADS colon, CON/NUL/COM1 reserved names, NFC/NFD and casefold
  collisions) are excluded, ignored, or refused consistently in
  create, verify, restore, and the app restore-preserved check.
- M3: ledger/open-books append tooling mirrors board caps and
  runs the runtime board fold before writing; an entry the board
  would reject is refused instead of bricking the public board.
- M4: webhook is_public_ip refuses fec0::/10 site-local,
  ORCHID/ORCHIDv2, deprecated 6to4 relay, SRv6, discard and
  benchmarking ranges ipaddress called global.
- M5: JS SDK SSE reconnect budget resets only on a stable
  connection (first event or 5s open), never on header
  acceptance; maxReconnects is validated as a count.
- M6: webhook outbox byte accounting uses a stored per-row
  payload_bytes column (migrated, trigger-maintained, indexed);
  publish path uses a cheap enabled-endpoint check, not counts().
- M7: scanner and board mirror add Razorpay/GitLab/npm/PyPI/
  SendGrid/Telegram/Twilio shapes, dotted/leading-zero mobiles,
  hyphenated PAN; string escapes, soft-hyphen/combining inserts,
  indented/quoted splits, base64 of a key, and cross-field
  splits are scanned. Audit8 auth/data Mediums and Lows are
  other tasks, not claimed here.

## Wave 35 — Audit8 re-audit (Task 278, 2026-12-28)

### Security
- Audit8 re-audit on canonical v30 (`docs/audits/
  AUDIT8-REAUDIT.md`): 0 Critical / 1 High / 15 Medium /
  19 Low all open in v30, 0 fixed there (v30 merged Wave 33,
  no Audit8 fix); fix branches 275-277 were a moving target
  at snapshot, 0/16 High+Medium verified then. Those fixes
  merge in canonical v32; the 19 Lows stay open (Wave 36
  Tasks 283-284). Gate unchanged: Task 100 BLOCKED (17/24).

## Wave 35 — templates batch of four (Task 279, 2026-12-28)

### Added

- Curtain-shop, carpet-shop, helmet-shop-safe and
  musical-shop-safe templates (Task 279), 6 tables each with
  real `restrict` relations, fake labelled seed data and Hindi
  guides — forty-six templates total. None has a customer
  table: orders are identified by code only (no customer
  name, phone, address, home-layout/measurement, head
  measurement, health, vehicle-number or instrument
  serial-number record by design); supplier phone, stock and
  orders stay admin-only, and none sends reminders.

## Wave 35 — Browser QA6 (Task 280, 2026-12-28)

### Changed
- Browser QA6 on canonical v30 (`tools/browser-qa/
  qa_browser6.py`): all six masked `askSecret` step-up sites
  driven through real UI clicks/typing in headless Chromium,
  34/34, no product bug, no native `window.prompt`. Known UX
  kept honest: a wrong step-up password bounces the dashboard
  to `#/login` while the session is alive (Task 271 finding).
  Real phone/screen-reader still owed.

## Wave 34 — Audit8 (Task 267, 2026-12-28)

### Security
- Eighth internal audit on canonical v29: **0 Critical / 1 High /
  15 Medium / 19 Low = 35 new findings** (auth 1M/2L, data
  1H/7M/6L, platform 7M/11L), report `docs/audits/AUDIT8.md`
  (probes stay in the task folder). Audit7 Mediums verified fixed
  in v29 and not re-reported; Audit7 Lows were branch fixes then,
  merged at v30. The High is a quadratic regex on crafted CSV
  cells (upload/export/import hang). Audit8 findings were **open**
  in canonical v31; High+Medium fixes are Wave 35 Tasks 275-277
  (merged v32), Lows Wave 36. Gate unchanged:
  Task 100 BLOCKED (17/24 at Task 264).

## Wave 34 — templates batch of four (Task 268, 2026-12-28)

### Added

- Bag-shop, watch-shop-safe, bedding-shop and
  pooja-samagri-shop templates (Task 268), 6 tables each with
  real `restrict` relations, fake labelled seed data and Hindi
  guides — forty-two templates total. None has a customer
  table: orders are identified by code only (no
  customer/child name, phone, address, school, watch
  serial-number, home-layout, body-measurement or
  belief/ritual-purpose record by design); supplier phone,
  stock and orders stay admin-only, and none sends reminders.

## Wave 34 — Hindi guides 37-40 (Task 269, 2026-12-28)

### Added
- Hindi guides 37-40: password step-up for credential acts,
  search_hi fallback 2 MiB budget, launch-gate status, and
  Audit7 transparency; index rows added, guide 36 Audit7 line
  synced (guides 37/39/40 synced at merge: masked dialog and
  Audit7 Lows merged at v30, gate re-check 3 at 17/7). Docs only.

## Wave 34 — Load v7 (Task 270, 2026-12-28)

### Changed
- Load v7 on canonical v29 (`tools/load-v7/`): 1,435 requests
  per run, zero 5xx, only expected refusals; search totals exact;
  the `search_hi` fallback shape that took 32-51 s per query in
  load v6 now refuses in ~5-7 ms under the 2 MiB byte budget
  (Task 255); page byte budget and quota race exact; step-up
  wrong-password attempts created 0 users; denied-audit cap exact
  (50 unauthenticated denials -> +5 audit rows). Shared-VM
  absolutes are not quotable — shape only.

## Wave 34 — Step-up masked dialog QA (Task 271, 2026-12-28)

### Changed
- Browser QA of the masked step-up dialog (`tools/browser-qa/
  qa_dialog.py`): pristine v29 had no dialog (native unmasked
  prompt, 12/12); merge preview with Task 259's `askSecret`
  passed 29/29 (masked field, Cancel/Escape remove it, logout
  clears planted secrets, mobile 390px no overflow). The five
  Task 251 step-up sites were converted to the masked dialog at
  merge v30. Honest UX finding kept: a wrong step-up password
  bounces the dashboard to `#/login` while the session is alive.

## Wave 34 — Weekly W53 prep (Task 272, 2026-12-28)

### Added
- Weekly 2026-W53 draft generated from the canonical v29 ledger
  (board 212/10,000, 0 users, revenue ₹0, cost ₹0): this week so
  far +36 PASS, 36 assigned, 4 ledger corrections, money ₹0/₹0.
  The week (2026-12-28 to 2027-01-03 IST) has only just started,
  so this is a draft, not the final report. Final generation is
  owed Monday 2027-01-04 IST from the then-canonical ledger;
  never hand-edited, never backdated. Board unchanged in this
  branch.

## Wave 33 — Audit7 Lows batch 1 (Task 259, 2026-12-28)

### Security
- Auth L1-L7 fixed: admin MFA reset revokes target API keys; Gmail
  dot/googlemail OTP bucket folding; masked step-up dialog +
  clearAllSecrets on every logout path; revoked-key prune (30d) +
  list pagination; future-window TOTP refused (not burned);
  pre-lock throttle cleared at account creation; audit actor/target
  control chars flattened.
- Data L1-L7 fixed: per-table quota errors carry no all-owner
  totals; unsupported zip compression / overlong paths refused at
  upload + typed extract errors; huge CSV cell message honest
  (already in v28, pinned by test); stale tmp/ orphans swept at
  startup; SSE filter describes once per event+role; set_null /
  force-nullify quota handling (reference scalar charge removed
  by data-M2 at merge, so no credit/drift); PDF preview head+tail window
  + file_preview rate preset.
- Platform Lows (14) are batch 2 (Task 260), not claimed here.

## Wave 33 — Audit7 platform Lows (Task 260, 2026-12-28)

### Security
- Audit7 platform Lows L1–L14 fixed: audit redaction now scrubs dict keys and numeric PII;
  NaN/inf/type traps refused in audit prune, webhook prune/verify,
  jobs caps/delay/prune; config limits validated, weak server
  secrets regenerated, config save uses an unpredictable temp name
  (planted-symlink safe); report cadence cannot traverse; scanner
  reads text files inside previously skipped directories, skips
  FIFOs with a warning, and normalises fullwidth digits and
  percent-encoding; board deep-nesting is a refusal, not a crash;
  trailing-newline name/date regexes anchored at the true end;
  backup-copy and scheduled-backup retention order by name
  timestamp and leave future-dated files alone; public board/docs
  size-gated before hashing and verified docs content-cached;
  backup download opens once (no-follow, fstat size, exact bytes)
  and writes a hash-chained `backup.download` audit entry;
  encrypted-backup passwords refuse spaces-only/repeated/common
  and encrypted restore clears MFA recovery codes like every
  other restore path; webhook NaN payloads become JSON null.
  Audit7 is now fully fixed in canonical (14 Mediums + 28 Lows).
  Nothing here is released; gate unchanged: Task 100 BLOCKED
  (17/24 at Task 264). Users 0, revenue ₹0, cost ₹0.

## Wave 33 — templates batch of four (Task 262, 2026-12-28)

### Added

- Cycle-shop, book-shop, utensils-shop and paint-shop
  templates (Task 262), 6 tables each with real `restrict`
  relations, fake labelled seed data and Hindi guides — thirty-eight
  templates total. None has a customer table: orders are
  identified by code only (no customer/child name, age, phone,
  address, school, cycle frame-number or home-layout record by
  design); supplier phone, stock and orders
  stay admin-only, and none sends reminders.

## Wave 33 — fuzzing round 3 (Task 263, 2026-12-28)

### Fixed
- Board search checked every repeated term against every row
  ("kitab " × 5000 took ~1.2s on a 2000-row table). Search terms
  are now deduplicated, capped at 64 unique terms, and the raw
  query is length-capped before folding; ordinary AND search is
  unchanged (guide 33 states the limit).
- Rate `Rule` accepted absurd values: a huge int window raised
  `OverflowError` instead of a clean `ValueError`. Limit and
  window are now range-capped at construction, far above every
  preset.
- Fuzz harness round 3: six new seeded targets (board search,
  quota accounting, jobs payload, rate rules, strict email
  shape, deep upload validation) with invariants.

## Wave 33 — Audit7 final re-audit + gate re-check 3 (Tasks 261/264, 2026-12-28)

### Security
- Audit7 final re-audit (`docs/audits/AUDIT7-FINAL-REAUDIT.md`):
  snapshot on canonical v28 (14M/28L open there), Medium fix
  branches 251-253 re-run 8/8 + 14/14 + 10/10; Lows then in
  flight, since fixed by Tasks 259-260 and merged here.
- Gate re-check 3 (`docs/audits/GATE-RECHECK3-task264.md`):
  Task 100 criteria 17 PASS / 7 OPEN (best yet; HEAD CI green,
  21/21 commit history scanned clean). Still BLOCKED, no tag.

## Wave 32 — Audit7 auth Mediums (Task 251, 2026-12-28)

### Security
- Audit7 auth M1: password step-up is no longer route-local. User
  creation of any role, cross-owner / admin-scoped / never-expiring
  API-key mint and rotate, cross-owner key revoke, and admin
  deactivate/activate all require the acting admin's own password
  (`admin_password`), via one shared helper; failed attempts audit
  as denied. Own finite read/write keys and member
  deactivate/activate stay session-only. Dashboard prompts for
  step-up on those acts.
- Audit7 auth M2: denied-audit appends capped per IP + action
  (5/10min, `denied_audit` preset) for login/MFA rate-denied and
  reports/webhooks/other denied routes, so unauthenticated junk
  cannot grow the hash-chained audit log one row per request.
  First denials still record. Board unchanged in this branch.

## Wave 32 — Audit7 data Mediums (Task 252, 2026-12-28)

### Security
- Audit7 data Mediums M1-M6 fixed: CSV `skip_errors` import stops
  at the quota cap and returns an honest partial result
  (`imported`/`imported_ids`/`quota_exceeded`/`not_attempted`,
  landed rows published + audited) instead of HTTP 413 with rows
  already landed; quota accounted bytes now charge
  searchable+indexed text 16x, searchable-only 12x, indexed-only
  4x (Audit7 measured physical growth 3.2-3.6x the old accounted
  bytes); list/export paging is byte-budgeted (8 MiB page,
  `byte_truncated` + cursor continues, dashboard offsets track
  rows actually returned) and bulk import returns ids only;
  shared-table growth by a member is charged to that member via a
  per-row contributor ledger (`gb_charge`), never the row owner;
  SSE oversize rows publish a `truncated` stub so subscribers
  refetch instead of going silently stale; zip inner-CSV formula
  validation is a single delimiter-agnostic pass with a total
  scanned-bytes cap per archive (refused, never skipped).
  Board unchanged in this branch.
## Wave 32 — Audit7 platform Mediums (Task 253, 2026-12-28)

### Security
- Audit7 platform Mediums M1-M6 fixed: CLI restore revocation is
  schema-variant safe (missing api_key_rate_events / revoked_at /
  odd mfa_totp columns no longer crash after swap and resurrect
  sessions/keys; per-table commits); audit-log actor/target control
  chars flattened and action/request_id fullmatch (no forged or
  hidden incident-card lines); webhook hidden_fields as a string
  fails closed to id-only; scanner cross-line split-secret scan runs
  in the default docs scan too (exemptions suppress only their own
  match); board secret shapes mirror the scanner (Stripe/Slack/UPI/
  connection-string/credential-assignment etc. refused in the public
  ledger); backup create/verify/restore/schedule routes and jobs
  enqueue are rate-limited (backup_manage 10/hr, job_manage 30/min,
  per user + IP). Board unchanged in this branch.

## Wave 32 — search_hi fallback byte budget (Task 255, 2026-12-28)

### Security
- Load v6 finding fixed: the `search_hi` fallback folded scan
  (hidden / `searchable: false` columns) was bounded only by
  visible rows (10,000), so 2,000 rows of ~8,100 chars took
  32–51 s of Python folding per query. Visible UTF-8 bytes summed
  over every fallback `search_hi` filter in the request are now
  capped at 2 MiB (`MAX_SEARCH_HI_FALLBACK_BYTES`); over-budget is
  an honest Hindi refusal, never a partial scan. Only rows the
  owner clause allows are counted; indexed columns are not
  charged. The fallback also folds once per row for the whole
  filter instead of once per term, and `fold_text` uses a
  translate table with identical semantics (equivalence-tested).
  Board unchanged in this branch.

## Wave 32 — Audit7 re-audit + Browser QA5 (Tasks 254, 256, 2026-12-28)

### Security
- Audit7 re-audit (Task 254, `docs/audits/AUDIT7-REAUDIT.md`):
  snapshot on canonical v27 — 14 Medium / 28 Low open there, fix
  branches not yet verified at that snapshot. Medium fixes from
  Tasks 251-253 are merged in this tree (v29); the 28 Lows remain
  open (Wave 33 work). Gate unchanged: Task 100 BLOCKED (15/24).
- Browser QA5 (Task 256, `tools/browser-qa/qa_browser5.py` +
  `REPORT-task256.md`): Phase A pristine v27 21/21, Phase B quota-UI
  merge preview 35/35, no product bug; real phone/screen-reader
  still owed.

## Wave 31 — Audit7 (Task 243, 2026-12-28)

### Security
- Seventh internal audit on canonical v26: **0 Critical / 0 High /
  14 Medium / 28 Low = 42 new findings** (auth 2M/7L, data 6M/7L,
  platform 6M/14L), report `docs/audits/AUDIT7.md` (probes stay in
  the task folder). Audit6 Mediums verified fixed in v26 and not
  re-reported; Audit6 Lows were branch fixes then, merged at v27.
  Audit7 findings were open in that tree; Medium fixes merged at
  v29 (Wave 32 Tasks 251-253), Lows remain open. Gate unchanged:
  Task 100 BLOCKED (15/24 at Task 240).

## Wave 31 — templates batch of four (Task 244, 2026-12-28)

### Added

- Clothing-store, sports-shop, gift-shop and electronics-safe
  templates (Task 244), 6 tables each with real `restrict`
  relations, fake labelled seed data and Hindi guides — thirty-four
  templates total. None has a customer table: orders are
  identified by code only (no customer/child/recipient name, phone,
  address, school, body-measurement, message-card or device
  IMEI/serial record by design); supplier phone, stock and orders
  stay admin-only, and none sends reminders.

## Wave 31 — Hindi guides 33–36 (Task 245, 2026-12-28)

### Added
- Hindi guides 33–36: board/ledger search (AND terms, Devanagari
  digits, honest limits), table-data quota (per-owner/per-table
  caps, HTTP 413, delete always allowed), ever-rejected/
  ever-blocked board counts, and Audit6 transparency (0C/0H/9M/37L,
  Mediums fixed in canonical; Lows were still open when the
  guide was written and merged at v27, Task 241).
  Guide 29's stale "search not available" line corrected; index
  rows added. Docs only, no code change.

## Wave 31 — Git history scan (Task 246, 2026-12-28)

### Security
- Every published commit tree in the push repo scanned with the
  current scanner `--no-exemptions`: **18/18 commits clean**,
  commit messages clean, single author identity (Kunal Kumar
  Roshan / Kunal650 noreply) on all 18. Report
  `docs/audits/HISTORY-SCAN-task246.md`, harness in
  `tools/history-scan/` (raw JSON results stay in the task folder:
  the scanner flags the noreply identity inside them, and the
  scanner is not weakened for it). Pattern scanning is one gate,
  not proof;
  `.git` internals were not scanned, and commits pushed after
  `9fa6ba2` are not covered by this scan.

## Wave 31 — Load v6 (Task 247, 2026-12-28)

### Changed
- Load v6 on canonical v26 (`tools/load-v6/`): quota race exact
  (cap current+50, 250 concurrent inserts -> exactly 50x201 +
  200x413, no overshoot), export row/byte caps exact, search
  totals exact, zero 5xx across 1,528-1,529 requests. Honest
  finding kept: `search_hi` fallback on large non-searchable text
  is pathological (one query 32.5-50.9 s over 2,000 x 8,100-char
  notes; byte-budget follow-up owed, Wave 32 Task 255). Shared-VM
  absolutes are not quotable — shape only.

## Wave 31 — Quota UI (Task 248, 2026-12-28)

### Added
- Table-data quota is now visible, Hindi-first: a "जगह की सीमा
  (Quota)" card on the Tables view shows your rows/accounted space
  against the caps with progress bars and a per-table breakdown,
  fed by session-only `GET /api/v1/quota`
  (`TableAPI.usage_summary`). Members see only their own counts and
  only tables they may read; admins additionally see per-table
  totals (counts only, no other owner ids). Accounted bytes are
  labelled honestly (searchable text x4 + 128 bytes/row); a missing
  count shows "unavailable", never a remembered number. Caps are
  still not operator-configurable from the dashboard.

## Wave 30 — Audit6 Lows batch 1 (Task 235, 2026-12-28)

### Security
- Audit6 auth Lows 1-11 and data Lows 1-9 fixed (backoff escalation,
  rated unauthenticated failures, logout-all kills MFA challenges,
  mandatory MFA-confirm password, strict email shape, OTP slow/failed
  send, rate-limiter edges, throttle race, IPv4-mapped IP folding;
  int64/surrogate bounds, PDF count cap, OOXML/PDF/txt active-content
  refusal, datetime UTC normalisation, fair search_hi budget, CSV
  delimiter/field-limit/whitespace, bulk import webhook deferral,
  scan caps, bidi/zero-width formula+preview handling).
  Platform Lows are Task 236. Board unchanged in this branch.
## Wave 30 — Audit6 platform Lows (Task 236, 2026-12-28)

### Security
- Audit6 platform Lows L1-L17 fixed: hooks worker/queue leak on
  unregister + dispatch never raises; reports malformed-status
  crash, negative limit, planted-string/inconsistent totals,
  symlinked reports dir, SQLite URI '?' paths; backup-copy
  symlinked parents; backup manifest dir/file conflict, bool
  numbers, duplicate JSON keys, symlinked restore dest; jobs
  deep-payload/unhashable-name/closed-queue/nan-limit; scheduler
  interval type check; webhook enabled="false" string and stale
  pending on re-enable; board correction of superseded verdict /
  books correction counterparty mismatch; stale FAQ board count
  (now checker-enforced). L2/L5-retention were already fixed by
  the Audit5 merge and are pinned by regression tests.
## Wave 30 — templates batch of four (Task 238, 2026-12-28)

### Added

- Stationery-shop, furniture-shop, toy-shop-safe and shoe-store
  templates (Task 238), 6 tables each with real `restrict`
  relations, fake labelled seed data and Hindi guides — thirty
  templates total. None has a customer table: orders are
  identified by code only (no customer/child name, phone,
  address, school, home-layout or foot-measurement record by
  design); supplier phone, stock and orders stay admin-only,
  and none sends reminders.

## Wave 30 — Audit6 final re-audit (Task 237, 2026-12-28)

### Security
- Final re-audit: canonical v25 carried Audit6 OPEN 0C/0H/9M/37L
  (fixed 0 in canonical at snapshot); Medium fixes 9/9 verified
  in Wave 29 branches (227-229, re-run 4/4 + 14/14 + 5/5);
  Lows not yet verified at snapshot. Report:
  docs/audits/AUDIT6-FINAL-REAUDIT.md. Mediums merged at
  Task 233 (v26); Lows are Tasks 235-236 above, merged here.

## Wave 30 — Browser QA4 (Task 239, 2026-12-28)

### Changed
- Headless-Chromium click-through: pristine v25 board
  ever-counts + pagination 23/23; merge preview with board
  search 36/36 (BLOCKED/AND/Devanagari-digit search, XSS inert,
  no product bug). Harness + report in tools/browser-qa/
  (qa_browser4.py, REPORT-task239.md). Real phone/screen-reader
  still owed.

## Wave 30 — Gate re-check 2 (Task 240, 2026-12-28)

### Known issues
- Task-100 gate re-check on v25: 15 PASS / 9 OPEN (was 16/8 at
  Task 200) — still BLOCKED. Two regressions found and fixed by
  boss in the push tree (synthetic attempt-2 fixture, stale
  ever-rejected count); both fixes are in canonical v26/v27.
  Report: docs/audits/GATE-RECHECK2-task240.md. Launch gate
  still not fully passed; no tag.

## Wave 29 — Audit6 auth Mediums (Task 227, 2026-12-28)

### Security
- M1: creating an admin via `POST /api/v1/auth/users` now needs the
  acting admin's own password (`admin_password` step-up); all user
  creation spends the `credential_change` rate bucket. A stolen admin
  session alone can no longer mint a persistent admin.
- M2: junk setup POSTs spend a separate `setup_junk` bucket
  (30/min/IP) before any audit row; post-setup junk is not audited.
  Valid-token attempts still spend only `signup`.
- M3: API-key rotation claims the old key with an atomic conditional
  UPDATE before minting (exactly one replacement across instances);
  key creation count+insert runs under `BEGIN IMMEDIATE`.

## Wave 29 — Audit6 data Mediums (Task 228, 2026-12-28)

### Security
- Audit6 data M1-M3 fixed on canonical v24 (board 186): CSV-import
  JSON `NaN`/`Infinity`/`1e999` refused at preview, table JSON
  coercion `allow_nan=False`, stored poison fails clean, API JSON
  never emits non-finite numbers, CSV export sanitises pre-fix
  poison to null/empty. Table-data quota added (per-owner
  200,000 rows / 256 MiB accounted, per-table 500,000 rows /
  1 GiB accounted; searchable text charged 4x for shadow/FTS;
  accounting maintained transactionally and recomputed on open;
  HTTP 413 `quota_exceeded` with Hindi message). Export streams
  pages under the byte cap: CSV renderer pulls lazily and stops
  at 16 MiB, JSON export gained the same 16 MiB byte budget with
  honest `truncated` flag; 10,000 rows are never materialised
  before a cap applies.

## Wave 29 — Audit6 platform Mediums (Task 229, 2026-12-28)

### Security
- M1: CLI + encrypted restore revocation now follows the
  manifest `database_path` instead of hardcoding `gharbase.db`;
  a custom-DB restore revokes sessions/API keys in that DB, and
  the report only claims revocation when a DB was scrubbed.
- M2: crafted backups can no longer land the database at
  runtime/secret paths (`email.db`, `config.json`, `webhooks.db`,
  `outbox/…`, `backups/…`, …) — verify refuses; plain secret-path
  file entries and runtime/secret directories are ignored on
  restore, never written.
- M3: webhook delivery rebuilds the payload from an allowlist
  (identity from the delivery row, configured non-hidden fields
  only); extra stored keys and poisoned `webhook.test` payloads
  are never sent.

## Wave 29 — Audit6 re-audit (Task 230, 2026-12-28)

### Security
- Re-audit snapshot: canonical v24 still carried all Audit6
  findings OPEN (0C/0H/9M/37L, fixed 0 at snapshot time; fix
  branches were parallel Wave 29 work). Report:
  docs/audits/AUDIT6-REAUDIT.md. Medium fixes are Tasks 227-229
  above; Audit6 Lows (37) remain open, Wave 30 work.

## Wave 29 — De-count corrections applied (Task 231, 2026-12-28)

### Changed
- Four de-count CORRECTION entries (Tasks 128, 130, 147, 183,
  revised verdict REJECT, not quality rejections) were applied
  in the Task 231 branch and already folded into the canonical
  v25 ledger at the Task 225 merge; this merge does not apply
  them twice. Standing Rejected 9, Blocked 1.

## Wave 29 — board ledger search filter (Task 232, 2026-12-28)

### Added
- Hindi-first search box on the rendered ledger view (ledger /
  board / open-books): filters table rows and list items in the
  browser, every search word must match (AND), nearest heading
  kept for context, Devanagari digits fold to ASCII (१८६ = 186),
  nukta kept distinct. Result count announced (aria-live), clear
  button, pagination applies to matches. No server change; raw
  markdown links unchanged.
## Wave 28 — Audit6 + Padding Audit 2 (Tasks 219, 224, 2026-12-28)

### Security
- Audit6 on canonical v23 (board 180): Critical 0, High 0,
  Medium 9, Low 37 (docs/audits/AUDIT6.md). Audit5 Mediums
  verified fixed, not re-reported. Fixes are Wave 29 work.
- Padding Audit 2 (Tasks 112-186): 4 de-counts accepted by boss
  (128, 130, 147, 183 -- snapshot re-audits / repeat load
  verification), applied as ledger CORRECTION entries at this
  merge; count moves down honestly, never silently edited.
  Report: docs/audits/PADDING-AUDIT-2-task224.md.

## Wave 28 — templates (Task 220, 2026-12-28)

### Added

- Pet-shop-safe (6 tables) and florist (6 tables) templates
  (Task 220) with real `restrict` relations, fake labelled seed
  data and Hindi guides — twenty-six templates total.
  Neither has a customer table: pet-shop-safe is supplies stock
  only (no live-animal sale, breeding, treatment or vaccination
  record by design), florist orders are identified by code only
  (no customer name, phone, address or message-card text);
  supplier phone, stock and orders stay admin-only, and neither
  template sends reminders.

## Wave 28 — Ever-counts dashboard (Task 221, 2026-12-28)

### Added
- Board API `tasks_ever_rejected` / `tasks_ever_blocked`: whole-history
  counts (a later correction/pass never hides an earlier rejection or
  block); null on the unavailable shape like every other figure.
- Dashboard Hindi-first ever-count cards beside current
  rejected/blocked, with an honest note distinguishing current state
  from whole history; dashes when the board is unavailable.

## Wave 28 — Hindi guides 29–32 (Task 222, 2026-12-28)

### Added
- Hindi guides 29 (ledger pagination), 30 (weekly report),
  31 (load limits), 32 (pilot readiness) in `docs/hi/`, indexed
  in `docs/hi/README.md`. Docs only; pilot not started, users 0.

## Wave 28 — Fuzzing round 2 (Task 223, 2026-12-28)

### Added
- Fuzz harness round 2: nine new seeded targets for surfaces built
  since canonical v12 (webhook URL/signature, search_hi text, file
  preview headers, TOTP codes, scheduled-report validation, backup
  archives, board fold, CSV export cells, dashboard markdown
  renderer via a persistent Node process), each with invariants.

### Fixed
- `verify_signature` raised `TypeError` on a non-ASCII `v1` header
  value instead of returning False (compare as bytes now).
- Dashboard markdown inline parser was quadratic on bracket runs
  (`[` x100000 took ~31s, `![` x50000 ~44s); link/image/autolink
  attempts are gated on cached delimiter positions and a 2000-char
  label cap, so those shapes parse in well under a second. Link
  labels/alt text over 2000 chars render as literal text.

## Wave 27 — Audit5 Lows batch 1 (Task 211, 2026-12-28)

### Security
- Auth L1-L8 + data L1-L3 fixed on canonical v22 (board 174):
  Unicode-digit TOTP / non-ASCII CSRF no longer 500 (attempt
  counted); authenticated rate surfaces key the IP bucket per
  user (NAT co-tenant cannot lock victims out; anonymous IP
  bucket unchanged); trusted-proxy shared-machine exclusion
  documented loudly (proxy docstring + Hindi guide 07); IPv6
  allowed-host without port matches; login_throttle pruned
  hourly (active locks preserved); admin cannot mint API keys
  for nonexistent/inactive owners when the users table shares
  the DB; AuthConfig/EmailOtp numeric config range-checked
  (secret >= 32); admin self-reset MFA guesses go through the
  attempt gate. Data: hidden unique column never named to
  members; `contains` needle capped like search; zip file/dir
  collisions and >255-byte components refused as typed
  UnsafeArchiveError at upload validation, residual extract
  OSError wrapped as StorageError.

## Wave 27 — Audit5 Lows batch 2 + Audit4 board Lows (Task 212, 2026-12-28)

### Security
- Audit5 platform Lows L1-L11 fixed: bounded webhook attempt-thread
  pool (abandoned threads keep their slot, counts exposed),
  poisoned stored webhook rows isolated with stored-config
  revalidation, strict signature secret/header validation (no
  TypeError on non-ASCII), hook unregister cancels queued events,
  generator events/tables materialised bounded, queued rows
  deep-copied, closed realtime subscriptions discard queued events,
  report retention validation, board unavailable (not crash) on
  invalid UTF-8/huge amounts, encrypted-backup KDF caps + decrypt
  size cap, verify_backup CRC wrapped as TamperedBackupError,
  backup_copy keep exact, jobs symlink-alias lock refused.
- Audit4 board/public-docs Lows L1-L8 fixed: attempt monotonicity
  with verdicts only after ASSIGNED/DELIVERED, ever-rejected/
  ever-blocked API counts, ledger field allowlist + key scanning +
  date sanity, separate public rate buckets, docs ETag/304, probe
  budget + 405 Allow, encoded/double-slash doc shapes refused,
  Content-Disposition attachment, board 60s refresh + fetched-at +
  dashed denominator until load. Ever-counts are API-only;
  dashboard surfacing is a follow-up.

## Wave 27 — Audit5 final re-audit (Task 213, 2026-12-28)

### Security
- Audit5 final re-audit (`docs/audits/AUDIT5-FINAL-REAUDIT.md`):
  snapshot before the Low fixes landed; canonical v22 still carried
  16 Medium / 22 Low open, Medium fix branches verified 16/16.
  Mediums merged in canonical v23; Lows merged here in v24.

## Wave 27 — load v5 (Task 216, 2026-12-28)

### Tests
- Load v5 on canonical v22 (`tools/load-v5/`): 4,078/4,078
  requests ok, 0 errors, zero 5xx on an overloaded shared VM
  (absolute numbers not quotable). New board/public-docs and
  reference-picker phases measured; Audit5 fixes were branches at
  measurement time, so merged-tree re-measurement is still owed
  if they touch load paths.

## Wave 27 — templates (Task 214, 2026-12-28)

### Added

- Laundry (6 tables) and car-wash (6 tables) templates
  (Task 214) with real `restrict` relations, fake labelled seed
  data and Hindi guides — twenty-four templates total.
  Neither has a customer table: jobs are identified by code only,
  no customer name, phone, address or vehicle number by design;
  supplier phone, materials and jobs stay admin-only, and neither
  template performs the wash or sends reminders.

## Wave 27 — Weekly 2026-W52 final prep (Task 215, 2026-12-28)

### Changed

- Weekly report 2026-W52 (2026-12-21 to 2026-12-27 IST) final
  prep: regenerated from the canonical v22 ledger/open-books and
  verified byte-identical to the report already in the tree
  (board 174/10,000, 0 users, revenue ₹0, cost ₹0 — zeros shown
  as zeros, no income promised). This is prep, not the final
  published report: Wave 26 Tasks 203–208 passed with boss-ledger
  date 2026-12-27 and are not yet in the machine ledger, so the
  final W52 report must be regenerated after merge v23 appends
  them, with their real dates. Late generation is recorded as
  late; nothing is hand-edited or backdated.
  Final regeneration happened at the Task 217 merge into canonical
  v24 (2026-12-28): `public/reports/2026-W52.md` now folds Wave 26
  Tasks 203–208 with their real dates (+185 PASS this week, zeros
  unchanged). Wave 27 verdicts dated 2026-12-28 belong to 2026-W53.

## Wave 26 — Audit5 auth Mediums (Task 203, 2026-12-27)

### Security
- A5-M1: API-key `ttl_seconds`/`expires_at` must be finite (NaN was
  stored as NULL = never expires, bypassing the member cap);
  `NaN`/`Infinity` JSON constants refused at parse time.
- A5-M2: wrong MFA guesses now count per account across challenges
  and IPs (shared gate with disable/regenerate); 5 wrong guesses
  lock MFA guessing for the lockout window while password login
  still reaches step 2. Admin self-reset uses the same gate (L8);
  Unicode-digit codes are refused and counted (L1).
- A5-M3: MFA login, enrol-confirm, disable/regenerate, admin
  self-reset and email-OTP issue/verify run under
  `BEGIN IMMEDIATE` with CAS updates, so two instances on one DB
  cannot both spend one challenge/code.

## Wave 26 — Audit5 data Mediums (Task 204, 2026-12-27)

### Security
- search_hi owner-partitioned: the folded shadow carries
  `owner_id` (migration + backfill for pre-fix databases) and
  owner-scoped actors scan only their own partition instead of
  the global FTS postings (work/timing oracle over other owners).
- CSV import caps during streaming iteration: shape-error and
  blank-line floods hit the 10,000-row cap without materialising
  millions of rows/error dicts; preview error storage bounded.
- Storage CSV validation streams (direct + zip-inner), inner CSV
  byte-capped at the direct-upload cap, and the upload jail now
  uses the exact shared `cell_is_formula` export predicate
  (incl. `|` and form-feed/NBSP/BOM/control prefixes).
- API-key CSV import (preview + execute) requires read scope on
  mapped reference target tables.

## Wave 26 — Audit5 platform Mediums (Task 205, 2026-12-27)

### Security
- Platform Mediums M1-M8 fixed: `./` restore_path bypass refused,
  public docs byte-compared to regeneration, jobs stored rows
  revalidated/clamped, webhook header-trickle deadline shutdown,
  stale sending dropped on narrowing, NAT64 local-use refused,
  backup database restore_path match required, create_backup
  regular-files-only + hash-while-write + output guard.

## Wave 26 — Audit5 re-audit (Task 206, 2026-12-27)

### Security
- Audit5 re-audit (`docs/audits/AUDIT5-REAUDIT.md`): snapshot
  before the fix branches landed; canonical v21 still carried
  all 16 Medium / 22 Low open. Tasks 203-205 fixes are merged
  in canonical v23; Audit5 Lows remain open (Wave 27).

## Wave 26 — templates (Task 207, 2026-12-27)

### Added

- Optical-safe (6 tables) and printing-press (6 tables) templates
  (Task 207) with real `restrict` relations, fake labelled seed
  data and Hindi guides — twenty-two templates total.
  Optical-safe has no customer table and no eye prescription or
  medical record by design; lab jobs are identified by code only,
  supplier phone, stock and jobs stay admin-only, and the template
  does not perform eye tests. Printing-press records jobs by code
  only: no customer name, phone or print file/content record by
  design; supplier phone, materials and jobs stay admin-only, and
  the template does not print.

## Wave 26 — CI flaky reader-pool test (Task 208, 2026-12-27)

### Fixed
- Test-only: `test_close_wakes_queued_readers_with_refusal` waited
  only for `_reader_count == cap`, which proves reader slots were
  reserved, not that holders were inside their snapshots (checkout
  connects outside the gate). On loaded CI `close()` could start
  while a holder was still connecting; that holder then correctly
  refused with "table API is closed" and landed in the test's
  `errors` list (Wave 25 clean-clone flake). The test now waits
  until every holder is provably inside its snapshot with its
  reader registered before queueing waiters, and asserts the four
  queued refusals carry the exact closed message. No product code
  changed, no check weakened.

## Wave 25 — Audit5 (Task 195, 2026-12-27)

### Security
- Audit5 (`docs/audits/AUDIT5.md`): 0 Critical, 0 High,
  16 Medium, 22 Low on canonical v20. Audit4 High verified
  closed canonical (SDK redirect probe clean). Mediums include
  restore-path bypass, member API key never expiring on NaN ttl,
  MFA/OTP guessing and multi-instance races, CSV/search/storage
  blowup shapes, public-docs marker-only verification, jobs
  revalidation, webhook deadline residuals and NAT64 SSRF shape.
  Fixes landed in Wave 26 (Tasks 203–205) and are merged in
  canonical v23; Audit5 Lows remain open.

## Wave 25 — board ledger pagination (Task 196, 2026-12-27)

### Added

- Rendered ledger pagination (Task 196): the `#/ledger` view now
  renders 50 units per page (one table row / list item / other
  block = one unit) instead of the whole document at once, with
  first/previous/next/last controls above and below, Hindi-first
  trilingual strings, the table header repeated on every page, and
  the page in the hash route (`#/ledger/<doc>/<page>`, remembered
  per document, out-of-range pages clamp). Single-page documents
  hide the pager. Raw markdown links and the Task 192 DOM-safety
  contract are unchanged; the fetch/parse caps still apply, so a
  document past the cap still shows the truncation note.

## Wave 25 — templates (Task 197, 2026-12-27)

### Added

- Mobile-recharge-shop (6 tables) and courier-safe (6 tables)
  templates (Task 197) with real `restrict` relations, fake
  labelled seed data and Hindi guides — twenty templates total.
  Mobile-recharge-shop has no customer table and no customer
  mobile number, OTP, PIN, bank or money-transfer record by
  design; distributor phone, operator balances and daily counter
  totals stay admin-only, and the template does not perform
  recharges. Courier-safe records bookings by code and destination
  city only: no sender/receiver name, phone, address, parcel
  contents, declared value or COD record by design; partner phone,
  bookings and tracking stay admin-only, and the template does not
  book couriers.

## Wave 25 — Hindi guides 25–28 (Task 198, 2026-12-27)

### Added
- Hindi guides 25–28 (board/ledger, SDK redirect safety,
  templates, audit transparency) with honest limits; claim
  check clean.

## Wave 25 — browser QA3 (Task 199, 2026-12-27)

### Tests
- Headless-Chromium click-through of the rendered ledger view
  33/33 (`tools/browser-qa/qa_browser3.py`), including a
  tampered-doc script-injection probe rendered inert. No
  product bug found. Real phone/screen-reader still owed.

## Wave 25 — gate re-check (Task 200, 2026-12-27)

### Known issues
- Gate re-check (`docs/audits/GATE-RECHECK-task200.md`):
  Task 100 criteria 16 PASS / 8 OPEN (was 10/14); launch still
  BLOCKED, no fake pass. Git-history scan 9/9 commits clean.
  Open: boss clean-clone of final tree, phone/screen-reader,
  tag, conduct route, launch decision, IP India check,
  dedicated contact email.

## Wave 24 — Audit4 Lows batch 1 (Task 187, 2026-12-27)

### Security
- Webhook/reports/force Lows L1–L9 fixed: unicode-dot host refusal
  (+ documentation prefixes), masked-URL PATCH refusal,
  create-disabled honoured at insert, denied attempts audit-logged
  (actor/reason only), report run-now dedupe + `report_manage`
  rate + outbox retention prune, picker labels capped at 200 chars
  (+ `reference_options` rate), bidi/zero-width webhook names
  refused, admin force-delete impact preview
  (`GET .../rows/{id}/force-preview`, dashboard confirm shows
  counts), stored report JSON schema-rebuilt on read with
  regenerated Hindi text. Board/public-docs Lows remain open.

## Wave 24 — Audit4 SDK Lows batch 2 (Task 188, 2026-12-27)

### Security
- Audit4 SDK Lows L1-L12 addressed across JS/Python/Dart/Go/PHP
  (Ruby parity is Task 190): filter-column grammar validation,
  explicit API-key route allowlist (JS/Python) and exact scope docs
  (server legitimately honours scoped keys on table-admin routes, so
  scope was documented, not narrowed), MFA challenge redaction in
  default serialization, JS server `details` dropped and server
  messages documented as untrusted text, `setup()` clears stale
  auth, JS per-call opts cannot override body/headers or inject auth
  headers, repeating-cursor pagination errors, export filename
  sanitisation, Go client-state fixes, Dart/PHP SSE requires
  200 + text/event-stream, PHP CRLF header rejection, strict
  type validation. Dart/Go/PHP compile still owed (no runtimes).

## Wave 24 — Audit4 final re-audit (Task 189, 2026-12-27)

### Security
- Final re-audit snapshot (`docs/audits/AUDIT4-FINAL-REAUDIT.md`):
  on canonical v19 the Audit4 High + 16 Mediums were still open
  while their fixes were verified in boss-PASS branches 179–182
  (merged canonical in v20); 29 Lows were open at snapshot time,
  before Tasks 187–188/190 landed in this tree. Board/public-docs
  Lows remain open.

## Wave 24 — Ruby SDK Mediums parity (Task 190, 2026-12-27)

### Security

- Ruby SDK Audit4 Mediums M1–M6 parity (Task 190, mirroring
  Task 182): API key cleared on logout/MFA-required login with
  `set_api_key`/`clear_api_key`/`set_session_token`; session-only
  cookie jar stored only from 2xx (Expires/Max-Age/Path/Secure/
  Domain/`__Host-` honoured, one canonical cookie sent);
  origin-only `base_url`, plain http loopback-only, userinfo
  never echoed; SSE `retry:` clamped 250–30000 ms; `timeout:`
  is an overall connect+headers+body deadline; response bodies
  capped at 16 MiB and one SSE line/event at 1 MiB. Ruby
  compile/run still owed (no Ruby on build machine); conformance
  harness static + live-shape only. Nothing published.

## Wave 24 — templates (Task 191, 2026-12-27)

### Added

- Jewellery-safe (6 tables) and hardware-store (6 tables) templates
  (Task 191) with real `restrict` relations, fake labelled seed
  data and Hindi guides — eighteen templates total. Jewellery-safe
  is own-stock operations only (designs, suppliers, own stock,
  moves, daily counter totals): no customer table and no customer
  gold custody/repair/old-gold/pawn record by design, and nothing
  public. Hardware customers/orders/stock cost stay admin-only;
  no address, card or bank columns.

## Wave 24 — board rendered ledger view (Task 192, 2026-12-27)

### Added

- Rendered ledger view (Task 192): board links now open `#/ledger`
  (also `#/ledger/board`, `#/ledger/books`), which renders the same
  generated LEDGER/BOARD/OPEN-BOOKS documents inside the dashboard
  instead of raw markdown. Safe markdown subset (headings, tables,
  lists, quotes, code, emphasis, allowlisted links) built only with
  `createElement` + `textContent`: raw HTML stays literal text,
  images never load, unsafe link schemes stay plain text. Raw
  markdown links remain on the board and in the view. Hindi-first,
  trilingual strings; truncation is announced, never silent.

## Wave 23 — Audit4 fixes, re-audit, templates (Tasks 177–184, 2026-12-27)

Ledger after Wave 23: 162/10,000 passed, 1 BLOCKED (Task 100).
Tasks 177 (merge v19) and 178 (clean-clone) uncounted. Repo LIVE:
https://github.com/Kunal650/gharbase — CI green. Branches merged
into canonical v20 at Task 185 (Wave 24, uncounted). **Still no
tag, no GitHub Release, no package published**; users 0,
revenue ₹0, cost ₹0.

### Security

- Audit4 High fixed (Task 179): no SDK follows redirects; every
  300–399 response is a typed `redirect_refused` error and 3xx
  cookies are never stored, in JS, Python, Dart, Go, PHP and Ruby.
  Dart/Go/PHP/Ruby compile/run still owed (no runtimes locally).
- Audit4 board/public-docs Mediums fixed (Task 180): public docs
  served only when verified against the live board fold, symlink/
  FIFO/oversized refusal, content-hash cache, no raw entry ids in
  public errors, bounded scanner regexes.
- Audit4 webhook Mediums fixed (Task 181): per-attempt delivery
  deadline, bounded delete amplification, 32 MiB outbox byte cap,
  config narrowing revokes pending deliveries.
- Audit4 SDK Mediums fixed (Task 182): API key cleared on logout
  and MFA-pending login, strict cookie jar, bare-origin base URL
  validation, SSE retry clamp, timeout bounds the body, 16 MiB
  response / 1 MiB SSE caps. Ruby parity is Wave 24 work.
- Audit4 re-audit (Task 183): snapshot state per finding; fixes
  above were branch-proven then, canonical from this merge.

### Added

- Pharmacy-safe and bakery templates (Task 184): sixteen
  templates total, validator 16/16. Pharmacy-safe is shop
  operations only — no customer, prescription or medical data;
  bakery customers/orders admin-only.

## Wave 22 — Audit4, Ruby SDK, templates, browser QA2, contributor, release pack (Tasks 169–176, 2026-12-27)

Ledger after Wave 22: 156/10,000 passed, 1 BLOCKED (Task 100).
Tasks 169 (merge v18) and 170 (clean-clone) uncounted. Repo LIVE:
https://github.com/Kunal650/gharbase — CI green. Branches merged
into canonical v19 at Task 177 (Wave 23, uncounted). **Still no
tag, no GitHub Release, no package published**; version labels
unchanged (app `0.3.0`, JS/Python `0.2.0`, Dart/Go `0.1.0`).

### Added

- Ruby SDK (Task 172): `sdk/ruby/` stdlib only, zero gems,
  conformance 107/107; Ruby compile/run owed (no Ruby on build
  machine). Nothing published to RubyGems.
- Library + tuition-home templates (Task 173): 14 templates total,
  validator 14/14; reading history and student data admin-only, no
  DOB/address/Aadhaar/marks/health columns.
- Browser QA2 (Task 174): headless Chromium MFA/files/backup/keys/
  board click-through, 44/44, no product bug
  (`tools/browser-qa/qa_browser2.py`); phone/screen-reader owed.
- Contributor onboarding v2 (Task 175): real clone URL, good-first
  issues refreshed from real gaps; no GitHub issue filed by task.
- Release pack final (Task 176): notes synced, tag gate
  `docs/TAG-CHECKLIST-v0.3.0.md`; IP India check, contact emails,
  clean-clone of final tree, phone/screen-reader, Task 100 re-run
  and launch decision remain open, so v0.3.0 is not tagged.

### Security

- Audit4 (Task 171): 0 Critical / 1 High / 17 Medium / 29 Low
  (`docs/audits/AUDIT4.md`). High: SDK redirects can leak session
  cookie/CSRF cross-origin — fix is Wave 23 work, not yet fixed in
  this tree. Canonical server surfaces: no Critical/High.

## Wave 21 — CI hardening, repo docs, PHP SDK, templates, board UI, browser QA (Tasks 161–168, 2026-12-27)

Ledger after Wave 21: 150/10,000 passed, 1 BLOCKED (Task 100).
Tasks 161 (merge v17) and 162 (clean-clone) uncounted. Repo LIVE:
https://github.com/Kunal650/gharbase — CI green. Branches merged
into canonical v18 at Task 169 (Wave 22, uncounted).

### Added

- PHP SDK (Task 165): `sdk/php/` PHP 8.0+ stdlib only, zero
  Composer deps, conformance 106/106; PHP compile/run owed (no
  PHP on build machine).
- Gym + repair-shop templates (Task 166): 12 templates total,
  validator 12/12, no health/device-password/IMEI columns.
- Board page polish (Task 167): running/rework/rejected/blocked
  cards beside PASS, net card, progress bars, ledger/board/
  open-books links via fixed allowlist route.
- Browser click-through QA (Task 168): headless Chromium, real
  clicks/typing, 35/35, no product bug (`tools/browser-qa/`);
  phone/screen-reader test still owed.

### Changed

- Repo-live docs sync (Task 164): private vulnerability reporting
  named as security route, issue-template config, launch-gate
  boxes ticked only where verified; IP India check, dedicated
  contact email, phone/screen-reader still owed.

### Fixed

- CI flaky hardening (Task 163): timing-sensitive tests made
  deterministic (event proofs, state polling, longer drain
  deadlines) without weakening any check; test-only.

## Wave 20 — load v4, force UI, Go SDK, templates, demo pack (Tasks 153–160, 2026-12-27)

Ledger after Wave 20: 144/10,000 passed, 1 BLOCKED (Task 100).
Tasks 153 (merge v16), 154 (clean-clone) and 160 (weekly draft)
uncounted. Repo LIVE: https://github.com/Kunal650/gharbase.
Branches merged into canonical v17 at Task 161 (Wave 21, uncounted).

### Added

- Load v4 (Task 155): merged fix interactions proven, zero 5xx shape
  (`tools/load-v4/`).
- Force-delete UI (Task 156): admin-only Hindi-first button, two
  confirmations, audit facts in response/flash.
- Go SDK (Task 157): stdlib-only client, conformance 104/104;
  compile/`go test` owed (no Go toolchain on build machine).
- Restaurant-dhaba + tailor templates (Task 158): 10 templates total,
  validator 10/10, sensitive columns absent.
- Hindi demo video pack (Task 159): scripts/shot list/captions in
  `docs/demo-video/`, honest claims only, nothing uploaded.

## Wave 19 — load v3, restrict M10, dashboard UIs, Dart SDK, templates (Tasks 145–152, 2026-12-27)

Ledger after Wave 19: 139/10,000 passed, 1 BLOCKED (Task 100).
Tasks 145 (merge v15) and 146 (clean-clone v14) were uncounted
routine-merge/verification work. Branches below merged into
canonical v16 at Task 153 (Wave 20, uncounted). Nothing published.

### Added

- Webhook admin UI (Task 149): Hindi-first dashboard page (admin
  only) over the Task 117 API — list with counts, create/edit,
  disable/enable, test ping, rotate-secret, delete, recent
  deliveries (metadata only). Signing secret shown exactly once;
  SSRF/private-address refusals surface the server's Hindi message;
  a masked query token is never shown or overwritten by an edit.
  Live QA with fake transport only — no external call.
- Reports viewer UI (Task 150): structured aggregate cards,
  clickable history, .txt download, refresh, bounded run-now
  polling, weekday only for weekly cadence. Aggregates-only
  privacy wording next to the viewer; schedule form already
  existed (Task 118) and was not rebuilt.
- Dart SDK (Task 151): zero-dependency `sdk/dart/` (dart:io) —
  auth/MFA second step, table CRUD + typed filters, Hindi
  `search_hi`, reference options, raw-body files, SSE realtime,
  CSV import/export, webhook admin, Hindi-first errors. Honest
  limit: Dart was not on the build machine, so compilation is
  NOT proven; conformance proves wire shapes live (102 checks).
  Not published to pub.dev; `dart:io` does not run on web.
- Coaching institute (7 tables) and salon (5 tables) templates
  (Task 152) with real `restrict` relations, fake labelled seed
  data and Hindi guides. Contact/fees/appointments/bills are
  admin-only; only course and price lists are public. Validator
  8/8; all eight templates coexist in one database.

### Security

- Audit3 M10 restrict oracle (Task 148): member refusal stays
  generic (no table, row, owner or count); the residual existence
  oracle is documented as accepted because integrity forbids
  dangling references. Admin `DELETE .../rows/<id>?force=1`
  nullifies nullable restrict references in one transaction,
  audited as `row.force_delete`; required references refuse force
  with admin-only per-table counts; nothing cascade-deletes
  silently. Members and API keys cannot force.

### Known issues

- Load v3 (Task 147, script/report/results in `tools/load-v3/`):
  Wave 18 fix shapes proven per branch (fd delta 0, indexed
  `search_hi` zero timeouts at x25, Nagle floor gone, webhook
  drain clean) on a loaded shared box — absolutes not quotable.
  A merged-tree re-run is still owed (Wave 20 Task 155).
- Clean-clone v14 (Task 146, uncounted): stranger flow 39/39,
  verify block 19/19, Audit3 H1 probe PASS in canonical tree.

## Wave 18 — Audit3 closure, load-v2 fixes, pilot demo (Tasks 137–144, 2026-12-27)

Ledger after Wave 18: 133/10,000 passed, 1 BLOCKED (Task 100).
Tasks 137 (merge v14) and 143 (clean-clone v13) were uncounted
routine-merge/verification work. Branches below merged into
canonical v15 at Task 145 (Wave 19, uncounted). Nothing published.

### Security

- Audit3 closure re-audit (Task 138): High FIXED in canonical v13
  by live probe (CLI backup ships no OTP state; a used OTP stays
  dead across restore), 10 Medium fixed / 2 partial (restrict
  cross-owner reference still blocks delete; `search_hi` perf,
  fixed in Task 140 below), Low 25/27.

### Fixed

- Fresh-connection fd leak (Task 139, found by load v2): bounded
  WAL reader pool (cap 16) replaces per-thread readers retained
  forever; probe fd delta +400 -> +0. Excess reads queue; no
  queue timeout (documented limit).
- `search_hi` performance (Task 140): folded shadow + FTS5 trigram
  index on searchable columns with exact verification; bench shape
  single-query p50 1,481 ms -> 6.8 ms and x25 36.4 s -> 391 ms on
  a loaded shared box (absolutes not quotable); DB +45% on the
  bench seed, stated. Hidden/`searchable: false` columns keep a
  folded scan.
- Nagle keep-alive floor (Task 141): handler sets
  `disable_nagle_algorithm = True` (TCP_NODELAY per accepted
  connection); ~98 ms p50 floor measured 0.5-3 ms p50 after on
  the same shared box; regression-tested.
- Webhook retry audit entries were silently lost (Task 142, found
  by load v2): `retry` is now a first-class audit result (Hindi:
  दोबारा कोशिश होगी), every delivery outcome is audited, and a
  failed audit write is logged loudly instead of swallowed.
  Fake-transport tests only; no external call.
- Pilot demo refresh (Task 144): 12-minute Hindi demo on v13
  truth (Hindi search, relation picker, MFA, backup warnings),
  timed rehearsal all segments PASS; guide 06 recovery-code
  contradiction corrected (no recovery code survives restore).
- Clean-clone v13 (Task 143, uncounted): stranger flow 39/39,
  verify block 19/19, Audit3 H1 probe PASS in canonical tree.

## Wave 17 — SDK, templates v2, Hindi docs, fuzzing, load v2 (Tasks 129–136, 2026-12-27)

Ledger after Wave 17: 127/10,000 passed, 1 BLOCKED (Task 100).
Tasks 129 (merge v13) and 131 (clean-clone v12) were uncounted
verification/routine-merge work. Branches below merged into
canonical v14 at Task 137 (Wave 18, uncounted). Nothing published.

### Added

- SDK new surfaces (Task 132): JS + Python reference options,
  `search_hi`, CSV preview/import/export, webhook admin; live
  conformance Python 83/83, JS 82/82; webhook test-delivery
  unit-tested only (no external call).
- Templates v2 (Task 133): all six templates with real `restrict`
  relations, sensitive columns rejected by validator, pilot loader
  schema-order; validator 6/6.
- Hindi docs refresh (Task 134): 24 guides, claims 0/90; the
  guide-19 H1 warning added there is removed in v14 because the
  Task 122 fix is in this tree (CLI/app/scheduled/encrypted all
  exclude OTP state).
- Fuzzing harness (Task 135): stdlib seeded fuzzing; found and
  fixed nested-JSON `RecursionError` HTTP 500; 14,000 runs,
  0 crashes after fix.
- Load test v2 (Task 136): plateau shape, zero errors to x50;
  fresh-connection fd leak, `search_hi` collapse, Nagle floor and
  webhook retry-audit bug found — fixes assigned Wave 18.
- Re-audit on v12 (Task 130) honestly recorded Audit3 open there;
  closure re-audit on v13+ is Task 138.

## Wave 16 — Audit3 fixes (Tasks 121–128, 2026-12-27)

Ledger after Wave 16: 121/10,000 passed, 1 BLOCKED (Task 100).
Task 121 merge v12 was uncounted (routine-merge rule). Audit3 fix
branches merged into canonical v13 at Task 129 (Wave 17, uncounted).

### Security

- Audit3 H1 fixed (Task 122): one shared backup-exclude source;
  CLI/app/scheduled/encrypted backups all exclude `email.db` +
  `outbox/` OTP state, restore ignores it in old archives, and a
  used OTP stays dead across backup/restore (regression-tested).
- MFA (Task 123): admin reset requires password step-up (self-reset
  also a valid MFA/recovery code); no recovery code survives
  restore, Hindi warning before restore.
- SMTP/OTP (Task 124): TLS certificate+hostname verified, flags
  fail closed, credentials refused without TLS; OTP issue no
  longer holds the lock across the network send.
- CSV/retention (Task 125): tab/pipe formula jail; scheduled
  pruning never touches manual/safety backups.
- Branch Mediums (Task 126): hooks dispatch off the request
  thread, reference-options API-key target scope, set_null
  audited + SSE, `search_hi` caps/rate limit.
- Lows (Task 127): 25 of 27 fixed, limits documented.
- Re-audit on v11 (Task 128) honestly recorded Audit3 NOT closed
  there (fixes unmerged); closure re-audit runs on v13 (Task 130).

## Wave 15 — picker, webhooks, reports, backup copy, Audit3, padding audit (Tasks 113–120, 2026-12-27)

Ledger after Wave 15: 114/10,000 passed, 1 BLOCKED (Task 100),
after the Task 120 padding-audit correction below. Nothing
published. Features below were boss-verified in their branches and
merged into canonical v12 at Task 121 (Wave 16, uncounted routine
merge). Hindi guides renumbered at merge (hooks keeps 21, webhooks
22, scheduled reports 23, backup copy 24).

### Added

- Merge v11 (Task 113, boss verified): canonical repo 216 files,
  generated board 111/10,000 (pre-decount), app tests 542/542.
- Task 116: Hindi-first reference picker in the dashboard row form —
  search by name/id, label + `(#id)` list, clear choice, current
  value kept across search/edit/language switch. The
  `reference-options` API gained `q` (literal substring over the
  visible label/id only; hidden columns never searched) and
  `selected` (pins the current value only if the actor may see it).
### Added

- SSRF-safe webhook outbox (Task 117): admin-configured HTTPS-only
  endpoints (port 443, no userinfo/fragment, private/local/metadata
  addresses refused by name, number and DNS answer), pinned-IP
  delivery with TLS hostname verification (DNS rebinding cannot swap
  the target), redirects never followed, HMAC-SHA256 signed payloads
  (`t=…,v1=…`, secret shown once and derived, never stored),
  configured-fields-only row data with hidden columns stripped,
  persistent outbox with bounded retry/backoff, dead-delivery
  auto-disable, audit without URL query/payload/secret.
  `webhooks.db` is excluded from backups and ignored on restore —
  endpoints must be re-created after restore, like API keys.
  Hindi guide `docs/hi/22-webhooks.md`. No dashboard UI yet;
  admin API only. Tests use a fake transport/resolver — no real
  external call in the suite.
### Added

- Scheduled Hindi summary reports (Task 118): admin-only daily/weekly
  aggregate report (per-table total/new/changed rows, user/file
  counts, job health, backup status) built by a persisted schedule
  job, shown in a Hindi-first dashboard Reports page and optionally
  copied to the local outbox as `.eml`. Aggregates only by
  construction — no row contents, hidden-column names, emails, file
  names or owner ids — and never sent over SMTP by itself. Reports
  live in `<data>/reports/` (0600, retention-pruned) and are excluded
  from backups as regenerable. Hindi guide:
  `docs/hi/23-scheduled-reports.md`.
- Added `gharbase backup-copy`: copy a backup to an operator-chosen
  second folder (USB/second disk) with SHA-256 verification after
  copy, retention of the newest N copies, Hindi failure messages,
  symlink refusal, and no overwrite of a different file. The source
  backup is never deleted. Hindi guide `docs/hi/24-backup-copy.md`.

### Security / audit

- Audit3 (Task 114): 0 Critical, 1 High, 12 Medium, 27 Low. The
  High: the documented CLI backup includes `email.db` + `outbox/`
  with a live OTP readable, and restore can resurrect a used OTP.
  App/scheduled backups exclude correctly. Launch and the Task 100
  gate stay BLOCKED until this is fixed in the canonical tree with
  a regression test (Wave 16). Audit2's two Highs held.

### Fixed / corrected

- Clean-clone rehearsal on v10 (Task 115) found the stale board
  test again (506/509); the board test now derives its totals from
  the shipped ledger instead of hardcoding them (Task 121).
- Padding audit (Task 120): Tasks 58, 82, 84, 104 and 107
  de-counted as repeat verification / generated-draft / micro-split
  meta work, recorded as CORRECTION entries that move the board
  down. Routine merges are uncounted from Wave 16.

### Known issues

- Task 100 gate remains BLOCKED (10/24); launch gate NOT passed.
  Real phone/screen-reader tests and first GitHub Actions run
  still owed.

## Wave 14 — hooks, relations, Hindi search, D-0010 (Tasks 105–112, 2026-12-27)

Ledger after Wave 14: 111/10,000 passed, 1 BLOCKED (Task 100).
Nothing published. Features below were boss-verified in their
branches and merged into canonical v11 at Task 113 (Wave 15).

### Added

- Safe hooks (Task 109, `gharbase/hooks.py`): operator-code-only
  registration of Python functions for `row.created` /
  `row.updated` / `row.deleted`, after-commit, failure-isolated,
  per-hook timeout with zombie visibility, recursion guard, audit
  without row contents, Hindi guide `docs/hi/21-hooks.md`. No HTTP
  route, dashboard field or database row can supply hook code; no
  eval/shell/user code upload. Hooks cannot veto or mutate writes.
- Relations/foreign keys (Task 110): `reference` column type with
  target table, `restrict` delete default (`set_null` optional, no
  cascade), visibility-checked linking with no id-probing oracle,
  reference-options API, Hindi dashboard labels.
- Hindi-aware search (Task 111): opt-in `search_hi` operator +
  dashboard mode "हिंदी समझकर खोजें" — synonym groups
  (किताब=पुस्तक), Hinglish dictionary, nukta/chandrabindu/
  Devanagari-digit fold (किला=क़िला only in this mode), stemming
  lite. Exact `contains`/`search` unchanged and test-pinned;
  owner isolation unchanged. Limits: small dictionary, no general
  transliteration, no typo tolerance, no ranking, folded LIKE scan.

### Fixed

- Stale board-test expectations from merge v9 (501/502, found by
  Task 106 clean-clone rehearsal) synced to the generated board in
  canonical v11; no check weakened.
- Decision D-0010 (canonical assembly, explicitly not a launch
  decision) appended to the hash-chained decision log (Task 107).

### Known issues

- Task 100 gate remains BLOCKED (10/24); launch gate NOT passed.
  Real phone/screen-reader tests and first GitHub Actions run
  still owed. Audit3 scope prepared (Task 112); hooks are its top
  risk surface.

## [0.3.0] — label applied, NOT released (Wave 11, 2026-12-27)

- App version `0.2.0` → `0.3.0`, single source in
  `gharbase/__init__.py` (Task 83); backup `module_version` derives
  from it (Task 68), so manifests say `0.3.0` with no second label.
- SDKs `0.1.0` → `0.2.0`: JS in `sdk/js/package.json`, Python in
  `gharbase_sdk/client.py` with `pyproject.toml` reading it
  dynamically. Release pairing: server `0.3.0` with SDKs `0.2.0`.
- Canonical v10 (Task 105, Wave 14) merges the Wave 13 branches
  into v9: generated board **103 / 10,000 · 0 users · Revenue ₹0 ·
  Cost ₹0**, with Task 100 recorded BLOCKED. No tag, no release,
  nothing published or pushed.

## Wave 13 — MFA UI, SDK MFA, CSV export, gate BLOCKED (Tasks 97–104, 2026-12-27)

Ledger after Wave 13: 103/10,000 passed, 1 BLOCKED. Nothing
published. Features below were boss-verified in their branches and
merged into canonical v10 at Task 105.

### Added

- MFA dashboard UI (Task 101): Hindi-first सुरक्षा page — enrol
  (secret + otpauth URI shown once, no QR claimed), confirm,
  recovery codes shown once, disable/regenerate with password +
  code and confirm dialogs, admin reset list (self-reset logs the
  admin out honestly), and the login second step (challenge token
  in memory only, never persisted; password field cleared).
  Secret/codes are never kept in JS state and are cleared on
  hide/confirm/logout. Merged as a union with the Task 91
  account-security cards on the same page.
- SDK MFA second step (Task 102): JS + Python SDK `login()` raises
  typed `MfaRequiredError` (challenge token + expiry, stale local
  auth cleared, no session) for MFA accounts, with
  `completeMfaLogin()` / `complete_mfa_login()` and one-call
  code/code-provider options. Wrong code is `mfa_invalid`, still
  no session; no bypass, no SDK enrol helper.
- CSV export (Task 103): `GET /api/v1/tables/<name>/export.csv` +
  dashboard download card, same actor/read path as JSON export
  (permissions, owner-only, hidden columns identical), every cell
  formula-safe via the Task 95 contract, 10,000-row/16 MiB caps
  surfaced in headers, audit log and Hindi UI — never a silently
  short file.

### Fixed

- Gate docs (Task 98): SECURITY.md/README stale audit claims
  corrected (both internal audits stated, Audit2 fixes merged in
  v7, 2 Low partials documented); decision D-0010 drafted, not
  logged; launch-gate boxes unchanged (20/34, NOT passed).
- Final QA (Task 99): clean-clone + real-browser 15/15 on v8;
  F1 logout-button-visible bug proven fixed.

### Known issues

- **Task 100 public MVP demo gate: BLOCKED** (10 of 24 criteria
  passed). Open: Kunal650 identity live verify, IP India trademark
  check, dedicated email + private vulnerability reporting, public
  repo, first push/Actions run, tag, launch decision. Recorded in
  the ledger as BLOCKED, not counted as passed.
- Weekly Report W53 is a generated draft (Task 104); final report
  generates Monday 2027-01-04, never hand-edited.

## Wave 12 — MFA, email/OTP, preview, CSV, gate audit (Tasks 89–96, 2026-12-27)

Ledger after Wave 12: 96/10,000 passed. Nothing published. The
features below were boss-verified in their task branches and merged
into the canonical tree in Wave 13 Task 97 (merge v9); Hindi guides
renumbered at merge (LAN keeps 17, MFA 18, email/OTP 19, CSV 20).

### Added

- Merge v8 (Task 89, boss verified): canonical repo 195 files,
  board generated 88/10,000, version label 0.3.0, app tests 445/445.
- Account-security dashboard page (Task 91, QA 151/151): सुरक्षा
  page with change-password (warnings before the fields; sessions
  and API keys revoked), logout-everywhere, and the admin user list
  with deactivate/activate.
- TOTP MFA (Task 92, boss re-ran 22/22): RFC 4226/6238 stdlib-only,
  enrolment with recovery codes stored hashed and single-use,
  replay-proof login second step, admin reset. Honest limits: no QR
  code (text `otpauth://` URI only), and the TOTP secret is stored
  recoverably, so a stolen database or plain backup defeats MFA —
  encrypted backup is the mitigation (`docs/hi/18-mfa.md`).
- Email/OTP service (Task 93, 11/11): local outbox `.eml` transport
  by default (nothing leaves the machine), SMTP only via environment
  config and fail-closed, OTP codes hashed, expiring, single-use,
  and excluded from backups (`docs/hi/19-email-otp.md`). No HTTP
  route or dashboard page yet; no real email has been sent.
- File preview metadata (Task 94, 11/11): header-only parsing for
  images/text/CSV/PDF/ZIP, owner-only, EXIF GPS/camera data never
  read or shown, unknown facts shown as unknown, never guessed.
  No thumbnails are generated.
- CSV import (Task 95, 13/13): upload-jail first, dry-run preview
  with Hindi row errors, header mapping, all-or-nothing or
  skip-errors import, Devanagari digits accepted
  (`docs/hi/20-csv-import.md`). No `.xlsx` import.

### Known issues

- Task-100 gate audit (Task 96): 10 criteria PASS, 14 OPEN — the
  public MVP demo gate would be recorded BLOCKED today. Clean-clone
  rehearsal on v7 (Task 90) passed the stranger flow with H1/H2
  regression 19/19 in-tree; the launch gate stays NOT passed
  (owner/boss boxes remain). Real phone and screen-reader tests
  are still owed.

## Wave 11 — merge v7, version, browser test, launch pack (Tasks 81–88, 2026-12-27)

Ledger after Wave 11: 88/10,000 passed. Nothing published.

### Added

- Merge v7 (Task 81, boss verified): canonical repo 191 files,
  board generated 80/10,000, app tests 432/432. The Audit2 fixes
  (Wave 10) are merged and proven in the canonical tree — H1/H2
  regression 19/19 re-run by the boss in that tree.
- Backup schedule (Task 87, 9/9): daily/weekly automatic plain
  backups via jobs/schedules, retention of the newest N scheduled
  files only, Hindi-first dashboard controls with last/next/failure
  status. Scheduled backups are not password-encrypted on purpose:
  a stored password would defeat the encryption. Merge note
  (Task 89): scheduled retention and the Audit2 Low 19 cap are
  scoped apart — scheduled files follow the admin-chosen retention
  (1–100); other server-made backups keep the newest-20 cap.
- LAN/phone Hindi guide (Task 86, simulation 10/10):
  `docs/hi/17-lan-phone.md` — same-Wi-Fi phone access, specific-IP
  bind recommended, plain-HTTP port-forwarding forbidden.
- Launch pack (Task 88, claims 0/65): Kunal one-sitting checklist,
  12 phases in order, no invented URLs or addresses.

### Fixed

- Real-browser dashboard test (Task 85): headless Chromium
  click-through 13/13 on canonical v6; found F1 (logout button
  visible before login — `.btn` display overrode `[hidden]`) and
  F2 (tab title kept the previous language). Both fixed in the
  Task 89 merge. Real phone and screen-reader tests still owed.
- Version 0.3.0 label + changelog/release-notes sync (Task 83,
  boss verified 4/4 version tests); Weekly Report #2 draft
  generated and labelled draft (Task 84, regenerate, never
  hand-edit); clean-clone rehearsal on v6 (Task 82) recorded that
  v6 must not launch and the rehearsal must re-run on the merged
  tree.

## Wave 10 — Audit2 fixes, merged in v7 (Tasks 73–80, 2026-12-27)

Ledger after Wave 10: 80/10,000 passed. Fixes below were
boss-verified in their task branches and merged into the canonical
tree in Wave 11 Task 81 (merge v7).

### Security (Audit2, Task 69: 0 Critical / 2 High / 17 Medium / 19 Low)

- **H1 + M17 revocation (Task 73, boss re-ran 10/10):** a revoked
  or expired API key can no longer be rotated back to life (409,
  Hindi refusal), and no API key survives any restore — restoring
  an old backup cannot resurrect revoked keys. Warned in Hindi
  before restore; fresh keys are created after login.
- **H2 + M16 SSE leak (Task 74, 9/9):** realtime events are
  filtered per subscriber, so hidden columns never reach members
  even when an admin writes the row; permission flips and logout
  close established streams; per-user stream cap with an honest
  Hindi 429.
- **M1–M3 auth (Task 75, 20/20):** member API-key caps, expiry and
  rate ceilings; password-change / logout-all / deactivate routes
  (password change kills all sessions and keys); login lockout now
  locks the attacking IP, not the victim, with honest Retry-After.
- **M4/M14/M15 platform (Task 76, 8/8):** trusted-proxy mode
  refuses a non-loopback bind; HEAD responses carry no body;
  board endpoint cached and rate-limited, tamper never serves a
  stale number.
- **M5–M7 jobs/permissions (Task 77, 10/10):** write-only actors
  cannot update, delete, or receive other owners' rows; zombie
  jobs do not duplicate across close/reopen; one poisoned schedule
  row cannot block all cron.
- **M8–M13 transparency (Task 78, tools 134/134):** decision log
  hash-chained; head anchors with the claim stated honestly
  (truncation is detected only against a previously committed
  copy); ledger PASS requires assignment and a correction cannot
  create a PASS; open-books corrections can only reduce; scanner
  catches hidden PII shapes (zero-width, Devanagari digits).
- **Lows (Task 80, 21/21):** 17 of 19 fixed. Wildcard-Host pinning
  is partial (startup warning + mitigation, documented); the
  git-object history scan remains a launch-gate item.
- Merge v6 (Task 79, boss verified): canonical repo 182 files,
  board 72/10,000, app tests 354/354, dashboard QA 122/122,
  claims 0 forbidden phrases in 76 docs. Audit2 fixes were
  deliberately not in that tree; they merged in v7.

### Known issues carried out of Wave 10

- Launch gate still NOT passed: Kunal650 identity live verify
  (owner's one login step), repo name / commit author / copyright
  holder, official IP India name check, contact-route activation
  (dedicated email + private vulnerability reporting), boss
  clean-clone re-run on the merged tree, first GitHub Actions run,
  git-history scan, decision entries.

## Wave 9 — merge v5, UI, audit (Tasks 65–72, 2026-12-27)

Ledger after Wave 9: 72/10,000 passed. Nothing published.

### Added

- Encrypted-backup dashboard + CLI wiring (Task 66, 6/6):
  lost-password warning first in Hindi, wrong password never
  touches live data, password never logged, no silent plaintext
  fallback.
- Dashboard multi-term search UI (Task 67, QA 83/83): all-words
  and exact-phrase modes with a Hindi hint, including short-word
  slowness on big tables.
- School attendance, NGO donor, and clinic appointment templates
  (Task 71, validator + 6/6): fake labelled seed data; sensitive
  columns (PAN/Aadhaar, diagnosis, children's birth dates)
  deliberately absent.
- Contributor pack (Task 72): dev setup Hindi+English,
  architecture map, 10 good-first-issue drafts, PR checklist.
- Merge v5 (Task 65, boss verified): canonical repo 161 files,
  board generated 64/10,000, app tests 336/336.

### Fixed

- Backup archive no longer carries `rate.db` or lock files, old
  archives restore-ignore them safely, and backup
  `module_version` derives from the single app version (Task 68,
  6/6).
- Dashboard accessibility (Task 70): focus management, Hindi ARIA
  labels, border contrast, forced-colors support. A real
  screen-reader test is still owed; no accessibility claim is
  made until then.

### Security

- **Second security audit (Task 69): 0 Critical / 2 High /
  17 Medium / 19 Low**, report in `docs/audits/AUDIT2.md`. H1: a
  revoked API key could be rotated back to life. H2: hidden
  columns leaked to members over SSE when an admin wrote a row.
  Core defences held under red-team (IDOR, SQL injection, upload
  jail, CSRF, dashboard XSS). Fixes became Wave 10; launch was
  blocked until they close.

## Wave 8 — merge v4, search, encrypted backup (Tasks 57–64, 2026-12-27)

Ledger after Wave 8: 64/10,000 passed. Nothing published.

### Added

- Opt-in encrypted backup (Task 61, 7/7): libsodium AEAD with a
  scrypt-derived key, fail-closed, never a silent plaintext
  fallback. Plain backup stays labelled not encrypted.
  Availability depends on the machine having libsodium; where it
  is absent, encryption is refused, not faked. Lost password
  means lost backup, stated in Hindi.
- Full-text search (Task 60, 31/31): FTS5 trigram, Hindi nukta
  preserved (किला and क़िला stay different), owner isolation,
  selectivity guard; database grows about 37% with two searchable
  columns, stated in the docs.
- Dashboard API-keys and Jobs UI (Task 62, live QA 101/101): raw
  key shown once, member isolation, zombie jobs visible honestly.
- Complete Hindi docs set (Task 63): 13 Devanagari docs, every
  command live-verified, honest limits in each.
- Pilot pack (Task 64): Hindi demo script, consent, feedback,
  success criteria. Preparation only; no outreach happened.
- Merge v4 (Task 57, boss verified): canonical repo 140 files,
  board generated 56/10,000, app tests 299/299. The merge caught
  a migration crash on restored databases; fixed.

### Fixed

- Scrypt concurrency semaphore (Task 59, 8/8): at most 2 password
  checks at once, about a 64 MiB ceiling, exact rate limiting,
  honest Hindi 503 when busy; being busy never counts toward
  lockout.
- Clean-clone rehearsal on v3 (Task 58): stranger flow end to
  end, 17/17 verify and CI steps green locally. Findings G3
  (backup carried `rate.db`) and G4 (version label) were carried
  to Wave 9 and fixed in Task 68.

## Wave 7 — merge v3, performance fixes (Tasks 49–56, 2026-12-27)

Ledger after Wave 7: 56/10,000 passed. Nothing published.

### Added

- Merge v3 (Task 49, boss verified): canonical repo 125 files,
  board generated 48/10,000, keep-alive gap fixed, Devanagari
  `message_hi` present, SDK conformance Python 56/56, JS 55/55.
- Privacy page Hindi+English with a code-verified no-telemetry
  statement, generated decision log, launch gate at 19/34 ticked
  (Task 55, tools 109/109).
- Old-laptop profile (Task 56, 14/14): startup about 0.2 CPU-s,
  idle about 28 MB, works at a 96 MB memory floor, no committed
  loss on SIGKILL; disk-full now answers an honest Hindi 507
  ("Data खराब नहीं हुआ है"), background loops retry, Hindi ops
  guide added. Limit stated: a completely full disk still blocks
  reads and login (fail-closed; the message is honest).

### Fixed

- Login-stall (Task 50, 14/14): password verification moved out
  of the auth lock with in-flight reservations; rate limit stays
  exact for known and unknown accounts; session validation is
  read-only in steady state.
- Table lock split (Task 51, 7/7): WAL reader connections,
  permission flips atomic, owner isolation under concurrency.
- Indexes and cursor pagination (Task 52, 12/12): sort/search
  several times quicker in measured shape, keyset pagination
  depth-independent, contains-scan limit documented in Hindi,
  borrowed cursors cannot widen visibility.
- Upload streaming (Task 53, 9/9): no whole-file RAM, text
  validation about 12x quicker in shape, clean Hindi 413 while
  the client is still sending, jail rules unchanged.

### Security

- Remaining Wave 3 audit findings closed (Task 54, 12/12):
  M4/M9/M10 and L2–L5 fixed; L1 (unique-column oracle) documented
  with a Hindi warning as a knowing admin choice. Wave 3 audit
  findings are now all closed or honestly documented.

## Wave 6 — merge v2, transparency (Tasks 41–48, 2026-12-27)

Ledger after Wave 6: 48/10,000 passed. Nothing published.

### Added

- Merge v2 (Task 41, boss re-ran 209/209, scanner clean with
  exemptions disabled): all Wave 5 branches in one canonical repo
  (104 files). The merge found and fixed a restore-integration
  hole and restored a boss-passed storage security fix that was
  missing from every branch.
- Board wiring (Task 43, 29/29): the dashboard board is generated
  from the ledger and open-books; a corrupt or missing source
  shows unavailable with nulls, never invented numbers.
- Contact-routes pack (Task 45): private vulnerability reporting
  plus a dedicated email plan, Hindi/English reporter guidance,
  honest 7-day acknowledge wording; no address invented.
- Release pack (Task 46): this changelog, versioning policy
  (first public release `v0.3.0`, SDKs `0.2.0`), do-not-publish
  release-notes draft, Hindi upgrade guide; claim check clean.
- Weekly Report #1 (Task 48): generated from the hash-chained
  ledger and open-books, failures visible, no hand-typed numbers.

### Fixed

- Keep-alive poisoning (Task 42, 25/25): an error sent before the
  request body is read no longer poisons the connection; garbage
  requests get JSON errors, never HTML.

### Known issues recorded in Wave 6

- Load smoke (Task 47) ran on an overloaded shared VM, so its
  absolute numbers are not quotable; the shape is trusted: zero
  errors at 10–50 concurrent clients on 10k rows, throughput
  plateaus, a login burst stalled the app (fixed in Wave 7
  Task 50), rate limits exact including shared-NAT lockout.
  Honest scale: a small dukaan/school/NGO with a handful of staff
  at once; not built for hundreds of simultaneous users.
- Clean-clone rehearsal (Task 44): stranger-following-docs run
  passed, 11 doc failures found and 7 fixed; launch gate 11/30
  ticked then, still NOT passed.

## Internal milestone 0.2.0 — Wave 5 wiring (Tasks 33–40, 2026-12-27)

Ledger after Wave 5: 40/10,000 passed. Still nothing published,
pushed, or spent; no GitHub repo created; pilot not started.

### Added

- API keys, rate limiting, session idle timeout, audit log, and
  jobs persistence wired into the canonical app (Task 33, boss
  re-ran 23/23 tests). API keys are header-only and scoped; rate
  limiting runs before password verification; audit log records
  security actions; jobs survive crash recovery.
- Trusted-proxy support for HTTPS reverse proxy behind a loopback
  bind (Task 34, 40/40). Off by default; spoofed forwarded headers
  are ignored.
- Backup download route and restore UI with verify → confirm →
  safety-backup flow and a plain not-encrypted warning; server
  error messages in Hindi/Hinglish/English including Devanagari
  (Task 38, 25/25).
- Dashboard Hindi search and pagination (Task 37).
- Pilot-readiness pack: doctor check, fake-data demo, Hindi pilot
  checklist with strict no-sensitive-data rules (Task 40, 11/11).
  Pilot itself not started; users remain 0.
- CI workflow with every step proven locally, and a tree scan that
  is clean even with exemptions disabled (Task 36, boss verified).

### Fixed

- Both SDKs were effectively unusable against a live server
  (CSRF handling, cookie jar, upload format, routes, filters).
  Fixed in SDK copies against the real server; boss re-ran live
  conformance: Python 50/50, JS 49/49 (Task 35). Merged into the
  canonical tree in Wave 6 Task 41.
- 12 dashboard bugs found by live QA and fixed (Task 37, boss
  re-ran QA 72/72). A real-browser/phone click test is still owed.

### Changed

- Name decision confirmed with a qualifier: keep **GharBase** with
  its tagline, never shorten to "GBase" (Task 39). The official
  IP India trademark search is still owed (it is OTP-gated);
  registry/domain/GitHub availability remains unverified and
  nothing is registered.

### Known issues carried out of Wave 5

- Keep-alive poisoning bug in the server, found by Task 35,
  documented then; fixed in Wave 6 Task 42.
- Canonical server had no `message_hi` in errors (fixed in the
  Task 38 copy, merged in Wave 6) and no files-total field.
- Launch gate still not passed: identity under GitHub Kunal650
  verified live, official name check, contact routes
  (security + code of conduct), boss clean-clone re-run, Wave 5
  merge, and first real GitHub Actions run are all still open.
- Version label stayed `0.2.0` through all of Wave 5 despite the
  changes above — recorded as a defect in `VERSIONING.md`.

## Internal milestone 0.2.0 — Wave 4 canonical repo (Tasks 25–32, 2026-12-27)

Ledger after Wave 4: 32/10,000 passed. Nothing pushed; no GitHub
repo created.

### Added

- Canonical repo assembled locally: 69 files, one tree —
  integration app + dashboard pages merged (shell replaced), repo
  pack, Hindi docs, templates, both SDKs, ledger tooling, public
  ledger seeded through Task 24 with generated board (24/10,000 at
  assembly, 0 users, ₹0/₹0), open-books opening entry (Task 25;
  boss re-ran app tests 16/16, ledger verify OK, 24 entries,
  chain intact).
- Rate limiting + session idle timeout module (Task 27, 21/21),
  audit log module (Task 28, 23/23), jobs/cron SQLite persistence
  with crash recovery (Task 29, 17/17) — built and proven as
  modules; wiring into the app happened in Wave 5.
- HTTPS/reverse-proxy guide + Hindi suraksha (security) page
  (Task 31, claim check clean).
- Open-books + weekly-report generator (Task 32, 39/39): revenue
  ₹0, cost ₹0, users 0, hash-chained, PII blocked, board numbers
  derived, never typed.

### Fixed (security-audit findings from Task 24)

- **H3** — ledger secret scanner could be exempted by text inside
  the scanned entry itself. Fixed (Task 26, 61/61): ledger entries
  can never exempt themselves; exemptions narrowed to a named
  pattern + recorded reason in docs/tests only.
- **M3** — extracted zips were unquota'd and never cleaned (disk
  could be filled by repeat extraction). Fixed with quota-charged
  extracts and TTL cleanup (Task 30, 56/56).
- **M2 (storage half)** — storage lock was held across upload
  streaming, so one slow upload blocked file operations. Lock
  scope narrowed; quota exact under races (Task 30).

### Known issues / honest limits from Wave 4

- **Launch gate NOT passed** (10 boxes ticked, 20 open at
  assembly). Blockers named then: identity, name availability,
  contact routes, scanner not clean (23 findings — every one
  verified fake/demo, no real secret), CI missing, boss
  clean-clone re-run. Nothing was pushed to hide any of this.
- Dashboard↔API mismatches found during assembly and fixed in the
  client, documented honestly: no backup download route existed
  yet (added Wave 5), server sent no `message_hi` yet, SDK live
  conformance still owed (done Wave 5), and the board's
  first-attempt 100% figure was a seeding artefact, caveated.
- A live probe found the reverse-proxy loopback bind blocked by
  the Host check; trusted-proxy fix was owed to Wave 5 (done,
  Task 34).

## Internal milestone 0.2.0 — Wave 3 integration (Tasks 17–24, 2026-12-27)

Ledger after Wave 3: 24/10,000 passed. Version label in code became
`0.2.0` at Task 17. Nothing published, pushed, or spent.

### Added

- **GharBase runs as one app** (Task 17, boss re-ran 16/16 tests).
  One command (`python3 -m gharbase serve --data ./data`),
  offline, binds `127.0.0.1` by default. Proven end to end: fresh
  folder → first-admin setup with one-time token → login → create
  table → insert row → upload file → live SSE event → backup →
  restore into a fresh folder → login → rows and file present.
  Denials proven: unauthenticated access, CSRF/Origin mismatch,
  cross-owner rows/files/SSE, actor spoofing, script upload.
- Dashboard pages: login, tables CRUD UI, Hindi-first (Task 18,
  75/75 static checks, zero HTML-string rendering). Live-API
  verification was still owed at that point; pages were merged
  into the canonical repo in Wave 4.
- JavaScript SDK (Task 19, 32/32) and Python SDK (Task 20, 19/19),
  both labelled `0.1.0`. They defined the HTTP contract; live
  conformance was still owed — and Wave 5 later found both
  effectively unusable live before fixes. Recorded here so the
  Wave 3 test counts are not read as more than they were.
- API-keys module: hashed, scoped, rate-limited (Task 21, 35/35).
  Not wired into the app until Wave 5.
- Example templates — kirana dukaan, school, NGO — validated
  against the real table API with permission probes; seed data
  labelled fake (Task 22).
- Hindi docs: shuruaat (getting started), backup, suraksha, FAQ —
  4,231 words, claim checker 0 forbidden phrases (Task 23).

### Security

- **Full security audit of the Wave 2 code published** (Task 24):
  20 findings — 0 critical, 4 high, 10 medium, 6 low. The verdict
  in plain words: module-level engineering was strong, but the
  system was not safe to integrate or expose yet. The four highs:
  - **H1** backup included secrets by default (config, session
    hashes, setup tokens);
  - **H2** public-bind gate checked a different admin password
    than the login system;
  - **H3** ledger scanner could be exempted by text inside the
    scanned entry;
  - **H4** restore/verify size caps trusted the manifest, not the
    actual bytes.
  Mediums included scanner false positives blocking the project's
  own tree (M1, 42 findings), auth lock held across scrypt (M2),
  unquota'd extracts (M3), job timeout not stopping the job (M4),
  HTTP keep-alive desync on unread bodies (M5), self-asserted
  config trust flags (M6, M7), sessions without idle timeout (M8),
  restored-file permissions (M9), and ledger append not
  concurrency-safe (M10). Lows L1–L6 included a cross-owner
  existence oracle via unique columns and a stale placeholder
  board. The never-ship checklist scored honestly at 2 met /
  13 partial / 4 missing before integration fixes.
- **H1, H2, H4 fixed inside integration (Task 17), with tests:**
  backup excludes config by default and scrubs live sessions/setup
  tokens from the snapshot (test proves the secret and session
  token appear nowhere in archive bytes); one credential system —
  the config admin password and strong-flag were deleted, public
  bind requires a real strong auth admin; restore/verify cap
  actual decompressed bytes while streaming.
- H3 and mediums became Wave 4 fix tasks (see Wave 4 entry).
  Findings with no fix recorded in the Wave 4–5 reports — M4 job
  timeout, M9 restore permissions, M10 ledger concurrency, and
  lows L1–L5 — remained open at Wave 3; all were closed or
  honestly documented in Wave 7 Task 54 (see Wave 7 entry).
  M5's keep-alive family resurfaced as the Wave 5 keep-alive
  poisoning bug, fixed in Wave 6 Task 42.

### Known issues carried out of Wave 3

- Dashboard in the app was still the Wave 2 shell; board numbers
  were labelled placeholders; API keys not wired; jobs in-memory;
  no audit log, session idle timeout, or HTTP rate limits yet;
  backup not encrypted (Python stdlib has no AEAD cipher, and
  crypto is never hand-rolled — labelled in the product);
  single process; TLS only with a supplied cert/key.

## Internal milestone 0.1.0 — Wave 2 modules (Tasks 9–16, 2026-12-27)

Ledger after Wave 2: 16/10,000 passed. Boss personally re-ran every
suite: 177/177 tests pass (39 ledger + 20 core + 25 auth + 28 db +
38 storage + 12 realtime/jobs + 15 backup; repo pack verified by
file count, JSONL parse, and forbidden-claims grep). Nothing
published, pushed, or spent. **No runnable release was claimed** —
modules were proven alone, not yet integrated.

### Added

- Ledger tooling (Task 9): append-only JSONL + SHA-256 hash chain,
  generated LEDGER/BOARD (hand-edited numbers caught by `--check`),
  secret/PII scanner, seeded with real Wave 1 entries. Tampering
  breaks the chain; corrections can move the count down.
- Core server skeleton (Task 10, labelled `0.1.0`): one command,
  Hindi/Hinglish/English dashboard shell, default bind
  `127.0.0.1`, public bind refused without a strong admin password,
  security headers, honest-board placeholders labelled as
  placeholders.
- Auth module (Task 11): scrypt password hashing, no default
  credentials (one-time setup token for first admin), hashed
  revocable sessions, rate-limit lockout, byte-level proof that no
  plaintext secrets sit in the DB.
- Database/table API module (Task 12): deny-by-default tables,
  owner filtering in the query layer (cross-owner access fails as
  NotFound), parameterised SQL only, identifier allowlists.
- Upload jail (Task 13): magic-byte verification, renamed
  script/HTML/SVG rejected, quotas, traversal/zip-slip defences,
  owner checks.
- Realtime + jobs (Task 14): SSE event bus, admin-registered jobs
  only (no shell/eval path), retry/backoff/dead-letter, cron
  scheduler.
- Repo launch pack drafts (Task 15): honest README, MIT licence,
  contributing/security/code-of-conduct, decision log including
  the rename below, launch-gate checklist — marked NOT PASSED,
  nothing pushed.
- Backup/export/restore (Task 16): manifest hashes,
  verify-before-restore, tamper detection, honest not-encrypted
  labelling.

### Known issues carried out of Wave 2

- HTTP-layer pieces still owed: cookie flags/CSRF/CORS, actor built
  only from authenticated session, upload rate limiting, SSE
  permission checks, jobs persistence, backup default exclusions
  for secrets, generated board wired into dashboard. Several of
  these became the Task 24 audit findings in Wave 3.

## Wave 1 — foundation reports, no code release (Tasks 1–8, 2026-12-27)

Ledger after Wave 1: 8/10,000 passed. All 8 reports boss-checked.
Nothing published, pushed, or spent.

### Added (decisions, recorded in the decision log)

- Stack locked: Python standard library only, zero runtime
  dependencies — threaded `http.server`, SQLite, jailed filesystem
  storage, SSE realtime, in-process jobs/cron, vanilla Hindi
  dashboard, one process, one command, fully offline. MVP proof:
  Wi-Fi off → Hindi admin setup → table CRUD via dashboard + API
  key → file upload → live SSE update → cron backup → export zip
  restores clean. Any internet need = MVP failure.
- Honest difference recorded: no single feature is new. PocketBase
  already covers single-binary + SQLite + MIT. The only defensible
  edge is the combination — Hindi/Hinglish-first non-expert UX,
  offline old-laptop operation without Docker, India-shaped
  templates, plain-format owner backup, and the public
  10,000-task ledger. Twelve never-make claims recorded (for
  example, claims of being the earliest or the sole option in this
  space are false and banned in docs by the claim checker).
- 10,000-task decomposition verified to sum to exactly 10,000
  (boss re-ran the arithmetic), with anti-padding rules: rework
  and retries never increment the count, meta-work capped,
  quarterly padding audit with public de-counting. Honest pace:
  1–2 waves a day means years; no finish date promised.
- Transparency system designed: append-only JSONL source of truth,
  generated ledger/board/reports, SHA-256 hash chain, corrections
  as new entries that can move the count down, privacy line, and a
  secret/PII scanner before any public push.
- Security rules locked: crypto is never hand-rolled
  (`hashlib.scrypt`, `secrets` tokens, hashed sessions); no
  default credentials; default bind `127.0.0.1`; public bind
  refused with a weak admin password; deny-by-default tables;
  upload jail with magic-byte checks; rate limits; public signup
  off by default. Honest gap recorded: stdlib has no AEAD/Ed25519,
  so encrypted backups and signed updates need one declared,
  vetted dependency or do not ship. A 20-item never-ship-without
  gate was set for the first public demo.
- Money route recorded honestly: software MIT-licensed; sell work
  only, and only after MVP + restore proof + free pilots. No
  income promised; earnings reported plainly, including zero.
- Quality gates locked: no brief with a checkable outcome = no
  work; workers never pass themselves; max 2 rework cycles then
  REJECT; security or fake-evidence failure = automatic REJECT;
  pilot first; failures stay public. Task 100 is the public MVP
  demo gate — recorded BLOCKED honestly if gates fail, never
  faked.

### Changed / rejected

- **Name "NeenvCloud" REJECTED → renamed GharBase** (Task 6). An
  exact-name Neenv Cloud Services (Gurugram) and a near-identical
  NeevCloud with a registered India Class 42 mark already exist in
  this space. GharBase had no exact-name product in search;
  registry/domain/GitHub availability was and remains unverified,
  nothing registered. Wave 1 reports written before the rename
  still say NeenvCloud and are kept as-is for transparency.

### Task 591 — Audit27 Lows 12/12 (branch)

Auth epoch guards, API-key scope case, dense formula bulk, backup/markdown/pilot/report/SDK lows.
