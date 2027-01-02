# Audit38 — GharBase security audit (Task 715)

Target: canonical v123 (board **454 / 10,000 · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked 1 · Rejected 24**), copied to
`wave128/task715-audit38/repo`, diff-identical after probing.
Slices: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`,
`probes-platform/FINDINGS.md` with runnable probes + `.out` logs.
No push/publish/spend, no external network, fake data only.
Worker does not PASS itself; boss verification owed.

Audits 1–37 not re-reported. Audit37 Medium verified fixed canonical
v123 (platform controls 58/58 names + 20/20 shapes refused all surfaces;
live fibroscan/experian refused). Audit37 Lows 9 + Audit36 Auth/Data
Lows 3 are fixed only in the Task 711 branch, still open in v123 —
verified, not counted new. Fuzz52 (Task 712) is a parallel branch, not
in v123. Platform Low counts below survive both v123 and the 711 tree.

## Counts: 0 Critical · 0 High · 1 Medium · 11 Low

auth 0/0/0/2 · data 0/0/0/4 · platform 0/0/1/5

## Medium (1)

- **Platform M1 — Next-next leak shapes.** Names 229, **188 imperfect /
  51 all-leak** (per-surface 165/165/57/187/184/185); separators
  577/**214 all-leak** (Coptic/Grantha/Newa/Zanabazar-class combining);
  phrasings 58/35; paths 249/239/36, query 166/154/122, headers
  166/154/148, CLI 249/233/206; commands 85/**64**
  (helm/oras/pulumi/oc/auth0/stripe-login class); providers 52/15/**14**
  (SendGrid/PubNub/Grafana/HubSpot/Slack-config/GitLab-CI class);
  i18n 86 labels×6=516, 468/**466**. Held-name flag tails clean
  (3,519 cases, 0). **Live jobs: 60/92 accepted, 59 stored verbatim
  (54 keys + 5 values), result verbatim all 60; scheduler amnioscopy
  verbatim.**

## Lows (11)

- **Auth L1** — Identity-assertion header refusal misses next-next-next
  set: **134/134 spellings silently ignored** beyond v123 tuples and
  Task 711's 148 (Kong/Tyk/Apigee consumer, Tailscale/NetBird,
  Shibboleth/SAML/CAS/OIDC, Clerk/Auth0/Firebase/Supabase class,
  Vault/mesh, bare token carriers, generic next spellings); no bypass
  (anon 401, member 403 sampled 6/6).
- **Auth L2** — Setup/login/MFA-completion accept cross-site signals
  when Origin is absent: `Sec-Fetch-Site: cross-site` and/or cross-host
  `Referer` → setup 201, login 200, MFA-complete 200, session cookie
  issued; cross-Origin itself refused 403. Narrow (login-CSRF class).
- **Data L1** — PDF decompression judge next shapes surviving the
  Audit37 fix (20 MiB expansion stored, renderer accepts): dict→stream
  gap >4096 whitespace or any comment line in gap; padded multi-filter
  array (close-bracket search caps 4096); `/Length` lie / duplicate
  Length. Same-root variants for the 711 fix: `[LZW/Flate]` 495 B →
  20 MiB, `[A85/LZW/Flate]` 612 B.
- **Data L2** — Zip-inner next-next set **516/590 stored** (shell/term,
  editor incl. `.config/Code/User/tasks.json`, CI/build, cred incl.
  `.claude/.credentials.json`, Chromium Cookies/History, launch/package,
  script/data, office); extract-verbatim 20/20.
- **Data L3** — Handler-scheme next set **98/98 stored** on all four
  surfaces (md link, docx hyperlink rel, xlsx HYPERLINK, PDF /URI;
  dangerous controls 6/6 refused) — `ms-msdt`, `ms-settings`, `jar`,
  `mhtml`, `view-source`, `filesystem`, `apt/snap/flatpak`,
  `market/intent`, `smb/ssh/rdp/vnc` class.
- **Data L4** — OOXML non-XML parts unscanned **13/15 stored**
  (`media/image1.svg`, `.emf/.wmf`, altChunk/customXml html, generic
  `.bin`, root svg); XML parts scanned (43/46 markers refused).
- **Platform L1** — Backup next secret set **2,338/4,526 shipped on
  711** (2,794 v123); restore parity **100 disagreements 711**
  (141 v123).
- **Platform L2** — Webhook/SDK next set: suffixes-next7b **186/196
  accept-both both trees**, DDNS/tunnel **448/1,173 on 711**, metadata
  **471 accept-both 711**, embedded-IP **24/52 both**; SDK literal
  178/188.
- **Platform L3** — Pilot combined-next7a reads `safal` both trees;
  4 more assemblies `safal` both.
- **Platform L4** — Report combined-next7 + weekly twin + alt set
  validate both trees.
- **Platform L5** — Provider-dense scanner CPU x400 **4.69 v123 /
  4.12 µs/char 711** (control ~0.33); jobs credential/i18n/quoted
  gated by 711.

## Probed clean

Auth: new overview enforcement, cookie parsing/flags, token confusion,
CSRF, Origin shapes, MFA challenge reuse/burn/shapes. Data: PDF
controls/total-cap/ObjStm/XRef, OOXML rels/content-types/fields, md/txt
active tags, CSV lead marking exact, magic agreement 12×11, hidden
column absent, search oracle inert, relations/force-delete, preview
bounds, quota exact-boundary, SSE escaping. Platform: Audit37 M1
controls, flag tails, suffixes-next7, IDNA sweep divergent all reverse
(fail-closed), command/path/header/name CPU.

## Not completed

Auth guessing-bounds breadth, session-cap eviction, keep-alive
carry-over variants, timing oracles, email-OTP live; data live HTTP
REST/SSE round-trip, unicode CSV-lead spreadsheet evidence, predictor
renderer allocation; platform Dart/Ruby SDK literals, redirect
live-probe, backup tamper payload.

## Fix-first

Platform M1, Platform L1, Data L1, Platform L2, Auth L1, Data L3,
Data L2, Data L4, Auth L2, Platform L5, Platform L3, Platform L4.
Merge note: v123 leak tables + 711 Lows union needs combined re-probe.
Gate BLOCKED 17/24, pilot not started, board cold-fold perf and
Padding Audit 6 still owed.
