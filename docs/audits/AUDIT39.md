# Audit39 — GharBase security audit (Task 727)

Target: canonical v126 (board **460 / 10,000 · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked 1 · Rejected 24**), copied to
`wave131/task727-audit39/repo`, diff-identical after probing.
Slices: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`,
`probes-platform/FINDINGS.md` with runnable probes + `.out` logs.
No push/publish/spend, no external network, fake data only.
Worker does not PASS itself; boss verification owed.

Audits 1–38 not re-reported. Audit38 Medium verified fixed canonical
v126 (prior next7 leak set refused; only 3 deliberate generic/public
provider remainders). Audit38 Lows 11 are fixed only in the Task 723
branch, still open in v126 — verified, not counted new. Fuzz53
(Task 724) is a parallel branch, not in v126. New Low counts below
survive both v126 and the 723 tree where stated.

## Counts: 0 Critical · 0 High · 1 Medium · 10 Low

auth 0/0/0/1 · data 0/0/0/4 · platform 0/0/1/5

## Medium (1)

- **Platform M1 — Next-next-next leak shapes.** Names 304,
  **223 imperfect / 103 all-leak** (per-surface
  217/217/103/223/221/222); separators 659/**121 all-leak**;
  phrasings 61/37; paths 318/279/50, query 212/162/146, headers
  212/162/158, CLI 318/243/227; commands 88/**59**; providers
  60/40/**39**; i18n 124 labels×6=744, **605 all-leak**; held-name
  Grantha/runic/keycap tails 1,496/134. **Live jobs: 74/121
  accepted, 73 stored verbatim, result verbatim 74/74; scheduler
  next8 refused, controls refused.**

## Lows (10)

- **Auth L1** — Identity-assertion header refusal misses next set
  beyond v126 ∪ Task 723: **223/223 spellings silently ignored**
  (Authelia/Keycloak/Zitadel/Ory/Okta/Ping/Duo/Teleport class,
  Cloudflare/ALB/IAP/EasyAuth variants, Pomerium/Authentik/
  OAuth2-proxy, session/verified/trusted/privileged assertions,
  principal/subject/tenant/org, assurance/step-up/MFA/passkey/
  device-trust, SAML/OIDC/IdP/SSO, bare token/session and
  API-key carriers); no bypass (anon 401, member 403 sampled).
- **Data L1** — Zip-inner next set **191/580 stored on both trees**
  (shell/term 16/55, editor/AI-tool 17/38, CI/build 30/121,
  credential/position 63/154, launch/ext 65/212),
  extract-verbatim 24/24; setuid/setgid/sticky entries and a
  NUL-byte member name (extract truncates) also stored.
- **Data L2** — Handler schemes next set **427/427 stored on all
  four surfaces** (md, docx rel, xlsx HYPERLINK, PDF /URI) on both
  trees — ms-*/Windows, browser-internal, install/store,
  remote/db/dev, comms/app, crypto/registered classes.
- **Data L3** — OOXML embedded parts unscanned on both trees:
  altChunk renamed docx/pdf/txt/rtf, subdocument, customXml
  txt/json, root/word txt/json/rtf/odt/pages, VML parts, nested
  docx/zip bodies in png/xml parts, zip/PDF magic in
  printerSettings.bin, html content-type variants.
- **Data L4** — CSV export marking: space-delimiter formula
  segment unmarked (semicolon twin marked); colon/custom-separator
  variants and SYLK lead likewise; upload side mirrors it.
- **Platform L1** — Backup next secret set **4,046/5,333 shipped
  on 723** (4,092 v126); restore parity **47 disagreements both**.
- **Platform L2** — Webhook/SDK next set: suffixes-next8
  **188/193 accept-both both trees**, DDNS/tunnel **2,191/2,323
  both**, metadata **980 accept-both 723** (2,018 v126),
  embedded-IP **69/84 both**.
- **Platform L3** — Pilot combined-next8a–e (weak exactly 2,
  used/density/help at floors) read `safal` both trees.
- **Platform L4** — Report combined-next8 + weekly twin +
  2-extremes/3-near + 7-near validate both trees.
- **Platform L5** — Provider-dense CPU next8: scanner x400
  **9.67 v126 / 5.82 µs/char 723**, jobs 9.18/4.68 (control
  ~0.53–1.08, load caveat); credential/quoted/path/name/
  command-dense ~2.6–6.2 µs/char both.

## Probed clean

Overview enforcement, CSRF mutations, API-key scope/confusion,
step-up, session rotation/logout-all, MFA recovery single-use,
keep-alive no carry-over; PDF filter abbreviations judged, active
PDF names refused, OOXML macro/active types+rels+magics refused,
magic cross-type mismatches refused, hidden columns absent from
member surfaces, search operators inert; IDNA sweep 1,181 hosts
divergent 41 all reverse (fail-closed).

## Not completed

Board route (known cold-fold timeout), guessing-bounds breadth,
session-cap eviction, timing, email-OTP live, Dart/Ruby SDK
literals, redirect live-probe.

Gate BLOCKED 17/24, pilot not started, board cold-fold perf +
Padding Audit 6 still owed. Fix-first: Platform M1, Platform L1,
Data L2, Platform L2, Auth L1, Data L1, Data L3, Platform L5,
Data L4, Platform L3, Platform L4.
