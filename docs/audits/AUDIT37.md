# Audit37 — Task 703 (Wave 125)

Target: canonical v120 (`wave124/task697-merge-v120/repo`, board
**448 / 10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 ·
Rejected 24**), copied to `wave125/task703-audit37/repo` and
verified diff-identical after probing (target tree unmodified,
pycache cleaned). Baseline: claims **0/443 docs**. Audits 1–36 not
re-reported; Audit36 Medium verified fixed canonical v120 (platform
controls 54/54 names + 18/18 shapes refused, live gleason/cibil
refused); Audit36 Platform Lows L1–L5 fixed in parallel Task 699
branch (overlaps flagged, survivors verified on both v120 and 699
trees); Audit36 Auth L1 + Data L1/L2 still open in v120, verified
reproducing, not re-counted. Fuzz51 parallel branch, not in v120.
No external network call, fake data only, nothing
pushed/published/spent. Worker does not PASS itself; boss
verification owed.

## Verdict: 0 Critical · 0 High · 1 Medium · 9 Low

auth 0/0/0/1 · data 0/0/0/3 · platform 0/0/1/5

Slice reports with runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.
(Data slice FINDINGS.md written by coordinator from the slice
worker's completed probe logs after its write step was blocked.)

## Medium (1)

- **Platform M1** — Next leak shapes across audit/scanner/board/jobs
  mirrors: names 238, **158 imperfect / 97 all-leak**
  (fibroscan/pleuroscopy/pupillometry, germline/somatic,
  Charlson/Braden/Centor, NGAL/KIM1, ration-card/licence/RC/
  FASTag/Form-26AS, girdawari/khewat, Experian/NACH/CKYC,
  affidavit/arbitration/parole, marksheet/transcript,
  location/login/session history, security-key/YubiKey/duress/
  decoy/MAC/Android-ID); separators 277/**183 all-leak**
  (IPA/Hebrew/Arabic/Syriac/Tibetan combining); phrasings
  48/42/**40**; paths 174/129/13, query 116/**74**, headers
  116/74, CLI 174/117/**112**; commands 100/**77** (bw/op/doppler/
  infisical/chamber/heroku/gh/glab login class); distinct
  providers 24/16/**10** (AIzaSy, Slack/Discord webhooks,
  AKIA/ASIA, glrt/glsoat, npm/PyPI/NuGet/Buildkite/Harness/Brevo);
  i18n hint/answer/access labels 648/636/**630**. Held-name emoji
  tails clean (3,451 + 4,930 cases, 0 imperfect). **Live jobs:
  41/64 accepted, 40 stored verbatim (32 keys + 8 values) + result
  verbatim; scheduler fibroscan/combining-supplement verbatim.**

## Lows (9)

Auth:
- **L1** — Identity-assertion header refusal misses the next-next
  proxy/IdP/mTLS set: 124/126 spellings beyond Audit36 L1 silently
  ignored (admin-me 200), incl. Authentik, Authelia, oauth2-proxy,
  Keycloak gatekeeper, Pomerium, ALB/GCP IAP/Azure EasyAuth, CF
  service tokens, Envoy XFCC, `X-User/X-Actor/X-Principal/
  X-Login-As/X-Roles/X-Groups/X-Permissions/X-Jwt/X-Bearer/
  X-Refresh-Token/X-Session-Id/X-Otp/X-Mfa-Code/X-Step-Up`. No
  bypass (anon 401, member 403).

Data:
- **L1** — PDF decompression amplification next filters/chains:
  judge arms only with Flate present; LZW alone 20 MiB in 15,845 B,
  `[LZW RL]` 20 MiB in 1,548 B, **triple RunLength ~26 MiB in
  220 B (~262,144×; ~2.6 TB at cap)**, indirect `/Filter` object,
  `[/Crypt/RL]`, `/RL` and escaped spellings store unjudged.
- **L2** — Zip-inner next set: 419/424 candidate names stored
  (shell-startup/editor/mail-forward/CI/build/cred/launch/
  script-ext/data-leak-ext groups; OOXML templates `.dotx`/`.xltx`
  unscanned, inner macro/DDE stored); extract-verbatim 18/18.
- **L3** — CSV embedded pipe-formula segment `x;|2+2` exports
  unmarked (segment scan treats `|` as delimiter).

Platform:
- **L1** — Backup next secret files **2,025/2,858 shipped v120,
  2,008/2,858 on 699**; restore parity **49 disagreements both**
  (`*.lock` stems, wallet3.db, credentials2.tfrc.json).
- **L2** — Webhook/SDK next: suffixes **37/72 accept-both on 699**
  (42 v120), DDNS/tunnel TLD variants **93/113 both**, metadata
  **887/894 accept-both both**, embedded-IP **46/52 both**; SDK
  literal 60/98 on 699 (Dart/Ruby not greppable).
- **L3** — Pilot combined-next (2-of-3 recording 20/30 calendar,
  used 20, help 5, demos last used, feedback +7, verdict +30)
  reads `safal` both trees; started-gap-7 assembly also safal.
- **L4** — Report combined-next validates both trees (200×1e9
  rows, 250k+250k churn, skipped 2=n//80, text 22,528 cap,
  queued 126k/done 25k, backup 1B/50 rows); weekly twin too.
- **L5** — Scrub CPU credential-dense jobs **12.93 v120 / 11.02
  µs/char 699** (control ~0.54/0.77, loadavg ~7.5–8.8);
  provider-dense jobs x200 2.93/**11.79**; command-dense held.

IDNA held: 1,181-host sweep, divergent 41 all reverse (deliberate
fail-closed). Probed clean: overview server enforcement (people/
schema-health), MFA/session/key/step-up edges, keep-alive
carry-over, md/txt active shapes, OOXML macro/rels/fields, hidden
column, FTS/search_hi, relations/SSE/preview, zip structure,
quota, held-name emoji tails, command-dense CPU. Not completed:
session-cap eviction, timing measurement, email-OTP live (no HTTP
route), backup/restore tamper payload (data slice), Dart/Ruby SDK
literals. Merge note: v120 leak tables + 699 Lows/CPU gate union
needs combined re-probe; auth L1 names belong in hoisted header
block. Gate BLOCKED 17/24. Fix-first: Platform M1, Platform L1,
Data L1, Platform L2, Auth L1, Data L2, Platform L5, L3, L4,
Data L3.
