# Audit24 — Task 547 (Wave 86)

Target: canonical v81 copy, board **370/10,000 · 0 users · ₹0 revenue · ₹0 cost · Blocked 1 · Rejected 24**.
Baseline (coordinator-run): scanner `--no-exemptions` clean, claims **0/391 docs**; repo copy diff-identical to v81 after probes (excluding `__pycache__`).
Audits 1–23 not re-reported. Audit23 Mediums fixed canonical v81 (Task 539); Audit23 Lows fixed only in parallel Task 543 branch and Fuzz38 only in parallel Task 544 branch (neither in v81) — re-found items noted known/parallel, not counted. No external network call; fake data/placeholder values only. Nothing pushed/spent; boss verification owed.

## Counts: 0 Critical · 0 High · 6 Medium · 12 Low

Slices: auth 0/0/1/1 · data 0/0/2/5 · platform 0/0/3/6.
Detail: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md` with runnable probes.

## Mediums (6)

- **Auth M1** (`dashboard/app.js:5890,5894,4996,5046,6088`): search-everywhere results/query/summary were never added to the Audit23-M4 per-user clear path — after logout/user switch, the next anon/member on a shared browser opens `#/search` and reads the prior user's rendered row values indefinitely. Same root: per-user fetches have no generation guard, so a pre-logout response landing after the clear repopulates state/DOM (probed with activity). Server authorization holds; retained DOM is the leak.
- **Data M1** (`storage.py:3067,3362,3431,6879`): distinct numeric entities defeat Audit23-M1's distinct-reference bulk decoder + bare-digit gates — 1,227,112 B zip (4×~1 MB inner) stored in 12.088 s, extract re-pays 11.578 s; same-entity control 0.227 s. Near-cap extrapolation ~100 s.
- **Data M2** (`storage.py:3244,3485,6879`): dense attribute-bearing tags — inert-run regex ~0.4 s/MB, zip-amplified: 136,616 B `<p a=b>` zip 3.520 s store / 4.302 s extract (srcset/style/href similar); ~18 s extrapolated at scanned-inner cap.
- **Platform M1** (`audit_log.py`, `tools/scanner.py`, `board.py`, `jobs.py`, `tools/ledger.py`): redaction/scanner/board/jobs next shapes leak — CLI `--password`/`-p`, quoted/prose, curl `-u`, OAuth `?code=`, Hinglish/Devanagari, triple-quote/anchor/brace values, homoglyph/invisible/math names, percent/entity/escape/base64-encoded assignments, provider shapes (bcrypt, sha512crypt, `xprv`, Brevo, Mailgun, Instagram, Teams webhook; Google-refresh/Shopify-`shppa_` jobs-only), sensitive names (`psk`, `iccid`, `msisdn`, `national_id`, `loan_account`, `uan_number`, `*_value`, …). Live: ledger accepted `--password <sentinel>`, `password hai <sentinel>`, `xprv…`; jobs stored `psk` payload/result verbatim.
- **Platform M2** (`tools/scanner.py:550,675,898,1342,1445`): scanner superlinear blow-up on small repeated shapes — `QUJD-`×n and `4111-`×n ~8 s at 5 KB, >20 s timeout at 10 KB; `password=`×n >20 s at 36 KB (file cap 16 MiB). Board mode fast at 5 KB. Shared-VM timing caveat; ratios/timeouts are the evidence.
- **Platform M3** (`sdk/js/src/index.js:438-465`): JS SDK IDNA ignored-character collapse — `a<U+00AD/034F/200B/2060/206A/180B/17B4/FE0F/E0100>ü.example.com` all collapse to `xn--a-eha.example.com` (plain `aü` domain, live Node). Python refuses the core set but also collapses U+180B/U+FE0F.

## Lows (12)

Auth 1: `restore-password` (encrypted-backup password) survives logout-clear unlike neighbouring secret inputs; same gap retains row-form draft values, MFA status DOM text, activity filter text (`app.js:4427,4996,5046,6028`).
Data 5: slash-separator handler next shapes stored (`<p //onclick=…>`, `<details/open/ontoggle=…>`, direct + zip-inner); PDF click-only `/URI` scheme unjudged (javascript/vbscript/data:text/html/file + hex spelling stored); CSV preview blesses U+0344×6,000 text (valid 1/0) that insert refuses post-NFC; `search_hi` plural-stem misses (किताबें/दुकानें/लड़कियों/गाड़ियों → []) and Bengali/Punjabi/fullwidth digit fold misses; APNG `fcTL` 40,000×40,000 frame over 1×1 canvas stored direct + zip-inner (GIF twin refused).
Platform 6: backup ships next secret files (`.pypirc`, gcloud/Azure/kube/gnupg/gh credentials, wallet/seed/recovery, browser `logins.json`/`key4.db`/`Login Data`, `wg0.conf`, `private_key`, `secrets.yaml`, `production.env`, …) plus editor/runtime copies (`config.json.old/.swp`, `id_rsa.old`, `email.db.bak`, `webhooks.db.bak`, `outbox.bak/…`), restore classifier agrees; scheduler poisoned `enabled=2` lists `enabled: True, invalid: False` but `tick()` never fires; pilot tracker 14 duplicate days + `ok: "false"` → verdict `safal`, poisoned schema raw `AttributeError`/`KeyError`; generated-Markdown escape retains ANSI, controls, tag chars, U+061C/U+00AD/U+FE0F/U+3164, `$$…$$` (ledger brief path live); webhook config accepts `host.home.arpa`, `host.alt`, `host.localdomain`, `x.consul`, `x.docker` (delivery IP check still backstops); Go/Dart/PHP/Ruby SDK parity gaps code-evidence only (underscore hosts accepted; Ruby port-0; Dart/Ruby empty userinfo).

## Known/parallel (not counted)

Audit23 Lows in Task 543 branch re-found on v81: poisoned MFA attempts, skipped-backup surfacing, API-key mint lock, wizard stale preview; zip-inner denylist shapes (`x.pif`, `id_rsa`, `credentials.json`, …), `search_hi` anusvara fold, hidden-column quota oracle; backup next secret files (`.git-credentials`, `kubeconfig`, tfstate, …), reports parent-symlink, jobs next keys. Fuzz38 Task 544 parallel, not v81.

## Held (probed, no issue)

Auth: anon 401 / member 403 on audit, reports, backup, users; hidden-column `search_hi` filter → 400 (no oracle); member admin-scope key mint 403, never-expiring 400; member backup create/verify 403, admin download without step-up 401; Audit23 M1/M2/M3 fence/verify shapes hold in v81.
Data: tables/permissions/relations/quota, zip/OOXML/PDF/image refusals (APNG L5 excepted), CSV formula/import/export, preview caps, realtime/SSE caps/filter.
Platform: webhook SSRF/IP checks (mixed-DNS held), trusted proxy, SDK redirect refusal (code-evidence; no live redirect probe), hooks/reports/board generation otherwise.
Caveat: Dart/Go/PHP/Ruby SDK surfaces code-evidence only (runtimes unavailable); JS/Python live-probed. Data/platform timings are shared-VM wall times from clean runs; scaling ratios are the evidence.

Gate BLOCKED 17/24. Fix-first: Auth M1, Platform M1, Data M1, Platform M2, Data M2, Platform M3.
