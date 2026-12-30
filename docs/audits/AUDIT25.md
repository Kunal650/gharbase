# Audit25 — GharBase (canonical v84)

Date: 2026-12-30 · Task 559 · Target: canonical v84 copy, board **376/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24**
Verdict: **0 Critical · 0 High · 6 Medium · 15 Low** (auth 0/0/1/2 · data 0/0/2/5 · platform 0/0/3/8)

Baseline (coordinator-run): scanner `--no-exemptions` clean, claims **0/395 docs**. Repo copy diff-identical to v84 after probes (pycache excluded). Audits 1–24 not re-reported; Audit24 Mediums v84 canonical fixed, Lows Task 555 parallel branch overlaps flagged, not re-counted. Fuzz39 (Task 556) unknown-key overlaps flagged. No external network call; fake data/placeholder values only. Nothing pushed/spent. Boss verification owed; worker does not PASS itself.

Slice reports with runnable probes: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.

## Mediums (6)

- **Auth M1** (`dashboard/app.js:4677,4806,5360,5370,5481,4506,3777`): Task 551 generation guard covers GET loaders + CSRF adoption, but no secret-revealing/downloading mutation handler captures the epoch. Probed: API-key create response landing after logout-clear reveals raw key in DOM with `user=null`; MFA enrol secret likewise; CSV export auto-clicks download after logout. Same root (code-read): recovery codes, webhook signing secret, backup download, stale mutation errors clearing a new user's SPA.
- **Data M1** (`storage.py:2753,2599,2512,7265`): dense PDF `/Next` dicts — open-action graph walk ~1 MB/s; 141,016 B zip (8×~1 MB inner) stored 6.494 s, extract re-pays 6.998 s; control 0.131 s; ~30 s extrapolated at 40 MiB scanned-inner cap.
- **Data M2** (`storage.py:6892,6871,7328`): short-line txt formula check — tab/quote per line defeats inner bulk path (136,600 B delim-tab zip 3.093 s store / 2.766 s extract vs 0.197 s control); direct txt no bulk path (2 MB empty lines 1.788 s vs 0.074 s one-line).
- **Platform M1** (`gharbase/board.py:789`, `tools/scanner.py:557,1526`): Task 552 prefilter tightening weakened detection — no trigger for `dlno`/`simnumber`/`taxnumber` (incl. camelCase), Latin `pin` arms, `backup words is …`. Board clean always; scanner blocks short lines, clean ≥128 chars. Live: temp ledger accepted PASS brief with PIN. Contradicts Task 552 "semantics unchanged".
- **Platform M2**: redaction/scanner/board/jobs next leak shapes — `mysql -p<attached>`, invisible/small-caps/IPA/Indic/Hinglish names, `office/billing/street_address=`, `?sid=` all-surface; scanner/board clean on unquoted symbol/alpha/numeric passwords, `otp/pin/mpin/cvv` assignments, session/auth query params, Indian ID names (`aadhaar_number`, `passport_no`, `gstin`…), `decryption_key`/`password_hash` class, HTML input value, markdown assignments, Argon2/crypt/Django hashes, next provider tokens, base32hex, QP soft-break. Live jobs: `mpin`/`aadhaar_number`/`office_address`/`mysql -p…` stored verbatim payload+result.
- **Platform M3** (`sdk/js/src/index.js:395,~450`): JS SDK IDNA collapse next chars — U+2061–2064, Hangul fillers U+115F/U+1160/U+FFA0/U+3164 normalise to plain `xn--a-eha.example.com`; Python/webhooks refuse or distinct-encode.

## Lows (15)

Auth: health loader no epoch guard + late `loadMe` identity overwrite; poisoned email-OTP `attempts` TypeError + leaked transaction.
Data: RCDATA/raw-text/comment close inside quoted value hides handler; zip-inner secret/launchable next names; protocol-handler schemes unjudged; `search_hi` conjunct/ligature/fullwidth misses; restore file/dir prefix collision raw `FileExistsError`.
Platform: backup ships 29 next secret files; webhook special-use suffixes + numeric TLD; webhook unknown keys (fuzz39 overlap); JS SDK unknown options ignored + 100k apiKey; pilot tracker verdict future/span; markdown escape retains invisible chars; other-SDK parity items (code-evidence); scanner grouped-encoded pass ~10µs/char linear.

Details in slice FINDINGS.md files.

## Held (probed)

Auth: role-gated health/settings sources, unknown-key ordering no oracle, key step-up shapes, MFA lockout/recovery, password-change rotation, restore fence 503s, login timing indistinguishable. Data: table permissions/hidden columns, relations, quota accounting, OOXML, image geometry, CSV formula, restore traversal/hash refusals. Platform: trusted proxy, webhook SSRF, SDK redirect refusal live, scheduler validation, scanner linear on Audit24 shapes.

## Fix-first order

Auth M1, Platform M1, Data M1, Platform M2, Data M2, Platform M3.

Gate BLOCKED 17/24 unchanged. Pilot startable, not started. Users 0, ₹0/₹0.
