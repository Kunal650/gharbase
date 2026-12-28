# Audit13 — GharBase canonical v45

Target: canonical v45 copy (board 300/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 17).
Baseline coordinator-run: scanner `--no-exemptions` clean, claims 0/323 docs. Repo copy diff-identical to v45 after probes (no product code modified).
Audits 1–12 not re-reported. Audit12 Mediums fixed canonical v45; Audit12 Lows branch-fixed (Task 389), not in v45 — reproductions noted in slices, not counted.
Auth slice worker ended before FINDINGS.md; coordinator re-ran its probe1.py (evidence reproduced) and wrote probes/auth/FINDINGS.md from it.

## Counts: Critical 0 · High 0 · Medium 9 · Low 27 = 36 new findings
- Auth 0/0/1/4 · Data 0/0/5/13 · Platform 0/0/3/10

## Mediums (9)
Auth:
- M1 API-key aggregate rate ceiling scope-blind — unused high-rate read key lifts write throughput past authorised write ceiling (5 write keys cap 2/min: ok=10 with read key 10/min vs ok=2 control; member shape ~6,000 write/min, no step-up).
Data:
- M1 Every real .docx/.xlsx refused: package root `_rels/.rels` (any dotfile entry) fails entry-name check `storage.py:2224`; latent `_RELS_ENTRY_RE` wouldn't scan root rels either.
- M2 OOXML active scan keyed to conventional part paths only — DDE/formula in `custom/main.xml`, `word/sub/`, `xl/custom/`, `xl/worksheets/sub/` accepted; mailMerge connectString/customUI/webExtensions unscanned.
- M3 OOXML formula scan quadratic in `[` runs — 7.6 s validation for 522-byte .xlsx.
- M4 contains/search scan charge ignores needle length — 3.97 s query inside budget at 1,000-char needle vs 0.53 s short, same charge.
- M5 Delete/force-preview scan unindexed reference columns under writer lock (0.21–0.32 s/100k child rows; reference after 8 auto-indexed columns unindexed by default).
Platform:
- M1 Case-variant credential table names (`Sessions`, `Api_Keys`, …) survive backup scrub AND restore revocation (revocation reports zeros, rows remain).
- M2 Scanner + board miss env-style prefixed credential assignments (`MY_PASSWORD=`, `DATABASE_PASSWORD=`, `APP_API_KEY=`).
- M3 Board normalisation diverges from scanner: HTML-entity / percent / Devanagari-digit secrets pass board fold.

## Lows (27)
Auth 4, data 13, platform 10 — see slice FINDINGS.md files.

## Held
Auth step-up TOCTOU probe not run (not claimed); data FTS punctuation, deep offset, quota credit, picker visibility, CSV shapes, search_hi boundary; platform webhook SSRF spellings, encrypted decrypt typed errors, chain canonicalisation, dashboard mdSafeHref/mdParse, JS/Python SDK shapes (Dart/Go/PHP/Ruby static only). No external network calls (webhook resolver/transport faked).

## Gate
Nothing unblocks. Task-100/launch BLOCKED (17/24). Fix-first: data M1/M2 (real Office files refused + scan path evasion), platform M1, auth M1.
