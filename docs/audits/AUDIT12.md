# Audit12 — GharBase canonical v42

Target: canonical v42 copy (board 281/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 17).
Baseline coordinator-run: scanner `--no-exemptions` clean, claims 0/292 docs.
Audits 1–11 not re-reported. Audit11 Mediums fixed canonical; Audit11 Lows branch-fixed (Task 364), not in v42 — reproductions noted in slices, not counted.

## Counts: Critical 0 · High 0 · Medium 6 · Low 18 = 24 new findings
- Auth 0/0/3/11 · Data 0/0/3/6 · Platform 0/0/0/1 (platform slice narrower: first worker stopped, coordinator probed directly)

## Mediums (6)
Auth:
- M1 API-key rate ceiling per-key only; step-up judgement ignores rate — stolen admin session mints/rotates 10,000/min write keys session-only, aggregate ~500k/min.
- M2 MFA second-step IP bucket burned by unauthenticated junk — shared-IP victim correct password+recovery gets 429.
- M3 Authenticated 403/CSRF failures unrated and unaudited — 80× probing, zero 429, zero audit rows.
Data:
- M1 OOXML external-rel scan evaded by valid XML spellings (U+00B7/combining namespace prefix; UTF-16 .rels without BOM/prolog) — Audit11 data-M1 fix incomplete.
- M2 search_hi many-small-rows per-row cost uncharged — 5–14 s/query inside byte budget.
- M3 Inner-zip text validation quadratic in short lines; ratio check after scans — 512 KiB entry 6.78 s, ~400 s extrapolated at cap.

## Lows (18)
Auth 11, data 6, platform 1 — see slice FINDINGS.md files.

## Held
Step-up coverage/lockout, cross-instance key-rate race, IDOR/hidden columns/CSV formula, webhook SSRF spellings, backup verify refusals, dashboard XSS surface, SDK redirect refusal.

## Gate
Nothing unblocks. Task-100/launch BLOCKED (17/24). Fix-first: auth M1/M2, data M1/M3.
