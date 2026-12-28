# Audit14 — GharBase canonical v48

Target: canonical v48 copy (board 307/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 22).
Baseline coordinator-run: scanner `--no-exemptions` clean, claims 0/344 docs. Repo copy diff-identical to v48 after probes (no product code modified; __pycache__ excluded).
Audits 1–13 not re-reported. Audit13 Mediums fixed canonical v48; Audit13 Lows 27 branch-fixed Task411, not in v48 — not counted.
Honest process note: auth and data first workers ended incomplete; finishers verified probes but tool access was cut before FINDINGS.md/some held-checks, so coordinator wrote those two FINDINGS.md from finisher reports. Data storage findings are function-level (live-store confirmation owed); auth session/MFA/OTP/CSRF/IDOR held-checks not all live-probed — not claimed clean.

## Counts: Critical 0 · High 0 · Medium 6 · Low 12 = 18 new findings
- Auth 0/0/1/3 · Data 0/0/2/4 · Platform 0/0/3/5

## Mediums (6)
Auth:
- M1 Step-up credential mint check-then-act: in-flight admin API-key mint on old-password proof survives password-change eviction (201, admin:* key live post-eviction); no _write_lock/revalidation in mint route.
Data:
- M1 Descending sort + deep offset scan-budget-exempt but full sort of wide rows (20k: 92.7ms vs 1.7ms asc; id ASC tiebreak defeats reverse index).
- M2 OOXML active-element vocabulary narrower than part-name fragments — renamed parts with oleObject/control/activeXControl/externalLink/connections/queryTable evade; external-formula shapes ([Book], [Book.txt], [1]Sheet, quoted path, INDIRECT) pass. Function-level.
Platform:
- M1 Resurrect-trigger (and view) credential tables evade backup scrub AND restore revocation; live admin session after restore; view variant bricks AuthService raw OperationalError.
- M2 Auxiliary DBs (jobs.db/audit.db/metadata) plain-file copy: WAL contents silently lost, verify still passes.
- M3 Scanner + board miss quoted-key credential assignments (JSON/dict/XML/:= pass both gates).

## Lows (12)
Auth 3 (write-only key delete-effects oracle, new==current password, policy evasions), data 4 (PDF OpenAction URI evasion, text active gaps, picker limit+1, export recount), platform 5 (SSE NaN knobs, webhook disabled test/Retry-After date, ledger attempt/date rate inflation, proxy/config loopback+XFF zone, scanner key shapes) — see slice FINDINGS.md.

## Held
Auth Audit13 scope ceiling; data FTS punctuation, quota credit, search_hi budget, cursor, picker visibility; platform webhook SSRF spellings, dashboard XSS, JS/Python SDK live + Dart/Go/PHP/Ruby static, jobs/hooks NaN, encrypted-backup caps. No external network calls (faked resolver/transport/fetch).

## Gate
Nothing unblocks. Task-100/launch BLOCKED (17/24). Fix-first: platform M1 (live session after restore), auth M1 (mint race), platform M2 (silent WAL loss), data M2.
