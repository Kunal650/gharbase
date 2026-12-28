# Audit16 — GharBase canonical v55

Target: canonical v55 copy (board 321/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 22).
Baseline coordinator-run: scanner `--no-exemptions` clean, claims 0/353 docs. Repo copy diff-identical to v55 after probes (__pycache__ cleaned).
Audits 1–15 not re-reported; Audit15 Mediums fixed canonical v55, Lows fixed in branch (Task 439, not yet canonical — overlaps flagged, not re-counted: PDF /EF, zip .shtml/.htaccess; formula IMAGE/STOCKHISTORY/TRANSLATE part of data L6 overlaps Audit15 low, IMPORT* new — dedupe at fix).
Process note: first data worker ended incomplete (probe refused), finisher confirmed/rejected held candidates; platform FINDINGS.md filed by coordinator from worker report.

## Counts: Critical 0 · High 0 · Medium 6 · Low 22 = 28 new findings
- Auth 0/0/3/4 · Data 0/0/0/12 · Platform 0/0/3/6

## Mediums (6)
Auth:
- M1 Valid API key + malformed table name leaks open write transaction in api_keys.verify() (rate consume before has_scope validation, no rollback); next key mint 500s until committing verify clears.
- M2 Schedule/job step-up acts outside Audit15 revalidation: proof-outside-lock completes after password-change eviction (schedule disabled, webhooks.prune enqueued); destructive judgement also outside lock — session-only no-op raced legit enable, disabled schedule with no password.
- M3 Cross-instance stale proof: old-password authenticate() on one AuthService instance mints session after password change on another (validates there); disable_mfa likewise. Single process safe.
Platform:
- M1 Encrypted restore empties pre-existing non-empty destination on wrong password (decrypt failure clears dest; data loss).
- M2 Audit-log redaction misses own whsec_ shape + whsec/recovery_code/mfa_code/auth/key/pass_word/seed_phrase keys + key=/auth=/signature=/AccountKey= params — credentials verbatim in audit.db/exports.
- M3 Scanner + board fold miss own gb_live_/gb_test_ API-key and whsec_ shapes — live key could pass both transparency gates into public ledger/repo.

## Lows (22)
Auth 4 (report.scheduled enqueue retention prune session-only; logout-all kills fresh rotated session; poisoned rows raw 500; absurd-input raw errors), data 12 (dotfile zip bypass, PDF /AF shapes, entity C0 scheme evasion, unhashable filter TypeError, csv_export header cap, spoofing charset gaps, poisoned storage metadata headers, poisoned registry defaults, remote-fetch formulas, storage ctor NaN/inf caps, nested JSON NUL, dangerous inner extensions), platform 6 (jobs payload secret keys exact-match, audit ts_epoch unhashed + poisoned details crash, reports poisoned aggregate crash, scheduler start_at raw TypeError, config patterned secrets, scanner provider shapes/lowercase assignments) — see slice FINDINGS.md.

## Held
Slice reports. Realtime frozen-payload mutation reproduced but rejected (no attacker boundary). No external network calls (faked resolver/transport).

## Gate
Nothing unblocks. Task-100/launch BLOCKED (17/24). Fix-first: platform M1 (data loss), auth M1/M2, platform M2/M3 (own-secret shapes).
