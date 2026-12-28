# Audit15 — GharBase canonical v52

Target: canonical v52 copy (board 315/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 22).
Baseline coordinator-run: scanner `--no-exemptions` clean, claims 0/349 docs. Repo copy diff-identical to v52 after probes (__pycache__ excluded/cleaned).
Audits 1–14 not re-reported; Audit14 fully fixed canonical v52.
Process note: first auth/data workers ended incomplete; finishers ran live probes. Data FINDINGS.md filed by coordinator from finisher report.

## Counts: Critical 0 · High 0 · Medium 5 · Low 14 = 19 new findings
- Auth 0/0/2/1 · Data 0/0/1/6 · Platform 0/0/2/7

## Mediums (5)
Auth:
- M1 Duplicate user-create 409 leaks open write transaction; login/step-up/MFA/API-key mint 500 until committing write/cleanup/restart.
- M2 Step-up acts outside Audit14 revalidation complete after eviction (webhook create, deactivate, MFA recovery-regen, admin MFA reset live-probed).
Data:
- M1 OOXML active scan keyed to `.xml` extension; renamed `.dat` part with DDE/DDEAUTO accepted (Office resolution not live-verified).
Platform:
- M1 Auxiliary DB landing at canonical `gharbase.db` evades restore revocation (CLI/encrypted; live session+key after restore, reports revoked).
- M2 Credential-write trigger detection evaded by SQL comments/OR-clause; delete resurrects live session post-restore.

## Lows (14)
Auth 1 (huge user-id 500), data 6 (remote-fetch formulas, PDF /EF, zip .shtml/.htaccess, preview id 0, CSV JSON dup keys, a ping), platform 7 (aux sessions unscrubbed, scanner YAML/Basic/key shapes, ledger wave regression, hook self-concurrency, SDK base-URL divergence, webhook/proxy host shapes, backup_copy retention) — see slice FINDINGS.md.

## Held
Slice reports. No external network calls (faked resolver/transport).

## Gate
Nothing unblocks. Task-100/launch BLOCKED (17/24). Fix-first: auth M1 (auth outage), platform M1/M2 (live session after restore), auth M2.
