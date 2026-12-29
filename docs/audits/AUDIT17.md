# Audit17 — GharBase canonical v58

Target: canonical v58 copy (board 327/10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 22).
Baseline coordinator-run: scanner `--no-exemptions` clean, claims 0/357 docs. Repo copy diff-identical to v58 after probes (__pycache__ cleaned).
Audits 1–16 not re-reported; Audit16 Mediums fixed canonical v58, Lows fixed in branch (Task 451, not yet canonical — overlaps flagged in slice FINDINGS, not re-counted).
Process note: first platform worker stopped incomplete; finisher ran/wrote remaining probes and filed FINDINGS. No external network calls (fake resolver/transport, placeholder values only).

## Counts: Critical 0 · High 0 · Medium 5 · Low 27 = 32 new findings
- Auth 0/0/2/4 · Data 0/0/1/14 · Platform 0/0/2/9

## Mediums (5)
Auth:
- M1 Mutations authenticated before body read act after eviction: non-step-up routes never revalidate inside `_write_lock` — slow-body row insert landed 201 after password-change eviction and after API-key revocation; slow-body change-password completed 200 after logout-all, attacker-chosen password logs in. Same shape file upload/delete, table create, schedule-run, backup create. Control: slow API-key mint correctly 401.
- M2 Cross-instance credential verify stale read + raw lock error: key revoked on instance B while verify in flight on A still succeeds; contended verify raises raw `sqlite3.OperationalError` (no busy_timeout); `validate_session` stale after revoke. Single process safe.
Data:
- M1 Zip entry cap fires only after `infolist()` materialises all entries: 100k-entry/9.8 MB zip (cap 1,000) 2.48s, RSS 84→143 MB before refusal; same shape inner-OOXML and archive preview (preview no cap).
Platform:
- M1 Audit-log redaction residual: `passphrase`, `verification_code`/`reset_code`/string `code`, `mnemonic`, connection-string passwords (`database_url`/`dsn`/free-text URI userinfo), `Authorization: Basic …` verbatim in `details_json`. Same class as Audit16 M2.
- M2 Jobs close/reopen concurrent duplicate: graceful `close()` proceeds after 5s join while attempt still executing, reopen crash-recovers and re-executes concurrently (2 simultaneous executions). In-product trigger: backup restore with any job running >5s.

## Lows (27)
Auth 4 (MFA enrol confirm doesn't revoke API keys; public create_key replacing-id cap bypass; deactivated-account logins burn throttle; email OTP issue commit-order race), data 14 (text-scan 16KiB window padding, markdown ref-def next-line, OOXML SVG handlers, OOXML XXE/XInclude, Word DATABASE/UNC fields, PDF Print/3D/Collection, CR-only CSV preview error, CSV NFC duplicate headers, preview sample JSON keys uncapped, preview metadata spoofing, realtime close race, poisoned registry, delete effects_out crash-after-commit, absurd-input bundle), platform 9 (board fixture-phone exemption all shapes, double-base64 key passes gates, board list-field scan cost 25.9s, scheduler stop+start double thread, webhooks absurd clock raw errors, report prune future-dated plant, reports str-path raw error, copy_backup empty dest into CWD, config empty/FIFO/symlink data_dir) — see slice FINDINGS.md.

## Held
Slice reports in probes-auth/, probes-data/, probes-platform/ with runnable probes. Rejected candidates recorded there (e.g. lowercase PAN blocked, webhook NaN-claim wedge rolls back).

## Gate
Nothing unblocks. Task-100/launch BLOCKED (17/24). Fix-first: auth M1 (post-eviction mutation), platform M2 (duplicate job execution), platform M1 (credential redaction), data M1 (zip materialisation), auth M2.
