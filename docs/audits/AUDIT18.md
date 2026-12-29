# Audit18 — GharBase canonical v61 (Task 467)

Date: 2026-12-29 · Target: `repo/` copy of canonical v61
(`wave65/task461-merge-v61/repo`), board **333 / 10,000 tasks passed
(3.33%) · 0 users · Revenue ₹0 · Cost ₹0 · Blocked: 1 · Rejected: 22**.
Report-only task: nothing pushed, nothing spent, repo copy unmodified
(diff-identical to v61 after probes, `__pycache__` removed).
Fake data only, fake webhook resolver/transport, no external network,
placeholder secret values runtime-constructed in probes.

## Verdict: 0 Critical · 0 High · 5 Medium · 20 Low

| Slice | C | H | M | L | Report |
|---|---|---|---|---|---|
| Auth | 0 | 0 | 3 | 5 | `probes-auth/FINDINGS.md` |
| Data | 0 | 0 | 0 | 4 | `probes-data/FINDINGS.md` |
| Platform | 0 | 0 | 2 | 11 | `probes-platform/FINDINGS.md` |

Baseline (coordinator-run on the copy): scanner `--no-exemptions`
clean; claims **0 forbidden in 361 docs**. Audits 1–17 are not
re-reported. Audit17 Mediums are fixed canonical in v61 and were
re-probed held for the reported shapes. Audit17 Lows live in the
Task 463 branch, not in v61; overlaps found in v61 are flagged in
each slice report and **not re-counted** here.

## Mediums (5)

1. **Auth M1 — Read-side eviction residual.** Table export (150/150
   rows) and file download (full 6.3 MB) run to completion after
   logout-all eviction. Mutations were fixed in v61 (Audit17 M1);
   long reads never revalidate, unlike backup download / audit export
   which do. (`probes-auth/probe1_server.py`)
2. **Auth M2 — Cross-instance stale proof.** Change-password succeeds
   after deactivation/logout-all on another instance (new password
   then logs in), user-create plants a live admin after the acting
   admin was evicted, MFA confirm delivers recovery codes to an
   evicted session. Single process is safe.
   (`probes-auth/probe2_library.py`)
3. **Auth M3 — Cross-instance `rotate_key` non-atomic.** New key
   survives a `revoke_all` landing between claim and mint; the
   un-claim resurrects the old key after deactivation + revoke-all
   (it verifies again after reactivation).
   (`probes-auth/probe2_library.py`)
4. **Platform M1 — Audit-log redaction residual, next shape set**
   (`gharbase/audit_log.py:162/200/233`). Dict keys
   `csrf/xsrf/2fa_code/authenticator_code/security_answer/seed/private/jwt/refresh/magic_link/key_material/backup_phrase/invite_code/one_time_code`
   and free text `session_id=`, `Cookie:`/`Set-Cookie:`,
   `Authorization: Digest … response=`/`Negotiate`, `private_key:`,
   `aws_secret_access_key=`, PEM body are stored verbatim in
   `details_json` and exports (live append confirmed). Same class as
   Audit16 M2 / Audit17 M1; Audit17 shapes re-probed clean.
   (`probes-platform/probe1_redact_jobs_scanner_webhook.py`)
5. **Platform M2 — Claimed webhook delivery sends after
   disable/rotate/delete/URL-change while still in DNS**
   (`gharbase/webhooks.py:2077` `_attempt` never re-reads the
   endpoint). Fake resolver blocked after claim, admin action taken,
   all four shapes still sent the row payload to the old host; the
   rotate case was signed with the pre-rotation secret.
   (`probes-platform/probe4_webhook_race_enc_board.py`)

## Lows (20)

Auth (5): CSV import `all_or_nothing` error return discloses the plan
after eviction; MFA confirm/recovery-regenerate/disable keeps the
acting session token unrotated; SSE delivers post-eviction rows until
the 30 s reauth check; backup/report cadence weakening
(daily→weekly, report `deliver_outbox` on) is session-only, no
step-up; API-key/OTP verify judge expiry on a pre-lock `now`.

Data (4): text active-scan misses `background`/`dynsrc`/`srcset`/
style-`url()` `javascript:` targets; Word `MACROBUTTON` and
`HYPERLINK "javascript:…"` fields + external hyperlink rel with
`javascript:` target stored in `.docx`; formula lead-junk class
misses U+034F/U+061C/tag chars (CSV stored, export unquoted); JSON
shared-reference DAG node budget ignores string bytes (6,000 refs to
a 10k string scanned/encoded 4.778 s before size refusal, library
shape only).

Platform (11): backup credential scrub suffix/name-scoped (SQLite
`copy.bin`/`.db.bak`/extensionless + nested `sub/config.json` ship
unscrubbed); incident card 500-event window hides older failures;
audit checkpoint `reason`/`created_ts` unhashed; jobs payload keys
miss Audit17 names + result/error credential persistence;
scanner+board provider/assignment shape gaps
(lin_api/figd/PMAK/Slack-webhook/glrt/mnemonic-assignment etc.);
webhook zone-id DNS answer judged public + signature
duplicate/extra fields; `ensure_interval` never re-enables disabled
system schedules; hooks `flush()` True while zombie running; config
reload doesn't tighten data-dir 0700 + raw `FileExistsError` for
data_dir-as-file; open-books fold has no date-monotonic check;
report outbox accepts multi-recipient/display-name addresses.

Full detail, exact probe output, impact and fix suggestions are in
the three slice `FINDINGS.md` files with runnable probes alongside.

## Held / clean (live-probed, no new finding)

Audit17 M1/M2 fixes (slow insert/change-password/preview 401,
cross-instance session revoke), step-up judgements, CSRF/origin,
export abort on permission narrowing, duplicate-create, login oracle
shape, rate-limiter cross-instance; owner/hidden isolation,
relations/force-delete, quota, contains/search_hi literalness, CSV
coercion, zip jail collisions/traversal/ratio, realtime
freeze/topic rules, preview caps; backup main scrub incl. freelist,
encrypted-backup symlink/hardlink dest, webhook SSRF shapes, proxy
XFF/host, concurrent `process_due` single execution.

## Gate

Task 100 launch gate remains **BLOCKED 17/24**; nothing in this audit
moves it. Fix-first order suggested: Auth M2/M3 (credential acts after
eviction), Auth M1 (read revalidation), Platform M2 (webhook
pre-transport re-read), Platform M1 (redaction shape set).
