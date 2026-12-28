# Audit10 — GharBase canonical v36

Date: 2026-12-28 · Task 323 · Target: canonical v36 copy
(`wave41/task323-audit10/repo/`, board **245/10,000 · 0 users · ₹0/₹0 ·
Blocked 1 · Rejected 17**). No push/spend/external calls. Not self-PASSed;
boss verification owed.

## Counts (NEW findings only)

**Critical 0 · High 0 · Medium 7 · Low 14 = 21**

| Slice | C | H | M | L | Report |
|---|---:|---:|---:|---:|---|
| Auth | 0 | 0 | 0 | 1 | probes/auth/FINDINGS.md |
| Data | 0 | 0 | 3 | 5 | probes/data/FINDINGS.md |
| Platform | 0 | 0 | 4 | 8 | probes/platform/FINDINGS.md |

Baseline coordinator-run: scanner `--no-exemptions` clean, claims
0/241 docs. Audits 1–9 fully fixed in v36, not re-reported.
Auth child slice blocked with no output; coordinator ran the auth
slice directly (live probe in FINDINGS.md).

## Mediums (7)

Data:
1. `id eq` filter credited as narrowing in search_hi fallback +
   aggregate scan budgets, but search subqueries aren't narrowed:
   refused query becomes allowed at 9.81s / 8.10s, ~100s at row cap.
2. `_suppress_safe_quoted` quadratic in quotes per line
   (storage.py:1095): 32KB quote-dense CSV/TXT line = 5.99s
   validation; 128KB ≈ 100s.
3. Active-content scans evaded by standard encodings: PDF
   `/Java#53cript` hex-escape accepted; DOCX external
   attachedTemplate accepted with entity-encoded TargetMode or
   UTF-16 `.rels`.

Platform:
4. Restore credential-revoke not schema-variant safe: raw
   OperationalError, staged/destination tree left with unrevoked
   API keys (app.py:2340; staging cleanup only on BackupError).
5. Standalone board/weekly fold (`tools/task_ledger.py`) accepts
   PASS without ASSIGNED and over-budget categories (801/800
   proven; canonical generate_public protected by strict validation).
6. Wrapped/grouped base64 key evades scanner + board shape scan
   (16-col wrap + space-grouped clean; one-line/hex/UTF-16 caught).
7. Webhook SSRF check accepts Teredo with private server and ISATAP
   with private embedded IPv4.

## Lows (14)

Auth 1: report-schedule disable + retention prune session-only
(Audit9 M3 backup analogue missed; live probe 5 reports -> 1,
no password; job-enqueue report.scheduled retention=1 same).
Data 5: non-substring filters + unindexed sort no scan budget;
quota identity/charge-row physical cost; SSE publish amplification
per-subscriber deepcopy; parent delete bulk set_null under writer
lock; datetime default raw TypeError in create_table.
Platform 8: webhook DNS answers truncated to 16 before all-public
test; jobs/hooks caps after full serialisation expansion (DAG);
config.json duplicate keys last-wins + unbounded read; scheduler
SELECT * materialises payloads; transparency generators write
through symlinks; encrypted verify/CLI decrypt into system temp;
SDK pagination unbounded outside Python; JS SDK upload no size cap.

## Held (probed/code evidence, slice reports)

Step-up coverage + per-account lockout, MFA proofs/atomic mint,
password-change revocation, OTP caps, login throttle; IDOR
same-NotFound, cross-owner reference refusal, hidden columns,
quota honest on searchable+indexed+unique, CSV formula predicate,
inner-zip refusals, export caps, SSE bounds; backup scrub freelist
negative, dashboard XSS clean (textContent-only, CSP), webhook
pinning/redirect/signature, jobs/hooks code-only, board chain rules.

## Gate

Nothing unblocks: Task-100/launch BLOCKED (17/24). Audit10 adds a
fix list only. Fix-first: data M1/M2 (search/upload DoS),
platform M1 (restore revocation), M4 (SSRF tunnels).
