# Audit21 — GharBase canonical v72 (board 353/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24)

**Verdict: 0 Critical · 0 High · 5 Medium · 16 Low**
(auth 0/0/2/8 · data 0/0/1/4 · platform 0/0/2/4)

Slices: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md` with runnable probes. Fake data only, no external network. Baseline coordinator-run: scanner `--no-exemptions` clean, claims **0/379 docs**. Repo copy diff-identical to v72 after probes (excluding __pycache__). Audits 1–20 not re-reported; Audit20 fully fixed canonical. Platform slice note: two verification probes (UTF-16 scanner, crafted storage trigger restore) not run — excluded.

## Mediums (5)
- Auth M1: backup create/verify holds `_write_lock` whole snapshot; same-instance eviction (logout-all etc.) queues unbounded while stolen sessions keep reading (`app.py:1303`).
- Auth M2: MFA code-gate lockout refuses recovery codes, survives password change, renewable by password-knower — sole-admin total lockout (`auth.py:3219`).
- Data M1: upload validation scans ~0.1–0.5 MB/s on quote/tag-dense shapes; ordinary quoted CSV 1.6MB/17s, srcset txt 6.6MB/29.7s, PDF 5.4MB/11.1s accepted (`storage.py:4904/879/2088`).
- Platform M1: audit-log redaction core quoted names (17/26) + XML + provider tokens leak (`audit_log.py ~632-680`).
- Platform M2: IDNA2003 transitional mapping in Python SDK + SMTP host — faß→fass different domain (`client.py:178`, `email_otp.py:196`).

## Lows (16)
Auth 8: MFA disable no key revoke; pending enrolment survives logout-all; NFD login rehash churn kills step-up proofs; poisoned sibling key lifts aggregate ceiling; key create/rotate raw OperationalError >5s writer; mid-send role change second response appended; poisoned-row bundle (MFA lock txn leak, throttle exponent, rotate 500); JSON Content-Type case/CL0 shapes.
Data 4: CSV preview blesses JSON controls insert refuses; CSV datetime truncates fractional seconds; search_hi nukta precomposed ऩ/ऱ/ऴ miss; zip inner-extension next shapes.
Platform 4: backup ships editor-backup/generic secret files; scanner/board provider-shape gaps; jobs credential-key next shapes + result scrub; canonical_ip ISATAP/NAT64-local unfold.

Gate BLOCKED 17/24. Fix-first: Auth M2, Auth M1, Data M1, Platform M2, Platform M1.
