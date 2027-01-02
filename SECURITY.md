# Security Policy

## Honest status

GharBase is a new codebase with no release yet. Twelve internal
security audits have been performed: Wave 3 Task 24 (20 findings,
0 critical; Wave 7 Task 54 closed or documented the remaining
findings), Wave 9 Task 69 Audit2 (38 findings: 0 Critical, 2 High,
17 Medium, 19 Low; both Highs and all Mediums fixed and merged in
canonical v7, 17 of 19 Lows fixed, 2 partial and documented — full
report in `docs/audits/AUDIT2.md`), and Wave 15 Task 114 Audit3
(40 findings: 0 Critical, 1 High, 12 Medium, 27 Low; the High — a
live OTP inside the documented CLI backup, resurrectable on restore
— was fixed in Wave 16, merged in canonical v13, and proved fixed
in the canonical tree by the Task 138 closure re-audit; 10 Medium
fixed, 2 partial), Wave 22 Task 171 Audit4 (47 findings:
0 Critical, 1 High, 17 Medium, 29 Low; High + Mediums fixed in
canonical v20, server/SDK Lows in v21, board/public-docs Lows
fixed in canonical v24, Task 212 — `docs/audits/AUDIT4.md`), and Wave 25 Task 195 Audit5
(38 findings: 0 Critical, 0 High, 16 Medium, 22 Low; Mediums
fixed in canonical v23, Tasks 203-205; Lows fixed in canonical
v24, Tasks 211-212 — `docs/audits/AUDIT5.md`), and Wave 28 Task 219 Audit6
(46 findings: 0 Critical, 0 High, 9 Medium, 37 Low; Mediums
fixed in canonical v26, Tasks 227-229; Lows fixed in canonical v27, Tasks 235-236 —
`docs/audits/AUDIT6.md`), and Wave 31 Task 243 Audit7
(42 findings: 0 Critical, 0 High, 14 Medium, 28 Low; Mediums
fixed in canonical v29, Tasks 251-253; Lows fixed in canonical
v30, Tasks 259-260 —
`docs/audits/AUDIT7.md`), and Wave 34 Task 267 Audit8
(35 findings: 0 Critical, 1 High, 15 Medium, 19 Low; High and
Mediums fixed in canonical v32, Tasks 275-277; Lows fixed in
canonical v33, Tasks 283-284 — `docs/audits/AUDIT8.md`), and Wave 37 Task 291 Audit9
(30 findings: 0 Critical, 0 High, 12 Medium, 18 Low; Mediums
fixed in canonical v35, Tasks 299-301; Lows fixed in
canonical v36, Tasks 307-308 —
`docs/audits/AUDIT9.md`), and Wave 41 Task 323 Audit10
(21 findings: 0 Critical, 0 High, 7 Medium, 14 Low; Mediums
fixed in canonical v39, Tasks 331-332; Lows fixed in
canonical v40, Task 339 —
`docs/audits/AUDIT10.md`), and Wave 44 Task 348 Audit11
(23 findings: 0 Critical, 0 High, 7 Medium, 16 Low; Mediums
fixed in canonical v42, Tasks 356-357; Lows fixed in
canonical v43, Task 364 —
`docs/audits/AUDIT11.md`), and Wave 47 Task 373 Audit12
(24 findings: 0 Critical, 0 High, 6 Medium, 18 Low; Mediums
fixed in canonical v45, Tasks 381-382; Lows fixed in
canonical v46, Task 389 —
`docs/audits/AUDIT12.md`), and Wave 50 Task 397 Audit13
(36 findings: 0 Critical, 0 High, 9 Medium, 27 Low; Mediums
fixed in canonical v48, Tasks 404-405; Lows fixed in
canonical v49, Task 411 —
`docs/audits/AUDIT13.md`), and Wave 53 Task 415 Audit14
(18 findings: 0 Critical, 0 High, 6 Medium, 12 Low; Mediums
fixed in canonical v51, Task 419; Lows fixed in
canonical v52, Task 423 —
`docs/audits/AUDIT14.md`), and Wave 57 Task 431 Audit15
(19 findings: 0 Critical, 0 High, 5 Medium, 14 Low; Mediums
fixed in canonical v55, Task 435; Lows fixed in
canonical v56, Task 439 —
`docs/audits/AUDIT15.md`), and Wave 60 Task 443 Audit16
(28 findings: 0 Critical, 0 High, 6 Medium, 22 Low; Mediums
fixed in canonical v58, Task 447; Lows fixed in
canonical v59, Task 451 —
`docs/audits/AUDIT16.md`), and Wave 63 Task 455 Audit17
(32 findings: 0 Critical, 0 High, 5 Medium, 27 Low; Mediums
fixed in canonical v61, Task 459; Lows fixed in
canonical v62, Task 463 —
`docs/audits/AUDIT17.md`), and Wave 66 Task 467 Audit18
(25 findings: 0 Critical, 0 High, 5 Medium, 20 Low; Mediums
fixed in canonical v64, Task 471; Lows fixed in
canonical v65, Task 475 —
`docs/audits/AUDIT18.md`), and Wave 69 Task 479 Audit19
(25 findings: 0 Critical, 0 High, 7 Medium, 18 Low; Mediums
fixed in canonical v67, Task 483; Lows fixed in
canonical v68, Task 487 —
`docs/audits/AUDIT19.md`), and Wave 72 Task 491 Audit20
(26 findings: 0 Critical, 1 High, 8 Medium, 17 Low; High and
Mediums fixed in canonical v70, Task 495; Lows fixed in
canonical v71, Task 499 — `docs/audits/AUDIT20.md`), and Wave 77
Task 511 Audit21 (21 findings: 0 Critical, 0 High, 5 Medium,
16 Low; Mediums fixed in canonical v75, Task 515; Lows fixed in
canonical v76, Task 519 —
`docs/audits/AUDIT21.md`), and Wave 80 Task 523 Audit22
(18 findings: 0 Critical, 0 High, 7 Medium, 11 Low; Mediums fixed in
canonical v78, Task 527; Lows fixed in
canonical v79, Task 531 — `docs/audits/AUDIT22.md`), and Wave 83
Task 535 Audit23 (19 findings: 0 Critical, 0 High, 9 Medium,
10 Low; Mediums fixed in canonical v81, Task 539; Lows fixed in
canonical v82, Task 543 —
`docs/audits/AUDIT23.md`), and Wave 86 Task 547 Audit24
(18 findings: 0 Critical, 0 High, 6 Medium, 12 Low; Mediums
fixed in canonical v84, Task 551; Lows fixed in
canonical v85, Task 555 —
`docs/audits/AUDIT24.md`), and Wave 89 Task 559 Audit25
(21 findings: 0 Critical, 0 High, 6 Medium, 15 Low; Mediums
fixed in canonical v87, Task 563; Lows fixed in
canonical v88, Task 567 — `docs/audits/AUDIT25.md`), and Wave 92 Task 571 Audit26
(19 findings: 0 Critical, 0 High, 6 Medium, 13 Low; Mediums
fixed in canonical v90, Task 575; Lows fixed in
canonical v91, Task 579 —
`docs/audits/AUDIT26.md`), and Wave 95 Task 583 Audit27
(19 findings: 0 Critical, 0 High, 7 Medium, 12 Low; Mediums
fixed in canonical v93, Task 587; Lows fixed in
canonical v94, Task 591 —
`docs/audits/AUDIT27.md`), and Wave 98 Task 595 Audit28
(15 findings: 0 Critical, 0 High, 6 Medium, 9 Low; Mediums
fixed in canonical v96, Task 599; Lows fixed in
canonical v97, Task 603 —
`docs/audits/AUDIT28.md`), and Wave 101 Task 607 Audit29
(11 findings: 0 Critical, 0 High, 3 Medium, 8 Low; Mediums
fixed in canonical v99, Task 611; Lows fixed in
canonical v100, Task 615 —
`docs/audits/AUDIT29.md`), and Wave 104 Task 619 Audit30
(10 findings: 0 Critical, 0 High, 3 Medium, 7 Low; Mediums
fixed in canonical v102, Task 623; Lows fixed in
canonical v103, Task 627 —
`docs/audits/AUDIT30.md`), and Wave 107 Task 631 Audit31
(13 findings: 0 Critical, 0 High, 4 Medium, 9 Low; Mediums
fixed in canonical v105, Task 635; Lows fixed in
canonical v106, Task 639 —
`docs/audits/AUDIT31.md`), and Wave 110 Task 643 Audit32
(14 findings: 0 Critical, 0 High, 5 Medium, 9 Low; Mediums
fixed in canonical v108, Task 647; Lows fixed in
canonical v109, Task 651 —
`docs/audits/AUDIT32.md`), and Wave 113 Task 655 Audit33
(10 findings: 0 Critical, 0 High, 1 Medium, 9 Low; Medium
fixed in canonical v111, Task 659; Lows fixed in
canonical v112, Task 663 —
`docs/audits/AUDIT33.md`), and Wave 116 Task 667 Audit34
(10 findings: 0 Critical, 0 High, 1 Medium, 9 Low; Medium
fixed in canonical v114, Task 671; Lows fixed in
canonical v115, Task 675 —
`docs/audits/AUDIT34.md`), and Wave 119 Task 679 Audit35
(13 findings: 0 Critical, 0 High, 2 Medium, 11 Low;
Mediums fixed in canonical v117, Task 683; Lows fixed in
canonical v118, Task 687 —
`docs/audits/AUDIT35.md`), and Wave 122 Task 691 Audit36
(9 findings: 0 Critical, 0 High, 1 Medium, 8 Low;
Medium fixed Task 695, Platform Lows fixed Task 699, Auth+Data Lows fixed Task 711 —
`docs/audits/AUDIT36.md`), and Wave 125 Task 703 Audit37
(10 findings: 0 Critical, 0 High, 1 Medium, 9 Low;
Medium fixed Task 707, Lows fixed Task 711 —
`docs/audits/AUDIT37.md`), and Wave 128 Task 715 Audit38
(12 findings: 0 Critical, 0 High, 1 Medium, 11 Low;
Medium fixed Task 719, Lows fixed Task 723 —
`docs/audits/AUDIT38.md`), and Wave 131 Task 727 Audit39
(11 findings: 0 Critical, 0 High, 1 Medium, 10 Low;
Medium fixed Task 731, Lows open —
`docs/audits/AUDIT39.md`).
None is an external
audit, and no real
browser/LAN/TLS or external review has happened yet. No version is
currently supported for real-world deployment. Do not run it with
real users or real data until
a release is announced on the honest board in `README.md` with its
security gate results.

Supported versions will be listed here when a first release exists.
Until then, only the latest commit on the default branch receives fixes.

## Reporting a vulnerability

Please report security issues **privately**, not in a public issue:

- Use GitHub private vulnerability reporting on this repository —
  it is enabled: https://github.com/Kunal650/gharbase/security/advisories/new
  (or the repository Security tab → "Report a vulnerability").
- Hindi + English guidance on what to send (and what never to send):
  `docs/contact-routes/REPORTER-GUIDANCE-HI-EN.md`.

No dedicated security email has been designated, and none is invented
here; the private vulnerability reporting form above is the security
contact route.

Please include, as far as you can:

- What the issue is and which component it affects
- Steps to reproduce, ideally with fake demo data only
- What an attacker could do with it (impact)
- Any suggested fix

Do not include real user data, real credentials, or other people's
personal information in a report.

## What to expect

- Acknowledgement of your report, and a fix or a clear explanation of
  the plan.
- The fix lands before public detail. After the fix, a write-up is
  published and the ledger records the security task; before the fix,
  the ledger notes only "security fix, detail after patch".
- Credit in the write-up if you want it; anonymity if you prefer.

There is no bug bounty programme and no payment is promised. Reports
are still genuinely welcome.

## Security rules this project builds by

- Cryptography is never hand-rolled: standard-library / battle-tested
  primitives only (for example `hashlib.scrypt` for passwords,
  `secrets` for tokens, hashed session tokens at rest).
- No default credentials; the server binds to `127.0.0.1` by default,
  and public binding with a weak admin password is refused by design.
- Wildcard bind (`0.0.0.0`/`::`) cannot pin one Host name, so the
  DNS-rebinding Host defence does not apply there (Audit2 Low 14):
  use it only on a trusted LAN, or serve through `--trusted-proxy`
  with `--allowed-host` so the allowlist check applies.
- Deny-by-default table permissions; there is no public signup
  route at all (first admin via a one-time setup token, further
  users created by an admin — no signup toggle exists).
- Uploads are jailed to a storage directory with content checks;
  path traversal is treated as a security bug.
- Rate limits and abuse controls are designed before any public demo.
- No secrets in the repository; `.gitignore` covers env/key/data files,
  and a secret/PII scan must pass before any push.
- Every dependency is listed publicly with its licence. The core uses
  the Python standard library with zero required runtime dependencies.
  One declared, opt-in exception: encrypted backup uses the system
  libsodium library where present (AEAD, fail-closed — no library
  means a plain refusal, never silent plaintext), because the standard
  library has no AEAD. Signed updates still do not ship: they need a
  declared, vetted Ed25519 dependency or they stay unbuilt.

## If a secret ever leaks

Remove it from HEAD, rotate the credential immediately (assume it is
compromised), and log the incident class and date in the decision log
without repeating the secret. History rewrite is allowed only for
credential/personal-data removal, and that rewrite is itself logged.
