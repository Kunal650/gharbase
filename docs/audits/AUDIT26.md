# Audit26 — Task 571 (canonical v87)

Target: canonical v87 copy, board **382/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24**.
Baseline coordinator-run: claims **0/399 docs**; repo copy diff-identical to v87 after probes.
Audits 1–25 not re-reported. Audit25 Mediums fixed canonical v87; Audit25 Lows
(Task 567) and Fuzz40 unknown-keys (Task 568) are parallel branches — overlaps
flagged in slice reports, not counted. No external network call; fake
data/placeholder values only. Nothing pushed/spent. Boss verification owed;
this audit does not PASS itself.

## Verdict: 0 Critical · 0 High · 6 Medium · 13 Low

(auth 0/0/1/6 · data 0/0/3/1 · platform 0/0/2/6)

Slices with runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.

## Mediums (6)

- **Auth M1** (`dashboard/app.js:3759,3790,6102,2855`): CSV preview/import +
  wizard import have no epoch guard — stale completions render sample row
  values after logout/next user, and the starter-pack chain keeps POSTing
  table-creates under the new session (stub-DOM reproduced).
- **Data M1** (`storage.py:5430,8277,8717`): nested OOXML — 3,958 B outer zip
  with 8 inner docx (~15.2 MiB ordinary `<w:p>` XML) stored in 14.493 s,
  extract re-pays 10.584 s (text-only control 1.392 s); inner XML expansion
  escapes ratio/scanned-inner accounting, quota charged only 54,046 B.
- **Data M2** (`storage.py:7491,7673,8160`): quoted-cells line + formula at
  end — 1 MiB CSV refused in 4.589 s, 4 MiB in 19.420 s (no-formula control
  ≤0.681 s stored); per-quoted-span suppressor walk, ~40–60 s extrapolated
  at the 10 MiB cap.
- **Data M3** (`storage.py:3472,2810`): PDF obj-header + distinct `/Next`
  refs defeat the Audit25 bulk proof — 1,425,918 B zip of 8 inner PDFs
  stored in 5.281 s (13.195 s rerun under load), extract re-pays, ~18 s
  extrapolated at the 40 MiB scanned-inner cap. Same-family residual.
- **Platform M1**: next leak shapes across audit/scanner/board/jobs —
  221/439 names all-leak, 103/128 separators all-leak, plus query/CLI-space/
  provider-bare/encoding classes; live jobs payload+result and scheduler
  store `github_pat`/`creds`/`password ~ V`/`--pin V`/`?sig=V` verbatim.
- **Platform M2** (`sdk/js/src/index.js`): JS SDK IDNA collapse next chars
  U+1BCA0–U+1BCA3 + U+1D173–U+1D17A — `a<ch>ü.example.com` accepted as plain
  `xn--a-eha.example.com` (full sweep, exactly 12); Python/webhooks/proxy hold.

## Lows (13)

Auth (6): identity-rotating stale successes overwrite/clear the new user's
SPA identity; stale restore-verify/backup-create/deactivate completions flash
summary/skipped filenames/victim email into next session; per-user clear
leaves select options, start/jobs/schedule/key-form state, column draft,
flash; askSecret dialog with typed admin password survives clearAllSecrets;
GET exports during restore staging succeed but audit rows aren't queued to
survive the swap; admin-act user-id aliases via bare `int()` (`+2`, ` 2`,
Devanagari digit).

Data (1): `.txt`/`.md` first-cell `+`/`-` formula (incl. DDE shape) stored,
while tab-cell and `.csv` twins are refused.

Platform (6): backup ships 122/155 next secret-file candidates (~65
credential-bearing); markdown twins retain next invisible/format chars;
webhook/SDK accept alternative-root suffixes + hex TLD; pilot tracker
days/events before `started_on` read "safal"; report validation accepts
future/10-year-period planted reports; scanner/jobs scrub slow-constant CPU
(linear-ish).

## Fix-first order

Auth M1, Data M1, Platform M1, Data M2, Data M3, Platform M2.

Gate remains BLOCKED 17/24. Timings are shared-VM wall times; ratios and
verdicts are the evidence.
