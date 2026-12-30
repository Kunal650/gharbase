# Audit27 — Task 583 (canonical v90)

Target: canonical v90 copy, board **388/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24**.
Baseline coordinator-run: claims **0/403 docs**; repo copy diff-identical to v90
after probes (only source-side `__pycache__` differs).
Audits 1–26 not re-reported. Audit26 Mediums fixed canonical v90; Audit26 Lows
(Task 579) and Fuzz41 unknown-keys (Task 580) are parallel branches — overlaps
flagged in slice reports, not counted. No external network call; fake
data/placeholder values only. Nothing pushed/spent. Boss verification owed;
this audit does not PASS itself.

## Verdict: 0 Critical · 0 High · 7 Medium · 12 Low

(auth 0/0/1/5 · data 0/0/4/1 · platform 0/0/2/6)

Slices with runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.

## Mediums (7)

- **Auth M1** (`dashboard/app.js:4134,4150,4506,4523`): backup/report
  schedule-save handlers have no epoch guard — stale completion after logout +
  member login renders admin schedule metadata (last backup filename, next
  run, failure text/list; report history) into the member session, adopts
  schedule state, flashes, and chains `loadBackups` under the new session
  (stub-DOM reproduced).
- **Data M1** (`storage.py:8781,8802,8187,8247`): CSV/TXT entering-quote
  alternation — 2 MiB CSV stored 3.001 s vs 0.403 s control; 213 KB zip of 8
  inner 1 MiB alt-quote CSVs stored 12.122 s, extract re-pays 11.313 s
  (control 2.027/1.788 s).
- **Data M2** (`storage.py:3066,3069,3784,4234`): PDF comment separator
  `obj%c\n<<…>>` defeats the simple-dict bulk proof — 4-inner-PDF zip stored
  6.605 s / extract 6.508 s vs 0.510/0.681 s space control; dead OpenAction +
  unreachable URI forces deferred materialisation (2.296 s, 5.5× control).
- **Data M3** (`storage.py:5991,6004`): OOXML SVG tier — 4 inner docx × 40k
  `<rect>`, distinct shapes 5.386 s store / 5.272 s extract vs 0.367 s
  paragraph control (40,750 B zip; 8-inner ~15.2 MiB XML 6.5–11.3 s).
- **Data M4** (`storage.py:2210,2214,6051`): one U+017F `ſ` per inner docx
  re-arms the slow original scans — 1.913 s/2.008 s vs 0.367/0.308 s control
  (2,014 B zip; 8-inner up to 6.006/5.315 s under load).
- **Platform M1**: next leak shapes across audit/scanner/board/jobs — 268
  next names, 70 all-leak (biometric/health/Indian-ID/share names; board
  leaks 172/268), word/arrow separators, CSV-header row, HTML meta,
  `/token/V`, i18n password names, CLI space-forms, query class, next
  provider prefixes; live jobs payload+result and scheduler store 10/10 next
  shapes verbatim.
- **Platform M2** (`sdk/js/src/index.js`, Python SDK, webhooks): IDNA NFKC
  collapse — fullwidth/circled/math letters inside an IDN label collapse onto
  the plain domain (`<variant>ü.example.com` → `xn--a-eha.example.com`; JS
  19/19 variants, Python/webhook 16/18). Audit26 invisible-insert fix holds
  (full sweep, 0 accepted); all-ASCII NFKC labels refused.

## Lows (12)

Auth (5): remaining unguarded mutation completions flash/reload under next
session; `askSecret` step-up acts send with no epoch recheck (server binds to
session user, fails closed for different-password admin); report-run poll /
schedule-run timer / starter chain keep firing under next session; remaining
auth routes accept unknown JSON keys (typos fail closed); API-key scope reach
case-sensitive vs lowercase table names mints silently dead keys.

Data (1): dense formula/content tags walk per tag even identical
(1.372–1.799 s vs 0.367 s control), bounded by the 16 MiB XML budget.

Platform (6): backup ships 268/338 next secret/PII file candidates (~150
strong); webhook/SDK next alternative-root suffixes + `0b/0o/1e/+` final
labels, Python hex-IP, JS IP-spelling reinterpretation; markdown twins retain
75 Cf/tag chars; pilot events 6 weeks after window still "safal"; report
period-0/1-min/epoch/+23:59-tz validates; jobs-scrub/scanner linear-ish CPU
constants.

Gate BLOCKED 17/24. Fix-first: Auth M1, Platform M1, Data M1, Data M2,
Platform M2, Data M3, Data M4. Timings are shared-VM wall times; ratios vs
paired controls are the evidence.
