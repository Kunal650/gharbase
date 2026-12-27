# Merge v18 notes — Task 169 (Wave 22, 2026-12-27, UNCOUNTED)

Canonical v18 built from canonical v17
(`wave21/task161-merge-v17/repo`, board 144/10,000, Blocked: 1),
merging Wave 21 branches 163 CI flaky hardening, 164 repo-live
docs, 165 PHP SDK, 166 gym/repair-shop templates (12 total),
167 board UI, 168 browser QA script (into `tools/browser-qa/`,
screenshots stay in the task folder). Branches based on v16
(163 on the live push tree = v16 + CI fixes; 166 carried Task
158 templates, identical to v17's); 3-way merge vs v16 base.
Routine merge, **uncounted** under the Task 120 padding-audit
rule. Nothing pushed by this task (boss pushes); repo is LIVE
at https://github.com/Kunal650/gharbase, CI green. Users 0,
revenue ₹0, cost ₹0. v2–v17 notes alongside.

## Board (generated, not typed)

**150 / 10,000 tasks passed (1.5%) · 0 users · Revenue ₹0 ·
Cost ₹0 · Blocked: 1** — ledger 277 entries, head
`e6e05dcbf91a`. Wave 21 Tasks 163–168 appended ASSIGNED+PASS
via `ledger.append_entry` from `WAVE21-REPORT.md` boss
verdicts. Tasks 161 (merge v17) and 162 (clean-clone v16)
uncounted, no PASS entries; this merge likewise. Board counts
PASS only; Task 100 BLOCKED. Rejected: 5 (padding de-counts).

## Merge decisions

- README: nested 163/164 conflict unified — repo live, PVR
  enabled, launch gate not passed, project-history note kept;
  board block synced to 150.
- SECURITY/LAUNCH-GATE: took Task 164 repo-live wording (PVR is
  the security route, no invented email); LAUNCH-GATE history
  extended with this merge, board box synced to 150. IP India,
  contact email, phone/screen-reader, history scan, launch
  decision still open.
- Templates (166): branch enumerations (12) won over v17 (10);
  "body measurements" wording kept; dhaba/tailor test took
  branch version (12). No assertion weakened.
- Board UI (167): app.py/dashboard/QA merged clean against
  force-delete UI; failure cards + allowlist public-docs route.
- CI (163): tracked-files scanner steps preserved from push
  tree; flaky-test hardening merged test-only.
- Browser QA (168): script path adapted to repo root
  (`tools/browser-qa/`); screenshots not merged (secret-redaction
  risk), report notes this.
- CHANGELOG: unified Wave 21 section; branch sections folded in.
- Stray `public/ledger.jsonl.lock` from v17 removed.
- Merge-found fix: tools test assumed percent always 2dp;
  generator trims trailing zero (150 → 1.5%). Test now derives
  the generator's format; count assertion unchanged.

## Suites

See boss summary; full README verify block run on final tree.
PHP/Dart/Go compile still owed (no toolchains locally).
