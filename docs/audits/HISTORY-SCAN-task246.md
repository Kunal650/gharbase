# Task 246 — Git history scan (push tree)

Date: 2026-12-28 IST · Worker report — boss verification owed; worker does not PASS itself.
Nothing pushed, nothing spent, push tree not modified (`git status` clean).

## Target

- Push tree: `~/workspace/10000-agents-ek-cloud/wave20/push-gharbase/repo/`
- HEAD = `origin/main` = `9fa6ba2` ("Wave 30 report + boss ledger 200")
- Refs: only `refs/heads/main` and `refs/remotes/origin/main`, same commit.
  0 tags, 0 stash entries.
- History: **18 commits** (`git rev-list --all --count`), all dated 2026-12-27.
  (Task 200 scanned 9 commits; the 9 newer commits are now covered too.)

## Method

For every commit, oldest to newest:

1. `git archive <sha>` extracted to a temp dir — tracked files only, no `.git`
   (same tracked-file method CI uses; `.git/config` runner credentials are not
   part of the published tree and are not scanned).
2. Current HEAD scanner run against that tree:
   `python3 tools/scanner.py --no-exemptions <tree>`
   (today's scanner applied retrospectively to every historical tree, so a
   pattern added later still checks old commits; `scan-allow` exemptions off).
3. Commit messages (subject + body, author lines excluded) scanned separately
   with `--no-exemptions`.
4. Author and committer identity listed for all 18 commits.

Reproducible: `python3 scan_history.py` in this folder.
Raw per-commit results: `scan-results.json`; message scan: `commit-messages-scan.txt`.

## Results

**18/18 commits clean, 0 failures.** Every tree: exit 0,
"scanner: clean (no known secret/PII patterns found)".

| Commit | Files | Subject |
|---|---|---|
| 36e315e | 267 | GharBase — Ek laptop, pura cloud: canonical v15, ledger 133/10000 |
| 18ce351 | 267 | CI: harden two timing-sensitive tests (pool wait, backup seed) |
| e33cbae | 295 | Canonical v16: board 139/10000, Wave 19 merged, CI scans tracked files |
| 029b015 | 295 | CI: pool test waits for entered count too |
| 6a1e2f1 | 326 | Canonical v17: board 144/10000, Wave 20 merged, CI green fixes kept |
| a01a6b5 | 346 | Canonical v18: board 150/10000, Wave 21 merged |
| ec08a60 | 346 | CI: board percent test derives generator format (1.5% not 1.50%) |
| 0b72d89 | 367 | Canonical v19: board 156/10000, Wave 22 merged |
| d6af544 | 379 | Canonical v20: board 162/10000, Audit4 High+Mediums fixed |
| 2cec675 | 391 | Canonical v21: board 168/10000, Wave 24 merged |
| ff562a2 | 409 | Canonical v22: board 174/10000, Wave 25 merged |
| f918808 | 424 | Canonical v23: board 180/10000, Audit5 Mediums fixed, Weekly W52 final |
| 8682fed | 444 | Canonical v24: board 186/10000, Wave 27 merged |
| ec1b4a5 | 444 | CI: synthetic ledger fixture assigns attempt 2 |
| a023ef4 | 459 | Canonical v25: board 188/10000, Wave 28 merged, 4 de-counts |
| 1df24bd | 459 | CI: fixture attempt assign + ever-rejected 9 after de-counts |
| 64d9d18 | 465 | Canonical v26: board 194/10000, Audit6 Mediums fixed |
| 9fa6ba2 | 466 | Wave 30 report + boss ledger 200 |

Because each commit's full tree was scanned, any file that existed in any
commit — including one later deleted — was scanned in the commit(s) where it
existed.

**Commit messages:** exit 0, clean.

**Author identity:** all 18 commits, author and committer identical, single identity:

```
18  Kunal Kumar Roshan <Kunal650 GitHub noreply address>
(address redacted in this merged copy because the project scanner
flags email shapes; unredacted report stays in the task folder)
```

No namesake, no second author, no bot identity in history.

## Honest limits

- Pattern scanning catches known secret/PII shapes, not every secret; a clean
  scan is one gate, not proof (scanner's own documented limit).
- `.git` internals (config, hooks, reflogs, unreachable objects) were not
  scanned — only the tracked trees that were actually published, matching CI.
  Unreachable objects, if any exist locally, were never pushed via these refs.
- This covers history up to `9fa6ba2`. Any commit pushed after this scan needs
  its own scan (CI tracked-file scan covers each new push).
- Gate bookkeeping (e.g. Task 240's C4 history-scan item) is the boss's call;
  this report supplies the 18/18 evidence, it does not tick the gate itself.
