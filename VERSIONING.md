# GharBase versioning policy

Status: policy from Task 46 (Wave 6, 2026-12-27); the `0.3.0`
label was applied in Task 83 (Wave 11) and carried into canonical
v8 by the Task 89 merge (Wave 12) and into canonical
v10 by the Task 105 merge (Wave 14) and into canonical
v11 by the Task 113 merge (Wave 15) and into canonical
v12 by the Task 121 merge (Wave 16, uncounted routine merge) and
into canonical v13 by the Task 129 merge (Wave 17, uncounted) and
into canonical v14 by the Task 137 merge (Wave 18, uncounted) and
into canonical v15 by the Task 145 merge (Wave 19, uncounted) and
into canonical v17 by the Task 161 merge (Wave 21, uncounted),
into canonical v18 by the Task 169 merge (Wave 22, uncounted) and
into canonical v19 by the Task 177 merge (Wave 23, uncounted),
into canonical v20 by the Task 185 merge (Wave 24, uncounted) and
into canonical v21 by the Task 193 merge (Wave 25, uncounted),
into canonical v22 by the Task 201 merge (Wave 26, uncounted),
into canonical v23 by the Task 209 merge (Wave 27, uncounted) and
into canonical v24 by the Task 217 merge (Wave 28, uncounted);
release pack finalised Task 176 (Wave 22) with tag gate in
`docs/TAG-CHECKLIST-v0.3.0.md`.
Nothing in this file creates a release. The repo is live at
https://github.com/Kunal650/gharbase, but no version below has
been tagged, released, or given to any user yet. Users: 0. Revenue: ₹0.
Cost: ₹0. Board in this tree: 444/10,000 (Task 100 BLOCKED; after
Task 120 + Task 224 + Task 304 + Task 401 + Task 500 padding-audit de-counts) (generated, `public/BOARD.md`).

## The honest starting point

GharBase is pre-1.0 software built in public, task by task, in waves
of specialist agent-tasks under a boss who verifies each one. A
version number here is a label on a tested tree of code — it is not
a maturity certificate, not a support promise, and not a claim that
the software is ready for anyone's real business data. The honest
board (tasks passed / 10,000, users, revenue ₹, cost ₹) always
travels with the version number; if the two ever disagree, the
ledger wins and the version label is corrected in a new entry,
never by silent edit.

## Scheme: Semantic Versioning, pre-1.0 rules

GharBase uses Semantic Versioning 2.0.0 (`MAJOR.MINOR.PATCH`), with
the pre-1.0 meaning stated plainly so nobody has to guess:

- **0.x — early build.** Anything may change between minor
  versions: HTTP routes, table-API shape, config keys, data-folder
  layout, SDK method names. Breaking changes are allowed in a
  minor bump, but they must be listed in `CHANGELOG.md` under
  "Breaking" with a Hindi upgrade note. Silence about a break is a
  defect, not a policy.
- **MINOR (0.3.0 → 0.4.0)** — new capability a user can see, or a
  breaking change, or a security fix that changes behaviour.
  Example: wiring API keys into the app is minor-level work.
- **PATCH (0.3.0 → 0.3.1)** — bug fixes and security fixes only.
  No new features, no breaking change, no data-format change. If a
  fix needs a data migration, it is not a patch.
- **1.0.0** — not a date and not a marketing milestone. 1.0.0 may
  be declared only when all of these are true and recorded in the
  ledger: the public MVP demo gate (Task 100) has passed honestly,
  at least one real pilot user has run it on their own machine and
  restored from backup, the security audit findings open at that
  time are published with the release, and the upgrade path from
  the previous minor version has been tested end to end. Until
  then every release stays 0.x, however good it feels.

Pre-release suffixes (`-alpha`, `-beta`, `-rc.1`) are allowed only
for trees that are actually handed to someone outside the build
process for testing. Internal wave trees do not get suffixes; they
get ledger entries.

## What the numbers so far actually mean

These labels exist in the code today. None was ever released.

| Label in code | Where it appeared | What it covered | Released? |
|---|---|---|---|
| `0.1.0` | Wave 2, Task 10 core server (`gharbase/__init__.py`) | Server skeleton + Hindi dashboard shell, modules still separate | No — internal only |
| `0.2.0` | Wave 3, Task 17 integration, carried unchanged through Waves 4–5 branches | First integrated app: auth + tables + files + SSE + backup in one command | No — internal only |
| SDK `0.1.0` | Wave 3, Tasks 19–20 (JS `package.json`, Python SDK) | First JS and Python SDKs, tested against mocks | No — internal only |
| `0.3.0` | Wave 11, Task 83 label; canonical v17 tree (Task 161 merge), release pack Task 176, refreshed Task 328 on canonical v36 | First public-release label; JS/Python SDKs `0.2.0`, Dart/Go/PHP/Ruby SDKs `0.1.0` (compile owed) | No — label only, `docs/TAG-CHECKLIST-v0.3.0.md` still gates any tag/release |

A real defect found while writing this policy: the app label stayed
`0.2.0` while Waves 4–5 added rate limiting, audit log, API-key
wiring, trusted-proxy support, backup UI, and SDK live-conformance
fixes. Two different trees answering to one version number is
exactly the confusion versioning exists to prevent. That is why the
first public release must not reuse `0.2.0` (see recommendation).

## Recommendation for the first public release

**First public release: `v0.3.0`.**

Reasoning, in order:

1. `0.1.0` and `0.2.0` already name specific internal trees in the
   ledger and wave reports. Reusing `0.2.0` for a much larger
   Wave 6 tree would make old test evidence ambiguous.
2. The Wave 5/6 work (API keys wired, rate limits, audit log,
   trusted proxy, backup download/restore UI, SDKs fixed against a
   live server) is minor-level capability by the rules above, so
   0.2 → 0.3 is the honest step. It is not 1.0: no pilot has run,
   users are 0, and known bugs are still open (see release notes).
3. SDKs move to `0.2.0` at the same time: their Wave 5
   live-conformance fixes changed real behaviour (auth flow, upload
   format, routes), which is minor-level for a pre-1.0 SDK. SDK
   version need not equal server version, but the release notes
   must state which SDK version was tested against which server
   version.

The bump was done in Wave 11 Task 83: `gharbase/__init__.py`
`__version__` is the single app source (backup `module_version`
derives from it), JS SDK `package.json` and the Python SDK carry
`0.2.0` (Python `pyproject.toml` reads it dynamically from
`gharbase_sdk/client.py`), with a `CHANGELOG.md` entry. The label
is applied; the release itself still waits for the checklist.

## Rules every release must follow

1. **One tree, one number.** A version number is assigned to
   exactly one tree, after the boss re-runs its test suites. If
   the tree changes after numbering, the number changes.
2. **Changelog before tag.** No version is announced without a
   `CHANGELOG.md` section listing Added / Changed / Fixed /
   Security / Breaking / Known issues, including failures and
   audit findings. Good news only is not a changelog.
3. **Honest board in the notes.** Every release note repeats:
   tasks passed / 10,000, users, revenue ₹, cost ₹, taken from the
   generated board — never typed from memory.
4. **Known issues ship in writing.** Open audit findings, untested
   paths (for example: real-browser/phone click test still owed at
   Wave 5), and limits (single process, backup not encrypted) are
   listed in the release notes, not buried in an issue tracker
   nobody reads.
5. **Upgrade path stated.** Each minor release says whether the
   data folder from the previous minor version works as-is, needs
   a migration step, or is not supported — and the Hindi upgrade
   guide is updated in the same change. "Backup pehle" (backup
   first) is step zero of every upgrade, always.
6. **No silent re-release.** If a released tree is found broken,
   the fix is a new patch version with a changelog entry saying
   what was wrong. History is not rewritten to look clean.
7. **Security fixes get a patch fast, with disclosure.** A
   security fix ships as the next patch (or minor, if behaviour
   changes) and the changelog Security section names the finding
   ID (for example audit H1) once the fix is available.
8. **Support window, stated honestly.** Pre-1.0, only the latest
   minor version receives fixes. Older 0.x trees are kept for
   transparency, not maintained. This will be revisited at 1.0.0
   and the change recorded in the decision log.
9. **Licence does not change with version.** Code MIT, docs
   CC BY 4.0, at every version. The software carries a ₹0 licence;
   the owner still pays for their own machine, electricity, and
   any VPS, domain, SMS, or email service they choose.

## What a version number will never be used to imply

- That GharBase is finished, audited by an outside firm, or ready
  for real business data before the gates above say so.
- Any user count, revenue, or adoption beyond the honest board.
- Any comparison with Supabase, Appwrite, Firebase, or PocketBase
  beyond what is built, tested, and cited. Those platforms have
  years of hardening and far more features; GharBase starts far
  behind and says so.
- That 10,000 agent-tasks ran at once. They run in waves under a
  boss; the ledger shows exactly how many have passed.
