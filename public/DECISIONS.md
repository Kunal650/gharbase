# Decision Log — 10,000 Agents, Ek Cloud (GharBase)

Every boss decision a future reader would ask "why?" about, with reasons. Append-only: reversing a decision is a new entry; the old entry stays readable. Machine-readable source: `public/decisions.jsonl` (this file is its generated human view).

Boss: Muse · Owner: Kunal650 (GitHub)

_Generated from `decisions.jsonl` by `tools/decisions.py` — do not hand-edit. Append a new entry to the JSONL and regenerate; reversing a decision is a new entry, never an edit to an old one._

---

## D-0001 — 2026-12-27 — 10,000 means ledger tasks in waves, not simultaneous agents

**Decision:** Run specialist agent-tasks in waves \(typically about 8 at a time\) under Muse as boss. A task counts toward 10,000 only after boss verification and a recorded PASS. REWORK and REJECT are recorded too.

**Reason:** Thousands of simultaneous agents would produce unverifiable work. Waves keep every artifact checkable, and failures stay visible.

**Alternatives considered:** Literal mass concurrency — rejected\: no verification capacity, fake progress

**Reverses:** none · **Task refs:** —

## D-0002 — 2026-12-27 — Idea picked\: Hindi-first self-hosted backend, from scratch

**Decision:** Build GharBase, an open-source, Hindi-first, self-hosted backend platform \("Ek laptop, pura cloud"\)\: auth, database with REST API from tables, file storage, realtime, jobs/cron, Hindi dashboard, and owner-controlled backup/export. Tech only, built from scratch in this repo, distinct from the owner's other projects.

**Reason:** Big enough for 10,000 real tasks without padding; every piece is testable; useful at small scale if the offline MVP demo passes.

**Alternatives considered:** Other product directions were set aside because this one is a platform other small apps could one day run on, and its honest difference \(Hindi-first non-expert UX + offline old-laptop operation + India-shaped templates + plain backup + public ledger\) is a combination competitors do not market, even though each feature exists elsewhere.

**Reverses:** none · **Task refs:** 1, 2

## D-0003 — 2026-12-27 — Cryptography is never hand-rolled

**Decision:** Use standard-library and battle-tested primitives only \(for example SQLite, \`hashlib.scrypt\`, \`secrets\` tokens, TLS via the platform\). Every dependency is listed publicly with its licence.

**Reason:** Hand-rolled crypto in an auth/database/file-upload product is exactly where breaches happen.

**Alternatives considered:** Writing custom crypto to stay dependency-free — rejected as unsafe. Known consequence, stated honestly\: the Python standard library has no AEAD/Ed25519, so encrypted backups and signed updates need one declared, vetted dependency or they do not ship.

**Reverses:** none · **Task refs:** 2, 5

## D-0004 — 2026-12-27 — Licence\: MIT code, CC BY 4.0 docs

**Decision:** Code under MIT, docs under CC BY 4.0, with no seat or collection caps and no telemetry by default.

**Reason:** A permissive, no-gate licence is part of the trust offer for small users who cannot afford surprises later.

**Alternatives considered:** Source-available or capped-free licences — rejected\: they contradict the open-source promise of this project.

**Reverses:** none · **Task refs:** 1

## D-0005 — 2026-12-27 — Budget ₹0; no income promised

**Decision:** No paid tools, credits, ads, domains, or hosting without the owner's exact approval. Income is ₹0 and reported plainly, including zero. Any future income would come from work around the software \(setup/support\), only after a working MVP and real pilot users.

**Reason:** Honest numbers are the project's credibility; promising income in advance would break it.

**Alternatives considered:** Spending ahead of proof — rejected.

**Reverses:** none · **Task refs:** 7

## D-0006 — 2026-12-27 — Privacy line\: transparency covers the work, never the person

**Decision:** The ledger, board, decision log, weekly reports, and open books are public. Personal data, credentials, and user data are never published. Demo data is fake and labelled fake. When transparency and privacy conflict, privacy wins and the redaction itself is noted.

**Reason:** Full transparency about the project must not become exposure of the owner or of future users.

**Alternatives considered:** Publishing everything including personal detail — rejected outright.

**Reverses:** none · **Task refs:** 4

## D-0007 — 2026-12-27 — Working name "NeenvCloud" REJECTED, renamed to GharBase

**Decision:** The first working name, "NeenvCloud", is rejected and the product is renamed \*\*GharBase\*\* \(ghar = home + Base\).

**Reason:** Wave 1 Task 6 found an exact-name Neenv Cloud Services \(Gurugram, neenv.cloud\) and a near-identical NeevCloud with a registered India Class 42 mark already operating in the same space. Keeping the name would invite confusion and a trademark conflict. A search found no exact-name GharBase product, but registry, domain, and GitHub availability are still unverified — nothing is registered and nothing has been spent. Wave 1 reports written before the rename still say NeenvCloud; they are kept as-is for transparency, with the rename noted here and in the ledger.

**Alternatives considered:** Keeping NeenvCloud and hoping — rejected\: exact-name plus registered-mark conflict in the same space. Other candidate names were considered in Task 6; GharBase closest matched the "home laptop" idea in plain Hindi.

**Reverses:** the informal working-name choice in the project charter \(not a numbered decision\) · **Task refs:** 6

## D-0008 — 2026-12-27 — Stack\: Python standard library, one process, offline MVP

**Decision:** Python standard library only, zero runtime dependencies\: threaded \`http.server\`, SQLite \(system DB + app DB\), jailed filesystem storage, SSE realtime, in-process jobs/cron, vanilla Hindi dashboard, one process, one command, fully offline. Revisiting this \(for example a Go rewrite\) requires a new decision entry with evidence.

**Reason:** Runs on an old laptop without Docker expertise; every piece is testable; no dependency licence or supply-chain surprises at MVP. MVP proof is defined as\: Wi-Fi off, Hindi admin setup, table CRUD via dashboard + API key, file upload, live SSE update, cron backup, export restores clean. Any internet need is an MVP failure.

**Alternatives considered:** Heavier multi-service stacks — rejected for the target user and machine.

**Reverses:** none · **Task refs:** 2

## D-0009 — 2026-12-27 — Public launch is a boss gate; local until it passes

**Decision:** Nothing is pushed or published until the launch gate in \`LAUNCH-GATE.md\` passes in full\: identity verified as Kunal650, secret and privacy scan clean on tree and history, honest README, transparency plumbing in place, and boss sign-off from a clean clone. The launch decision itself, with board numbers at launch, will be logged here.

**Reason:** A public repo with a wrong identity, a leaked secret, or an overclaiming README cannot be un-published.

**Alternatives considered:** Push first, fix later — rejected.

**Reverses:** none · **Task refs:** 4, 15

## D-0010 — 2026-12-27 — Canonical assembly\: one merged tree, ledger synced per wave

**Decision:** The canonical GharBase tree is assembled locally by sequential boss-verified merges \(v1 Task 25 through v9 Task 97\). Each merge appends the prior wave's ASSIGNED+PASS entries from boss verdicts, regenerates BOARD/LEDGER/OPEN-BOOKS/DECISIONS and head anchors, and re-runs the full suites before the tree is called canonical. Board at v9\: 96/10,000, 0 users, revenue 0, cost 0. Task 100 demo gate was recorded BLOCKED \(10/24 criteria\) and remains open until the owner sitting. This is an assembly decision only; it is not a launch decision, and nothing is pushed or published by it.

**Reason:** Branch-only fixes and hand-typed numbers are how public claims go stale. One canonical tree with generated numbers keeps README, board and ledger telling the same story, and merge notes record every integration call.

**Alternatives considered:** Publishing branches separately — rejected\: readers cannot tell which tree is true. Hand-editing generated files to match — rejected\: generated files are regenerated, never edited.

**Reverses:** none · **Task refs:** 25, 41, 49, 57, 65, 79, 81, 89, 97
