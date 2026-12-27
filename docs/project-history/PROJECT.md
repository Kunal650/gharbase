# 10,000 Agents, Ek Cloud

Started: 2026-12-27 (IST)
Boss: Muse (assigns, checks, rejects, merges — workers never pass themselves)
Owner: Kunal Kumar Roshan (GitHub: Kunal650)
Budget: ₹0. No paid tools, credits, ads, domains, or hosting without Kunal's exact approval.
Income: ₹0. No income promised, ever. Earnings reported plainly, including zero.

## The idea (picked by Muse, tech only, from scratch)

**GharBase** — an open-source, Hindi-first, self-hosted backend
platform: **"Ek laptop, pura cloud."**

Boss decision 2026-12-27 (Wave 1 Task 6): the first working name "NeenvCloud"
was REJECTED — an exact-name Neenv Cloud Services (Gurugram, neenv.cloud) and a
near-identical NeevCloud with a registered India Class 42 mark already exist in
the same space. Renamed to **GharBase** (ghar = home + Base; no exact-name
product found in search). Registry/domain/GitHub availability still unverified —
nothing registered, nothing spent. Wave 1 reports written before the rename
still say NeenvCloud; they are kept as-is for transparency.

One command on an old laptop or cheap VPS gives a small developer / dukaan /
school / NGO in India:

- Auth (email/password, OTP-ready design, sessions)
- Database with a simple REST API generated from tables
- File storage with safe uploads
- Realtime updates, background jobs, cron
- A Hindi/Hinglish/English dashboard a non-expert can understand
- Backup/export that the owner controls — data never locked in

Everything is built from scratch in this repo. Standard-library and battle-tested
primitives (SQLite, hashlib/scrypt, TLS via the platform) are used where
hand-rolling would be unsafe — **crypto is never hand-rolled.** Every dependency
is listed publicly with its licence.

Licence: MIT for code, CC BY 4.0 for docs. 100% open source.

## Why this idea

- Distinct from Kunal's existing tracks: not Dukaan Dost OS (dukaan app),
  not BaithakOS (agent boss layer), not Dost Agent (personal agent).
  NeenvCloud is the *backend platform* those kinds of apps could one day run on.
- Big enough for 10,000 real tasks without padding (see decomposition below).
- Every piece is testable: boss re-runs tests before any PASS.
- Useful even at small scale: MVP demo must run offline on one machine.
- Honest money route later (setup/hosting/support for small Indian businesses),
  proven only after real users — never promised in advance.

## The 10,000 system (honesty rules)

10,000 subagents do **not** run at once — that would be garbar, not work.
10,000 = total specialist agent-tasks in a public ledger, run in waves
(typically 8 at a time) under Muse as boss.

A task counts toward 10,000 only when:
1. It has a written brief with a checkable outcome.
2. The worker delivers a real artifact (code + tests, or a sourced report).
3. Muse independently verifies it (re-runs tests / checks sources).
4. Muse records PASS in the ledger. REWORK and REJECT are recorded too —
   failures stay visible, they are never deleted or hidden.

Anti-padding rule: splitting one real job into fake micro-tasks to inflate the
count is forbidden. If a category runs out of real work, the board says so.

### Planned decomposition (Wave 1 Task 3 must verify/revise; must sum to 10,000)

| Category | Tasks |
|---|---:|
| Core platform (server, config, CLI, plugins) | 1,200 |
| Auth & security | 800 |
| Database & query layer | 1,000 |
| Storage & files | 600 |
| Realtime, queues, cron, functions | 1,000 |
| Dashboard, Hindi UX, accessibility | 800 |
| SDKs (JS, Python, Dart, PHP, …) | 1,000 |
| Templates & example apps | 800 |
| Docs, tutorials, translations | 1,000 |
| Tests, fuzzing, security audits | 1,000 |
| Deploy, backup, migration, ops | 800 |
| **Total** | **10,000** |

## Full transparency in public

Everything below is designed to be public from the first repo push
(push happens only after identity check + secret scan; Wave 1 is local):

- **Public ledger** — every task: ID, role, brief, artifact, test result,
  boss verdict (PASS / REWORK / REJECT), date. No silent edits; corrections
  are new entries.
- **Honest board** — tasks passed / 10,000, users, revenue ₹, cost ₹.
  Zeros shown as zeros.
- **Decision log** — every boss decision with reason, including name changes
  and rejected work.
- **Weekly public report** — what passed, what failed, what is next.
- **Open books** — every rupee in/out, when there is any. Currently ₹0 / ₹0.
- **Privacy line** — transparency covers the project's work, never Kunal's
  personal data, credentials, or user data. Demo data is fake and labelled fake.

## Boss rules (non-negotiable)

1. Pilot first: prove one piece before scaling to many (Beast Tamer lesson).
2. Workers cannot mark themselves PASS. Only boss verification counts.
3. No fake users, fake revenue, fake tests, fake screenshots. Ever.
4. No publishing/pushing/spending in Wave 1. Public launch is a boss gate:
   identity verified (Kunal650), secret scan clean, README honest.
5. Security: no hand-rolled crypto, no secrets in repo, uploads jailed,
   rate limits and abuse controls designed before public demo.
6. Each wave ends with a consolidated boss report to Kunal: passed, failed,
   ledger count, next wave already started.
7. Kunal's only steps: unavoidable identity/login/payout/payment approvals,
   one at a time. Everything else is Muse's job.

## Wave plan

- **Wave 1 (Tasks 1–8): foundation reports** — competitors, architecture/MVP,
  10,000 decomposition, transparency system, security model, name check,
  honest money route, quality gates + first-100-tasks roadmap.
- **Wave 2:** MVP skeleton build (server + auth + one table API + dashboard
  shell + tests), repo launch pack, public ledger tooling.
- **Wave 3+:** feature modules in dependency order, each pilot-tested,
  public launch gate when MVP demo passes offline.

Ledger: 0/10,000 at start. Wave 1 running 2026-12-27.
