> **Historical pack — superseded 2026-12-27 (Task 164).** The public
> repository https://github.com/Kunal650/gharbase is live and private
> vulnerability reporting is enabled; `SECURITY.md`,
> `CODE_OF_CONDUCT.md`, and `.github/ISSUE_TEMPLATE/config.yml` carry
> the current routes. Lines below saying no repo exists / placeholders
> are the dated preparation record, kept for transparency — do not
> follow them as current instructions.

# Contact Routes — Options Analysis (Task 45)

Date: 2026-12-27 · Constraints: ₹0 budget, solo maintainer (Kunal,
GitHub Kunal650) + Muse as project boss, no users yet, nothing
published. Two different jobs must not be confused:

1. **Security reporting** — private vulnerability disclosure. Must
   never land in a public issue before a fix.
2. **Code of Conduct (CoC) reporting** — private conduct concerns.
   Must never require posting private details publicly, and must
   not be sent through the vulnerability channel (wrong audience,
   wrong workflow, and it teaches reporters the channel is
   general-purpose).

Facts about GitHub features below were checked against GitHub Docs
on 2026-12-27 (sources at the end). Menu labels can change; verify
on the live repo at activation.

---

## A. Security reporting options

### A1. GitHub Private Vulnerability Reporting (PVR)

How it works: owner/admin of a **public** repo enables it
(Settings → Security and quality → Advanced Security → Private
vulnerability reporting). Anyone can then use **Security tab →
Report a vulnerability**; the form asks for summary, details,
proof of concept, and impact by default, and shows the repo's
`SECURITY.md` policy above the form. The reporter is added as
collaborator/credited user on the draft advisory and can start a
temporary private fork to propose a fix. GitHub rate-limits
reports (e.g. max 5 per reporter per repo per 24h, repo accepts
max 10 per 24h by default) which blunts spam floods.

Pros:
- ₹0, no new account, no address to publish or get harvested.
- Private by design; structured form produces usable reports.
- Advisory workflow attached (draft → fix → publish → credit),
  which matches this project's transparency rules: detail after
  patch, ledger entry after fix.
- Rate limits + GitHub account requirement filter drive-by spam.

Cons / limits:
- Reporter needs a GitHub account. A dukaan owner or school admin
  who finds a problem in their own deployment may not have one —
  exactly the audience GharBase is built for.
- Only exists after the repo exists and the toggle is on; enabling
  it does not by itself guarantee notifications reach the owner —
  notification settings must be checked with a test.
- Reports live inside GitHub; if GitHub is down or the account is
  locked, the channel is down with it.

### A2. Dedicated project email

A separate mailbox used only for project contact (security
fallback + CoC), address published in `SECURITY.md` /
`CODE_OF_CONDUCT.md`. Created and owned by Kunal; Muse does not
create accounts or invent the address.

Pros:
- Works for anyone, GitHub account or not; familiar to non-devs.
- One address covers security fallback **and** CoC (PVR cannot).
- ₹0 with a free mailbox provider; no domain purchase needed.
- Independent of GitHub availability.

Cons / limits:
- Published address gets spam/scams; needs filtering discipline
  (never trust "your repo will be deleted, click here" mail).
- One more account to secure (strong password, 2-step verification,
  recovery) — owner's identity step.
- Unstructured: report quality depends on the guidance we publish
  (`REPORTER-GUIDANCE-HI-EN.md` exists for this).
- Plain email is not end-to-end encrypted; guidance must tell
  reporters never to send passwords/OTP/real data (it does).

Variants considered and rejected:
- *Personal email published directly* — exposes Kunal's personal
  address forever, mixes project reports with personal mail.
  Rejected on privacy line (PROJECT.md).
- *Plus-alias of a personal address* (e.g. `name+gharbase@…`) —
  still reveals the base personal address. Rejected, same reason.
- *Custom-domain address* (e.g. `security@<domain>`) — domain +
  mail hosting cost money; ₹0 budget. Revisit only after revenue,
  with exact approval. Also the GharBase name/domain check is
  still open (Wave 5 Task 39), so no domain exists to use.
- *GitHub profile public email / noreply address* — profile email
  is a personal-address exposure if set; the `users.noreply`
  address does not receive mail. Neither is a reporting route.

### A3. Web form (Google Forms / Tally / Typeform-style)

Pros:
- Structured fields without a GitHub account; can ask the exact
  questions in Hindi + English.
- Hides the destination address from harvesters.

Cons / limits:
- A third party stores sensitive vulnerability/CoC reports —
  a new data processor, its terms, retention, and breach surface,
  for a project whose pitch is owner-controlled data.
- Notification path (form → email) can silently break; a report
  sitting unseen is worse than no form.
- Free tiers have limits/terms that change; each must be checked
  before adoption and re-checked later — maintenance for zero
  current users.
- Reporters cannot easily attach follow-up context or get a
  threaded reply; acknowledgement depends on them leaving a
  contact, which CoC reporters may not want to do.
- Still needs a destination mailbox behind it — it does not remove
  the email decision, it adds to it.

Verdict: **not at launch.** Revisit only if real report volume
makes email triage painful, and only after checking the provider's
current terms/privacy at that time.

### A4. Public issue with "security" label — rejected outright

Exposes the vulnerability before a fix. GitHub's own guidance and
this project's SECURITY draft both forbid it. Listed only so the
rejection is on record. The issue-template config
(`issue-template-config.yml.draft`) actively steers people away
from this.

---

## B. Code of Conduct reporting options

### B1. Same dedicated project email (recommended)

Pros: private, works without GitHub account, ₹0, one mailbox to
check, reporter chooses how much identity to share. Cons: same
spam/securing notes as A2; a report about the maintainer himself
goes to the maintainer — stated honestly in the CoC section (solo
project; no independent committee exists, and pretending otherwise
would be a fake claim).

### B2. PVR channel — rejected

PVR is for vulnerabilities. Routing conduct reports there mixes
sensitive personal reports into the security advisory workflow and
breaks reporter expectations. Do not do this.

### B3. Public issue / Discussions — rejected as the reporting route

CoC reports contain private details; a public route either exposes
them or silences reporters. Public channels stay for general
questions, with the config steering private matters to email.

### B4. Form — not at launch

Same reasoning as A3, stronger: CoC reports are the most sensitive
text the project will ever receive; handing them to a form
processor at zero users is unjustified.

### B5. "Contact via GitHub profile" — insufficient alone

GitHub has no general private DM for this. A profile link without
a published private route is not a reporting channel; the current
CoC draft's "route listed on the repository profile" placeholder
is exactly the blocker this pack resolves.

---

## C. Recommendation (boss)

| Job | Primary | Fallback |
|---|---|---|
| Security | GitHub PVR (enable at repo creation) | Dedicated project email |
| Code of Conduct | Dedicated project email | — (none honest at ₹0/solo) |
| General questions | Public issues/discussions (config-steered) | — |

- One owner decision (dedicated email: create or designate) + one
  toggle at repo creation (PVR + notification check) closes the
  launch-gate blocker. Everything else is prepared in this pack.
- If Kunal refuses any published email: security can still launch
  PVR-only (`SECURITY-section.md` Variant B, which states the
  no-GitHub-account limit honestly), but CoC would have **no**
  private route. Boss recommendation in that case: do not claim a
  CoC reporting process exists; either delay public launch or
  publish the CoC with the limit stated in plain words. A fake
  route is worse than an admitted gap.
- No bug bounty, no payment promise (unchanged from Task 15 draft).
- Response promise: acknowledge within 7 days (aim), update by
  day 14 — see `RESPONSE-TIME-WORDING.md`. A solo maintainer
  promising 24 hours would be the first broken promise of the
  project.

## D. Activation steps (at launch, in order)

1. Repo created under Kunal650; identity verified live.
2. Enable PVR; confirm "Report a vulnerability" button; send/observe
   a test notification path (owner notification settings: watch /
   security alerts + email).
3. Dedicated email created/designated by Kunal; 2-step verification
   and recovery set by him; test message both ways; spam check.
4. Paste sections, replace every `OWNER-DECISION` placeholder,
   remove launch notes, install `config.yml` with the real URL.
5. Grep: zero placeholders, zero invented addresses; secret/PII
   scan clean; tick launch-gate boxes with evidence + date.

## Sources (checked 2026-12-27)

- GitHub Docs, "Privately reporting a security vulnerability":
  https://docs.github.com/en/enterprise-cloud@latest/code-security/how-tos/report-and-fix-vulnerabilities/report-privately
- GitHub Docs, "Configuring issue templates for your repository"
  (`config.yml`, `blank_issues_enabled`, `contact_links`):
  https://docs.github.com/en/enterprise-server@3.14/communities/using-templates-to-encourage-useful-issues-and-pull-requests/configuring-issue-templates-for-your-repository

Note: the first source is the Enterprise Cloud docs path returned
by search; the feature behaviour described (public-repo PVR,
anyone can report, form fields, rate limits) is the documented
github.com behaviour, but the boss must re-verify labels/steps on
the live repo at activation — this pack does not claim the toggle
has been seen working, because no repo exists yet.
