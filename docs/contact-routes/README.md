> **Historical pack — superseded 2026-12-27 (Task 164).** The public
> repository https://github.com/Kunal650/gharbase is live and private
> vulnerability reporting is enabled; `SECURITY.md`,
> `CODE_OF_CONDUCT.md`, and `.github/ISSUE_TEMPLATE/config.yml` carry
> the current routes. Lines below saying no repo exists / placeholders
> are the dated preparation record, kept for transparency — do not
> follow them as current instructions.

# Task 45 — Contact Routes Pack (Wave 6)

Date: 2026-12-27 · Project: GharBase ("10,000 Agents, Ek Cloud")
Status: **draft pack only. No account created, nothing published,
pushed, or spent. No contact address is invented anywhere in this
pack** — every address/URL slot is marked `OWNER-DECISION`.

This pack closes the preparation half of the Wave 5 launch-gate
blocker "contact routes (security + CoC)" (`WAVE5-REPORT.md`). The
other half — actually enabling/creating the routes — needs the real
repo and one owner decision (below), so it cannot be done from here
honestly.

## Boss recommendation (one line)

**Security: GitHub Private Vulnerability Reporting (PVR) as the
primary route + one dedicated project email as fallback. Code of
Conduct: that same dedicated project email. No web form at launch.**

Why, in short (full analysis: `OPTIONS-ANALYSIS.md`):

- PVR is built for exactly this: private, structured (summary /
  details / proof of concept / impact), no public email address to
  harvest, advisory + temporary-private-fork workflow attached, and
  it works on a public repo at ₹0. It only exists once the repo
  exists and the owner/admin enables it — that toggle is part of
  repo creation, not a separate project.
- PVR alone is not enough: a reporter without a GitHub account has
  no route in, and PVR is for vulnerabilities only — it must not be
  used for Code of Conduct reports. One dedicated project email
  covers both gaps (security fallback + CoC), keeps Kunal's personal
  address unpublished, and costs ₹0.
- A form (Google Forms / Tally / similar) adds a third-party data
  processor holding sensitive reports, a notification path that can
  silently break, and terms/limits that must be re-checked — for no
  benefit over email at zero users. Revisit only if report volume
  ever justifies it.
- Response promise is honest for a solo maintainer: acknowledge
  within **7 days** (aim, not a guarantee of a fix date), update by
  day 14, no 24-hour theatre. Wording: `RESPONSE-TIME-WORDING.md`.

## Files in this pack

| File | What it is |
|---|---|
| `OPTIONS-ANALYSIS.md` | Options for security + CoC reporting at ₹0, pros/cons, recommendation, activation steps |
| `SECURITY-section.md` | Ready-to-paste `SECURITY.md` reporting + expectations sections (Variant A: PVR + email; Variant B: PVR only, with its honest limit stated) |
| `CODE_OF_CONDUCT-section.md` | Ready-to-paste CoC reporting + enforcement-contact section |
| `REPORTER-GUIDANCE-HI-EN.md` | Hindi (Devanagari) + English: kya bhejein, kya kabhi na bhejein (passwords/OTP/data), for security and CoC reports |
| `RESPONSE-TIME-WORDING.md` | Honest solo-maintainer response-time wording, EN + Hindi, plus internal triage rhythm |
| `issue-template-config.yml.draft` | `.github/ISSUE_TEMPLATE/config.yml` draft — activates only when the real repo URL replaces the placeholders |
| `CLAIM-CHECK.md` | Claim-check of this pack against the project's never-make claims and honesty rules |

Existing drafts this pack feeds: `wave2/task15-repo-pack/SECURITY.md`
and `CODE_OF_CONDUCT.md` (their "Launch note" placeholders are what
these sections replace at launch). This pack does not edit those
files; the boss merges at repo-assembly time.

## Decisions owed by Kunal (unavoidable minimum — 2)

1. **One dedicated project email: approve creating it, or designate
   an existing address he is willing to publish.** Account creation
   / OTP / recovery settings are his identity steps; Muse cannot
   and must not create it or invent the address. Until this is
   decided, every `OWNER-DECISION` placeholder stays unfilled and
   the launch gate stays open. (If he refuses any email: security
   can launch PVR-only via Variant B, but CoC then has no private
   route — that trade-off is stated plainly in the analysis, and
   the boss recommendation is not to launch CoC reporting with only
   a public-issue route.)
2. **At repo creation (already an owed launch step): enable Private
   Vulnerability Reporting** (Settings → Security and quality →
   Advanced Security) **and confirm security-alert notifications
   reach him.** One toggle + one notification check, done in the
   same sitting as the Kunal650 identity verification. The real
   repo URL from that step is what activates
   `issue-template-config.yml.draft`.

Nothing else is owed: response-time wording, templates, guidance,
and config are prepared here and need no further choice. If Kunal
wants a different acknowledgement window than 7 days, that is a
one-word change in `RESPONSE-TIME-WORDING.md` — default stands
without asking.

## Activation checklist (boss, at launch — not now)

- [ ] Repo exists under Kunal650, identity verified live (existing
      launch-gate item).
- [ ] PVR enabled; "Report a vulnerability" button visible on the
      Security tab; test notification received by owner.
- [ ] Dedicated email exists / designated; a test message sent and
      received; spam folder checked; recovery method set by owner.
- [ ] `SECURITY-section.md` Variant A pasted into `SECURITY.md`,
      placeholders replaced with the real address, launch note
      removed.
- [ ] `CODE_OF_CONDUCT-section.md` pasted into
      `CODE_OF_CONDUCT.md`, placeholder replaced, launch note
      removed.
- [ ] `issue-template-config.yml.draft` → `.github/ISSUE_TEMPLATE/config.yml`
      with real repo URL; YAML validated; chooser checked on the
      default branch.
- [ ] Grep the tree: zero `OWNER-DECISION` placeholders remain,
      zero invented addresses, secret/PII scan clean.
- [ ] Launch-gate contact-routes boxes ticked with date + evidence
      (button seen, test mail received) in the decision log.
