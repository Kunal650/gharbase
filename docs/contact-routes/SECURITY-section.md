> **Historical pack — superseded 2026-12-27 (Task 164).** The public
> repository https://github.com/Kunal650/gharbase is live and private
> vulnerability reporting is enabled; `SECURITY.md`,
> `CODE_OF_CONDUCT.md`, and `.github/ISSUE_TEMPLATE/config.yml` carry
> the current routes. Lines below saying no repo exists / placeholders
> are the dated preparation record, kept for transparency — do not
> follow them as current instructions.

# Ready-to-paste SECURITY.md sections (Task 45)

Paste into `SECURITY.md` (replacing the "Reporting a vulnerability"
and "What to expect" sections + launch note in the Task 15 draft)
**only at launch**, after PVR is enabled and the email exists.
Replace every `OWNER-DECISION` placeholder with the real,
owner-designated value. If any placeholder remains, do not publish.

---

## Variant A — PVR + dedicated email (boss recommendation)

<!-- PASTE FROM HERE -->

## Reporting a vulnerability

Please report security issues **privately**. Do not open a public
issue, pull request, or discussion about a vulnerability before a
fix is available — that exposes every user of the project.

Two private routes, use either:

1. **GitHub (preferred if you have a GitHub account):** on this
   repository, go to the **Security** tab → **Report a
   vulnerability**. The form is private between you and the
   maintainer.
2. **Email (no GitHub account needed):**
   `OWNER-DECISION: <dedicated project email address>`
   with subject `GharBase security`. Hindi, Hinglish, or English —
   all are welcome.

What to include, as far as you can:

- What the issue is, and which part of GharBase it affects
- Version or commit, and how you ran it (old laptop / VPS / other)
- Steps to reproduce, using **fake demo data only**
- What an attacker could do with it (impact)
- Any suggested fix, if you have one

**Never send** real passwords, OTPs, API keys/tokens, private keys,
or real user/customer data in a report. If a secret was exposed,
say that it was exposed and rotate it — do not paste the secret
itself. Full guidance in Hindi and English:
`OWNER-DECISION: <link to reporter guidance in repo, once placed>`

## What to expect

GharBase is maintained by one person. Honest timelines, not
marketing timelines:

- **Acknowledgement within 7 days** of your report reaching us.
  This is a genuine aim, checked against a weekly triage rhythm —
  not a 24-hour promise we would break.
- **An update by day 14**: confirmed / not confirmed / needs more
  detail, and the fix plan if confirmed.
- **Fix before public detail.** After the fix is available, a
  write-up is published and the project ledger records the
  security task; before the fix, the ledger notes only "security
  fix, detail after patch".
- **Credit** in the write-up if you want it; anonymity if you
  prefer. Tell us which.
- If you hear nothing after 14 days, please send one reminder on
  the same route. If there is still no response 14 days after
  that, you may disclose responsibly — we would rather know we
  failed than have a vulnerability stay hidden because of us.

There is **no bug bounty programme and no payment is promised**.
Reports are still genuinely welcome, and credited.

If your own deployment is being actively attacked right now, this
inbox is not an emergency service: disconnect the machine from the
internet first, preserve logs if you can do so safely, then report.

<!-- PASTE TO HERE -->

---

## Variant B — PVR only (only if owner refuses any published email)

Use only with the limit stated in plain words. Boss recommendation
is Variant A; Variant B exists so the trade-off is explicit, not
hidden.

<!-- PASTE FROM HERE -->

## Reporting a vulnerability

Please report security issues **privately**. Do not open a public
issue, pull request, or discussion about a vulnerability before a
fix is available — that exposes every user of the project.

**Route:** on this repository, go to the **Security** tab →
**Report a vulnerability**. The form is private between you and
the maintainer.

Honest limit: this route needs a GitHub account, and the project
currently publishes no email address. If you cannot use GitHub,
we currently have no private route for you — that is a known gap,
recorded in the project decision log, not something we will
pretend away. Please do not post vulnerability details publicly
instead; a public post saying only "I found a security issue and
need a private contact route" (no details) is acceptable.

What to include, as far as you can:

- What the issue is, and which part of GharBase it affects
- Version or commit, and how you ran it
- Steps to reproduce, using **fake demo data only**
- What an attacker could do with it (impact)

**Never send** real passwords, OTPs, API keys/tokens, private
keys, or real user/customer data in a report.

## What to expect

GharBase is maintained by one person. We aim to acknowledge
reports within **7 days** and update by **day 14**. The fix lands
before public detail; after the fix, a write-up is published and
the ledger records the security task. Credit if you want it,
anonymity if you prefer. There is no bug bounty programme and no
payment is promised.

<!-- PASTE TO HERE -->

---

## Paste notes for the boss

- Keep the Task 15 draft's "Honest status" and "Security rules"
  sections; update "no release yet" wording only when a release
  actually exists.
- The guidance link placeholder resolves when
  `REPORTER-GUIDANCE-HI-EN.md` is placed in the repo (suggested:
  `docs/reporter-guidance.md`); until then, inline the never-send
  list (already in the paste text) and drop the link sentence.
- After pasting: grep `OWNER-DECISION` — zero hits required.
