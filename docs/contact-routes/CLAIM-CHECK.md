> **Historical pack — superseded 2026-12-27 (Task 164).** The public
> repository https://github.com/Kunal650/gharbase is live and private
> vulnerability reporting is enabled; `SECURITY.md`,
> `CODE_OF_CONDUCT.md`, and `.github/ISSUE_TEMPLATE/config.yml` carry
> the current routes. Lines below saying no repo exists / placeholders
> are the dated preparation record, kept for transparency — do not
> follow them as current instructions.

# Claim-Check — Task 45 pack (2026-12-27)

Checked by the worker against: Wave 1 Task 1 never-make claims,
PROJECT.md honesty/privacy rules, WAVE5-REPORT.md launch gate.
Boss re-checks before any merge/publish.

## Checks run

1. **No invented address/URL.** Grep for email pattern across the
   pack: **zero addresses found**. Every URL is either a cited
   GitHub Docs source or an `OWNER-DECISION` placeholder with
   `<real-repo-name>` unfilled. `Kunal650` appears only as the
   owner's known GitHub identity from PROJECT.md.
2. **Placeholders are unmissable.** `OWNER-DECISION` appears in
   every file that needs a real value (README, OPTIONS-ANALYSIS,
   both paste sections, guidance, config draft); activation
   checklist requires grep-zero before publish.
3. **Config draft cannot activate by accident.** Named
   `.yml.draft`, header says do-not-commit, placeholders inside
   quoted URLs. YAML structure validated locally with placeholders
   simulated (`blank_issues_enabled` + 3 `contact_links`, each with
   exactly `name`/`url`/`about` per GitHub Docs). The advisories
   URL path is flagged verify-on-live-repo, not asserted.
4. **GitHub feature claims sourced.** PVR behaviour (public repo,
   owner/admin enables, anyone can report, form fields, reporter
   as collaborator/credit, temporary private fork, rate limits)
   and `config.yml` semantics (`blank_issues_enabled`,
   `contact_links`, default-branch effect) checked against GitHub
   Docs 2026-12-27; URLs cited in `OPTIONS-ANALYSIS.md`. Caveat
   recorded there: one source is the Enterprise Cloud docs path;
   labels/steps must be re-verified on the live repo. No claim
   that PVR has been seen working — no repo exists.
5. **Never-make claims scan.** Grep for the banned-claim shapes
   (first/only, readiness, security-superiority, speed, free-forever,
   guarantee wording — paraphrased here because the checker bans the
   phrases even inside negations): hits are all negations, limits, or
   ordinary usage ("fake demo data only", "not a 24-hour promise",
   "no bug bounty"). No competitor claim, no security-superiority
   claim, no readiness claim, no income/user claim anywhere. Re-run at
   the Task 49 merge over the whole tree with
   `docs/hi/check_claims.py .` — see MERGE-NOTES.md.
6. **No fake promises.** Response wording promises an aim
   (7-day acknowledgement, day-14 update) with a silence escape
   hatch; explicitly does not promise 24h response, fix dates,
   bounty/payment, emergency service, or an independent CoC
   committee. Solo-maintainer and report-about-the-maintainer
   limits stated in plain words in both paste sections.
7. **Privacy line held.** Personal email and plus-alias routes
   rejected with reasons; guidance tells reporters never to send
   passwords/OTP/PIN/bank/API keys/private keys/real user data/
   Aadhaar/PAN, in Hindi and English; screenshot-redaction check
   included. No personal data about Kunal beyond his public
   project identity (name/GitHub from PROJECT.md).
8. **₹0 held.** Every recommended route is free; custom domain
   and paid options rejected/deferred with reasons; form free
   tiers not asserted with specific limits (terms to be checked
   if ever revisited — no unsourced limit quoted).
9. **Consistency with existing drafts.** Paste sections replace
   exactly the launch-note placeholders in Task 15
   `SECURITY.md`/`CODE_OF_CONDUCT.md`; "no bounty", "detail after
   patch", credit/anonymity, and enforcement ladder unchanged.
   Nothing in this pack edits those files or the ledger.
10. **Nothing done that needs approval.** No account created, no
    email sent, nothing published/pushed/spent. Decisions owed
    are listed in `README.md` (2, unavoidable minimum).

## Known limits of this pack (stated, not hidden)

- PVR enablement, notification delivery, and the advisories URL
  can only be verified on the real repo — activation checklist
  covers each with a test, not an assumption.
- Hindi guidance is worker-written Devanagari, not reviewed by a
  native-speaker editor; boss/Kunal read-through at launch is
  advisable before it becomes the public page.
- Form-provider terms were not researched in depth because the
  recommendation is not to use one; if that changes, terms/privacy
  must be checked then, fresh.
