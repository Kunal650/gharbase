# Audit 29 — GharBase (Task 607)

Date: 2026-12-31 · Target: canonical v96 copy, board **400/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24**
Verdict: **0 Critical · 0 High · 3 Medium · 8 Low** (auth 0/0/0/1 · data 0/0/2/1 · platform 0/0/1/6)

Baseline coordinator-run: claims **0/411 docs**; repo copy probes ke baad v96 se diff-identical.
Audits 1–28 re-report nahi; Audit28 Mediums v96 canonical fixed, Lows Task 603 aur fuzz43 Task 604
parallel branches — overlaps flagged, re-count nahi. Koi external network call nahi (fake data).

Slices: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`
runnable probes ke saath.

## Mediums (3)

- **Data M1** (`storage.py:3153,3156-3169,3175-3179`): PDF simple-dict proof next exclusions
  exact walk re-arm karte hain — zip4×20k Next objects, control 0.386s store; 17 nested dicts
  (16-atom cap se ek zyada) 18.511s/extract 27.615s, 33-digit objnums 12.399s, nested-paren
  title string 4.858s, depth-3 nesting 4.187s, Next 2-ref array 4.500s.
- **Data M2** (`storage.py:6419,6420-6422,6431-6446`): OOXML bulk grammar — zip4 docx 20k tags,
  rect control 0.517s; relative link href 4.369s/extract 3.997s, relative image href 3.704s,
  apostrophe+spaced-equals title 3.786s, two-colon attr name 3.519s.
- **Platform M1**: next leak shapes audit/scanner/board/jobs — 223 next names, 145 imperfect,
  13 all-leak (board/jobsScrub ~135 leak, audit ~72, scanner 26); strong: nostr nsec,
  macaroon, channel_backup, health names (rh_factor/cd4/viral_load/hba1c/genotype), Indian-ID
  next (apaar/samagra/parivar), whistleblower/witness/victim, keytab, snmp_community.
  Separators 112 all-leak, paths 19, CLI 18, commands 17, provider distinct all-leak,
  i18n 106 all-leak; live jobs 8/8 next shapes verbatim store.

## Lows (8)

Auth: enabled backup/report schedule sirf weekday/daily_at badal kar bina step-up postpone
(+6 din / +20 ghante live; disable/retention controls hold). Data: txt/md many-cols formula-end
refusal ~7-10x control (CSV twin fast). Platform: backup ships 331/503 next secret files;
webhook/SDK 123 next suffixes + metadata.goog + embedded-IP wildcard spellings accept
(delivery IP backstop holds); IDNA ancient-RTL/Cyrillic-Ext-C/Mende JS-vs-Python divergence
(no different-domain case); pilot combined-assembly safal; report next cross-field
inconsistencies validate; scrub CPU constants (Armenian/Korean/Punjabi, URL-dense scanner).

Gate BLOCKED 17/24 hi hai. Fix-first: Platform M1, Data M1, Data M2.
