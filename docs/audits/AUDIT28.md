# Audit 28 — GharBase (Task 595)

Date: 2026-12-31 · Target: canonical v93 copy, board **394/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24**
Verdict: **0 Critical · 0 High · 6 Medium · 9 Low** (auth 0/0/1/1 · data 0/0/3/2 · platform 0/0/2/6)

Baseline coordinator-run: claims **0/407 docs**; repo copy probes ke baad v93 se diff-identical.
Audits 1–27 re-report nahi; Audit27 Mediums v93 canonical fixed, Lows Task 591 aur fuzz42 Task 592
parallel branches — overlaps flagged, re-count nahi. Koi external network call nahi (fake data).

Slices: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`
runnable probes ke saath.

## Mediums (6)

- **Auth M1** (`app.py:4253,5750,3978`): keep-alive `_key_scopes`/`_key_id` carry-over session
  API-key acts ko poison karta hai — member key ke baad usi connection par admin session mint
  401 `invalid_api_key` (fresh-conn control 201); cross-owner revoke sahi step-up ke saath bhi
  401, member key live rehta hai. Proxy pooling par cross-user persistent. Fix: dono fields
  `_dispatch` mein per-request reset.
- **Data M1** (`storage.py:3091,3096,3100,4290,4404`): PDF non-simple dicts bulk proof harate
  hain — zip4×20k `/Next`, control 0.609s store; long comment separator 17.589s/extract
  13.919s, depth-2 nested 16.184s, string-in-body 13.004s, `#`-escape name 23.612s, 11-digit
  objnums 14.101s; deferred-budget fallbacks bhi slow.
- **Data M2** (`storage.py:6069,6205,6259,6320`): OOXML bulk grammar — zip4 docx 20k tags,
  paragraph 2.374s / distinct-rect 3.682s control; apostrophe in double-quoted attr
  21.410s/extract 16.966s, unicode attr name 16.282s, `<` in value 10.387s, dense `animate`
  7.839s, `image href="#…"` 6.500s.
- **Data M3** (`storage.py:8468,8477,8831,9389`): CSV many-cols long line — benign
  0.128/0.215/0.702s at 1/2/4 MiB; candidate at end formula-end refused 1.502/2.593/8.188s
  (~12×), signed-number-end stored 0.666/1.385/2.924s; ~20s at 10 MiB cap.
- **Platform M1**: next leak shapes audit/scanner/board/jobs — 344 next names, 101 all-leak
  (biometric/health/Indian-ID/share; board 260/344 leak), word separators 138 all-leak, bare
  `api key V`, `/pass/ /key/ /verify/ /magic/ /invite/` paths, leet, Redis/MySQL forms,
  query/CLI next sets, distinct provider prefixes all-leak, 68 all-leak i18n password names;
  live jobs 9/9 next shapes verbatim store.
- **Platform M2** (`sdk/js/src/index.js:395`, Python SDK, `webhooks.py:457`): IDNA divergence
  next class — Cherokee host JS vs Python/webhook alag domain encode karte hain; 63 format/tag
  chars Python/webhook IDN label mein accept, JS refuse; leading combining mark, bidi/
  unicode-digit final-label divergence.

## Lows (9)

Auth: clipboard-copy + reference-picker debounce epoch guard nahi. Data: `.txt`/`.md`
comma/semicolon/pipe-cell formula stored; arithmetic near-miss CPU. Platform: backup ships
189/330 next secret files; webhook/SDK next suffixes + sslip/nip embedded-private-IP +
punctuation labels; markdown PUA/noncharacter retained; pilot window started_on se anchored
nahi; report duplicate entries validate; scrub CPU constants.

Gate BLOCKED 17/24 hi hai. Fix-first: Auth M1, Platform M1, Data M1, Data M2, Platform M2,
Data M3.
