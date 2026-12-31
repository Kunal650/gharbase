# Audit 30 — GharBase (Task 619)

Date: 2026-12-31 · Target: canonical v99 copy, board **406/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24**
Verdict: **0 Critical · 0 High · 3 Medium · 7 Low** (auth 0/0/0/1 · data 0/0/2/1 · platform 0/0/1/5)

Baseline coordinator-run: claims **0/415 docs**; repo copy probes ke baad v99 se diff-identical.
Audits 1–29 re-report nahi; Audit29 Mediums v99 canonical fixed (Task 611), Lows Task 615 aur
fuzz44 Task 616 parallel branches — overlaps flagged, re-count nahi. Platform probes parallel
Task 615 tree par bhi re-run hue; wahan fixed shapes overlap hain, counted nahi.
Koi external network call nahi (fake data/placeholder values).

Slices: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`
runnable probes ke saath.

## Mediums (3)

- **Data M1** (`storage.py:3180-3225,3227`): PDF simple-dict caps ek past re-arm exact walk —
  zip4×20k Next objects, control 0.409s store/extract; 33 sibling nested dicts (63-atom body)
  45.010/35.919s vs 32 par 5.311/8.381s, 33 strings 29.997/20.543s, depth-7 6.617s,
  paren-5 5.007s, 129-digit objnum 10.875s. Extract par dobara paid; cap widen karna cliff
  hi aage badhayega — fix span-bounded proof bina atom/depth/digit caps ke.
- **Data M2** (`storage.py:6559-6584`): OOXML ordinary href spellings relative-value charset
  se past — zip4 docx 20k tags, rect control 0.575s, relative href (fix holds) 1.100s;
  query-amp href 3.567/3.519s, ordinary https href 3.379/3.499s, paren href 3.214s,
  brackets/space/unquoted/colon-in-path/entity-amp shapes ~5.4–9.8s. Verdicts unchanged,
  handler-smuggling guard holds.
- **Platform M1**: next leak shapes audit/scanner/board/jobs — Audit29 M1 controls 9/9 hold,
  par 237 next names mein 155 imperfect, 92 all-leak (audit 112/237, scanner 128, board 152,
  jobsKey 144, jobsScrub 153; preimage/lnurl/descriptor/gotra/patient_id/voiceprint/imei/
  pregnancy_test/suicide_risk/kyc_document jaise). Separators 92→16 all-leak, paths 72→48,
  query 32→10, headers 20→5, CLI 75→28, commands 50→13, provider distinct all-leak,
  i18n 246→152 all-leak; live jobs 12/12 next payloads verbatim store, result verbatim,
  scheduler 2/2.

## Lows (7)

Auth: health-overview (Task 612) + settings loaders session death swallow karte hain —
backup/reports 401 unknown render hota hai, clear+redirect nahi (actOv control sahi clear
karta hai); shared-browser admin identity/DOM stale, server acts refuse karta hai, data
render nahi. Data: PDF hex URI C0-split scheme bypass (0x01/08/0B/0E/1F split hex store,
literal twins refuse; tab-split fix holds). Platform: backup next secret files 203/428 ship
v99 par, 174/428 Task 615 ke baad bhi, restore parity 7 disagreements; webhook/SDK next
suffixes 238/259 accept (236 after 615), DDNS/tunnel 46/48, metadata hostnames 34/34,
embedded-IP next spellings 21/29 (delivery IP backstop holds); pilot combined next assembly
safal + report next cross-field inconsistencies validate (dono trees); scrub CPU constants
(scanner XML-attrs/quoted-JSON, jobs keycap-flags).

Overlap flags: Audit29 schedule-postpone Low v99 mein present = Task 615; IDNA next sweep
212 hosts, 6 divergent — Cyrillic-Ext-C JS mein different domain map hota hai (Audit29 L3 se
stronger) par 615 tree par refused, merge-priority; board cold-fold >10s under load known,
v99 regression nahi; credkey slow shapes 615-fixed overlap.

Gate BLOCKED 17/24 hi hai. Fix-first: Platform M1, Data M1, Data M2.
