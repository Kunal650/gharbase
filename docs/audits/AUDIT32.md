# Audit 32 — GharBase (Task 643)

Date: 2026-12-31 · Target: canonical v105 copy, board **418/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24**
Verdict: **0 Critical · 0 High · 5 Medium · 9 Low** (auth 0/0/0/2 · data 0/0/4/1 · platform 0/0/1/6)

Baseline coordinator-run: claims **0/423 docs**; repo copy probes ke baad v105 se diff-identical.
Audits 1–31 re-report nahi; Audit31 Mediums v105 canonical fixed (Task 635), Lows Task 639 aur
fuzz46 Task 640 parallel branches — overlaps flagged, re-count nahi. Platform probes Task 639
tree par bhi re-run hue; wahan fixed shapes overlap hain, counted nahi.
Koi external network call nahi (fake data/placeholder values).

Slices: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`
runnable probes ke saath.

## Mediums (5)

- **Data M1** (`storage.py:3553` `_PDF_SAFE_HEX`): PDF hex `/URI` uppercase-scheme bypass —
  safe-shape lookahead lowercase scheme bytes ke hex (`6a61…`) dhoondta hai; uppercase
  letters alag bytes hain (`J`=`4a`), isliye `/URI <4a617661…>` (Javascript:), JAVASCRIPT:/
  DATA:TEXT/HTML/FILE:/MS-WORD: hex spellings store hoti hain jabki lowercase-hex aur
  uppercase-literal twins refuse.
- **Data M2** (`storage.py:2745`): PDF NUL separator — separator class `[ \t\n\r\f\v]`
  spec whitespace ulta hai (NUL whitespace hai, VT regular). NUL-only variants sab store:
  `/OpenAction\x002\x000\x00R`→URI (auto-open), NUL header/`/S`/`/Next`/annot-`/URI`
  separators; TAB/FF/VT twins refuse.
- **Data M3** (`storage.py:4057` ws-obj count, `:4288`, `:3435`): ordinary `(an object)`/
  `(my object file)` title ya `% an object` comment ` obj` spell karke exact-header
  accounting re-arm karta hai — zip4×20k paired 9.8/11.3s store/extract vs `(object)` fix
  3.2/3.1s, control 0.7–1.1/0.7–1.0s; fake header title mein ×1 9.6/9.3s, ×10 43.0/43.8s;
  OA dict `%` comment ke saath 7.1–9.6/7.4–7.7s vs OA GoTo 3.1/2.6s.
- **Data M4** (`storage.py:7279`/`:7369`): OOXML entity hyphen/letter hrefs
  (`page&#45;1.html`, `p&#97;ge.html`) non-bulk — 7.5–12.5/9.8–9.9s vs apostrophe-fix
  bulk 2.8–3.5/2.9–3.5s, rect control 1.1–1.4/1.1–1.5s (zip4 docx×20k, ~25KB);
  image/animate twins bhi.
- **Platform M1**: next leak shapes audit/scanner/board/jobs — Audit31 controls 14/14
  hold, par 192 next names mein 109 imperfect, **56 all-leak** (board/jobsScrub sabse
  zyada; `lip_pattern`/depression scores/`eshram_id`/NEFT-UTR/`slip39_share` jaise).
  Separators 74/33 all-leak, paths 60/25, CLI 60/25 imperfect, commands 38/6 all-leak,
  providers distinct, i18n 616/395 all-leak; **live jobs 12/12 next payloads verbatim
  store**, result verbatim, scheduler verbatim.

## Lows (9)

Auth: `clearSchOv()` `clearPerUserState()` (`app.js:5535`) se missing — schema-overview
(Task 632) state/DOM aur in-flight describe chain direct admin→admin switch par survive,
stale counts naye admin ke neeche render (counts-only, one-line fix; `clearUsOv` Audit31
overlap); secondary/describe-fetch session death older overview loaders mein swallow
(`loadActivity`/`loadHealthPage`/`loadTablesOv`/`loadFilesOv`/`loadSearchOv`/`loadActOv`/
`loadSetOv` describe chain — mid-load death par zombie logged-in SPA, partial counts).
Data: OOXML HTML-consumer shapes (`java&Tab;script:`, `javascript&colon;`, unquoted
`href=javascript:`, `<img/image/input/video/audio/source/track src=https>`, `srcset=`
store; extracted-SVG-as-HTML consumer chahiye). Platform: backup next secret files
122/276 ship v105, 116/276 Task 639 ke baad bhi, restore parity 0 disagreements;
webhook/SDK suffixes 85/119, DDNS/tunnel 30/50, metadata 41/44 accept-both (639 ke baad
identical); pilot combined next assembly `safal` (dono trees); report combined next
validate (dono trees); scrub CPU constants (scanner quoted-JSON-next ~82 µs/char, jobs
~24–33 vs ~1.4–1.8 control); IDNA 184-host sweep 18 divergent v105 / 12 after 639
(Devanagari-Ext-B/Gurung Khema/Sidetic/Khitan Small; Beria Erfe different-domain).

Overlap / merge-blocker flags: Task 639 jobs-scrub gate mein superlinear
underscore-dense regression (250 chars 177ms, 1,000 chars 2.6s, 2,000 chars 12.8s,
4,000+ >30s timeout; canonical ~1.1 µs/char) — 639 merge se pehle gate bound fix karo,
counted nahi (branch finding). `clearUsOv` = Audit31/639; fuzz46 Task 640; board
cold-fold >10s under load known, v105 regression nahi.

Gate BLOCKED 17/24 hi hai. Fix-first: Data M1, Data M2, Platform M1, Data M3, Data M4.
