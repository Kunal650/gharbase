# Audit 31 — GharBase (Task 631)

Date: 2026-12-31 · Target: canonical v102 copy, board **412/10,000 · 0 users · ₹0/₹0 · Blocked 1 · Rejected 24**
Verdict: **0 Critical · 0 High · 4 Medium · 9 Low** (auth 0/0/0/2 · data 0/0/3/1 · platform 0/0/1/6)

Baseline coordinator-run: claims **0/419 docs**; repo copy probes ke baad v102 se diff-identical.
Audits 1–30 re-report nahi; Audit30 Mediums v102 canonical fixed (Task 623), Lows Task 627 aur
fuzz45 Task 628 parallel branches — overlaps flagged, re-count nahi. Platform probes Task 627
tree par bhi re-run hue; wahan fixed shapes overlap hain, counted nahi.
Koi external network call nahi (fake data/placeholder values).

Slices: `probes-auth/FINDINGS.md`, `probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`
runnable probes ke saath.

## Mediums (4)

- **Data M1** (`storage.py:4500`, segment twin `:4137`): PDF segment proof ka
  `obj_count = count(b"obj")-count(b"endobj")` ordinary `(object)` title / `/object` name /
  `%object` comment se haar jaata hai kisi bhi grammar-failing body mein (depth≥7, paren≥5,
  malformed `/Next`). Zip4×20,000: control 0.995/0.899s store/extract, depth-7
  1.975/3.522s, **depth-7+`(object)` 14.704/16.002s** (448 KB zip), paren-5+`(object)`
  14.175/20.730s. URI safe-string tail twin: paren-depth-5 https 5.705/4.988s vs plain
  1.871/1.232s.
- **Data M2** (`storage.py` OOXML judgement grammar): inner-quote/entity href shapes bulk se
  past — apostrophe href `page's{i}.html` **8.991/12.414s**, https `it's` 13.734/13.153s,
  `page&#39;s…` 13.118/14.570s, `&#104;ttps://` 10.617/11.296s, no-space attrs
  8.215/5.491s vs rect control 0.686/0.993s (~25 KB zip4 docx); Audit30 https/query-amp
  fixes hold (2.4–3.2s). Verdicts unchanged.
- **Data M3** (`storage.py` `_pdf_dict_span`/segment proof): PDF comment `>>` OpenAction
  bypass — comments flat text maane jaate hain, isliye `<</X 1 % >>\n/S/URI…>>` store hota
  hai jabki plain refuse; direct, indirect, Named-Print aur `/Next`-chain variants sab
  store. Reader comment ko EOL tak ignore karke auto-action dekhta hai.
- **Platform M1**: next leak shapes audit/scanner/board/jobs — Audit30 M1 controls 19/19
  hold v102 par (Task 623 verified), par 184 next names mein 113 imperfect, **78 all-leak**
  (board 113, jobsKey 111, jobsScrub 110, audit 99, scanner 87; `ecg_trace`/`xpub`/
  `kundli_chart`/`nach_mandate` jaise). Separators 83 cases/40 all-leak (key-emoji, ZWJ,
  bidi controls), paths 57/45 all-leak, CLI 66/31, commands 38/10, providers 41/23,
  i18n 279/145 all-leak (`name_V` underscore tail systematic); **live jobs 10/12 next
  payloads verbatim store**, result verbatim, scheduler accepted.

## Lows (9)

Auth: settings-overview (Task 620, `app.js:8560-8692`) session death swallow karta hai —
chhah sources + describe chain `.catch(done)`, koi primary fetch nahi, `handleErr(e,true)`
kabhi nahi; dead session mein describes fire hote hain (merge check: Task 627 ne
`loadSetOv` sweep kiya ho to overlap downgrade; v102 mein present/unreported, counted);
`clearUsOv()` `clearPerUserState()` (`app.js:5523-5557`) se missing — sole omission,
direct admin1→admin9 switch par previous admin ke own-key posture counts render hote hain
(API se dusre admin ke liye unobtainable), one-line fix. Data: OOXML duplicate attributes
last-wins (`href="javascript:…" href="page.html"` store, reversed refuse; invalid XML,
lenient-consumer only). Platform: backup next secret files 141/267 ship v102 par, 129/267
Task 627 ke baad bhi, restore parity 0 disagreements; webhook/SDK next suffixes 99/108,
DDNS/tunnel 75/91, metadata 38/38 accept-either (627 ke baad bhi; embedded-IP next
spellings 627-fixed overlap); pilot combined next assembly `safal` (dono trees); report
combined users-1M/active-1 + backup-age/failures validate (dono trees); scrub CPU constants
(scanner ~61–64 µs/char vs 2.2 control, jobs XML-attr ~41.3 vs 1.7); IDNA Hanifi Rohingya
U+10D00–U+10D02 Python/webhook accept, JS refuse (279-host sweep, 3 divergent).

Overlap flags: Audit30 L1 healthOv/settings swallow v102 mein re-confirmed = Task 627;
Audit30 data L1 hex C0-split scheme ab bhi store = Task 627; fuzz45 Task 628; board
cold-fold >10s under load known, v102 regression nahi.

Gate BLOCKED 17/24 hi hai. Fix-first: Data M3, Platform M1, Data M1, Data M2.
