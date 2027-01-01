# Audit35 — Task 679 (Wave 119)

Target: canonical v114 (`wave118/task673-merge-v114/repo`, board
**436 / 10,000 · 0 users · Revenue ₹0 · Cost ₹0 · Blocked 1 · Rejected 24**),
copied to `wave119/task679-audit35/repo` and verified diff-identical after
probing (target tree unmodified). Baseline: claims **0/435 docs**.
Audits 1–34 not re-reported; Audit34 Medium verified fixed canonical v114
(23/23 controls refused), Audit34 Lows fixed in parallel Task 675 branch
(overlaps flagged, not re-counted; platform Low survivors verified on both
v114 and the 675 tree). Fuzz49 parallel branch, not in v114. No external
network call, fake data only, nothing pushed/published/spent. Worker does
not PASS itself; boss verification owed.

## Verdict: 0 Critical · 0 High · 2 Medium · 11 Low

auth 0/0/0/1 · data 0/0/1/5 · platform 0/0/1/5

Slice reports with runnable probes: `probes-auth/FINDINGS.md`,
`probes-data/FINDINGS.md`, `probes-platform/FINDINGS.md`.

## Mediums (2)

- **Data M1** — md/txt `data:image/svg+xml` image-embed scan CPU
  (`storage.py:2045` `_md_image_embed`, the Audit33 fix): 8,000
  embeds/328 KB = 4.8–5.1 s vs 0.005 s plain-link control; 64,000
  embeds/2.6 MB = **45.9 s** vs 0.130 s control (~17.5 µs/B, ~3 min
  extrapolated at the 10 MiB cap).
- **Platform M1** — Next leak shapes across audit/scanner/board/jobs
  mirrors: names 836, **723 imperfect / 431 all-leak** (`pet_scan`,
  `karyotype_report`, `telomere_length`, `bone_density`,
  `troponin_level`, `gst_notice`, `sleep_history`, `bank_guarantee`,
  `passkey_id`, `fido2_code`, `puk3_code`); separators 323/160/**153
  all-leak** (variation selectors, tags, musical, Braille, double-emoji,
  `||||`/`++++`-class); paths 263/227/74, query 85/52/39, headers
  85/51/48, CLI 255/157/136; commands 77/32/31 (`age -p`, `minisign -W`,
  `cosign`, `sops --age`, `keepassxc-cli`, password-manager logins);
  providers distinct real prefixes all-leak (`dp.sa.`, `hvb.`, `pul-`,
  `sqa_`/`squ_`, `ico-`; `dp.st.`/`hvs.` held); i18n secret-code labels
  2,392 cases 2,091 imperfect/**2,065 all-leak**, held-name
  emoji/star/section tails 2,040/973/**951**. **Live jobs: 17 next
  payloads accepted, 15 stored verbatim + result verbatim; scheduler
  accepted verbatim.** Audit34 controls refused on v114.

## Lows (11)

Auth:
- **L1** — fuzz48 header refusal doesn't cover non-`/api/v1` routes
  (`app.py:4696-4748`): `Signature`/`Proxy-Authorization`/`X-API-Version`/
  underscore headers 400 on every `/api/v1/*` route, but `GET /health`
  and static shell return 200 ignoring them — admin `/health` serves full
  admin detail under a `Signature` header the caller believes was checked.
  No auth bypass (anon/member health stays bare).

Data:
- **L1** — PDF Flate stream amplification: content/ICC/FontFile2/Metadata
  streams decompressing to 50 MiB store in ~51 KB files (20×5 MiB =
  100 MiB in 103,686 B); zip/docx ratio twins refuse.
- **L2** — Zip-inner execution-by-position next set stores **and extracts
  verbatim** (other-owner extract NotFound): `.bashrc`/`.zshrc`/`.vimrc`,
  `.gitconfig` (fsmonitor)/`.gitmodules`/`.husky/pre-commit`,
  `.github/workflows/ci.yml`, `.vscode/tasks.json`,
  `.devcontainer/devcontainer.json`, `justfile`/`Taskfile.yml`/`PKGBUILD`,
  `authorized_keys`, `.docker/config.json`, `.ipynb`, `.woff2` (`.ttf`
  refused), `.fods/.fodp/.fodg`, `.xpi`, source/model/archive twins.
- **L3** — PDF page-box digit-run scan-window evasion (`storage.py:3093`):
  `/MediaBox` with ≥262,144-digit coordinate stores; ≤200,000-digit twins
  refuse; `/UserUnit` 300k-digit still refuses.
- **L4** — CSV export delimiter-embedded formula
  (`csv_import.py:1603/1657`): cells `;=2+2`, `x;=2+2`, `x\t=2+2` export
  unquoted and quoted-upload twins store, while `a;=2+2`/`a\t=2+2` upload
  twins refuse.
- **L5** — XLSX form-control macro assignment stores: `ctrlProps`
  `macro="[0]!EvilMacro"` + external-book spelling, drawing `macro=`,
  VML `FmlaMacro`; MACROBUTTON/vbaProject twins refuse.

Platform:
- **L1** — Backup next secret files: 3,130/3,635 shipped v114,
  **3,114/3,635 on 675** (next-app `data.json` ×4 roots,
  health/legal/finance doc stems, passkey/WebAuthn/passphrase bare stems ×
  next extensions, archive/mail extensions, browser/Safari/Mail/Health/
  Wallet next files); restore parity 1 disagreement on 675
  (`Cookies2.binarycookies`).
- **L2** — Webhook/SDK next: suffixes **121/157 accept-both**
  (aqara/smartthings/hubitat/homeassistant/frigate/synology/ubiquiti/
  tplink/wireguard/clash-class), DDNS/tunnel **77/108**, metadata **418
  accept-both on 675**, embedded `127.0.0.1.inlets.dev` 1/24.
- **L3** — Pilot combined-next assembly `safal` both trees (used days
  3–16 of 18, failed demo/feedback before first use, demos+feedback +1
  after last use, verdict +90d).
- **L4** — Report combined-next validates both trees (200 tables,
  skipped=n//20, `text_hi` at 32,768 cap, `jobs.queued=999,999` done=0).
- **L5** — Scrub CPU: passkey-dense jobs scrub **16.00 v114 / 12.54
  µs/char on 675** (control ~0.37), scanner 16.16/3.76; name-dense slow
  only v114 (675 gate, overlap).

IDNA held, not counted: 1,093-host sweep; 675 divergent 41 all reverse
(py-refuse/js-accept, deliberate fail-closed remainder).

Overlaps flagged, not counted: Audit34 data L1/L2/L3 + nested twins
(zip>docx>media, zip>PDF XObject, zip>PNG iCCP, WebP EXIF thumb) still
store on v114 (Task 675 branch); PDF ObjStm JavaScript (documented
Audit10 M3); XLSX `HYPERLINK(A1)` ms-word indirection (documented
residual `storage.py:2540`); `data:;base64`/invalid-MIME/`livescript:`
stores (non-executing).

Probed clean: auth overviews anon 401/member 403/admin 200/key 403, TOTP
replay/challenge-death, setup race, session caps, API-key scope
confusion, enumeration timing (48.4 vs 49.3 ms medians, no oracle); data
PDF/OOXML active next spellings, txt/md data-MIME + handler shapes, image
boundaries, zip traversal/extract isolation, table/search hidden-column
next shapes, CSV formula leads, preview escaping. Not completed: SSE
hidden-column live re-probe (Audit34 clean).

Merge note: union of v114 leak tables + 675 Lows/CPU gate needs combined
re-probe. Gate BLOCKED 17/24 unchanged. Fix-first: Data M1, Platform M1,
Data L1, Platform L1, Data L2, Platform L2, Auth L1, Data L3, L4, L5,
Platform L5, L3, L4.
