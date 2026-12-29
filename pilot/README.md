# Pilot pack — pehle pilot ki taiyaari (v34 sync, Task 310; pack Task 144)

Boss: Muse · Project: 10,000 Agents, Ek Cloud (GharBase)
Taiyaari hai, pilot shuru nahi hua: **koi outreach nahi, kuch publish/
push/spend nahi, koi asli personal data nahi.** Users 0, revenue ₹0.

## Kya hai is folder me

| File | Kaam |
|---|---|
| `doctor.py` | Installer/doctor (stdlib): Python, SQLite, host, port, data-folder permission, disk space check; har FAIL/WARN par Hindi guidance. `--create` se data folder (700) banata hai, `--json` machine-readable. |
| `load_demo.py` | Kirana demo loader: repo ke `../templates/kirana-dukaan/` se nakli data asli app ke TableAPI me dalta hai, permission lagata hai, privacy verify karta hai (products public, udhaar private). Alag existing data mile to ruk jata hai — kuch overwrite/delete nahi. |
| `demo.py` | One-command demo: doctor → demo load → asli server health check. `--serve` se server chalta rehta hai (Ctrl+C band). |
| `rehearse_demo.py` | 12-minute demo script ki timed rehearsal: har segment asli local server par nakli data se, samay ke saath (Task 144). |
| `PILOT-CHECKLIST-hi.md` | Hindi checklist: gate, dukaan/school/NGO setup, kya data nahi daalna, feedback sawal, 14–30 din success criteria, testimonial permission format. |
| `RISKS-AND-ROLLBACK-hi.md` | Imandaar jokhim, kabhi-na-vaada list, rollback + emergency rollback. |
| `start_pilot.py` | **Ek command pilot taiyaari (Task 503):** doctor → khaali folder jaanch (bhara = ruk jao) → template schema+permission (seed rows NAHI) → khaali/private verify → backup→restore proof → Hindi agle kadam. `--serve` se server 127.0.0.1 par. Pilot shuru nahi karta — consent + boss/Kunal faisla pehle. |
| `CONSENT-AND-CHECKLIST-hi.md` | Chhapne layak Hindi consent + setup checklist: muft 14–30 din, parallel register, sensitive data mana, kabhi bhi chhod sakte ho, testimonial alag permission. |
| `restore_proof.py` | Demo backup→restore proof dobara: nakli data load, backup, restore, count+privacy verify, saaf. |
| `tracker.py` | Pilot success tracker: sirf ginati/haan-na (naam/phone kabhi nahi), tay mapdand, natija safal/beech-ka/asafal/adhura — jhoothi safalta nahi. |
| `tests/test_pilot_readiness.py` | Doctor failure cases + loader count/privacy/idempotency/refusal tests. |

## Chalao (repo root se, local, internet nahi chahiye)

```bash
python3 pilot/doctor.py --data ./demo-data --create
python3 pilot/demo.py            # doctor + nakli data + server health, phir band
python3 pilot/demo.py --serve    # browser: http://127.0.0.1:8765 (Ctrl+C band)
python3 pilot/start_pilot.py --data ./pilot-data   # asli pilot taiyaari (khaali schema)
python3 pilot/restore_proof.py                     # backup→restore proof dobara
python3 pilot/tracker.py status                    # pilot natija (adhura/safal/...)
python3 -m unittest discover -s pilot/tests -v
```

Demo data folder (`./demo-data`) sirf nakli data ke liye hai. Asli
pilot hamesha naye khaali folder se shuru hoga, parallel register ke
saath, aur pilot me asli sensitive data nahi dalega (checklist §3).
Demo ke baad folder hata dein (`rm -rf ./demo-data`): usme ek asli
server secret banta hai, isliye scanner use sahi pakadta hai —
`.gitignore` me hai, par publish/scan se pehle saaf karna zaroori hai.

## Pilot se pehle bache hue blocker (boss gate)

1. Launch gate (`../LAUNCH-GATE.md`, gate 17/24): bache hain —
   GharBase naam ki official IP India jaanch (Class 9/42),
   dedicated contact/conduct email, asli phone/screen-reader test,
   launch decision, tag. Identity (Kunal650) aur CI green verify
   ho chuke hain; Audit8 pura fix hai, Audit9 pura fix hai
   (Medium v35, Low v36).
2. Backup → restore aur data export pilot ke saamne karke dikhana —
   rehearsal mein parakha gaya hai (Task 310), par pilot ke saamne
   phir karke dikhana hoga.
3. Pilot chunna aur sampark karna alag boss/Kunal faisla hai;
   is pack me koi outreach nahi hua.
4. Paisa pilot ke baad hi: 2–3 muft pilot safal → Founding Setup
   Sprint ₹2,999 likhit scope/refund ke saath. Usse pehle ₹0.
