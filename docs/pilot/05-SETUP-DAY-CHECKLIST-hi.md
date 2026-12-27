# Setup Wale Din ki Checklist (v15, Task 144 pack, Task 145 merge)

> Aadhar: Task 40 pilot checklist §0–§2. Ye sheet setup wale din
> haath mein rakhne ke liye hai. Koi kadam chhodna ho to wajah likho,
> chup-chaap mat chhodo.

**Pilot code (naam nahi):** __________  **Tithi:** ____________
**Machine:** ____________________  **Setup karne wala:** ____________

---

## Ghar se nikalne se pehle (boss check)

- [ ] Doctor pilot wali machine par PASS hone ki ummeed hai
      (Python, disk jagah, port — `doctor.py`)
- [ ] Demo data taiyaar hai, nakli hai, aur "nakli" bol kar
      dikhaya jayega
- [ ] Consent form ki copy saath hai (Hindi + English)
- [ ] Success criteria sheet saath hai — pilot ko dikhani hai
- [ ] Backup ke liye khaali pen-drive saath hai
- [ ] Pilot ko pehle hi bata diya hai: ye test hai, register saath
      chalega, asli sensitive data nahi dalega

## Machine par, kram se

1. [ ] **Machine pakki karo:** purana laptop/dukaan ka computer jo
       roz chalta ho. Server sirf usi machine par khulega
       (`127.0.0.1`) — internet par nahi.
2. [ ] **Doctor chalao:** `python3 doctor.py --data ./pilot-data --create`
       FAIL aaye to Hindi guidance se theek karo, phir dobara chalao.
       WARN aaye to pilot ko bata kar aage badho, chhupao mat.
3. [ ] **Demo dikhao pehle** (12-minute script, `01-DEMO-SCRIPT-hi.md`).
       Saaf bolo: "Ye saara data nakli hai."
4. [ ] **Consent form samjha kar hastakshar lo.** Hastakshar bina
       pilot shuru nahi hoga.
5. [ ] **Asli pilot folder alag banao** (`./pilot-data`). Demo wala
       folder asli kaam ke liye kabhi use nahi hoga.
6. [ ] **Server chalao:** `python3 -m gharbase serve --data ./pilot-data`
7. [ ] **Pehla admin pilot khud banaye:** ek baar ka setup token
       console par aata hai. Pilot apna email + mazboot password
       khud dalega. Password kisi ko nahi batana hai, chat mein
       kabhi nahi bhejna hai.
8. [ ] **Template lagao, permission schema jaisi rakho:**
       `products` public-read, `stock` aur `udhaar_khata`
       admin-only (kabhi public/member nahi), `orders` member +
       owner-only. Templates v2 hain — relations schema mein
       taiyaar aur validator se parakhe gaye hain, par kisi asli
       dukaan par abhi chale nahi hain.
9. [ ] **Pehle nakli data se practice:** 2–3 din sirf nakli entry.
       Asli sensitive data ka niyam phir se bolo.
10. [ ] **MFA marzi se lagao** (सुरक्षा panna): QR nahi banta,
        recovery codes kagaz par, screen/photo par kabhi nahi.
        Webhook pilot mein band rakho (sirf admin API hai).
11. [ ] **Backup ki pehli copy banao,** pilot ko dikhao file kahan
        hai. Bolo: aam backup **encrypted nahi hai**, scheduled
        backup hamesha plain hai, session/OTP backup mein nahi
        jate; WhatsApp par mat bhejo, pen-drive sambhal kar rakho.
12. [ ] **Restore karke dikhao** test folder mein — data delete
        karke wapas laya gaya, sirf daava nahi. Bolo: restore par
        API keys aur MFA recovery codes band ho jate hain, naye
        banane padte hain.
13. [ ] **Data export karke dikhao** — pilot apna data lekar ja
        sakta hai.
14. [ ] **Register wala niyam pakka karo:** "Kagaz wala register
        band mat karo. Pilot ke pure samay asli kaam purane tareeke
        se bhi chalta rahega."
15. [ ] **Hafte ka feedback din tay karo** aur 5 sawal wali sheet
        pilot ko samjha do.
16. [ ] **Band karne ka haq bolo:** "Kabhi bhi, bina wajah diye,
        band kar sakte ho. Data export karke dunga."

## Setup ke baad, usi din

- [ ] Jo toota/atka, notebook mein likha — ledger ke liye
- [ ] Doctor/demo/backup/restore/export ke natije likhe (pass/fail
      sach, andaza nahi)
- [ ] Consent form surakshit jagah rakha (public kabhi nahi)
- [ ] Agla check-in 3–4 din mein tay kiya

## Agar kuch fail ho jaye to

- Doctor FAIL aur theek na ho → pilot us din shuru nahi hoga.
  Pilot ko sach bolo, nayi tithi tay karo.
- Restore/export na chale → pilot shuru nahi hoga. Ye gate hai,
  vaada nahi.
- Privacy gadbad dikhe (udhaar galat aadmi ko dikhe) → server turant
  band karo, pilot ko usi din sach batao. Wajah pakki hue bina
  dobara shuru nahi hoga.
