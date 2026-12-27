# GharBase Pilot — Imandaar Jokhim aur Rollback Plan (Task 40)

> Ye file pilot ko pehle din dikhani hai. Jokhim chhupana garbar hai;
> pilot ka bharosa sach bolne se banta hai, bade daavon se nahi.

## 1. Aaj ki sachchai (2026-12-27 tak)

- GharBase **pilot-stage** ka software hai: users 0, revenue ₹0,
  cost ₹0. Koi asli dukaan/school/NGO abhi ise nahi chala raha.
- Public launch gate **abhi pass nahi** hai (Wave 4 report): naam
  (GharBase) ki availability pakki nahi, contact route tay nahi,
  scanner/CI aur clean-clone check baki hai. Isiliye pilot band
  ghare (local machine, `127.0.0.1`) me hoga, internet par nahi.
- Wave 5 ki wiring (API keys, rate-limit, audit log, jobs
  persistence ko asli app se jodna) chal rahi hai — pilot tabhi
  shuru hoga jab boss inhe verify kar le.
- Backup file **encrypted nahi hai**: jiske paas backup, uske paas
  pura data. Ye baat pilot ko bolni hai, file me bhi likhi aati hai.
- Ek hi insaan (Kunal) + Muse boss system hai. 24×7 support,
  uptime guarantee, "kabhi band nahi hoga" — ye sab **nahi** milega
  aur kabhi vaada bhi nahi hoga.
- Dashboard/API me jaani hui kamiyan hain (Wave 4: backup download
  route aur Hindi server error Wave 5 me aa rahe hain). Pilot ko
  wahi dikhao jo sach me chalta hai.

## 2. Pilot ke jokhim (kya galat ho sakta hai)

| Jokhim | Asar | Bachav |
|---|---|---|
| Software bug se entry/data kharab | Pilot ka samay barbaad, bharosa toote | Parallel register chalta rahe; hafta-war backup; nakli data se shuru |
| Galat permission se niji data dikh jaye (udhaar/record) | Privacy gadbad, sabse gambhir | Schema permission jaise hi rakho; demo loader privacy check karta hai; udhaar kabhi public/member nahi |
| Machine kharab/chori, disk full | Data gum | Backup doosri jagah (pen-drive); doctor disk check karta hai; restore pehle din karke dikhao |
| Backup file galat haath me jaye | Pura data leak (encrypted nahi hai) | Backup WhatsApp/email par mat bhejo; pen-drive sambhal kar; pilot ko ye sach batao |
| Pilot asli sensitive data daal de | Leak ho to asli nuksan | Checklist §3 ka sakht niyam: pilot me asli sensitive data nahi |
| Password bhool jaye / setup token kho jaye | Admin band | Password pilot khud rakhe (kagaz par band lifafe me); token sirf pehli baar kaam aata hai |
| Bijli/internet band | Server band, kaam ruke | Local chalta hai, internet nahi chahiye; bijli aane par dobara chalao, data disk par rehta hai |
| Pilot ka samay lage aur fayda na mile | Narazgi, bura naam | 14–30 din ki seema pehle tay; kabhi bhi band karne ki azadi; muft hai, paisa nahi laga |
| Naam (GharBase) badalna pade | Pilot ko naya naam samjhana pade | Pehle din bata do naam abhi pakka nahi; data/code par naam ka asar nahi |
| Kunal/Muse kuch din uplabdh na hon | Madad me deri | Pilot ko pehle batao; parallel register hai isliye kaam nahi rukega |

## 3. Kya kabhi vaada nahi hoga

- Aamdani badhegi / graahak badhenge — nahi.
- "100% surakshit / hack nahi hoga" — nahi. Jo suraksha hai wahi
  batao (hashed password, permission, local bind), jo nahi hai
  (backup encryption, HTTPS default) wo bhi batao.
- Data kabhi gum nahi hoga — nahi. Vaada sirf itna: backup ka
  tareeka dikhaya jayega aur restore karke parakha jayega.
- Hamesha muft support / hamesha yahi daam — nahi. Software (MIT)
  hamesha muft hai; setup/dekh-bhaal ki mehnat ke daam pilot ke
  baad likhit me tay honge, pehle nahi.

## 4. Rollback plan (pilot band karna / purane tareeke par wapas)

Rollback ka matlab: pilot bina nuksan ke purane register/system
par wapas, aur uska data usi ke paas.

**Kadham (kram se):**

1. **Roko:** server band karo (Ctrl+C). Nayi entry band.
2. **Aakhri backup banao** aur pilot ko file do. Backup ka naam/
   tithi kagaz par likh kar do.
3. **Data export do:** pilot ka data khule format me do taaki wo
   kisi aur system me le ja sake. (Export ka tareeka pilot shuru
   hone se pehle boss-verify hona chahiye — ye gate hai, vaada nahi.)
4. **Register se milao:** parallel register hi asli record tha,
   isliye wapas jaane me kuch khona nahi chahiye. Agar GharBase me
   koi entry register me nahi hai, wo pilot ke saath baith kar
   register me utaro.
5. **Data folder ka faisla pilot ka:** ya to folder pilot ki machine
   par waisa hi rehne do (baad me phir chala sakta hai), ya pilot
   ke saamne delete karo. Bina poochhe delete kabhi nahi.
6. **Password/session:** server band hai to login bhi band. Agar
   machine kisi aur ko jani hai, data folder delete karna zaroori
   hai (backup file bhi).
7. **Ledger me sach likho:** pilot kyun band hua, kya toota, kya
   seekha — bina pilot ki niji jaankari ke. Asafal pilot chhupana
   mana hai.

**Emergency rollback (data kharab/privacy gadbad dikhe to):**

1. Server turant band karo, machine ko network se hata do.
2. Data folder ki copy jaisi hai waisi surakshit rakho (saboot +
   wapas lane ke liye), usi par kaam mat karo.
3. Pilot ko usi din sach batao: kya hua, kya dikha, kise dikha
   ho sakta hai. Der karna ya chhupana sabse badi garbar hai.
4. Aakhri sahi backup se naye khaali folder me restore karke
   dikhao; purana kharab folder pilot ki marzi se rakho/hatao.
5. Wajah pakki hue bina pilot dobara shuru nahi hoga. Boss ka
   faisla ledger me aayega.

## 5. Pilot ke baad ke faisle (boss + Kunal)

- 2–3 pilot safal (checklist §6) → tab pehli sale ki taiyaari:
  Founding Setup Sprint ₹2,999, likhit scope, 7-din refund niyam,
  payment/tax ka sahi tareeka pehle pakka karke.
- Pilot asafal → theek karo ya roko. "Aur zor se becho" jawab nahi hai.
- Har haal me honest board sach rahega: users, revenue, cost —
  zero hai to zero dikhega.
