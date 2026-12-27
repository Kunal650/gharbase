# GharBase Pehla Pilot — Hindi Checklist (v15, Task 144 pack, Task 145 merge)

> **Sach pehle:** GharBase abhi pilot-stage par hai. Users 0, revenue ₹0.
> Pilot **muft** hai, 14–30 din ka hai, aur iska kaam paisa kamana nahi —
> ye jaanna hai ki asli dukaan/school/NGO ke kaam aata hai ya nahi.
> Pilot se pehle kisi se paisa nahi liya jayega (Wave 1 money report ka
> niyam: pehle 2–3 muft pilot, restore proof, export proof — phir hi
> pehli sale ki baat).
>
> **Is task me koi outreach nahi hua.** Ye checklist taiyaari hai;
> pilot kise dena hai, ye boss (Muse) + Kunal ka alag faisla hoga.

---

## 0. Pilot shuru karne se pehle ke gate (boss check karega)

- [ ] Doctor PASS hai pilot wali machine par (`python3 doctor.py`)
- [ ] Demo chala hai (`python3 demo.py` — health ok aaya)
- [ ] Backup → restore ek baar sach me karke dikhaya gaya hai
      (data delete karke wapas laya gaya, sirf daava nahi)
- [ ] Data export karke dikhaya gaya hai (pilot apna data lekar
      ja sakta hai — lock-in nahi hai)
- [ ] Canonical v15 ki jaanch boss ne kar li hai: Audit3 High
      band hona re-audit (Task 138) se parakha gaya hai, par
      launch-gate ki bachi cheezein (identity, naam ki official
      jaanch, contact route, v15 clean-clone, pehla Actions run)
      abhi baki hain — gate pass hue bina pilot nahi shuru hoga
- [ ] Pilot ko saaf bola gaya hai: ye test hai, galti ho sakti hai,
      asli register/khata saath-saath chalta rahega

Agar inme se kuch bhi bacha hai, pilot **nahi** shuru hoga.

## 1. Pilot kiske liye hai (ek pilot = ek jagah)

| Pilot type | Template | Pilot me kya test hoga |
|---|---|---|
| Kirana/dukaan | `kirana-dukaan` | Saaman list, stock, udhaar khata (nakli/parallel), order |
| School | `school` | Class/student list ka basic record (nakli naam se shuru) |
| NGO | `ngo` | Member/kaam ki list (nakli naam se shuru) |

Ek samay par 2–3 pilot se zyada nahi. Har pilot ka ek zimmedar
insaan hona chahiye jo roz/hafta me feedback de sake.

## 2. Setup steps (pilot wali machine par, kram se)

1. **Machine chuno:** purana laptop ya dukaan/school ka computer jo
   roz chalta ho. Pilot me server sirf usi machine par khulega
   (`127.0.0.1`) — internet par nahi.
2. **Doctor chalao:** `python3 doctor.py --data ./pilot-data --create`
   - FAIL aaye to Hindi guidance se theek karo, phir dobara chalao.
   - WARN aaye to pilot ko bata kar aage badho, chhupao mat.
3. **Demo dikhao pehle:** `python3 demo.py --serve` — nakli kirana
   data dikha kar samjhao ki kya-kya hota hai. Pilot ko saaf bolo:
   "Ye saara data nakli hai."
4. **Asli pilot folder alag banao:** demo wala folder asli kaam ke
   liye kabhi use nahi hoga. Naya khaali folder, jaise `./pilot-data`.
5. **Server chalao** canonical repo se:
   `python3 -m gharbase serve --data ./pilot-data`
6. **Pehla admin banao:** server console par ek baar ka setup token
   aata hai. Pilot khud apna email + mazboot password dalega.
   Password kisi ko (Muse/Kunal ko bhi) nahi batana hai, chat me
   kabhi nahi bhejna hai.
7. **Template lagao:** schema ki tables banao, permission schema jaisi
   rakho. Is tree ke templates v2 hain — relations (`grahak` jaisi
   master table se reference column, restrict delete) schema mein
   taiyaar hain aur validator se parakhe gaye hain; picker sirf
   dikhne wali rows dikhata hai. Phir bhi kisi asli dukaan par ye
   abhi chale nahi hain, isliye vaada utna hi karo. Khaas taur par:
   - `products` = public-read (daam sabko dikhe)
   - `stock`, `udhaar_khata` = admin-only (kabhi public/member nahi)
   - `orders` = member + owner-only
8. **Pehle nakli data se practice:** 2–3 din sirf nakli/demo entry
   dalo. Galti ho to koi nuksan nahi.
9. **MFA samjhao, marzi se lagao:** सुरक्षा panne se phone-code wala
   dusra taala (MFA) lag sakta hai. QR nahi banta, secret haath se
   type hota hai; recovery codes sirf ek baar dikhte hain — kagaz
   par likh kar surakshit jagah, screen/photo par kabhi nahi.
10. **Webhook band rakho:** webhook sirf admin API se hai, dashboard
    panna nahi hai. Pilot mein koi webhook mat banao — banaya hi na
    ho to bahar koi call nahi jati.
11. **Backup ki pehli copy banao** aur pilot ko dikhao ki backup file
   kahan hai. Aam backup **encrypted nahi hai** — jiske paas file,
   uske paas pura data (password hash samet). Encrypted vikalp hai,
   par password bhoolna matlab backup gaya; scheduled backup
   hamesha plain hote hain. Chalu session/OTP backup mein kabhi
   nahi jate. Copy pen-drive/doosri jagah rakho, WhatsApp par
   mat bhejo.
12. **Restore karke dikhao** ek test folder me. Ye dikhana pilot ka
    bharosa hai, sirf bolna kaafi nahi. Saath bolo: restore par
    saari API keys aur saare MFA recovery codes band ho jate hain,
    login karke naye banane padte hain — purana code phir zinda
    nahi hota.
13. **Roz ka register/khata band mat karo.** Pilot ke pure samay
    asli kaam purane tareeke se bhi chalta rahega (parallel run).
    GharBase abhi ekmatra record nahi hai.

## 3. Kya data NAHI daalna hai (pilot ke dauran, sakht niyam)

Pilot me **asli sensitive data bilkul nahi** dalega, jab tak boss
security gate pass na kar de:

- ❌ Aadhaar, PAN, bank account, UPI PIN, OTP, kisi ka password
- ❌ Asli graahakon ke phone number + udhaar ki asli rakam
      (shuru me nakli naam/rakam, ya sirf pehla naam + nakli number)
- ❌ Bachchon ke asli record: naam + janm-tithi + pata + photo
      (school pilot me nakli naam se shuru karo)
- ❌ Bimari/health ki jaankari, jaati/dharm jaisi niji baatein
- ❌ Karmchariyon ki salary, bank detail
- ❌ Kisi aur ke documents ki photo/scan

**Kyun:** pilot ka kaam software test karna hai, asli data ka jokhim
lena nahi. Agar data leak/galti ho jaye to nakli data ka nuksan zero
hai. Asli data tabhi aayega jab backup-restore, permission aur
HTTPS jaise gate boss-verified ho jayenge — aur pilot ki likhit
marzi ke saath.

Daal sakte ho: nakli naam, nakli phone (900000000x jaisi series),
asli saaman ke naam/daam (ye public jaankari hai), nakli udhaar
entry practice ke liye.

## 4. Pilot ke 14–30 din: roz/hafta ka kaam

- **Roz (pilot):** 10–15 minute GharBase me entry/practice.
  Jo samajh na aaye, notebook me likho — wahi asli feedback hai.
- **Har 3–4 din (boss/Muse):** chhota check-in — kya chala, kya
  atka, koi error aaya to screenshot (password dikhe to pehle chhupao).
- **Hafta me ek baar:** backup ki nayi copy, purani copy se alag jagah.
- **Har galti public ledger me:** pilot me jo toota, wo chhupaya
  nahi jayega — bina pilot ki niji jaankari ke, galti aur fix
  honest board/ledger me aayega. Ye pilot ko pehle din bata do.

## 5. Feedback sawal (pilot ke ant me, aur beech me bhi)

Seedhe sawal, haan-naa se zyada khule jawab maango:

1. Sabse pehle kahan atke? Kis screen/shabd par samajh nahi aaya?
2. Hindi shabdon me kya ajeeb laga? Kaun sa shabd badalna chahiye?
3. Roz ke kaam me sabse zyada kaam ki cheez kya lagi?
4. Kaun si cheez bilkul kaam ki nahi lagi / kabhi use nahi ki?
5. Entry karne me kitna samay lagta hai purane register ke mukable?
6. Kabhi data gayab/galti hua? Us samay kya kiya?
7. Backup lena aaya khud se, ya madad lagi?
8. Agar kal se ye band ho jaye, to kya kami khalegi? (Sach wala jawab)
9. Kya aap iske liye paisa dete? Kitna, aur kis cheez ke liye —
   setup ke liye, ya har mahine dekh-bhaal ke liye?
10. Apne jaise kisi aur dukaan/school/NGO ko ye sujhate? Kyun haan/naa?

Jawab jaisi hai waisi likho — achhi-buri dono. Buri feedback ko
naram karke likhna garbar hai.

## 6. 14–30 din baad success criteria (pehle se tay, baad me nahi badlenge)

Pilot **safal** tab mana jayega jab ye sab sach ho:

- [ ] Pilot ne kam se kam 14 din me 10 din khud entry/practice ki
      (bina roz dhakka diye)
- [ ] Ek bhi data-loss ki ghatna nahi hui jo wapas na aayi ho
- [ ] Backup → restore pilot ke saamne dobara karke dikhaya gaya
- [ ] Pilot khud, bina madad, 3 basic kaam kar paya:
      (dukaan: saaman jodna, stock dekhna, udhaar entry;
       school/NGO: record jodna, dhundhna, list dekhna)
- [ ] Pilot ne feedback sawalon ke jawab diye (bure jawab bhi chalenge)
- [ ] Koi privacy gadbad nahi hui (udhaar/record galat aadmi ko
      nahi dikha)

Pilot **asafal** mana jayega agar: pilot beech me chhod de, data
gum ho jaye, permission se niji data dikh jaye, ya pilot kahe ki
register hi behtar hai. Asafal pilot bhi ledger me sach likha
jayega — usse seekh kar theek karna hai, chhupana nahi.

**Paisa kab:** 2–3 pilot safal hue bina kisi se paisa nahi.
Uske baad pehli sale Founding Setup Sprint (₹2,999) hogi, likhit
scope + 7-din refund niyam ke saath (money report §5). Pilot ko
paisa dene ke liye majboor karna kabhi nahi hai.

## 7. Testimonial permission format (pilot ke ant me, marzi se)

Testimonial sirf pilot ki **likhit marzi** se, aur jo kaha wahi
chhapega — badha-chadha kar nahi. Format:

```
GharBase Pilot — Testimonial Permission

Main, ____________________ (naam), ____________________
(dukaan/school/NGO ka naam, sheher) se, ye kehta/kehti hoon:

1. Maine GharBase ka muft pilot ___ din chalaya (tithi: ______ se ______).
2. Mera anubhav (mere shabdon me):
   ____________________________________________________
   ____________________________________________________
3. Mujhe ijazat hai / nahi hai (ek par nishan lagao) ki mera naam,
   dukaan/school/NGO ka naam aur upar wala anubhav GharBase ki
   public website/repo par chhapa jaye.
4. Mujhe pata hai ki main ye ijazat baad me wapas le sakta/sakti
   hoon, aur wapas lene par testimonial hata diya jayega.
5. Mujhe is testimonial ke badle koi paisa/cheez nahi mili hai.
   (Agar founding discount jaisi koi cheez mili ho, yahan saaf likho:
   ____________________________________________________)

Hastakshar: ____________________   Tithi: ____________
Phone (sirf sampark ke liye, chhapega nahi): ____________
```

Niyam: nakli testimonial kabhi nahi; pilot ka naam/photo bina is
form ke kabhi nahi; "sab khush hain" jaisa daava bina saboot nahi.

## 8. Pilot band karna ho to

Pilot kabhi bhi, bina wajah diye, band kar sakta hai. Band karne par:
data export karke pilot ko do, phir uski marzi se data folder
delete karo ya usi ke paas rehne do. Rollback ke kadam
`RISKS-AND-ROLLBACK-hi.md` me hain.
