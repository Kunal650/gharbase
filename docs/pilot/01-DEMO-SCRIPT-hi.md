# 12-Minute Hindi Demo Script — Dukaan Scenario (v34 sync, Task 310; script Task 144)

> **Demo se pehle yaad rakho:** Screen par jo data dikhega wo **poora
> nakli hai** — nakli dukaan, nakli graahak, nakli udhaar. Ye baat
> demo ki shuruaat mein bolni hai, aakhir mein nahi. Demo ka kaam
> bechna nahi hai; kaam hai sach dikhana aur sunna ki dukaan wale ko
> kya kaam ka laga, kya nahi.
>
> Taiyaari: demo data pehle se load ho (`pilot/demo.py` — products,
> stock, udhaar khata, orders, sab nakli). Internet band karke dikha
> sakte ho — GharBase local chalta hai, internet nahi chahiye.
> Apna asli password, MFA secret, recovery code ya OTP screen par
> kabhi mat dikhao; MFA wala hissa nakli demo account se dikhao.
>
> **v34 sach (2026-12-28):** canonical board generated hai
> (`public/BOARD.md` — number wahi se padho, yaad se mat bolo),
> users 0, revenue ₹0, cost ₹0. Launch gate abhi pass nahi hai aur
> pilot abhi shuru nahi hua hai. MFA, Hindi search (`search_hi`),
> relations/reference picker, webhooks, step-up password aur
> relations wale taiyaar templates canonical tree mein hain. Demo script phir bhi
> haath se ek chhoti `grahak` table bana kar dikhata hai, taaki
> picker/restrict saamne banta dikhe — template ka daava sirf
> utna hi karna hai jitna validator se parakha gaya hai.

---

## Minute 0–1: Sach se shuruaat (ye bolna hai, chhupana nahi)

> "Namaste. Main aapko GharBase dikha raha hoon — ek chhota sa
> software jo aapke apne purane laptop/computer par chalta hai.
> Pehle sach sun lijiye: ye abhi test (pilot) stage mein hai.
> Abhi tak koi asli dukaan ise nahi chala rahi — users zero hain.
> Screen par jo dukaan aur graahak dikhenge, wo sab nakli hain,
> sirf dikhane ke liye. Aapka kagaz wala register jaisa hai waisa
> hi chalta rahega — ye uski jagah lene nahi aaya hai abhi."

## Minute 1–3: Saaman, daam aur Hindi khoj

- Saaman ki list kholo. Ek nakli saaman jodo — naam aur daam daal kar.
- Khoj ke teen tareeke dikhao: aam khoj, poora vakyaansh, aur
  **"हिंदी समझकर खोजें"** (`search_hi`) — jaise `kitab` likhne par
  `पुस्तक` wala saaman milna, kyunki ye paryay/Hinglish samajhta hai.
- Seema bhi bolo: "Ye khoj chhote shabd-kosh se samajhti hai, har
  shabd nahi. Badi table par ye aam khoj se dheemi ho sakti hai —
  isiliye ispar seema (cap) lagi hai, aur seema par ye saaf Hindi
  mein mana karti hai, chup-chaap atkti nahi."
- Bolo: "Daam wali list sabko dikh sakti hai, ye aap tay karte ho.
  Jo cheez niji hai, wo alag rakhi jati hai — aage dikhata hoon."

## Minute 3–5: Stock, udhaar khata aur relation (niji hissa)

- Stock wali screen dikhao: kis saaman ka kitna bacha hai.
- Udhaar khata kholo — nakli naam, nakli rakam. Ek nakli entry jodo.
- Relation dikhao: ek nakli `grahak` table bana kar udhaar entry ko
  grahak se jodo — picker mein sirf wahi graahak dikhte hain jo
  dekhne wale ko dikhne chahiye, chhupa column kabhi nahi dikhta.
  Judi hui entry hote hue graahak mitane ki koshish karo — software
  rokega (restrict), chup-chaap data nahi udega.
- Sach saath bolo: "Taiyaar templates (v2) mein ye jod hai aur
  validator se parakha gaya hai; ye wala demo haath se banaya gaya
  hai taaki aapko banta hua dikhe."
- Bolo, saaf shabdon mein:
  > "Ye udhaar wala hissa sirf admin ko dikhta hai, graahak ko nahi.
  > Aur ek sach aur: pilot ke dauran hum isme asli graahak ke phone
  > number aur asli udhaar nahi daalenge. Pehle nakli data se
  > practice hogi. Asli data tabhi aayega jab suraksha ki jaanch
  > poori hogi aur aap likhit mein haan kahenge."

## Minute 5–7: Order aur roz ka kaam

- Ek nakli order banao, phir use dhundh kar dikhao.
- Galti se galat entry daal kar use theek karke dikhao — "galti ho
  to sudhar sakti hai, register ki tarah kaat-peet nahi karni padti."
- Hindi shabdon par dhyaan dilao: "Jo shabd samajh na aaye, bol
  dijiye — wahi hamari sabse kaam ki jaankari hai."

## Minute 7–8: MFA — dusra taala (nakli account se)

- **सुरक्षा** panna dikhao. Bolo:
  > "Password ke upar phone ke code wala dusra taala (MFA) lag
  > sakta hai. Password kisi ke haath lag bhi jaye, to bina phone
  > ke login nahi hoga. Ye har user ki marzi se chalu hota hai."
- Seemayein sach bolo: QR code nahi banta — secret haath se type
  karna padta hai; recovery codes sirf ek baar dikhte hain, kagaz
  par likh kar rakhne hain, har code sirf ek baar chalta hai.
  Asli secret/recovery code demo screen par kabhi mat dikhao.

## Minute 8–9: Webhook — sirf bolna hai, live nahi chalana

- Bolo: "Data badle to bahar suchna bhejne ki suvidha (webhook)
  hai, par ye sirf admin API se hai, dashboard panna abhi nahi
  bana. Pilot mein ye band rahega — koi webhook banaya hi na ho
  to bahar koi call nahi jati. Private/local pate par suchna
  bhejna software khud rokta hai."
- Demo mein asli bahari pate par kuch mat bhejo.

## Minute 9–11: Backup — bharosa dikhao, bolo mat

- Backup banao, file dikhao ki kahan rakhi hai.
- Bolo, poori chetavni ke saath:
  > "Ek zaroori sach: aam backup file **encrypted nahi hai**.
  > Jiske paas ye file hogi, uske paas pura data hoga — password
  > ke hash bhi ismein hote hain. Isiliye ise WhatsApp par nahi
  > bhejna hai, pen-drive mein sambhal kar rakhna hai. Encrypted
  > backup ka vikalp hai, par uska password bhool gaye to backup
  > hamesha ke liye gaya — aur apne-aap bane (scheduled) backup
  > hamesha plain hote hain, ye bhi saaf likha aata hai."
  > "Do suraksha baatein aur: chalu session aur OTP backup mein
  > kabhi nahi jate. Aur restore karne par saari API keys aur
  > saare MFA recovery codes band ho jate hain — login karke naye
  > banane padte hain. Ye jaan-bujhkar hai, taaki purana backup
  > chori hue code ko phir zinda na kar de."
- Test folder mein restore karke dikhao ki data wapas aaya aur
  dobara login karna pada.

## Minute 11–12: Pilot ki shartein aur sunna

> "Agar aap chahein to 14 se 30 din ka muft pilot chal sakta hai —
> par pehle hamari suraksha jaanch aur gate poore honge, usse
> pehle pilot shuru nahi hoga. Shartein seedhi hain: kagaz wala
> register saath chalta rahega, asli sensitive data nahi
> daalenge, aap kabhi bhi bina wajah diye band kar sakte hain,
> aur jo toote ga wo hum apni public report mein sach likhenge —
> aapki niji jaankari ke bina. Paisa abhi kuch nahi hai, aur
> pilot ke baad bhi bina aapki marzi ke kuch nahi hoga.
> 24 ghante support ka vaada main nahi kar sakta — hum chhoti
> team hain, ye bhi sach hai."

Phir chup ho kar suno. Ye sawal poochho, jawab jaise mile waise likho:

1. Sabse pehle kahan atke? Kaun sa shabd/screen samajh nahi aaya?
2. Roz ke kaam mein sabse kaam ki cheez kya lagi?
3. Kaun si cheez bilkul kaam ki nahi lagi?
4. Register ke mukable entry mein samay zyada lagega ya kam?
5. Pilot chalane mein sabse bada dar kya hai?

## Demo mein kabhi mat bolo

- Aamdani/graahak badhne ka vaada — kabhi nahi.
- "Data kabhi gum nahi hoga" — nahi. Sirf itna: backup ka tareeka
  dikhaya aur restore karke parakha gaya hai.
- Dusre software se tulna karke bada daava — nahi.
- Daam ka vaada — pilot muft hai, aage ka daam likhit mein baad mein
  tay hoga, demo mein nahi.
- "Sab dukaan wale khush hain" jaisi baat — users zero hain, ye
  jhooth hoga.
- "Templates har dukaan ke liye taiyaar hain" — v2 relations
  parakhe gaye hain, par kisi asli dukaan par abhi nahi chale.
- "Webhook dashboard se chalta hai" — abhi sirf admin API hai.
- "MFA lag gaya matlab backup chori ho to bhi surakshit" — nahi;
  TOTP secret backup mein jata hai, isiliye backup file ki
  suraksha hi asli suraksha hai.
