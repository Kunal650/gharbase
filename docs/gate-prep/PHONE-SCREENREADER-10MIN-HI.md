# Phone + Screen-Reader Test — Kunal ke liye 10 minute (Gate C13)

Taiyaar: Task 504, 2026-12-29 · Gate abhi **BLOCKED 17/24** hai.
Ye pack test ko aasan karta hai; test khud abhi **nahi** hua hai.
Sirf fake data use karna hai. Asli dukaan/customer data bilkul nahi.

## Pehle se taiyaar (Muse/boss karega, Kunal ko nahi karna)

1. Laptop par GharBase chalu rakho, pehla admin bana hua ho.
2. Laptop aur phone ek hi ghar ke Wi-Fi par hon.
3. Muse laptop ka LAN pata (jaise `192.168.1.10`) aur poora
   link (jaise `http://192.168.1.10:8765/`) pehle se de dega.
   Kunal ko IP dhoondhna ya command chalana nahi hai.
4. Fake data wali ek table pehle se bani ho (jaise "Test Dukaan"),
   taaki phone par sirf dekhna/tap karna pade.

Suraksha: sirf apne ghar ka Wi-Fi. Cafe/saajha Wi-Fi nahi.
Router me port-forwarding bilkul nahi. Setup token ya password
kisi ko mat bhejo, screenshot me bhi nahi.

## Hissa 1 — Phone par 5 minute

Phone browser me Muse ka diya link kholo, phir ek-ek karke:

| # | Kya karo | Pass matlab |
|---|---|---|
| 1 | Page kholo | Hindi dashboard dikhe, text kata/overlap na ho |
| 2 | Login karo | Login ho jaye, galat password par Hindi error aaye |
| 3 | "Test Dukaan" table kholo | Rows phone par padh sakho, side scroll majboori na ho |
| 4 | Ek fake row jodo (naam: "Test Grahak") | Row save ho, list me dikhe |
| 5 | Ek chhoti fake file/photo upload karo | Upload ho jaye ya Hindi me saaf wajah aaye |
| 6 | Board/ledger page kholo | 351/10,000, 0 users, ₹0 dikhe |
| 7 | Logout karo | Wapas login page aaye |

Har step par sirf teen me se ek bolo: **"theek hai"**,
**"atak gaya"** (kahan), ya screenshot bhejo (fake data hi dikhe).

## Hissa 2 — Screen-reader 5 minute (TalkBack)

Android phone (Poco X6 5G) par:

1. Settings → Accessibility → TalkBack → On karo.
   (Pehli baar ho to phone khud sikha dega; band karne ke liye
   dono volume button ek saath dabaye rakho.)
2. Wahi link browser me kholo. Screen par ungli ghumao —
   TalkBack har button/heading bolkar sunayega.
3. Sirf ye 4 cheezein suno aur batao:
   - Login button ka naam bola gaya ya sirf "button"?
   - Table ka naam aur row ka text bola gaya?
   - Row jodne wala button samajh aaya?
   - Koi jagah aisi jahan TalkBack chup ho gaya ya atak gaya?
4. TalkBack band karo (dono volume button ek saath).

## Result kaise record hoga

Kunal sirf upar wala result bolega/bhejega. Muse usi ko gate
record me likhega: phone model, browser, date, kya pass, kya
atka. Agar sab pass hua to C13 band karne ka saboot banega;
agar kuch atka to wohi fix-list banegi — test fail hona bhi
imaandaar result hai, chhupaya nahi jayega.

## Kya ye test nahi hai

- Ye pilot nahi hai, asli user nahi hai, paisa nahi hai.
- Isse launch pass nahi hota; baaki gate hisse (IP India,
  contact email, launch decision, tag) alag se bache rahenge.
