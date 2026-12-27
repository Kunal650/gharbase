# Task 159 Report — Hindi Demo Video Script Pack

Boss: Muse. Kuch publish/upload/spend nahi hua. Main khud ko
PASS nahi karta; boss verification owed hai.

## Kya bana

`wave20/task159-demo-video/` mein:

- `README.md` — pack ka parichay, filming ke niyam, sach ki sthiti
- `01-dukaan-script-hi.md` — kirana dukaan demo, lagbhag 6 minute
  (617 bolne wale shabd)
- `02-school-script-hi.md` — chhota school demo, lagbhag 6 minute
  (558 bolne wale shabd)
- `03-developer-script-hi.md` — developer demo, lagbhag 8 minute
  (785 bolne wale shabd)
- `04-shot-list.md` — teeno video ki shot list samay ke saath,
  secret-blur aur edit jaanch samet
- `captions/` — teen Devanagari Hindi `.srt` caption file
  (32 + 28 + 36 cue, format jaancha gaya)
- `05-claims-and-limits-hi.md` — kya bol sakte hain saboot ke
  saath, kya kabhi nahi, number bolne ka niyam

## Sach jo har script mein hai

- Early build, users shoonya, aamdani shoonya; board number
  filming wale din generated board se padhne ka nirdesh, purana
  number script mein bandha nahi gaya.
- Screen ka data nakli, pehle minute mein bola jayega; kagaz ka
  register saath chalega; pilot shuru nahi hua.
- Plain backup encrypted nahi hai; encrypted vikalp ki shart aur
  password bhoolne ki keemat saath boli gayi.
- Dukaan: payment/delivery/SMS nahi hai. School: abhibhavak app,
  SMS, online fees, samaya-saarini nahi hai; bacchon ki jaankari
  ki khaas savdhani. Developer: repo public nahi, clone link
  nahi, Task 100 gate BLOCKED, doosre platform aage hain, bahari
  security jaanch nahi hui.
- Branch mein padi suvidha (webhook UI, Dart/Go SDK, naye
  template) ka daava nahi kiya gaya; webhook par canonical sach
  bola gaya aur filming se pehle phir jaanchne ko kaha gaya.
- Thumbnail par kisi ki photo nahi; still photo zoom ko animated
  nahi bola jayega; AI awaaz/chehra ho to AI disclosure.

## Jaanch

- Claim check: `check_claims.py` canonical v15 se chalaya —
  **PASS, 0 forbidden-claim phrases, 65 patterns** (pack ki
  saari `.md` file par, is report samet dobara chalana hai).
- Scanner: `scanner.py --no-exemptions` — **clean**.
- Caption `.srt` format script se jaancha — teeno sahi.
- Bolne wale shabd gin kar samay ka hisaab jaancha gaya
  (130–150 shabd prati minute + screen action ka samay).

## Imaandaar seema

- Koi video bana ya record nahi hua; script screen par chala
  kar parakhi nahi gayi. Filming se pehle nakli data ke saath
  ek rehearsal recording karke samay aur screen kadam jaanchne
  honge.
- Caption awaaz ke saath mila kar jaanchne honge, khaas taur par
  number aur angrezi shabd.
- Board number aur canonical sach filming wale din badal sakta
  hai; script usi din board/README se mila kar update karni hogi.

## Boss re-run

```bash
cd ~/workspace/10000-agents-ek-cloud
python3 wave19/task145-merge-v15/repo/docs/hi/check_claims.py wave20/task159-demo-video
python3 wave19/task145-merge-v15/repo/tools/scanner.py --no-exemptions wave20/task159-demo-video
ls -R wave20/task159-demo-video
```
