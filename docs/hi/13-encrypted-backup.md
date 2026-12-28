# 13 — Encrypted backup (password wala backup)

GharBase ka aam backup **encrypted nahi hota** — ye file jiske paas
gayi, uske paas pura data gaya. Agar aap chaaho to password wala
(encrypted) backup bhi ban sakta hai, jab machine par vetted crypto
library (libsodium) maujood ho.

- Password kam se kam 12 akshar ka rakho, kahin surakshit likh kar
  rakho. Ek hi pattern baar-baar (`abcdabcd`), seedhi ginti
  (`1234567890123`) ya aam password nahi chalega — lamba
  passphrase rakho. **Password kho gaya to backup hamesha ke liye
  gaya** — koi recovery nahi hai, hum bhi nahi khol sakte.
- Galat password par restore saaf mana kar dega; kuch bhi aadha
  restore nahi hoga.
- Agar machine par libsodium nahi hai to encrypted backup **nahi
  banega** aur saaf message aayega. Chupke se plain backup kabhi
  nahi banaya jayega.
- Encrypted file ka naam `.gbenc` par khatm hota hai. Plain backup
  pehle jaisa hi hai aur us par "NOT encrypted" likha rehta hai.
