# 04 — Files: upload और download

हर user की files उसकी अपनी सुरक्षित जगह (jail) में रहती हैं — दूसरा
user आपकी file नहीं देख सकता, और file के नाम से folder के बाहर
निकलने की चाल (path traversal) काम नहीं करती।

## कौन-सी file चलेगी

सिर्फ़ ये प्रकार (extension) मान्य हैं, और file के अंदर का असली
प्रकार भी जाँचा जाता है — नाम बदलकर script को photo बताना नहीं
चलेगा:

- Photo: `.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`
- दस्तावेज़: `.pdf`, `.txt`, `.csv`, `.md`, `.docx`, `.xlsx`
- `.zip` (अंदर ख़तरनाक file हो तो मना हो जाता है)

`.html`, `.svg`, script वाली files जान-बूझकर मना हैं — ये browser
में चलकर हमला कर सकती हैं।

## सीमाएँ

- एक file अधिकतम **10 MB**।
- प्रति user कुल **100 MB** और अधिकतम **1000 files**।
- घंटे में **20 upload** प्रति user ([03-auth-users.md](03-auth-users.md))।
- सीमा पूरी होने पर साफ़ error आता है (`quota_exceeded` / `429`),
  आधी file नहीं रहती।

## API के रास्ते

| काम | रास्ता |
|---|---|
| Upload | `POST /api/v1/files?filename=<naam>` (file का data सीधे body में) |
| अपनी files की सूची | `GET /api/v1/files` |
| Download | `GET /api/v1/files/<id>` |
| झलक (preview) | `GET /api/v1/files/<id>/preview` |
| मिटाना | `DELETE /api/v1/files/<id>` |

Dashboard से भी upload/download होता है। Photo browser में सीधे
दिख सकती है; बाकी files download होती हैं — यह भी सुरक्षा के लिए है।

## फ़ाइल की झलक (preview)

हर file के साथ **झलक देखो** बटन है। झलक सिर्फ़ file की शुरुआत
(header) पढ़कर बनती है — कोई file खोली/चलायी नहीं जाती:

- **Photo (PNG/JPEG/GIF/WebP):** चौड़ाई × ऊँचाई (pixels) और प्रकार।
  असली photo भी दिखती है। Photo के अंदर की निजी जानकारी
  (जगह/GPS, camera) झलक में कभी नहीं दिखती।
- **Text/CSV:** शुरुआत का हिस्सा (सीमा के साथ), CSV की शुरुआती rows।
- **PDF:** version, पेजों की संख्या (मिल सके तो), पहले पेज का आकार,
  title। पेज जानकारी compressed हो तो संख्या नहीं दिखाई जाती —
  अंदाज़ा नहीं लगाया जाता।
- **ZIP/DOCX/XLSX:** अंदर कितनी files हैं।

झलक सिर्फ़ file के मालिक को मिलती है; दूसरे user को file "मिली ही
नहीं" जैसा जवाब मिलता है। छोटी thumbnail photo अभी नहीं बनती —
उसके लिए image खोलने वाला software चाहिए, जो जान-बूझकर नहीं
जोड़ा गया है।

## साफ़ सीमाएँ

- Video/audio file के प्रकार अभी मान्य सूची में नहीं हैं।
- File का नाम बदलना (rename) या folder बनाना अभी नहीं है।
- File encrypted होकर नहीं रहती — laptop तक पहुँच वाला व्यक्ति files
  पढ़ सकता है। संवेदनशील दस्तावेज़ (आधार, PAN, bank काग़ज़) यहाँ
  रखने से पहले दो बार सोचिए, ख़ासकर शुरुआती build में।
