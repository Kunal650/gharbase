# 05 — Realtime सूचना (SSE)

Realtime मतलब: table में data बदले तो जुड़े हुए program/browser को
तुरंत सूचना मिले — बार-बार पूछना न पड़े। GharBase यह SSE
(Server-Sent Events) तकनीक से करता है: server से आपकी ओर एक खुली
धारा (stream) रहती है, उसी पर सूचना आती है।

## कैसे जुड़ें

```
GET /api/v1/events?table=<table-naam>
```

- Login ज़रूरी है, और उस table को पढ़ने की अनुमति भी — अनुमति की
  जाँच जुड़ने से **पहले** होती है।
- `owner_only` चालू हो तो आपको सिर्फ़ अपनी पंक्तियों की सूचना
  मिलेगी; admin को सबकी।
- सूचना के प्रकार: `row.created`, `row.updated`, `row.deleted` —
  साथ में table का नाम और पंक्ति का data आता है।
- Logout, "सब device से logout", password बदलना, MFA
  confirm/बंद/नए recovery codes, admin द्वारा MFA reset या user
  बंद (deactivate) होते ही उस session की धारा **उसी क्षण** बंद हो
  जाती है — बाद की पंक्तियाँ उस धारा पर नहीं जातीं। सही session
  से दोबारा जुड़ना होगा।
- धारा ज़िंदा रखने के लिए server बीच-बीच में heartbeat भेजता है।
  Connection टूटे तो program को खुद दोबारा जुड़ना चाहिए (SDK यह
  संभालने में मदद करते हैं — `sdk/python`, `sdk/js`)।

## सीमाएँ, साफ़-साफ़

- यह एक-तरफ़ा धारा है (server → आप)। Browser से server को realtime
  संदेश भेजने (WebSocket जैसा दो-तरफ़ा) की सुविधा नहीं है।
- टूटे connection के दौरान हुए बदलाव दोबारा नहीं भेजे जाते — दोबारा
  जुड़ने पर ताज़ा सूची पढ़कर मिलान करना आपके program का काम है।
- बहुत सारे एक-साथ जुड़े दर्शक (सैकड़ों) इस छोटे server के लिए
  नहीं हैं; छोटी टीम के हिसाब से रखिए।
- File upload या permission बदलने की realtime सूचना नहीं आती —
  सिर्फ़ पंक्तियों के बदलाव की।
