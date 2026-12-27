# Response-Time Wording — honest for a solo maintainer (Task 45)

## The promise (and what it deliberately does not promise)

| Stage | Wording commitment | Why this number |
|---|---|---|
| Acknowledgement | Within **7 days** of the report reaching us — stated as a genuine aim | One maintainer with other work; a weekly triage rhythm can actually hold 7 days. 24–48h would be broken the first busy week, and a broken first promise costs more trust than a slower honest one. |
| Status update | By **day 14**: confirmed / not confirmed / need detail + plan | Gives one full triage cycle to reproduce before speaking. |
| Fix | **No fixed date promised.** Severity decides; reporter kept updated | A fix-date guarantee from a solo, unaudited codebase is a claim we cannot back. |
| Public detail | Only **after** a fix is available | Protects users; matches ledger rule "detail after patch". |
| Silence escape hatch | Reminder after 14 days; responsible disclosure allowed 14 days after an unanswered reminder | Reporter is never trapped by our silence. This is the clause that makes the slow timeline fair. |

Explicitly **not** promised anywhere: 24-hour response, fix within
N days, bug bounty/payment, emergency response, independent CoC
committee. Each would be a fake claim today.

## Ready wording — English (SECURITY.md / CODE_OF_CONDUCT.md)

> GharBase is maintained by one person, so here are honest
> timelines instead of marketing timelines. We aim to acknowledge
> every private report within **7 days** of it reaching us, and to
> update you by **day 14** with what we found and the plan. We do
> not promise a fix date — severity and reproducibility decide
> that — but security detail is never published before a fix is
> available. If you hear nothing after 14 days, send one reminder;
> if there is still no response 14 days after that, you may
> disclose responsibly. We would rather know we failed than have
> a problem stay hidden because of us.

Short version (issue-template chooser / README, if needed):

> Private reports are acknowledged within 7 days (one maintainer,
> weekly triage). Security detail is published only after a fix.

## Ready wording — Hindi

> GharBase एक ही व्यक्ति चलाता है, इसलिए यहाँ दिखावटी नहीं,
> सच्ची समय-सीमा है। हर निजी रिपोर्ट का जवाब **7 दिन के भीतर**
> देने और **14वें दिन तक** स्थिति बताने का हमारा सच्चा प्रयास
> है। ठीक होने की तारीख़ का वादा हम नहीं करते — यह समस्या की
> गंभीरता पर निर्भर है — लेकिन ठीक होने से पहले सुरक्षा विवरण
> कभी सार्वजनिक नहीं होगा। 14 दिन तक कोई जवाब न मिले तो एक बार
> याद दिलाएँ; उसके बाद भी 14 दिन जवाब न मिले तो आप ज़िम्मेदारी
> से विवरण सार्वजनिक कर सकते हैं। समस्या हमारी चुप्पी की वजह से
> छिपी रहे, इससे बेहतर है कि हमें अपनी कमी पता चले।

## Internal rhythm that makes 7 days true (boss operating note)

The promise is only honest if a rhythm exists behind it:

- One fixed weekly triage slot (boss picks the day at launch;
  same slot checks PVR advisories + project inbox + spam folder).
- Acknowledgement is a 3-line template: received, being looked
  at, next update by <date = day 14>. Sending it does not require
  having reproduced anything.
- If a report is actively exploitable against real deployments,
  it jumps the queue — the 7 days is a ceiling for acknowledgement,
  not a waiting period. (At launch there are no known deployments;
  this rule matters once pilots exist.)
- Missed acknowledgement = recorded in the decision log with
  reason, same as any other missed commitment. No silent edits.
- If report volume ever makes 7 days unholdable, change the
  published wording **before** breaking it, via a decision-log
  entry — never let the page keep promising what stopped being
  true.

## Acknowledgement template (EN + Hindi, copy-paste)

EN:
> Subject: Re: GharBase security — received
>
> Thank you — your report reached us on <date>. One person
> maintains GharBase; we are looking at it and will update you by
> <day-14 date>. Please do not publish details until a fix is
> available. If a secret was exposed, rotate it now and tell us
> only that it was exposed — never paste the secret.

Hindi:
> विषय: Re: GharBase security — रिपोर्ट मिल गई
>
> धन्यवाद — आपकी रिपोर्ट <तारीख़> को मिल गई है। GharBase एक ही
> व्यक्ति चलाता है; हम इसे देख रहे हैं और <14वें दिन की तारीख़>
> तक स्थिति बताएँगे। ठीक होने तक विवरण सार्वजनिक न करें। कोई
> secret लीक हुआ हो तो उसे तुरंत बदल दें और हमें केवल इतना
> बताएँ कि लीक हुआ था — secret खुद कभी न भेजें।
