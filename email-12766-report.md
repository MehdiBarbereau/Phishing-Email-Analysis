# Phishing Analysis Report: Email 12766

**Analyst:** Mehdi Barbereau
**Analysis date:** 08/12/2026
**Sample source:** phishing_pot (GitHub), `sample-12766.eml`
**SHA-256 (.eml):** `a8e173f4b34b55dcd8fe264110431f6113873db7e7d27b1980cb43a9ae4adcfc`

---

## 1. Summary

| Item                      | Value                                                                          |
| ------------------------- | ------------------------------------------------------------------------------ |
| Verdict                   | **Malicious: callback phishing impersonating Crypto.com**                      |
| Received                  | Sat, 17 Oct 2026, 18:02 UTC                                                    |
| Subject                   | Your Account Phone Number Request Is Under Review. CDC#0473022852              |
| Impersonated brand        | Crypto.com                                                                     |
| Actual sender             | `admin.av@proenergyperu[.]com` (legitimate domain, likely compromised account) |
| Main IOC                  | Phone number **+1 866 211 5178**                                               |
| Malicious links / payload | None                                                                           |
| Microsoft verdict         | SCL 1 (treated as clean, delivered)                                            |

![](images/Pasted-image-20261212152827.png)
*Related email reported on Reddit (r/ScamNumbers), using the same phone number.*

The email claims that someone requested a phone number change on the victim's Crypto.com account and urges them to call "customer support" if they did not make the request. There is no malicious link or attachment: the attack moves to a phone call, where the scammer will try to steal credentials or 2FA codes, or convince the victim to transfer funds or install remote access software.

The email was sent from a legitimate, 11-year-old domain using an authenticated account, so SPF, DKIM and DMARC all pass.

![](images/Pasted-image-20261208150857.png)

---

## 2. Header Analysis

### 2.1 Delivery path (read bottom to top)

| Hop        | From                                | To                                        | Note                                                         |
| ---------- | ----------------------------------- | ----------------------------------------- | ------------------------------------------------------------ |
| 1 (origin) | `TINY-0D88B5FB` [65.20.109.233] | `smtp.gmail.com`                          | ESMTPSA: the sender authenticated with valid credentials |
| 2          | Gmail internal                      | `mail-wm1-f49.google.com` (209.85.128.49) | Google outbound server                                       |
| 3          | 209.85.128.49                       | Microsoft Exchange Online Protection      | Inbound to the recipient (Hotmail/Outlook)                   |

- 65.20.109.233 is the origin. `TINY-0D88B5FB` looks like a default Windows machine name, so the email was likely sent from a desktop client or script on the attacker's machine.
- 209.85.128.49 is a legitimate Google mail server and must not be treated as an IOC (see section 8).
- `ESMTPSA` shows the attacker logged into the `proenergyperu.com` Google Workspace mailbox, which points to a compromised email account rather than spoofing.

### 2.2 Authentication

| Check | Result                                   | Interpretation                                     |
| ----- | ---------------------------------------- | -------------------------------------------------- |
| SPF   | pass                                     | Google is authorized to send for proenergyperu.com |
| DKIM  | pass (`d=proenergyperu.com`, `s=google`) | Signed by the real domain                          |
| DMARC | pass                                     | From domain aligned with SPF and DKIM              |

Conclusion: authentication only proves that the email really came from proenergyperu.com. It says nothing about whether the content is legitimate. Combined with ESMTPSA, this can be a compromised legitimate mailbox (MITRE T1586.002).

### 2.3 Sender identity

| Header                      | Value                                                                                                                     |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| From (displayed)            | `Crypto.com Security Notice <admin.av@proenergyperu.com>`                                                                 |
| X-Google-Original-From      | `qj@proenergyperu.com`                                                                                                    |
| Return-Path                 | `admin.av@proenergyperu.com`                                                                                              |
| To                          | no real recipient, so the email was sent to a hidden BCC list, typical of mass mailing, as shown in the reddit post above |
| Disposition-Notification-To | `al@proenergyperu.com`                                                                                                    |

- The domain has no relation to Crypto.com.
- Three different mailboxes of the same domain appear in the headers (`admin.av`, `qj`, `al`), so several accounts may be compromised, or the attacker controls the domain's mail admin.

---

## 3. Body Analysis

### 3.1 Visible content and social engineering

- Pretext: "We received a request to change the phone number on your account from a new device and location" (iPhone 16 Pro, Ontario, Canada).
- Urgency: if the victim did not make the request, they must call "as soon as possible".
- Call to action: a `tel:` link to +1 866 211 5178 (North American toll-free number).
- Fake reassurance: "You can verify our number in the Help or Support section of the official app", which the victim is unlikely to actually do.

### 3.2 Unicode obfuscation (homoglyphs and invisible characters)

| Location | Technique |
|---|---|
| Display name "Crypto.com Security Notice" | Dozens of **invisible characters** (U+E0139, VARIATION SELECTOR-74) between letters, plus a **Cyrillic "о"** (U+043E) in "Crypto.com" |
| "Date / time" | Cyrillic "а" (U+0430) |
| "Warm regards" | Cyrillic "а" and "е" (U+0430, U+0435) |
| "Account Team" | Greek "ο" (U+03BF), Armenian "ո" (U+0578), Cyrillic "а" |

Purpose: the text looks normal to a human, but keyword filters looking for strings such as "Crypto.com" or "Account Team" no longer match.

![](images/Pasted-image-20261208155850.png)

### 3.3 Hidden text (hidden text salting)

The HTML contains a block hidden with `<div style="height: 0; overflow: hidden;">`, invisible to the victim but read by filters. It contains:

- a fake job rejection email ("Hello Steven, thank you for your interest in TDS Telecom...");
- links to the legitimate site `www.proenergyperu[.]com/careers` and `/property`;
- a fake Zoom meeting invitation (`us06web.zoom.us`) with real Zoom dial-in numbers.

Purpose: dilute the malicious content with benign business vocabulary and clean, high-reputation links, so that content and URL reputation analysis rate the email as safe.

### 3.4 Attachments

| Name | Type | Size |
|---|---|---|
| Document | application/octet-stream | 0 bytes |
| Inbox Rules | application/octet-stream | 0 bytes |
| Regulation | application/octet-stream | 0 bytes |

The attachments are empty decoys. They likely add credibility.

---

## 4. IOCs

| Type              | Value                                                              | Note                                     |
| ----------------- | ------------------------------------------------------------------ | ---------------------------------------- |
| Phone number      | `+1 866 211 5178`                                                  | Main IOC, scam call centre               |
| Sender address    | `admin.av@proenergyperu[.]com`                                     | Likely compromised account               |
| Related addresses | `qj@proenergyperu[.]com`, `al@proenergyperu[.]com`                 | Same domain, seen in headers             |
| Origin IP         | `65.20.109.233`                                                    | Attacker machine `TINY-0D88B5FB`         |
| Subject           | `Your Account Phone Number Request Is Under Review. CDC#...`       | Reference number likely varies per email |
| Email SHA-256     | `a8e173f4b34b55dcd8fe264110431f6113873db7e7d27b1980cb43a9ae4adcfc` |                                          |


---

## 5. Enrichment

| Element | Finding | Source |
|---|---|---|
| proenergyperu.com | Registered 28/01/2015 (GoDaddy). An established domain, unlike typical phishing domains | WHOIS (RDAP Verisign) |
| 65.20.109.233 | Belongs to The Constant Company, LLC (Vultr), a VPS hosting provider, US. Likely a rented server, not the attacker's personal connection | WHOIS (ARIN RDAP) |
| +1 866 211 5178 | Same number reported on Reddit (r/ScamNumbers) in a similar fake Crypto.com email sent one day earlier from another domain | Reddit |

---

## 6. Assessment

| Finding                                                        | Confidence                                                     |
| -------------------------------------------------------------- | -------------------------------------------------------------- |
| Malicious email, callback phishing impersonating Crypto.com    | High                                                           |
| Sent from a compromised legitimate account (proenergyperu.com) | High (ESMTPSA + full authentication pass + established domain) |
| Goal: steal crypto assets or account access by phone           | Medium (typical of this attack type, final goal not observed)  |


### MITRE ATT&CK

| ID | Technique | Evidence |
|---|---|---|
| T1586.002 | Compromise Accounts: Email Accounts | Authenticated sending from legitimate domain |
| T1566.004 | Phishing: Spearphishing Voice | Victim pushed to call a phone number |
| T1656 | Impersonation | Crypto.com branding and logo |
| T1027 | Obfuscated Files or Information | Homoglyphs, invisible characters, hidden text |

---

## 7. Recommended Actions

Containment
- Block the sender address and quarantine all emails from `proenergyperu.com` containing "Crypto.com" in the display name.
- Search all mailboxes for the same subject pattern, sender or phone number, and purge them.
- Check whether any user replied or called the number (phone logs if available) and contact them.

Notification
- Notify proenergyperu.com that its mail accounts are compromised.
- Report the email and phone number to Crypto.com's security team.

Detection improvements
- Flag emails whose display name contains a known brand that does not match the sending domain.
- Flag display names or bodies mixing scripts (Latin + Cyrillic/Greek/Armenian) or containing Unicode variation selectors.
- Flag HTML with hidden blocks (`height: 0; overflow: hidden`, `display: none`) containing large amounts of text.
- Do not rely on SPF/DKIM/DMARC pass as a sign of legitimacy.

Awareness
- Remind users never to call a number given in an email, use the number from the official app or website.

---

## 8. Limitations

- The phone number was not called for safety reasons, so the final stage of the scam is not observed.
- The Google relay IP 209.85.128.49 is shared infrastructure and was excluded from the IOCs.
