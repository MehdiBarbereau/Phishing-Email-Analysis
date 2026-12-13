# Phishing Triage Playbook

**Author:** Mehdi Barbereau
**Scope:** triage of a user-reported suspicious email by a SOC L1 analyst
**Based on:** analysis of phishing_pot samples 12766, 12767 and 11407

---

## 0. Before you start

- Never download a malicious attachment on your host
- Never open a malicious link on your host
- Never call a phone number or reply to the email
- Open the .eml in a text editor, not in a mail client
- If you need to open a file or a page, do it in a VM

## 1. Quick triage (target: under 5 minutes)

- check the sender email and compare the display name with the domain (e.g. "Fidelity Investments" sent from a DJ domain)
- check the content of the email (wording, is there urgency? etc)
- check if the email contains any link, file attachment or phone number
- check the domain, the URLs and the attachment hash in VirusTotal
- if the hash or URL is clearly flagged as phishing or malicious, you already have a verdict, investigate further
- if nothing is known (0 detections), it does not mean it is safe, continue the analysis

## 2. Header analysis

- read the Received chain from bottom to top, the bottom one is the first server
- for SPF, DKIM and DMARC, trust the Authentication-Results header written by the receiving server (e.g. Microsoft), not an online tool like MXToolbox (DKIM signatures expire and samples are often modified, so online tools show false fails)
- check the alignment: is the domain signed by DKIM (d=) the same as the From domain?
- SPF/DKIM pass does not mean the email is legit, it only proves it came from that domain
- find the origin of the email:
  - `from <machine> ([IP]) by smtp.gmail.com with ESMTPSA` = a software on the attacker machine sent it, the attacker IP is visible
  - `by mail-xxx.google.com with SMTP` without "from" = created inside Gmail (webmail, app or API), no attacker IP
  - `with HTTP` at Mailgun = sent through the Mailgun API, no attacker IP
- always check who owns an IP before using it: Google, Microsoft, Mailgun or Cloudflare IPs are shared infrastructure, not the attacker


## 3. Body and content

- in text, look if there is any urgency, threat, even trust in the email that can indicate phishing tricks
- check for spelling mistakes (less probable nowadays with AI) and weird words (e.g. "june" instead of "may" in a copied template)
- check if there is the use of unicode tricks (homoglyphs, invisible characters) with CyberChef "Escape Unicode Characters"
- an empty body with only an attachment is also a trick to avoid content filters

## 4. Links

- extract the URL from the email or the file without clicking
- compare the text of the link with its real destination
- paste it in a tool such as urlscan.io that will scan and check the URL for you, in Private or Unlisted mode
- search urlscan for old scans of the same URL or domain, it can show the page when it was still online
- "No classification" does not mean the URL is safe, it means nobody flagged it
- watch out for legit services used to hide the destination (LinkedIn short link, Google Apps Script, Mailgun tracking, Bitly)
- if many links go to the real brand and only one or two go elsewhere, those are the malicious ones

## 5. Attachments

- find the attachment in the body of the email: it is a MIME part with `Content-Disposition: attachment` and `Content-Transfer-Encoding: base64`
- the start of the base64 shows the file type (JVBERi0 = PDF, UEsDB = ZIP/Office, TVqQ = EXE)
- decode it in CyberChef with "From Base64" to view the content
- in CyberChef, you can apply a filter to get the SHA256 or MD5 or any algo (only after "From Base64")
- check the hash in VirusTotal and MalwareBazaar to see its reputation
- for PDF files, use pdfid to see if it can execute something (/JS, /JavaScript, /OpenAction, /Launch, /EmbeddedFile) or if it is a phishing lure
- use pdf-parser (--search URI) to extract the links inside the PDF
- look at the metadata (Author, Creator, CreationDate, ModDate) and compare the dates with the sending date

## 6. Infrastructure pivot

- look at the domain or IP info on WHOIS to know who owns the domain and when it was created
- for country domains, use the national registry WHOIS 
- look at the passive DNS in VirusTotal to find the old IPs of the domain
- look at the Wayback Machine to know if the domain hosted or is hosting a website used by a company
- signs of a compromised legit domain: old domain, renewed many times, real website history, real registered company
- signs of an attacker domain: recent domain, no history, created just before the campaign


## 7. Decision

- Phishing / malicious: impersonation + malicious link, attachment or phone number, or flagged hash/URL
- Spam: unwanted email (marketing, scam ad) with no credential theft or malware
- Legitimate: real sender domain, authentication aligned, links go to the real brand, nothing suspicious
- always write what is proven and what is a hypothesis
- escalate to L2 if:
  - someone clicked and entered credentials, or opened a file that executed something
  - many users received it or it targets executives (VIP)
  - the attachment is unknown and contains active content
  - you are not sure of the verdict

## 8. Response

- scope: search who else received the email (sender, subject, attachment hash)
- check the proxy logs to see who clicked on the URLs
- purge all copies of the email from the mailboxes
- block the IOCs: sender address, URLs, attachment hash, landing domain
- do not block shared infrastructure (Google, Mailgun, Cloudflare IPs) or a whole legit domain without thinking
- for users who clicked: reset password, revoke sessions, check MFA
- report the abuse to the services used (Google, Mailgun, Cloudflare, LinkedIn, registrar)
- notify the owner of a compromised domain through the registrar abuse contact

## 9. Ticket template

```
Alert: User-reported phishing – <theme>
Verdict: <True positive phishing / Spam / Legitimate>
Sender: <address>
IOCs: <hash, URLs, domains>
Scope: <number of recipients>, <number of clicks>
Actions: <purged, blocked, password reset, escalated>
Status: <Closed / Escalated>
```

## 10. Common pitfalls

- taking a Google, Mailgun or Cloudflare IP for the attacker IP
- trusting MXToolbox red results on an old email instead of the Authentication-Results header
- thinking SPF/DKIM pass means the email is legit
- copying a URL with an extra character (like ")" from a PDF) and scanning the wrong URL
- thinking "No classification" or 0 detections means safe
- calling a PDF "malware" because AV names it "Trojan" when it is only a phishing lure
- using a urlscan result that is not yours (always check the submitted URL)
- linking unrelated VirusTotal results to the campaign (e.g. files that just went through the same Google IP)
- concluding "attacker domain" only because there is no website
- putting personal data from WHOIS or the honeypot in a public report
