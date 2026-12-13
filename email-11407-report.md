# Phishing Analysis Report: Email 11407

Analyst: Mehdi Barbereau
Analysis date: 09/12/2026
Sample source: phishing_pot (GitHub), `sample-11407.eml`

---

## 1. Summary

| Item                            | Value                                                                 |
| ------------------------------- | --------------------------------------------------------------------- |
| Verdict                         | Malicious: IRS-themed phishing with a PDF lure attachment         |
| Sent                            | Wed, 12 Jul 2023, 19:05 UTC                                           |
| Subject                         | Processing Tax returns, Update your information.                      |
| Impersonated entity             | IRS (US Internal Revenue Service)                                     |
| Sender                          | `cs.irsgov-taxreturn40430144@telehealthdoctor[.]com[.]au`             |
| Sending service                 | Google Workspace                                                      |
| Attachment                      | `IRS.GovTAXReturn#Docx-REFF8492785.pdf` (PDF lure, no active content) |
| Malicious URLs (inside the PDF) | LinkedIn short link and Google Apps Script web app                    |
| Landing page status             | Not reachable at time of analysis                                     |

The email impersonates the IRS and has no body text: only a subject line and a PDF attachment. The PDF is a static, one-page lure with no active content (no JavaScript, no automatic action, no embedded file). Its only purpose is to make the victim click one of two links, both hosted on trusted services (LinkedIn and Google Apps Script) to hide the final destination and evade filters.

The email was sent through the Google Workspace of an Australian domain unrelated to the IRS, using a sender address created specifically for the campaign. SPF and DKIM passed at delivery.

![](images/Pasted-image-20261209110452.png)

---

## 2. Header Analysis

### 2.1 Delivery path (read bottom to top)

| Hop | Received line | Interpretation |
|---|---|---|
| 1 (origin) | `by mail-pl1-f193.google.com with SMTP` (no `from` clause) | Email created inside Google Workspace (webmail, mobile app or API). No external origin IP is recorded |
| 2 | `from mail-pl1-f193.google.com (209.85.214.193)` to Microsoft EOP | Google outbound server delivers to Microsoft |
| 3 to 5 | Microsoft internal hops | Delivery to the mailbox |

- The attacker's IP is not observable in the headers.
- 209.85.214.193 is a Google mail server (AS15169), shared infrastructure. It is not an IOC.

### 2.2 Authentication (recorded by Microsoft at delivery)

| Check | Result                                                   | Interpretation                                                                                     |
| ----- | -------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| SPF   | pass                                                     | Google is authorized to send for telehealthdoctor.com.au                                           |
| DKIM  | pass, `d=telehealthdoctor-com-au.20221208.gappssmtp.com` | Signed with Google Workspace's default signing domain, so not aligned with the From domain |
| DMARC | bestguesspass                                            | No DMARC record is published. DMARC passed only through SPF alignment                          |


Conclusion: authentication only proves the email came from the Google Workspace of `telehealthdoctor.com.au`.

### 2.3 Sender identity

| Header | Value                                                                  |
| ------ | ---------------------------------------------------------------------- |
| From   | `IRS Tax Report <cs.irsgov-taxreturn40430144@telehealthdoctor.com.au>` |
| To     | `undisclosed-recipients:;`                                             |

- The display name and the local part (`cs.irsgov-taxreturn...`) imitate the IRS, but the domain has no relation to it.
- The sender address was created specifically for the campaign. Sending from such an address through Google Workspace generally requires administrative control over the domain's Workspace.

---

## 3. Body Analysis

- The body is empty (a blank line in the text version, a single `<br>` in the HTML version).
- The empty body is an evasion technique: content-based filters have no text or links to analyze in the email itself. Everything is moved into the attachment.
- The subject ("Update your information") creates a sense of obligation typical of tax-themed phishing.

---

## 4. Attachment Analysis

### 4.1 File identification

| Item | Value |
|---|---|
| File name | `IRS.GovTAXReturn#Docx-REFF8492785.pdf` |
| Type | PDF 1.7 (Base64 signature `JVBERi0` = `%PDF-`) |
| Size | 111,301 bytes |
| SHA-256 | `27cc34aaeda86e38a43b61736c0cedc959812e139050216f313e620fc2f7c544` |

The file was extracted from the `.eml` and decoded with CyberChef (From Base64, SHA2-256), without ever being opened.

Misleading file name: `IRS.GovTAXReturn` imitates the official domain `irs.gov`, and the word "Docx" inside the name of a `.pdf` file suggests an official Word document.

![](images/Pasted-image-20261209113037.png)

### 4.2 Reputation

VirusTotal: 6/67 detections (Avast and AVG: `PDF:PhishingX-gen [Phish]`, GData: `PDF.Trojan.Phish.JN`, Ikarus: `Trojan.PDF.Phish`, Google, Trellix). Popular threat label: `phishing.phishingx`. The DOCGuard sandbox classifies it as greyware.

"Trojan" in these names is a generic vendor label for malicious documents. The "Phish" part describes the actual behavior: a phishing lure.

![](images/Pasted-image-20261209113307.png)

### 4.3 Static analysis (PDFiD and pdf-parser)

PDFiD shows no active content:

| Keyword | Count | Meaning |
|---|---|---|
| `/JS`, `/JavaScript` | 0 | No script |
| `/OpenAction`, `/AA` | 0 | No automatic action on opening |
| `/Launch` | 0 | No program launch |
| `/EmbeddedFile` | 0 | No hidden file |
| `/AcroForm`, `/XFA` | 0 | No form |
| `/Encrypt`, `/ObjStm` | 0 | Not encrypted, no object streams hiding content |
| After last `%%EOF` | 0 | No data appended after the end of the file |
| `/Page` | 1 | One-page document |


![](images/Pasted-image-20261209115144.png)

pdf-parser finds two URI actions:

![](images/Pasted-image-20261209115220.png)

### 4.4 Conclusion on the file

The attachment is a static PDF phishing lure, not executable malware. It contains no code and relies entirely on the victim clicking one of its two links.

---

## 5. Link Analysis

| URL | Service | Status (09/12/2026) |
|---|---|---|
| `hxxps://www.linkedin[.]com/slink?code=gHUFfe7k` | LinkedIn short link (redirector) | Redirects to the LinkedIn home page: link disabled or invalid |
| `hxxps://script.google[.]com/macros/s/AKfycbyIzweI4S_i23Ec4Za_46VJkwGA7ZWBSA3orTpCZLPyFLqVAQv8TgGlkQYBOwYn2UwxFg/exec` | Google Apps Script web app | "Page Not Found": script removed |

- LinkedIn short link: displays a trusted `linkedin.com` domain while hiding the real destination.
- Google Apps Script: runs the attacker's code on Google's servers under `script.google.com`. No attacker-owned domain or server is needed, and the link passes most filters. The script's code is not visible to the analyst.
- Using two links on two different trusted services likely provides a fallback if one is blocked.

---

## 6. Sender Domain Investigation

| Item | Finding | Source |
|---|---|---|
| Registrar | Web Address Registration Pty Ltd (Crazy Domains, part of Dreamscape Networks) | auDA WHOIS |
| Name servers | ns1/ns2.syrahost.com | auDA WHOIS |
| Eligibility | Company: registered to an active Australian private company (registered in 2009) | auDA WHOIS, ABN Lookup |
| Business activity | A telehealth-related business name was registered for this company in August 2023, one month after the email | ABN Lookup |
| Website history | No real website found | Wayback Machine |
| Reputation | 7/92 on VirusTotal (phishing: alphaMountain.ai, BitDefender, CyRadar, G-Data, Kaspersky, Sophos; malicious: Forcepoint) | VirusTotal |

![](images/Pasted-image-20261209111127.png)

Assessment: the domain belongs to a real, active Australian company that appears to have been setting up a telehealth business around the time of the campaign, with email running on Google Workspace but no public website yet. The campaign-specific sender address suggests the attacker had administrative control over this Workspace. The most likely scenario is a compromised Google Workspace account of a legitimate small business, but an attacker-controlled domain cannot be ruled out.

---

## 7. IOCs

| Type | Value | Note |
|---|---|---|
| File SHA-256 | `27cc34aaeda86e38a43b61736c0cedc959812e139050216f313e620fc2f7c544` | PDF lure |
| File name | `IRS.GovTAXReturn#Docx-REFF8492785.pdf` | |
| URL | `hxxps://www.linkedin[.]com/slink?code=gHUFfe7k` | Inactive |
| URL | `hxxps://script.google[.]com/macros/s/AKfycbyIzweI4S_i23Ec4Za_46VJkwGA7ZWBSA3orTpCZLPyFLqVAQv8TgGlkQYBOwYn2UwxFg/exec` | Inactive |
| Sender address | `cs.irsgov-taxreturn40430144@telehealthdoctor[.]com[.]au` | Campaign-specific |
| Sender domain | `telehealthdoctor[.]com[.]au` | Likely compromised, block with care |
| Subject | `Processing Tax returns, Update your information.` | |

---

## 8. Assessment

| Finding | Confidence |
|---|---|
| Malicious IRS-themed phishing | High |
| PDF attachment is a static lure, not executable malware | High (PDFiD, pdf-parser) |
| Goal: theft of personal or financial data through a fake IRS page | Medium (theme and lure, landing page not observed) |
| Sent through a compromised legitimate Google Workspace | Low to medium |

### MITRE ATT&CK

| ID | Technique | Evidence |
|---|---|---|
| T1566.001 | Phishing: Spearphishing Attachment | PDF lure attached to the email |
| T1204.001 | User Execution: Malicious Link | Attack depends on the victim clicking a link in the PDF |
| T1656 | Impersonation | IRS display name, sender address and file name |
| T1583.006 | Acquire Infrastructure: Web Services | Google Apps Script and LinkedIn short link used to host and hide the destination |
| T1586 | Compromise Accounts | Possible use of a compromised Google Workspace (low to medium confidence) |

---

## 9. Recommended Actions

Containment
- Block the attachment hash and file name on the mail gateway and EDR.
- Block the two full URLs on the web proxy.
- Search all mailboxes for the sender address, subject and attachment hash, and purge matches.
- Check proxy logs for visits to the two URLs. For any user who clicked, assume data or credential compromise and follow the incident process.

Reporting
- Report the Apps Script deployment to Google (abuse report) and the short link to LinkedIn.
- Notify the domain owner through the registrar's abuse contact (Dreamscape Networks / Crazy Domains) that their Google Workspace may be compromised.
- Report the campaign to the IRS (phishing@irs.gov is the IRS reporting address for US-targeted tax phishing).

Detection improvements
- Flag emails with an empty body and a single PDF attachment from external senders.
- Flag attachment names that contain a different file type than their extension (e.g. "Docx" in a `.pdf`).
- Flag PDF attachments whose links point to `script.google.com/macros/` or URL shorteners.
- Do not treat SPF/DKIM pass as a sign of legitimacy.

---

## 10. Limitations

- The final landing page was never observed: both links were inactive at the time of analysis, and no historical scan was found.
- The attacker's IP is not visible (email created inside Google Workspace).
- Whether the sender domain was compromised or attacker-controlled is inferred, not proven.
- The PDF was analyzed statically only; it was not opened or executed.
