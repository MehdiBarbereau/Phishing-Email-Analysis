# Phishing Email Analysis

Analysis of three real phishing emails from the [phishing_pot](https://github.com/rf-peixoto/phishing_pot) dataset, performed as a SOC L1 analyst would: header and authentication analysis, content and attachment analysis, infrastructure pivoting, IOCs, MITRE ATT&CK mapping and recommended actions.

Each case covers a different phishing vector:

| Case | Lure | Vector | Key findings |
|---|---|---|---|
| [Email 12766](email-12766-report.md) | Fake Crypto.com security notice | **Phone call** (callback phishing) | Compromised Google Workspace account used through SMTP from a rented VPS, homoglyphs and invisible characters, hidden text, empty decoy attachments, same scam number found in another campaign |
| [Email 12767](email-12767-report.md) | Fake Fidelity account statement | **Link** | Genuine Fidelity template with only the call-to-action links replaced, sent through a third party's Mailgun account, landing domain registered 3 days before the campaign |
| [Email 11407](email-11407-report.md) | Fake IRS tax notice | **PDF attachment** | Empty body, static PDF lure (no active content) with links hidden behind LinkedIn and Google Apps Script, sent from a likely compromised Google Workspace |

## Phishing triage playbook

The [playbook](phishing-triage-playbook.md) summarizes the triage method used in these cases: quick triage, header analysis, links, attachments, infrastructure pivot, decision and escalation, response, a ticket template and the common pitfalls met during the project.

## Tools used

Mozilla Thunderbird (rendering), text editor (raw .eml), CyberChef, MXToolbox, VirusTotal, urlscan.io, MalwareBazaar, WHOIS / RDAP (including national registries), Wayback Machine, PDFiD and pdf-parser (Didier Stevens).

## Notes

- No link or attachment was opened on the host. Attachments were extracted and analyzed statically.
- Personal data found in the samples (recipient address, WHOIS contacts) has been removed.
- Investigation performed by me. Reports drafted with AI assistance and reviewed.

**Author:** Mehdi Barbereau
