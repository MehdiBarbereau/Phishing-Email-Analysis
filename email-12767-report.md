# Phishing Analysis Report: Email 12767

**Analyst:** Mehdi Barbereau
**Analysis date:** 08/12/2026
**Sample source:** phishing_pot (GitHub), `sample-12767.eml`

---

## 1. Summary

| Item | Value |
|---|---|
| Verdict | **Malicious: credential phishing impersonating Fidelity Investments** |
| Sent | Mon, 26 Oct 2026, 20:29 UTC (delivered 21:30 UTC) |
| Subject | Your Account Statement Is Available |
| Impersonated brand | Fidelity Investments |
| Sender | `postmaster@mg.sirlancethedj[.]com` (third-party domain, likely compromised account) |
| Sending service | Mailgun |
| Malicious URL | `hxxps://portfolio-docs[.]es/access/` |
| Landing page status | Offline at time of analysis (Cloudflare error 522) |

The email pretends to be a Fidelity notification that a new monthly account statement is available. The attacker reused an original Fidelity email template: most links and all images point to Fidelity's real servers, and only the two call-to-action links ("Access Account Documents" and "log in") were replaced with a link to `portfolio-docs[.]es`, a domain registered three days before the campaign and hosted behind Cloudflare. The goal is most likely to steal Fidelity login credentials.

The email was sent through Mailgun from the domain of a DJ website, which most likely had its sending account compromised. SPF and DKIM pass, so authentication gives no warning.

![](images/Pasted-image-20261208190448.png)

---

## 2. Header Analysis

### 2.1 Delivery path (read bottom to top)

| Hop        | Received line                                                                             | Interpretation                                                    |
| ---------- | ----------------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| 1 (origin) | `by df05c774... with HTTP` (20:29:57 UTC)                                                 | Email submitted to Mailgun through HTTP. No sender IP is recorded |
| 2          | `from v513.v5c0b6788.use4.send.mailgun.net (69.72.43.13)` to Microsoft EOP (21:30:06 UTC) | Mailgun outbound server delivers to Microsoft.                    |
| 3 to 5     | Microsoft internal hops                                                                   | Delivery to the mailbox                                           |

- The attacker's IP is not observable. It was only seen by Mailgun when the email was submitted.
- 69.72.43.13 is a Mailgun server, shared by many legitimate customers. It is not an IOC.
- There is a delay of about one hour between submission to Mailgun and delivery (queuing on the Mailgun side).

### 2.2 Authentication

| Check    | Result                                     | Interpretation                                                                                       |
| -------- | ------------------------------------------ | ---------------------------------------------------------------------------------------------------- |
| SPF      | pass                                       | `mg.sirlancethedj.com` publishes `v=spf1 include:mailgun.org ~all`, which authorizes Mailgun servers |
| DKIM     | pass (`d=mg.sirlancethedj.com`, `s=mailo`) | Signed by the sending domain at delivery time                                                        |

Conclusion: authentication proves only that the email came from `mg.sirlancethedj.com`, a domain with no relation to Fidelity. It does not make the content legitimate.

### 2.3 Sender identity

| Header | Value |
|---|---|
| From | `Fidelity Investments <postmaster@mg.sirlancethedj.com>` |
| Return-Path | `bounce+d3ae38.85c5e6-[recipient]@mg.sirlancethedj.com` (Mailgun bounce format) |
| Message-Id | `<20261026202957.63cccbc90cb93854@mg.sirlancethedj.com>` |

The display name "Fidelity Investments" does not match the sending domain.

---

## 3. Body Analysis

### 3.1 Content and social engineering

- **Pretext:** "New account statements and disclosures available". A routine, expected type of notification for any Fidelity customer, so it raises little suspicion.
- **Call to action:** a green "Access Account Documents" button and a "log in" link that lead to the "Fidelity Secure Document Portal".
- **Low pressure:** no threat or urgency. The email relies on familiarity and trust rather than fear.

### 3.2 Link analysis

| Link | Destination |
|---|---|
| "Access Account Documents" button | **`hxxps://portfolio-docs[.]es/access/`** |
| "log in" link | **`hxxps://portfolio-docs[.]es/access/`** |
| Footer links (Contact Us, Fidelity Mobile, View in your browser, etc.) | `click.fidelityinvestments.com` (legitimate Fidelity tracking links) |
| Images and logo | `image.fidelityinvestments.com` (legitimate Fidelity servers) |

`fidelityinvestments.com` is a legitimate domain owned by Fidelity Investments for about 26 years.

Interpretation: the attacker copied the HTML of a genuine Fidelity email and replaced only the two links that matter. This gives:
- Realism: the design, images and most links are authentic, and a cautious user hovering over footer links sees the real Fidelity domain.
- Filter evasion: most URLs in the email point to a reputable, decades-old domain, which dilutes the score of URL reputation checks.
- Low effort: no need to build a template.

### 3.3 Text anomaly

The first sentence reads: *"Please note that additional statements **june** be available online."* The original wording was very likely "may", which was replaced by another month name, probably by an automated date-replacement or text-rewriting tool. This error would not appear in a genuine Fidelity email and is a trace of template modification.


---

## 4. Infrastructure and Enrichment

### 4.1 Landing domain: portfolio-docs.es

| Item | Finding | Source |
|---|---|---|
| Registration date | **23/10/2026**, 3 days before the email | dominios.es (official .es WHOIS) |
| Registrar | REGISTRAR.EU | dominios.es |
| Registrant | DomainsTowards (contact details hidden) | dominios.es |
| Name servers | ligia.ns.cloudflare.com, quinton.ns.cloudflare.com | dominios.es |
| TLS certificate | Issued 23/10/2026, valid 3 months | urlscan.io |
| First passive DNS resolution | 23/10/2026 (172.67.170.28, 104.21.28.3) | VirusTotal |
| Hosting | Behind Cloudflare (AS13335). Origin server not identifiable | urlscan.io, VirusTotal |
| VirusTotal | **3/92**: CRDF (Malicious), Seclookup (Malicious), Forcepoint ThreatSeeker (Phishing). Also flagged as Spam by alphaMountain.ai and Fortinet, Suspicious by Gridinsoft | VirusTotal |
| Status on 08/12/2026 | Cloudflare **error 522**: Cloudflare responds but the origin server is down | urlscan.io |

![](images/Pasted-image-20261208195706.png)

![](images/Pasted-image-20261208195806.png)

**Timeline:**

| Date | Event |
|---|---|
| 23/10/2026 | Domain registered, TLS certificate issued, first DNS resolution |
| 26/10/2026 | Phishing email sent |
| 08/12/2026 | Origin server offline |

This is a typical phishing domain: registered and set up a few days before the campaign, then abandoned.

### 4.2 Sender domain: sirlancethedj.com

| Item | Finding | Source |
|---|---|---|
| Registration date | 16/08/2023 | WHOIS (GoDaddy) |
| Last update | 17/08/2025 (renewed until 16/08/2027) | WHOIS |
| Name servers | NS39/NS40.DOMAINCONTROL.COM (GoDaddy default) | WHOIS |
| Registrant | Hidden (privacy) | WHOIS |
| Website history | A DJ's website was active in 2024 and 2025, no longer online in 2026 | Wayback Machine |
| Mail setup | `mg.` subdomain configured for Mailgun (SPF include, DKIM selector `mailo`) | DNS |

Assessment: the sender domain is old, was used for a real website and was renewed in 2025 while that site was still active. This profile is the opposite of the disposable landing domain. The most likely scenario is that the legitimate owner's Mailgun account was compromised and used to send the campaign.

---

## 5. IOCs

| Type             | Value                                 | Note                               |
| ---------------- | ------------------------------------- | ---------------------------------- |
| URL              | `hxxps://portfolio-docs[.]es/access/` | Phishing landing page              |
| Domain           | `portfolio-docs[.]es`                 | Registered 23/10/2026              |
| Sender address   | `postmaster@mg.sirlancethedj[.]com`   | Likely compromised sending account |
| Sending domain   | `mg.sirlancethedj[.]com`              | Mailgun sending subdomain          |
| Mailgun Batch-Id | `6adfb8451ee681f0d57f114a`            | For the abuse report to Mailgun    |

---

## 6. Assessment

| Finding                                               | Confidence                                                                        |
| ----------------------------------------------------- | --------------------------------------------------------------------------------- |
| Malicious email impersonating Fidelity Investments    | High                                                                          |
| Goal: theft of Fidelity login credentials             | Medium to high (landing page not observed)                                      |
| Landing domain created for this campaign              | High (registered 3 days before, Cloudflare, now offline)                      |
| Sent through a compromised legitimate Mailgun account | Medium (aged and renewed domain with real website history, registrant hidden) |
| Template copied from a genuine Fidelity email         | High (real Fidelity links and images, only CTA links replaced)                |

### MITRE ATT&CK

| ID | Technique | Evidence |
|---|---|---|
| T1566.002 | Phishing: Spearphishing Link | Link to a fake document portal |
| T1656 | Impersonation | Fidelity branding, template and display name |
| T1583.001 | Acquire Infrastructure: Domains | `portfolio-docs.es` registered 3 days before the campaign |
| T1586 | Compromise Accounts | Likely use of a third party's Mailgun account (medium confidence) |

---

## 7. Recommended Actions

**Containment**
- Block `portfolio-docs[.]es`.
- Search all mailboxes for emails from `mg.sirlancethedj.com` or containing the malicious URL, and delete them.
- Check proxy logs for visits to `portfolio-docs[.]es`. For any user who visited it, assume credential compromise: reset the password, revoke sessions and check MFA.

**Reporting**
- Report the sending account to **Mailgun** abuse, including the Batch-Id.
- Report `portfolio-docs.es` to **Cloudflare** (phishing abuse form) and to the registrar **REGISTRAR.EU**.
- Notify the owner of `sirlancethedj.com` through **GoDaddy** (`abuse@godaddy.com`) that their sending account is being abused.
- Report the campaign to Fidelity through its official fraud reporting channel.

**Detection improvements**
- Flag emails whose display name contains a known brand that does not match the sending domain.
- Flag emails where most links point to one domain but the call-to-action links point to a different, recently registered domain.
- Do not treat SPF/DKIM pass as a sign of legitimacy.

---

## 8. Limitations

- The landing page was never observed: the only urlscan.io scan (08/12/2026) returned a Cloudflare 522 error, and no earlier scan exists.
- The attacker's IP is not visible (submission through the Mailgun HTTP API).
- Ownership of `sirlancethedj.com` is inferred from website history and renewal dates; the registrant is hidden.
