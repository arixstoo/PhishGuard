# Phishing 101: understand the scam to spot it better

*Reading time: 10 minutes. No technical background needed. This guide explains how phishing works, the tricks used in web addresses and emails, and how to recognize an attack. It is the plain-language companion to PhishGuard. The French version is [phishing-101.md](phishing-101.md).*

---

## 1. What phishing is

**Phishing** is a message that pretends to come from someone you trust (your bank, a delivery company, your employer, a public service) to get you to do something: click a link, open an attachment, enter a password, approve a payment, or call a number.

The attacker does not break into your computer. They convince **you** to open the door. That is why it is called **social engineering**: the weak point being exploited is human trust, not software.

The same trick exists on every channel:

- **Email**: the classic form, and still the most common.
- **SMS and messaging apps** (*smishing*): a parcel to collect, a fine to pay, a bank account to unblock.
- **Phone** (*vishing*): a fake bank adviser or fake support agent walks you through the steps live.
- **QR codes** (*quishing*): a code on a poster, a parking meter, or a letter leads to a fake site.
- **Social media and messaging**: a hacked friend's account asking for help, a fake recruiter, a fake support account.

When the message targets a specific person (with their name, job, or a real project), it is called **spear phishing**. When it targets an executive, it is **whaling**.

---

## 2. How an attack unfolds

1. **The lure**: an unexpected message that creates a reason to act now: a parcel held up, an account about to be closed, an invoice to check, a document to sign.
2. **The fake sender**: the displayed name and address imitate a real organization, sometimes with one letter changed.
3. **The link or attachment**: it leads to a page that copies the real site, or to a file that runs code when opened.
4. **The harvest**: you type your password, card number, or a code received by SMS into the fake page, and the attacker receives it immediately.
5. **The exploitation** (or *exfiltration*): the attacker signs in to your account, empties the bank account, resells the credentials, or uses your mailbox to trap your contacts. In a company, that first access often becomes a stepping stone to a more serious attack (ransomware, data theft).

---

## 3. The tricks in web addresses (URLs)

A web address reads **right to left** from the first `/`: what matters is the **main domain name**, just before the extension (`.com`, `.fr`, …).

```
hxxps://paypal.com.secure-login[.]example/connexion
        \__________/ \________________/
         subdomains   real domain = secure-login.example  (not PayPal!)
```

| Trick | Example (made up, defanged) | What fools you |
| --- | --- | --- |
| **Typosquatting** | `hxxps://paypaI[.]example`, `amazom[.]example` | One letter changed, added, or swapped. The eye reads what it expects to read. |
| **Misleading subdomain** | `hxxps://paypal.com.verif-compte[.]example` | The brand name is at the start, but the real domain is at the end. |
| **Homograph** | `hxxps://paypaI[.]example` | The "l" and the "a" are **Cyrillic** letters, identical to the eye. The browser may show `xn--ypal-…` (Punycode). |
| **Reassuring words** | `secure-`, `login-`, `verify-`, `-officiel` | Words that inspire confidence, added to an unrelated domain. |
| **URL shortener** | `hxxps://bit[.]ly/3xYz` | The real destination is hidden until you click. |
| **Hijacked trusted service** | a form hosted on a well-known document or storage service | The domain is legitimate; what is in it is trapped. No domain blocklist will stop it. |
| **The padlock** | `https://` with a padlock | The padlock only proves the connection is encrypted, **not** that the site is honest. The vast majority of phishing sites have a padlock. |

---

## 4. Email authentication: SPF, DKIM, DMARC

An email's sender address can be faked as easily as the return address written on the back of an envelope. Three mechanisms let the receiving server check where it really came from:

- **SPF**: the domain owner publishes the list of servers allowed to send email in their name; a message from another server is suspicious.
- **DKIM**: the sending server signs the message with a cryptographic key; the recipient checks the signature to make sure the message really comes from the domain and was not altered on the way.
- **DMARC**: the domain owner says what to do if SPF and DKIM fail (let it through, put it in spam, reject it) and requires the verified domain to match the one shown in the "From" field.

These results are recorded in the email headers (`Authentication-Results`). PhishGuard reads them to spot spoofed senders. Careful: a message that passes all three checks can still be phishing, if the attacker bought a lookalike domain (`banque-securite[.]example`) and configured it properly.

---

## 5. How to recognize an attack (for everyone)

**The warning signs**

1. **You are being rushed**: a very short deadline, a threat, a dramatic tone.
2. **You are asked for a secret**: a password, a code received by SMS, a card number. Your bank, your operator, and public services **never ask** for your password or a validation code by message or phone.
3. **The address does not add up**: the sender or the link does not exactly match the official site (hover over the link to see the real destination).
4. **The message is unexpected**: a parcel you are not expecting, an invoice from a service you do not subscribe to.
5. **Bank details have changed**, announced by email: always call the provider back on a number you already know.

> Spelling mistakes are no longer a good clue: AI tools can now write perfect phishing messages, in every language.

**The right reflexes**

- **Do not click**: open the official app or type the site's address yourself.
- **Check through another channel**: call the person or organization back on a known number, never the one given in the message.
- **Turn on two-factor authentication** (code or app) on your important accounts: a stolen password is then no longer enough.
- **If you already clicked or typed a password**: change it right away (and everywhere you reuse it), warn your bank if you gave payment details, and report the scam (in France: 33700 for SMS, signal-spam.fr for email, cybermalveillance.gouv.fr for help for victims).

---

## 6. Mapping to MITRE ATT&CK

[MITRE ATT&CK](https://attack.mitre.org/) is the global reference that catalogues attacker techniques. Security analysts use it as a shared vocabulary. Every PhishGuard detection will be tied to one or more of these techniques.

| Technique | Name | What it covers |
| --- | --- | --- |
| [T1566](https://attack.mitre.org/techniques/T1566/) | Phishing | Sending trapped messages to get initial access. |
| [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Spearphishing Attachment | The trap is an **attachment** (Office document with a macro, archive, HTML file). |
| [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Spearphishing Link | The trap is a **link** to a fake site or a download. This is PhishGuard's main target. |
| [T1566.003](https://attack.mitre.org/techniques/T1566/003/) | Spearphishing via Service | The message comes through a **third-party service** (social network, instant messaging) rather than email from the company. |
| [T1204](https://attack.mitre.org/techniques/T1204/) | User Execution | The attack relies on **an action by the victim**: clicking a link (T1204.001) or opening a file (T1204.002). That is the step PhishGuard tries to interrupt. |

Related techniques that are useful later in the project: T1598 *Phishing for Information* (the goal is to collect information rather than gain access) and T1583.001 *Acquire Infrastructure: Domains* (buying lookalike domains before the attack).

---

## Going further

- MITRE ATT&CK, technique T1566: <https://attack.mitre.org/techniques/T1566/>
- APWG, quarterly phishing reports: <https://apwg.org/trendsreports/>
- Cybermalveillance.gouv.fr, reflex sheets on phishing: <https://www.cybermalveillance.gouv.fr/>
- TryHackMe, "Phishing" room and SOC Level 1 path: <https://tryhackme.com/>
