# Phishing Email Analyser

A Python command-line tool that checks a suspicious email file (`.eml`) and gives it a risk score **with the reasons behind it**, so an analyst can see why it was flagged.

It runs offline, uses only Python's standard library, and never opens links or attachments.

## Example

```text
> python analyser.py samples/phishing-03.eml

Subject: Please confirm your details
Name shown: Nusa Bank Support
Real address: alerts@account-check.example
SPF: pass
DKIM: pass
DMARC: pass
Link: https://www.nusabank.example -> https://login.account-check.example/verify

HIGH RISK: 55/100
- Sender claims to be nusabank.example but writes from account-check.example (+40)
- Link shows nusabank.example but opens the sender's own site: login.account-check.example (+15)
```

This email passes SPF, DKIM and DMARC because the attacker owns the domain. Those checks show that a domain is genuine, not that its owner is honest.

## What it checks

| Sign | Points |
|---|---|
| Replies go to a different domain | 15 |
| SPF did not pass | 10 |
| DKIM did not pass | 10 |
| DMARC did not pass | 20 |
| Link text shows one site but opens another | 35 |
| Same, but DMARC passed and the link opens the sender's own site (usually click tracking) | 15 |
| Sender's name matches the site in the link text, but not their address | 40 |
| Risky attachment type, such as `.exe` or `.js` | 50 |
| Risky attachment with a double extension, such as `invoice.pdf.exe` | 20 |

Each sign counts once, up to a total of 100. **50 or more is HIGH, 20 to 49 is MEDIUM, and below 20 is LOW.**

It also lists the SHA-256 hash of every attachment, ready to look up in a threat intelligence service.

## Run it

Needs Python 3.9 or newer. There is nothing to install.

```text
python analyser.py samples/phishing-01.eml
```

## Testing and tuning

The tool was tested on five made-up emails and six real, legitimate emails from a personal inbox. The real emails are not in this repository.

| Version | Legitimate emails wrongly flagged | Made-up phishing emails caught |
|---|---|---|
| 1. First scoring | 3 of 6 | 2 of 2 |
| 2. Allowed for click tracking and empty links | 0 of 6 | 2 of 3 |
| 3. Added the impersonation check | 0 of 6 | 3 of 3 |

- **Version 1** flagged ordinary newsletters, because they send links through their own tracking domain.
- **Version 2** fixed that but created a gap. `phishing-03.eml` was written to exploit it, and scored only LOW.
- **Version 3** closed the gap by comparing the sender's name, the link text and the real address.

## Limitations

- **This is a small test.** It shows how the tool was tuned, not how accurate it is. It has not been tested on real phishing emails.
- The points were chosen by judgement, not calculated from data.
- It trusts the first `Authentication-Results` header, so the file must come from a mail server you trust.
- It misses phishing that shows none of these signs, such as a plain-text message asking for money, a QR code, or a "Click here" button.
- It does not check whether a domain is new or already known to be malicious.
- **LOW RISK does not mean safe.** The score supports an analyst's decision and does not replace it.

## Files

- `analyser.py`: the tool
- `samples/`: made-up test emails using reserved `.example` domains, with harmless attachments
