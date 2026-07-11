# SAA Email Exposure Check

A free, **single-file** domain email-security auditor from
[Secure & Alert Systems Corp](https://www.secureandalert.com).

Give it a domain and it reports the outside-in posture an attacker (or a
cyber-insurer) sees — with a 0–100 score and a specific fix for every gap:

- **SPF** — present? enforced (`-all`) or wide-open (`+all`)?
- **DMARC** — present? `p=none` (monitor-only) vs `quarantine`/`reject`?
- **DKIM** — signing key at the common selectors?
- **MTA-STS** — TLS enforced on inbound mail (blocks downgrade attacks)?
- **DNSSEC** — DNS signed against spoofing?
- **Mail provider** — who actually hosts the mail (from MX): Microsoft 365,
  Google Workspace, Proofpoint, Mimecast, …

Passive and read-only — it only makes DNS lookups. No accounts, no scanning,
nothing sent to the target.

## Use

```bash
python3 saa-exposure-check.py example.com
python3 saa-exposure-check.py example.com --json      # machine-readable
python3 saa-exposure-check.py example.com --no-color
```

Requires Python 3.8+ and a DNS client (`dig` or `nslookup`, already present on
macOS and Linux). Falls back to public resolvers (1.1.1.1 / 8.8.8.8) when the
local resolver drops large TXT responses.

## Example

```
SAA Email Exposure Check  ·  secureandalert.com
====================================================
Domain : microsoft.com
Mail   : Microsoft 365 (Exchange Online)  (microsoft-com.mail.protection.outlook.com)
Score  : 80/100  STRONG
----------------------------------------------------
[PASS] SPF: SPF present, hard-fail (-all): v=spf1 ... -all
[PASS] DMARC: DMARC enforced (p=reject): v=DMARC1; p=reject; ...
[PASS] DKIM: DKIM key found (selector 'selector2')
[PASS] MTA-STS: MTA-STS present (TLS enforced in transit)
[FAIL] DNSSEC: No DNSSEC (no DS record)
```

## Why we made it free

Email spoofability is the single most common gap we find, and anyone can check
it in seconds. A full **on-site + internal** assessment goes far deeper — that's
what we do. If the score above worries you, [talk to us](https://www.secureandalert.com).

MIT-licensed. Use it, fork it, ship it in your own checks.
