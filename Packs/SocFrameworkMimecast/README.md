# SocFrameworkMimecast

SOC Framework — Vendor Pack

## Overview

Turns Mimecast held messages into SOC Framework email issues. The rule reads
`mimecastv2_generic_alert_raw`, the dataset the Mimecast integration fills with
Message Hold Applied events.

| Hold | Severity | MITRE |
|---|---|---|
| Admin hold (`reasonCode` starts with `admin_`) | Medium | by hold type |
| Business Email Compromise policy | Medium | T1566 Phishing |
| URL Protect | Medium | T1566.002 Spearphishing Link |
| Attachment (sandbox) | Medium | T1566.001 Spearphishing Attachment |
| Impersonation Protect, any other user-releasable hold | Low | T1566 Phishing |
| Spam Signature | not alerted | |

Low issues don't join a case and don't start the automation.

## Pack Contents

- Correlation rule `SOC Mimecast - Message Held All Alerts` (SCHEDULED, every 10 minutes)

## Grouping

- `actor_effective_username` and `user_principal`: the lowercase mailbox user, the
  recipient on inbound and internal mail and the sender on outbound mail.
- Host, process and file fields are null. The held-message feed carries no
  attachment hash.

## Dependencies

- `soc-optimization-unified` — Foundation layer (Universal Command, lists, lookups)
- Marketplace pack `Mimecast` — the integration that fills the dataset

## Version History

| Version | Change |
|---------|--------|
| 1.0.0   | Initial release |
