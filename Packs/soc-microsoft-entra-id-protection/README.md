# SOC Microsoft Entra ID Protection

Turns Microsoft Entra ID Protection risk detections into SOC Framework identity issues on Cortex XSIAM.

Entra ID Protection alerts reach XSIAM through the Microsoft Graph Security alerts feed
(`msft_graph_security_alerts_raw`, `serviceSource = azureAdIdentityProtection`), not through the sign-in
logs the `soc-microsoft-entra-id` pack reads. That is why this is its own pack: it needs only the Graph
alerts, and the sign-in pack needs only the sign-in logs.

## What's Included

| Component | Description |
|---|---|
| **Correlation Rule** | `SOC Identity - Entra ID Protection Risk` — Entra ID Protection alerts that aren't resolved, as `[Identity] {user} \| {tactic} \| {technique}` issues. Real time. Suppression per `providerAlertId` / 1hr. |

## Prerequisites

- Microsoft Graph Security alerts flowing into `msft_graph_security_alerts_raw` (Office 365 data source, **Microsoft Graph Alerts v2** enabled)
- `soc-optimization-unified` 3.31.23 or later, whose `SOCProductCategoryMap_V3` sends `AAD Identity Protection` to Identity

## Grouping

- `actor_effective_username` — the user's lowercase UPN, on every Entra ID Protection alert
- `causality_actor_causality_id` — `msgraph-incident-<incidentId>`, shared with the other Graph rules, so alerts of one Microsoft incident land in one case

See `POST_CONFIG_README.md` for the steps after installation.
