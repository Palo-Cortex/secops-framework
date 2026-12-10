# SOC Microsoft Defender for Cloud Apps

Turns Microsoft Defender for Cloud Apps alerts into SOC Framework issues on Cortex XSIAM, handled by NIST IR.

Defender for Cloud Apps alerts reach XSIAM through the Microsoft Graph Security alerts feed
(`msft_graph_security_alerts_raw`). The rule selects them by `productName = "Microsoft Defender for Cloud Apps"`.

## What's Included

| Component | Description |
|---|---|
| **Correlation Rule** | `SOC Microsoft Defender for Cloud Apps - Alert` — Defender for Cloud Apps alerts that aren't resolved or Informational, as `[SaaS] {user} - {tactic}: {title}` issues. Real time. Suppression per `providerAlertId` / 1hr. |

## Severity

- Informational alerts and alerts Microsoft already resolved raise no issue.
- A Low alert whose tactic is Execution, Command and Control, Credential Access, Lateral Movement,
  Discovery or Persistence is raised to Medium, and its description says so. Other Low alerts stay Low
  (no case, no playbook).

## Prerequisites

- Microsoft Graph Security alerts flowing into `msft_graph_security_alerts_raw` (Office 365 data source,
  **Microsoft Graph Alerts v2** enabled), with Defender for Cloud Apps connected to Microsoft Defender XDR

## Grouping

- `actor_effective_username` — the user's lowercase UPN
- `causality_actor_causality_id` — `msgraph-incident-<incidentId>`, shared with the other Graph rules, so
  alerts of one Microsoft incident land in one case

See `POST_CONFIG_README.md` for the steps after installation.
