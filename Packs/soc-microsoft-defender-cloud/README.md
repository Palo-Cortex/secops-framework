# SOC Microsoft Defender for Cloud

Turns Microsoft Defender for Cloud alerts into SOC Framework issues on Cortex XSIAM, handled by NIST IR.

Defender for Cloud alerts reach XSIAM through the Microsoft Graph Security alerts feed
(`msft_graph_security_alerts_raw`). They arrive with `serviceSource = unknownFutureValue`, so the rule
selects them by `productName = "Microsoft Defender for Cloud"`.

## What's Included

| Component | Description |
|---|---|
| **Correlation Rule** | `SOC Microsoft Defender for Cloud - Alert` — Defender for Cloud alerts that aren't resolved or Informational, as `[Cloud] {resource} - {tactic}: {title}` issues. Real time. Suppression per `providerAlertId` / 1hr. |

## Severity

- Informational alerts and alerts Microsoft already resolved raise no issue.
- A Low alert whose tactic is Execution, Command and Control, Credential Access, Lateral Movement,
  Discovery or Persistence is raised to Medium, and its description says so. Other Low alerts stay Low
  (no case, no playbook).
- An `(Agentless)` alert is a file found on a disk snapshot. The description says no execution was
  observed.

## Tuning scanners and other environment noise

Use XSIAM **issue exclusions**, not changes to the rule. The rule puts the file path, file name, SHA256
and host on the issue, so an exclusion can match, for example, a vulnerability scanner's install
folder. An exclusion stops the issue from being created; the alert stays in
`msft_graph_security_alerts_raw` and can still be searched.

## Prerequisites

- Microsoft Graph Security alerts flowing into `msft_graph_security_alerts_raw` (Office 365 data source,
  **Microsoft Graph Alerts v2** enabled), with Defender for Cloud connected to Microsoft Defender XDR

## Grouping

- `agent_hostname` — the VM's host name, else the Azure resource's name
- `causality_actor_causality_id` — `msgraph-incident-<incidentId>`, shared with the other Graph rules, so
  alerts of one Microsoft incident land in one case

See `POST_CONFIG_README.md` for the steps after installation.
