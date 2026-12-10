# SOC Microsoft Defender for Cloud Apps — Post-Installation Steps

---

## Step 1 — Confirm Defender for Cloud Apps Alerts Are Arriving

Defender for Cloud Apps alerts come in through the Office 365 data source with **Microsoft Graph Alerts v2**
enabled. Confirm they land:

```xql
config timeframe = 30d
| dataset = msft_graph_security_alerts_raw
| filter productName = "Microsoft Defender for Cloud Apps"
| comp count() as alerts by title, severity, status
```

---

## Step 2 — Enable the SOC Framework Correlation Rule

1. Navigate to **Detection & Threat Intel → Correlations**
2. Filter the **Name** column for `Defender for Cloud Apps`
3. Right-click **`SOC Microsoft Defender for Cloud Apps - Alert`** → **Enable** if it is disabled

> **What this rule does:** fires in real time on every Defender for Cloud Apps alert that is not resolved
> or Informational. Each is named `[SaaS] {user} - {tactic}: {title}`. The description carries the user,
> the cloud app, any OAuth app, the source IP and location. Suppression is per `providerAlertId` for 1 hour.

---

## Step 3 — *(Optional)* Enable CIE identity enrichment

By default the rule resolves identity inline from the alert's user evidence (email-first). To resolve
from `socfw_identity_map` instead:

1. Confirm the CIE chain is live: Cloud Identity Engine → `pan_dss_raw` → `SOC IdentityResolve`
   → `socfw_identity_map`.
2. Set the rule to **SCHEDULED**: every 10 minutes (`*/10 * * * *`), search window **20 minutes**.
   The join can't run in real time.
3. Edit the rule's XQL and **delete the `/*` and `*/` lines** wrapping the CIE overlay block.
