# SOC Microsoft Defender for Cloud — Post-Installation Steps

---

## Step 1 — Confirm Defender for Cloud Alerts Are Arriving

Defender for Cloud alerts come in through the Office 365 data source with **Microsoft Graph Alerts v2**
enabled. Confirm they land:

```xql
config timeframe = 30d
| dataset = msft_graph_security_alerts_raw
| filter productName = "Microsoft Defender for Cloud"
| comp count() as alerts by title, severity, status
```

---

## Step 2 — Enable the SOC Framework Correlation Rule

XSIAM imports pack correlation rules **disabled**.

1. Navigate to **Detection & Threat Intel → Correlations**
2. Filter the **Name** column for `Defender for Cloud`
3. Right-click **`SOC Microsoft Defender for Cloud - Alert`** → **Enable**

> **What this rule does:** fires in real time on every Defender for Cloud alert that is not resolved
> or Informational. Each is named `[Cloud] {resource} - {tactic}: {title}`. The description carries the
> resource, its Azure resource ID and the file. Suppression is per `providerAlertId` for 1 hour.

---

## Step 3 — Tune scanners with an issue exclusion

Scanners and other tools in the environment can make Defender for Cloud raise alerts on their own files
(for example, an agentless disk scan flagging a vulnerability scanner's test files as malware). Tune
these with an XSIAM **issue exclusion**, not by editing the rule:

- Match on the **File Path** (and the host, if the tool runs on a few known hosts).
- Confirm the folder holds only that tool's files before excluding it.
- An exclusion stops the issue from being created. The alert stays in `msft_graph_security_alerts_raw`
  and can still be searched.

---

## Step 4 — *(Optional)* Enable CIE identity enrichment

By default the rule resolves identity inline from the alert's user evidence. To resolve from
`socfw_identity_map` instead:

1. Confirm the CIE chain is live: Cloud Identity Engine → `pan_dss_raw` → `SOC IdentityResolve`
   → `socfw_identity_map`.
2. Set the rule to **SCHEDULED**: every 10 minutes (`*/10 * * * *`), search window **20 minutes**.
   The join can't run in real time.
3. Edit the rule's XQL and **delete the `/*` and `*/` lines** wrapping the CIE overlay block.
