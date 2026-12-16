# SOC Wiz Defend — Post-Installation Steps

---

## Step 1 — Confirm Wiz Defend Detections Are Arriving

```xql
config timeframe = 30d
| dataset = wizdefend_generic_alert_raw
| filter id != null
| alter source_type = ruleMatch -> rule.sourceType
| comp count() as detections by severity, source_type
```

---

## Step 2 — Enable the SOC Framework Correlation Rule

XSIAM imports pack correlation rules **disabled**.

1. Navigate to **Detection & Threat Intel → Correlations**
2. Filter the **Name** column for `Wiz Defend`
3. Right-click **`SOC Wiz Defend - Detection`** → **Enable**

> **What this rule does:** fires in real time on every Wiz Defend detection except those Wiz takes from
> CrowdStrike. Each is named `[Cloud] {resource} - {Wiz rule}` at the detection's own severity, and the
> detections of one Wiz issue land in one case. Suppression is per Wiz issue, Wiz rule and severity for
> 24 hours.

---

## Step 3 — Wiz Cloud on the same tenant

If the `soc-wiz-cloud` pack is also installed, its rule raises Wiz Cloud issues from
`wiz_generic_alert_raw`. Those include the threat detections this pack already raises one by one.

---

## Step 4 — *(Optional)* Enable CIE identity enrichment

By default the rule resolves identity inline from the detection's primary actor. To resolve from
`socfw_identity_map` instead:

1. Confirm the CIE chain is live: Cloud Identity Engine → `pan_dss_raw` → `SOC IdentityResolve`
   → `socfw_identity_map`.
2. Set the rule to **SCHEDULED**: every 10 minutes (`*/10 * * * *`), search window **20 minutes**.
   The join can't run in real time.
3. Edit the rule's XQL and **delete the `/*` and `*/` lines** wrapping the CIE overlay block.
