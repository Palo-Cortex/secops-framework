# SOC Microsoft Purview DLP — Post-Installation Steps

---

## Step 1 — Enable the SOC Framework Correlation Rule

XSIAM imports pack correlation rules **disabled**.

1. Navigate to **Detection & Threat Intel → Correlations**
2. Filter the **Name** column for `SOC Purview DLP`
3. Right-click **`SOC Purview DLP - Policy Alert`** → **Enable**

> **What this rule does:** fires in real time on every Purview DLP alert from Microsoft Graph
> (`serviceSource = "dataLossPrevention"`) that isn't resolved. The MITRE tactic name and ID
> come from each alert's `category`; techniques come from `mitreTechniques`.

---

## Step 2 — *(Optional)* Enable CIE identity enrichment

By default the rule resolves identity inline from the alert's user evidence (email-first). To
resolve from `socfw_identity_map` instead:

1. Confirm the CIE chain is live: Cloud Identity Engine → `pan_dss_raw` → `SOC IdentityResolve`
   → `socfw_identity_map`.
2. Set the rule to **SCHEDULED**: every 10 minutes (`*/10 * * * *`), search window **20 minutes**.
   The join can't run in real time.
3. Edit the rule's XQL and **delete the `/*` and `*/` lines** wrapping the CIE overlay block.
