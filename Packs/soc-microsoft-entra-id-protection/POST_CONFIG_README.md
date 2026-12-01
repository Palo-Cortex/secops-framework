# SOC Microsoft Entra ID Protection — Post-Installation Steps

---

## Step 1 — Confirm Entra ID Protection Alerts Are Arriving

Entra ID Protection alerts come in through the Office 365 data source with **Microsoft Graph Alerts v2**
enabled. Confirm they land:

```xql
dataset = msft_graph_security_alerts_raw
| filter serviceSource = "azureAdIdentityProtection"
| comp count() as alerts by title, status
```

---

## Step 2 — Enable the SOC Framework Correlation Rule

XSIAM imports pack correlation rules **disabled**.

1. Navigate to **Detection & Threat Intel → Correlations**
2. Filter the **Name** column for `Entra ID Protection`
3. Right-click **`SOC Identity - Entra ID Protection Risk`** → **Enable**

> **What this rule does:** fires in real time on every Entra ID Protection alert that is not resolved
> (unfamiliar sign-in properties, anonymous IP address, admin confirmed user compromised, and similar).
> Each is named `[Identity] {user} | {tactic} | {technique}`; an alert with no technique is named by its
> title. The user is the lowercase UPN, so it groups with email, endpoint and other identity issues for
> the same person, and with the other Graph alerts of the same Microsoft incident. The description
> carries the source IP, location and user agent. Suppression is per `providerAlertId` for 1 hour.

Most Entra ID Protection alerts arrive already resolved (31 of 37 over 30 days on one production
tenant); those stay out.

---

## Step 3 — Verify SOCProductCategoryMap_V3

Run in a playground war room:

```
!core-api-post uri="/lists/v2/get_indicator_by_value"
body={"list_name": "SOCProductCategoryMap_V3", "value": "ds_msft_graph_security_alerts"}
```

Confirm `product_map` includes `"AAD Identity Protection": "Identity"`. If it is missing, upgrade the
SOC Framework core pack (`soc-optimization-unified`).

---

## Step 4 — *(Optional)* Enable CIE identity enrichment

By default the rule resolves identity inline from the alert's user evidence (email-first). To resolve
from `socfw_identity_map` instead:

1. Confirm the CIE chain is live: Cloud Identity Engine → `pan_dss_raw` → `SOC IdentityResolve`
   → `socfw_identity_map`.
2. Set the rule to **SCHEDULED**: every 10 minutes (`*/10 * * * *`), search window **20 minutes**.
   The join can't run in real time.
3. Edit the rule's XQL and **delete the `/*` and `*/` lines** wrapping the CIE overlay block.
