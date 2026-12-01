# SOC Microsoft Defender for Endpoint — Post-Installation Steps

---

## Step 1 — Configure the Microsoft Graph Integration Instance

1. Navigate to **Settings → Data Sources & Integrations**
2. Office 365 Data Source
3. Enable **Fetch events using Microsoft Graph Alerts v2**

---

## Step 2 — Disable Old MDE Correlation Rules

1. Navigate to **Detection & Threat Intel → Correlations**
2. Filter for `Microsoft` or `Defender`
3. Disable any non-SOC rules to prevent duplicate alerts

---

## Step 3 — Enable the SOC Framework Correlation Rule

1. Navigate to **Detection & Threat Intel → Correlations**
2. Locate **SOC Microsoft Graph Defender EndPoint** and right-click → **Enable**

> **What this rule does:** fires in real time on every Defender for Endpoint and Defender XDR
> alert that is not resolved. Alerts with a device are named
> `[Endpoint] {hostname} | {tactic} | {technique}`. Defender XDR alerts with no device are
> sign-in and session alerts about a user: they are named `[Identity] {user} | {tactic} | {technique}`
> and carry the product `Microsoft Defender XDR - Identity`, so they route to the Identity
> category. The MITRE tactic name and ID come from each alert's `category`; techniques come
> from `mitreTechniques`. Suppression is per `providerAlertId` for 1 hour.

To bring in Defender for Identity alerts too, also enable **SOC Microsoft Graph Defender for Identity**.

> **What this rule does:** fires in real time on every Defender for Identity alert that is not
> resolved (compromised user or service principal sign-ins, suspicious Entra device joins, and
> similar). Each is named `[Identity] {user} | {tactic} | {technique}`; a service principal alert
> with no user is named by its app. The user is the lowercase UPN, so it groups with email,
> endpoint and other identity issues for the same person, and with the other Graph alerts of the
> same Microsoft incident. Suppression is per `providerAlertId` for 1 hour.

---

## Step 4 — Verify SOCProductCategoryMap_V3

Run in a playground war room:
```
!core-api-post uri="/lists/v2/get_indicator_by_value"
body={"list_name": "SOCProductCategoryMap_V3", "value": "ds_msft_graph_security_alerts"}
```

Confirm `product_map` includes `"Microsoft Defender for Endpoint": "Endpoint"`,
`"Microsoft Defender XDR": "Endpoint"`, `"Microsoft Defender XDR - Identity": "Identity"` and
`"Microsoft Defender for Identity": "Identity"`.
If the last one is missing, upgrade the SOC Framework core pack (`soc-optimization-unified`).

---

## Step 5 — Verify the Modeling Rule

1. Navigate to **Settings → Configurations → Data Management → Data Model Rules**
2. Confirm **MSGraphMDE_ModelingRule** is listed and active
3. Validate:

```xql
datamodel dataset in("msft_graph_security_alerts_raw")
| filter xdm.observer.product = "Microsoft Defender for Endpoint"
| fields xdm.event.id, xdm.alert.name, xdm.alert.severity,
         xdm.event.original_event_type, xdm.observer.product
| limit 5
```

---

## Step 6 — *(Optional)* Enable CIE identity enrichment

By default the rule resolves identity inline from the alert's user evidence (email-first). To
resolve from `socfw_identity_map` instead:

1. Confirm the CIE chain is live: Cloud Identity Engine → `pan_dss_raw` → `SOC IdentityResolve`
   → `socfw_identity_map`.
2. Set the rule to **SCHEDULED**: every 10 minutes (`*/10 * * * *`), search window **20 minutes**.
   The join can't run in real time.
3. Edit the rule's XQL and **delete the `/*` and `*/` lines** wrapping the CIE overlay block.
