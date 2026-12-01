# SOC Microsoft Defender for Office 365 — Post-Installation Steps

---

## Step 1 — Configure the Microsoft Graph Integration Instance

1. Navigate to **Settings → Configurations → Data Collection → Automation & Feed Integrations**
2. Find the Microsoft Graph (O365 Data Source) instance and open its configuration
3. Enable **Fetch events using Microsoft Graph Alerts v2**
4. Leave **Classifier** and **Mapper (incoming)** empty
5. Click **Test**, then **Save & Exit**
6. Confirm the instance is **enabled**

> If the `soc-microsoft-defender` (Endpoint) pack is also installed, this step is already
> complete — both packs share the same integration instance.

---

## Step 2 — Enable the SOC Framework Correlation Rule

1. Navigate to **Detection & Threat Intel → Correlations**
2. Locate **SOC MDO365 - Email Threat Detected** and right-click → **Enable**

> **What this rule does:** fires in real time on high and medium MDO365 alerts in the Initial
> Access and Lateral Movement tactics that aren't resolved. The MITRE tactic name and ID come from
> each alert's `category`; techniques come from `mitreTechniques`. Suppression is per
> `emailmessageid` for 24 hours, to prevent duplicate alerts from Microsoft auto-remediation
> sequences.

---

## Step 3 — Verify SOCProductCategoryMap_V3

Run in a playground war room:
```
!core-api-post uri="/lists/v2/get_indicator_by_value"
body={"list_name": "SOCProductCategoryMap_V3", "value": "ds_msft_graph_security_alerts"}
```

Confirm `product_map` includes `"Microsoft Defender for Office 365": "Email"`.

---

## Step 4 — Verify the Modeling Rule

1. Navigate to **Settings → Configurations → Data Management → Data Model Rules**
2. Confirm **MSGraphMDO365_ModelingRule** is listed and active
3. Validate:

```xql
datamodel dataset in("msft_graph_security_alerts_raw")
| filter xdm.observer.product = "Microsoft Defender for Office 365"
| fields xdm.event.id, xdm.alert.name, xdm.alert.severity,
         xdm.event.original_event_type, xdm.observer.product
| limit 5
```

---

## Step 5 — *(Optional)* Enable CIE identity enrichment

By default the rule resolves identity inline from the recipient address (email-first). To
resolve from `socfw_identity_map` instead:

1. Confirm the CIE chain is live: Cloud Identity Engine → `pan_dss_raw` → `SOC IdentityResolve`
   → `socfw_identity_map`.
2. Set the rule to **SCHEDULED**: every 10 minutes (`*/10 * * * *`), search window **20 minutes**.
   The join can't run in real time.
3. Edit the rule's XQL and **delete the `/*` and `*/` lines** wrapping the CIE overlay block.
