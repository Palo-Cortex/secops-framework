# SOC Mimecast — Post-Installation Steps

> **Warning — Duplicate Alerts**
> If any other Mimecast correlation rule is still enabled when the SOC Framework rule is
> enabled, every held message raises two issues. Complete Step 2 before Step 3.

This pack deploys the SOC Framework correlation rule for Mimecast held messages. The rule
reads `mimecastv2_generic_alert_raw`, so no mapper or classifier is required.

---

## Step 1 — Confirm Held Messages Are Arriving

The Mimecast integration fills `mimecastv2_generic_alert_raw`. Confirm held messages land:

```xql
dataset = mimecastv2_generic_alert_raw
| filter reasonCode contains "message_hold_applied"
| comp count() as holds by reason
```

The rule only reads columns every held message carries (`id`, `reason`, `reasonCode`,
`route`, `from`, `fromHeader`, `to`, `subject`, `hasAttachments`, `policyInfo`). If the
query returns nothing, the pack install can fail with 101704 because those columns don't
exist yet. Wait until held messages have arrived.

---

## Step 2 — Disable Any Other Mimecast Correlation Rules

1. Navigate to **Detection & Threat Intel → Correlations**
2. Filter the **Name** column for `Mimecast`
3. Disable any non-SOC rule that is enabled

---

## Step 3 — Enable the SOC Framework Correlation Rule

XSIAM imports pack correlation rules **disabled**.

1. Navigate to **Detection & Threat Intel → Correlations**
2. Filter the **Name** column for `SOC Mimecast`
3. Right-click **`SOC Mimecast - Message Held All Alerts`** → **Enable**

> **What this rule does:** fires on every Message Hold Applied event except Spam Signature
> holds, naming issues `[Email] {mailbox user} - Initial Access: {reason} Hold`. It is
> `SCHEDULED` (`*/10 * * * *`, 20-minute search window). Admin holds, BEC, URL Protect and
> attachment holds are Medium; other holds are Low and stay out of cases. The mailbox user
> is the recipient on inbound and internal mail and the sender on outbound mail, lowercase,
> so it groups with endpoint and identity issues for the same person. Suppression is per
> hold `id` for 24 hours.

To leave impersonation holds out entirely, or to alert spam holds, edit the two `filter`
lines at the top of the rule.

---

## Step 4 — Verify SOCProductCategoryMap_V3

Confirm the Mimecast data source routes to the **Email** product category. Run in a
playground war room:

```
!core-api-post uri="/lists/v2/get_indicator_by_value"
body={"list_name": "SOCProductCategoryMap_V3", "value": "ds_mimecast_email_security"}
```

The key comes from the issue's DS tag (`DS:Mimecast/Email Security`). If the entry is missing, add it
with `"category": "Email"` so issues land under the Email product
category and the NIST IR lifecycle.

---

## Step 5 — *(Optional)* Enable CIE identity enrichment

By default the rule resolves identity inline (email-first). To resolve from
`socfw_identity_map` instead:

1. Confirm the CIE chain is live: Cloud Identity Engine → `pan_dss_raw` → `SOC IdentityResolve`
   → `socfw_identity_map`.
2. Set the rule's search window to **25 hours** (it already runs every 10 minutes).
3. Edit the rule's XQL and **delete the `/*` and `*/` lines** wrapping the CIE overlay block.

---

## What Is Not Required

| Item | Status | Reason |
|---|---|---|
| Classifier / Mapper | Not required | Field normalization is done in the rule's `alert_fields` |
| Custom incident fields | Not required | `socfw*` fields are read by Foundation playbooks |
