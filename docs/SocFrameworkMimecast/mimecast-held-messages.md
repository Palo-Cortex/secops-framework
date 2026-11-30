# Email Security (mimecast) — Vendor Schema

<!-- GENERATED FILE — do not edit by hand. Run `python tools/generate_schema_docs.py` to regenerate. -->

> **Source:** [`schemas/vendors/mimecast/mimecast-held-messages.yaml`](https://github.com/Palo-Cortex/secops-framework/blob/main/schemas/vendors/mimecast/mimecast-held-messages.yaml)

## Identity

| Field | Value |
|---|---|
| vendor | `mimecast` |
| product | `Email Security` |
| data_source | `mimecastv2_generic_alert_raw` |
| category | `Email` |

## Raw Schema

Fields available in the raw ingest dataset.

| Field | Type | Array | Status | JSON Subfields |
|---|---|---|---|---|
| `id` | `string` |  | declared |  |
| `reason` | `string` |  | declared |  |
| `reasonCode` | `string` |  | declared |  |
| `reasonId` | `string` |  | declared |  |
| `route` | `string` |  | declared |  |
| `from` | `json` |  | declared |  |
| `fromHeader` | `json` |  | declared |  |
| `to` | `json` |  | declared |  |
| `subject` | `string` |  | declared |  |
| `hasAttachments` | `boolean` |  | declared |  |
| `size` | `int` |  | declared |  |
| `policyInfo` | `string` |  | declared |  |
| `dateReceived` | `datetime` |  | declared |  |

## Correlation Rules

### SOC Mimecast - Message Held All Alerts

| Field | Value |
|---|---|
| global_rule_id | `SOC Mimecast - Message Held All Alerts` |
| subtype | `passthrough` |
| fromversion | `6.10.0` |

Mimecast held-message rule. Fires on every Message Hold Applied event except Spam Signature holds. Admin holds (reasonCode admin_*) wait on a release decision and alert Medium, as do BEC, URL Protect and attachment holds; every other hold alerts Low, which keeps it out of cases. Suppression is per hold id. Email-only vendor: host/process fields are null. Cross-rule grouping pivots against endpoint/identity sources: actor_effective_username (lowercase mailbox user: the recipient on inbound and internal mail, the sender on outbound) and user_principal (parallel). Lowercase is mandatory -- exact-equality grouping makes casing a silent pivot-killer.

**Tags:** `SOCFramework`, `Detection`, `Email`, `Mimecast`, `T1566`

#### Schema Constants

| Field | Value |
|---|---|
| rule_id | `0` |
| alert_category | `User Defined` |
| alert_domain | `DOMAIN_SECURITY` |
| action | `ALERTS` |
| execution_mode | `REAL_TIME` |
| mapping_strategy | `CUSTOM` |
| user_defined_category | `alert_category` |
| user_defined_severity | `alert_severity` |
| is_enabled | `✓` |
| drilldown_query_timeframe | `ALERT` |
| severity | `User Defined` |

#### Suppression

| Field | Value |
|---|---|
| enabled | `✓` |
| duration | `24 hours` |
| fields | `id` |

id is unique per held message per recipient, so suppression scopes to
one hold and never hides another recipient of the same campaign.

#### Alert Fields

Issue-field assignments emitted by the correlation rule. The Description column captures intent — when present, this is what downstream playbooks rely on the field meaning.

| Issue Field | Source | Bucket | Description |
|---|---|---|---|
| `vendor` | `vendor` | `computed` |  |
| `product` | `product` | `computed` |  |
| `originalalertid` | `originalalertid` | `computed` |  |
| `originalalertname` | `originalalertname` | `computed` |  |
| `originalalertsource` | `originalalertsource` | `computed` |  |
| `externallink` | `externallink` | `computed` |  |
| `alert_description` | `alert_description` | `computed` |  |
| `severity` | `severity` | `computed` |  |
| `socfwidentityuserdisplayname` | `idr_display_name` | `cie` |  |
| `mitretacticid` | `mitretacticid` | `computed` |  |
| `mitretacticname` | `mitretacticname` | `computed` |  |
| `mitretechniqueid` | `mitretechniqueid` | `computed` |  |
| `mitretechniquename` | `mitretechniquename` | `computed` |  |
| `agent_hostname` | `agent_hostname` | `computed` |  |
| `agent_id` | `agent_id` | `computed` |  |
| `agent_device_domain` | `agent_device_domain` | `computed` |  |
| `actor_effective_username` | `actor_effective_username` | `computed` |  |
| `actor_process_image_name` | `actor_process_image_name` | `computed` |  |
| `actor_process_image_path` | `actor_process_image_path` | `computed` |  |
| `actor_process_image_sha256` | `actor_process_image_sha256` | `computed` |  |
| `actor_process_command_line` | `actor_process_command_line` | `computed` |  |
| `actor_process_os_pid` | `actor_process_os_pid` | `computed` |  |
| `causality_actor_process_image_name` | `causality_actor_process_image_name` | `computed` |  |
| `causality_actor_process_image_path` | `causality_actor_process_image_path` | `computed` |  |
| `causality_actor_process_image_sha256` | `causality_actor_process_image_sha256` | `computed` |  |
| `action_file_name` | `action_file_name` | `computed` |  |
| `action_file_path` | `action_file_path` | `computed` |  |
| `action_file_sha256` | `action_file_sha256` | `computed` |  |
| `action_local_ip` | `action_local_ip` | `computed` |  |
| `action_remote_ip` | `action_remote_ip` | `computed` |  |
| `user_principal` | `user_principal` | `computed` |  |
| `emailsource` | `from_email` | `computed` |  |
| `fw_email_recipient` | `to_email` | `computed` |  |
| `fw_email_sender` | `from_email` | `computed` |  |
| `fw_email_subject` | `subject` | `raw` |  |
| `socfwemaildeliveryaction` | `delivery_action` | `computed` |  |
| `socfwemaildirection` | `direction` | `computed` |  |
| `socfwemailthreattype` | `hold_type` | `computed` |  |
| `socfwemailthreatstatus` | `hold_status` | `computed` |  |
| `socfwemailthreatid` | `id` | `raw` |  |
| `socfwemailclassification` | `reason` | `raw` |  |
| `hostname` | `agent_hostname` | `computed` |  |
| `domain` | `agent_device_domain` | `computed` |  |
| `username` | `actor_effective_username` | `computed` |  |
| `filename` | `action_file_name` | `computed` |  |
| `filesha256` | `action_file_sha256` | `computed` |  |
| `localip` | `action_local_ip` | `computed` |  |
| `remoteip` | `action_remote_ip` | `computed` |  |
| `emailrecipient` | `to_email` | `computed` |  |
| `emailsender` | `from_email` | `computed` |  |
| `emailsubject` | `subject` | `raw` |  |

#### Pre-Alter XQL

```xql
// Vendor / product drive SOCProductCategoryMap routing downstream.
| alter vendor_name = "Mimecast", product_name = "Email Security"

// Held messages only, and not Spam Signature holds (95% of volume).
// Match on reasonCode words, never a full code: some codes carry a
// tenant policy number (multi_vector_protection_policy_17016).
| alter reason_code = lowercase(reasonCode)
| alter is_held = if(arrayindex(regextract(reason_code, "(message_hold_applied)"), 0) != null, "yes", "no"),
        is_spam = if(arrayindex(regextract(reason_code, "(spam_signature)"), 0) != null, "yes", "no")
| filter is_held = "yes" and is_spam = "no"
| alter is_admin_hold = if(arrayindex(regextract(reason_code, "^(admin)_"), 0) != null, "true", "false")
| alter hold_type = if(
        arrayindex(regextract(reason_code, "(business_email_compromise)"), 0) != null, "bec",
        arrayindex(regextract(reason_code, "(url_protect)"), 0) != null, "url",
        arrayindex(regextract(reason_code, "(attachment)"), 0) != null, "attachment",
        arrayindex(regextract(reason_code, "(impersonation)"), 0) != null, "impersonation",
        arrayindex(regextract(reason_code, "(multi_vector)"), 0) != null, "multi_vector",
        "other")
| alter reason_short = replace(coalesce(reason, reasonCode), "Message Hold Applied - ", "")

// from / fromHeader / to are JSON objects on every held row.
| alter from_email        = lowercase(json_extract_scalar(to_json_string(`from`), "$.emailAddress")),
        from_header_email = lowercase(json_extract_scalar(to_json_string(fromHeader), "$.emailAddress")),
        to_email          = lowercase(json_extract_scalar(to_json_string(`to`), "$.emailAddress"))

// Route is INBOUND / OUTBOUND / internal. The mailbox user is ours: the
// recipient, except on outbound mail where it is the sender.
| alter direction = lowercase(route)
| alter recipient_first = if(direction = "outbound", from_email, to_email)
| alter recipient_email = recipient_first
| alter recipient_local = arrayindex(regextract(coalesce(recipient_first, ""), "([\w.%+-]+)@"), 0)

| alter delivery_action = "held"
| alter hold_status = if(is_admin_hold = "true", "admin_hold", "user_hold")

| alter email_technique_id = if(
        hold_type = "url", "T1566.002",
        hold_type = "attachment", "T1566.001",
        "T1566"),
        email_technique_name = if(
        hold_type = "url", "Phishing: Spearphishing Link",
        hold_type = "attachment", "Phishing: Spearphishing Attachment",
        "Phishing")

| alter alert_severity = if(
        is_admin_hold = "true", "SEV_030_MEDIUM",
        hold_type = "bec" or hold_type = "url" or hold_type = "attachment", "SEV_030_MEDIUM",
        "SEV_020_LOW")
| alter alert_category = "Email Security"
| alter alert_name = concat("[Email] ", coalesce(recipient_first, "Unknown"), " - Initial Access: ", reason_short, " Hold")
| alter alert_type = concat("Mimecast - ", reason_short)

| alter idr_email            = recipient_email,
        idr_upn              = null,
        idr_netbios          = null,
        idr_display_name     = null,
        idr_sid              = null,
        idr_on_prem_sid      = null,
        idr_domain_name      = null,
        idr_sam_account_name = recipient_local

| alter actor_effective_username = lowercase(coalesce(idr_email, idr_upn, idr_netbios, recipient_first))
| alter display_name = coalesce(idr_display_name, recipient_first)

// One fact per line, the summary first, so the analyst can read it at
// a glance in the issue.
| alter from_name   = json_extract_scalar(to_json_string(`from`), "$.displayableName"),
        release_by  = if(is_admin_hold = "true", "an admin must release it", "the recipient can release it"),
        attachments = if(to_string(hasAttachments) = "true", "yes", "no")
| alter description = concat(
        "Mimecast held an ", coalesce(direction, "email"), " message for ", coalesce(recipient_first, "an unknown user"),
        ": ", reason_short, " (", release_by, ").",
        "\nFrom: ", coalesce(from_name, ""), " <", coalesce(from_email, ""), ">",
        "\nFrom header: ", coalesce(from_header_email, ""),
        "\nTo: ", coalesce(to_email, ""),
        "\nSubject: ", coalesce(subject, "(no subject)"),
        "\nAttachments: ", attachments,
        "\nPolicy: ", coalesce(policyInfo, ""),
        "\nHold id: ", id)

// The canonical core columns. Email-only: host/process null. The held
// feed carries no attachment hash, so action_file_sha256 is null.
| alter
        vendor                              = vendor_name,
        product                             = product_name,
        originalalertid                     = id,
        originalalertname                   = alert_name,
        originalalertsource                 = "Mimecast",
        externallink                        = null,
        alert_description                   = description,
        severity                            = alert_severity,
        mitretacticid                       = "TA0001",
        mitretacticname                     = "Initial Access",
        mitretechniqueid                    = email_technique_id,
        mitretechniquename                  = email_technique_name,
        agent_hostname                      = null,
        agent_id                            = null,
        agent_device_domain                 = null,
        actor_process_image_name            = null,
        actor_process_image_path            = null,
        actor_process_image_sha256          = null,
        actor_process_command_line          = null,
        actor_process_os_pid                = null,
        causality_actor_process_image_name  = null,
        causality_actor_process_image_path  = null,
        causality_actor_process_image_sha256 = null,
        action_file_name                    = null,
        action_file_path                    = null,
        action_file_sha256                  = null,
        action_local_ip                     = null,
        action_remote_ip                    = null

| alter user_principal = coalesce(idr_upn, recipient_first)
| alter user_name      = actor_effective_username
```
