# Falcon SaaS (crowdstrike-saas) — Vendor Schema

<!-- GENERATED FILE — do not edit by hand. Run `python tools/generate_schema_docs.py` to regenerate. -->

> **Source:** [`schemas/vendors/crowdstrike-saas/crowdstrike-saas.yaml`](https://github.com/Palo-Cortex/secops-framework/blob/main/schemas/vendors/crowdstrike-saas/crowdstrike-saas.yaml)

## Identity

| Field | Value |
|---|---|
| vendor | `crowdstrike-saas` |
| product | `Falcon SaaS` |
| data_source | `crowdstrike_falcon_event_raw` |
| category | `Cloud` |

## Raw Schema

Fields available in the raw ingest dataset.

| Field | Type | Array | Status | JSON Subfields |
|---|---|---|---|---|
| `product` | `string` |  | declared |  |
| `severity` | `int` |  | declared |  |
| `severity_name` | `string` |  | declared |  |
| `incident_type` | `string` |  | declared |  |
| `description` | `string` |  | declared |  |
| `parent_process_id` | `string` |  | declared_unused |  |
| `user_name` | `string` |  | declared |  |
| `device` | `json` |  | declared | hostname, machine_domain, os_version, local_ip, groups, mac_address, device_i... |
| `parent_details` | `json` |  | declared | filename, filepath, cmdline, sha256, local_process_id |
| `local_process_id` | `string` |  | used_undeclared |  |
| `agent_id` | `string` |  | inferred_from_correlation |  |
| `user_principal` | `string` |  | inferred_from_correlation |  |
| `user_id` | `string` |  | inferred_from_correlation |  |
| `cmdline` | `string` |  | inferred_from_correlation |  |
| `filename` | `string` |  | inferred_from_correlation |  |
| `filepath` | `string` |  | inferred_from_correlation |  |
| `sha256` | `string` |  | inferred_from_correlation |  |
| `md5` | `string` |  | inferred_from_correlation |  |
| `process_start_time` | `string` |  | inferred_from_correlation |  |
| `aggregate_id` | `string` |  | inferred_from_correlation |  |
| `composite_id` | `string` |  | inferred_from_correlation |  |
| `template_instance_id` | `string` |  | inferred_from_correlation |  |
| `pattern_disposition_description` | `string` |  | inferred_from_correlation |  |
| `pattern_disposition_details` | `json` |  | inferred_from_correlation |  |
| `falcon_host_link` | `string` |  | inferred_from_correlation |  |
| `confidence` | `int` |  | inferred_from_correlation |  |
| `scenario` | `string` |  | inferred_from_correlation |  |
| `objective` | `string` |  | inferred_from_correlation |  |
| `ioc_value` | `string` |  | inferred_from_correlation |  |
| `ioc_source` | `string` |  | inferred_from_correlation |  |
| `dns_requests` | `json` | ✓ | inferred_from_correlation |  |
| `network_accesses` | `json` | ✓ | inferred_from_correlation |  |
| `files_written` | `json` | ✓ | inferred_from_correlation |  |

## Correlation Rules

### SOC CrowdStrike Falcon - SaaS All Alerts

| Field | Value |
|---|---|
| global_rule_id | `SOC CrowdStrike Falcon - SaaS All Alerts` |
| subtype | `passthrough` |
| fromversion | `6.10.0` |

Creates an XSIAM alert for each CrowdStrike Falcon Shield SaaS Alert

#### Schema Constants

| Field | Value |
|---|---|
| rule_id | `0` |
| action | `ALERTS` |
| alert_category | `User Defined` |
| alert_domain | `DOMAIN_SECURITY` |
| execution_mode | `SCHEDULED` |
| is_enabled | `✓` |
| mapping_strategy | `CUSTOM` |
| severity | `User Defined` |
| drilldown_query_timeframe | `ALERT` |
| user_defined_category | `category` |
| user_defined_severity | `severity_name` |

#### Suppression

| Field | Value |
|---|---|
| enabled | `✓` |
| duration | `2 hours` |
| fields | `composite_id` |

#### Alert Fields

Issue-field assignments emitted by the correlation rule. The Description column captures intent — when present, this is what downstream playbooks rely on the field meaning.

| Issue Field | Source | Bucket | Description |
|---|---|---|---|
| `vendor` | `vendor_name` |  |  |
| `product` | `product_name` |  |  |
| `userid` | `user_principal` |  |  |
| `usersid` | `idr_sid` |  |  |
| `rawevent` | `originalrawlog` |  |  |
| `severity` | `severity_name` |  |  |
| `username` | `actor_effective_username` |  |  |
| `externallink` | `falcon_host_link` |  |  |
| `employeeemail` | `idr_email` |  |  |
| `mitretacticid` | `mitre_tactic_id` |  |  |
| `samaccountname` | `crowdstrike_original_user_name` |  |  |
| `sourceInstance` | `mirror_instance` |  |  |
| `action_local_ip` | `local_ip` |  |  |
| `mitretacticname` | `mitre_tactic` |  |  |
| `originalalertid` | `composite_id` |  |  |
| `externalseverity` | `severity` |  |  |
| `mitretechniqueid` | `mitre_ids_str` |  |  |
| `external_pivot_url` | `falcon_host_link` |  |  |
| `mitretechniquename` | `mitre_tech_name_str` |  |  |
| `contactemailaddress` | `idr_email` |  |  |
| `employeedisplayname` | `idr_display_name` |  |  |
| `originalalertsource` | `originalalertsource` |  |  |
| `actor_effective_username` | `actor_effective_username` |  |  |

#### Pre-Alter XQL

```xql
| filter product = "saas-security"
| filter severity_name = null or lowercase(severity_name) != "informational"
| alter vendor_name = "CrowdStrike", product_name = "Falcon SaaS"
// --- compatibility shim: fields not guaranteed on every SaaS tenant ---
// Referencing a column that is absent fails XQL validation, which is what
// returns 101704 on pack install. A tenant that has never ingested
// product="saas-security" has none of these columns in the dataset schema.
// rawJSON is always present, so read them from there and alias back to the
// canonical names: real value when the event has it, null when it does not.
| alter
        cs_user_names          = json_extract_array(to_json_string(rawJSON), "$.user_names"),
        cs_event_summary       = json_extract_scalar(to_json_string(rawJSON), "$.event_summary"),
        cs_category            = json_extract_scalar(to_json_string(rawJSON), "$.category"),
        cs_asn                 = json_extract_scalar(to_json_string(rawJSON), "$.asn"),
        cs_asn_name            = json_extract_scalar(to_json_string(rawJSON), "$.asn_name"),
        cs_country             = json_extract_scalar(to_json_string(rawJSON), "$.country"),
        cs_correlation_rule_id = json_extract_scalar(to_json_string(rawJSON), "$.correlation_rule_id"),
        cs_saas_name = json_extract_scalar(to_json_string(rawJSON), "$.saas_name"),
        cs_account_integration_title = json_extract_scalar(to_json_string(rawJSON), "$.account_integration_title"),
        cs_result = json_extract_scalar(to_json_string(rawJSON), "$.result"),
        cs_source_ip = json_extract_scalar(to_json_string(rawJSON), "$.source_ip"),
        cs_is_new_country = json_extract_scalar(to_json_string(rawJSON), "$.is_new_country"),
        cs_is_new_asn = json_extract_scalar(to_json_string(rawJSON), "$.is_new_asn"),
        cs_is_new_os = json_extract_scalar(to_json_string(rawJSON), "$.is_new_os"),
        cs_is_suspicious_asn = json_extract_scalar(to_json_string(rawJSON), "$.is_suspicious_asn"),
        cs_is_vpn = json_extract_scalar(to_json_string(rawJSON), "$.is_vpn"),
        cs_is_proxy = json_extract_scalar(to_json_string(rawJSON), "$.is_proxy")
| alter
        user_names          = cs_user_names,
        event_summary       = cs_event_summary,
        category            = cs_category,
        asn                 = cs_asn,
        asn_name            = cs_asn_name,
        country             = cs_country,
        correlation_rule_id = cs_correlation_rule_id,
        saas_name           = cs_saas_name,
        account_integration_title = cs_account_integration_title,
        result              = cs_result
// --- end compatibility shim ---
// Why the login looked risky: each flag the detection sets, or none flagged.
| alter risk_flags_raw = concat(if(cs_is_new_country = "true", "new country, ", ""), if(cs_is_new_asn = "true", "new ASN, ", ""), if(cs_is_new_os = "true", "new OS, ", ""), if(cs_is_suspicious_asn = "true", "suspicious ASN, ", ""), if(cs_is_vpn = "true", "VPN, ", ""), if(cs_is_proxy = "true", "proxy, ", ""))
| alter risk_flags = if(risk_flags_raw = "", "none flagged", rtrim(risk_flags_raw, ", "))
| filter display_name not in ("Anonymized IP")
| alter alert_name = display_name

| alter originalrawlog      = to_json_string(rawJSON)
| alter originalalertsource = "CrowdStrike Falcon SaaS Security"

| alter mitre_json          = json_extract_array(to_json_string(mitre_attack), "$")
| alter mitre_tech_ids      = arraymap(mitre_json, json_extract_scalar("@element", "$.technique_id"))
| alter mitre_tech_names    = arraymap(mitre_json, json_extract_scalar("@element", "$.technique"))
| alter mitre_tactic_ids    = arraymap(mitre_json, json_extract_scalar("@element", "$.tactic_id"))
| alter mitre_tactic_names  = arraymap(mitre_json, json_extract_scalar("@element", "$.tactic"))
| alter mitre_ids_str       = arraystring(arraydistinct(mitre_tech_ids), ",")
| alter mitre_tech_name_str = arraystring(arraydistinct(mitre_tech_names), ",")
| alter mitre_tactic_id     = arrayindex(arraydistinct(mitre_tactic_ids), 0)
| alter mitre_tactic        = arrayindex(arraydistinct(mitre_tactic_names), 0)

| alter tmp_user_names  = json_extract_array(to_json_string(user_names), "$")
| alter tmp_user_arr0   = arrayindex(tmp_user_names, 0)
| alter tmp_user_quoted = arrayindex(regextract(coalesce(event_summary, description, ""), "(?i)\buser\s+\"([^\"]+)\""), 0)
| alter tmp_user_email  = arrayindex(regextract(coalesce(event_summary, description, ""), "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), 0)
| alter tmp_user_token  = arrayindex(regextract(coalesce(event_summary, description, ""), "(?i)\buser\s+([A-Za-z0-9._%+@-]+)"), 0)
| alter user_name = coalesce(user_name, tmp_user_arr0, tmp_user_quoted, tmp_user_email, tmp_user_token)

| alter crowdstrike_original_user_name    = user_name
| alter crowdstrike_original_display_name = display_name
| alter actor_effective_username = user_name

| alter local_ip = coalesce(cs_source_ip, arrayindex(regextract(coalesce(event_summary, description, ""), "\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"), 0))

| alter idr_email            = if(user_name contains "@", lowercase(user_name), null),
        idr_upn              = if(user_name contains "@", user_name, null),
        idr_sam_account_name = if(user_name contains "@", null, user_name),
        idr_display_name     = null,
        idr_domain_name      = null,
        idr_netbios          = null,
        idr_sid              = null,
        idr_on_prem_sid      = null

| alter display_name   = coalesce(idr_display_name, idr_sam_account_name, user_name),
        user_principal = idr_upn
| alter email = idr_email
| alter actor_effective_username = lowercase(coalesce(idr_email, idr_upn, idr_netbios, actor_effective_username))

| alter description = coalesce(event_summary, description, concat(alert_name, ". See external link for details."))
| alter alert_name = concat(
    "[SaaS] ",
    coalesce(actor_effective_username, user_name, "Unknown"),
    " - ",
    coalesce(saas_name, "SaaS"),
    " | ",
    coalesce(mitre_tactic, category, "SaaS Activity"),
    ": ",
    coalesce(crowdstrike_original_display_name, name, "Detection")
  )
```
