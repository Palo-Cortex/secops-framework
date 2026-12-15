# NDR (check-point-ndr) — Vendor Schema

<!-- GENERATED FILE — do not edit by hand. Run `python tools/generate_schema_docs.py` to regenerate. -->

> **Source:** [`schemas/vendors/checkpoint-ndr/ndr-generic-alerts.yaml`](https://github.com/Palo-Cortex/secops-framework/blob/main/schemas/vendors/checkpoint-ndr/ndr-generic-alerts.yaml)

## Identity

| Field | Value |
|---|---|
| vendor | `check-point-ndr` |
| product | `NDR` |
| data_source | `checkpointndr_generic_alert_raw` |
| category | `Network` |

## Raw Schema

Fields available in the raw ingest dataset.

| Field | Type | Array | Status | JSON Subfields |
|---|---|---|---|---|
| `insight` | `string` |  | declared |  |
| `type` | `string` |  | declared |  |
| `id` | `int` |  | declared |  |
| `count` | `int` |  | declared |  |
| `probability` | `int` |  | declared |  |
| `filter` | `string` |  | declared |  |
| `domain` | `string` |  | declared |  |
| `targetDomain` | `string` |  | declared |  |
| `editable` | `boolean` |  | declared |  |
| `mdr` | `boolean` |  | declared |  |
| `user` | `string` |  | declared |  |
| `created` | `int` |  | declared |  |
| `updated` | `int` |  | declared |  |
| `from` | `int` |  | declared |  |
| `to` | `int` |  | declared |  |
| `data` | `json` |  | declared |  |
| `_alert_data` | `string` |  | declared |  |

## Modeling Rule — SOC Check Point NDR Modeling Rule

| Field | Value |
|---|---|
| modeling_rule_id | `SOC_CheckPointNDR_ModelingRule` |
| modeling_rule_name | `SOC Check Point NDR Modeling Rule` |
| directory_name | `SOCCheckPointNDRModelingRules` |
| fromversion | `6.10.0` |

### Field Mappings

What each XDM field is, where it sources from, what issue field it surfaces on, and why the mapping is shaped the way it is.

| XDM Path | Expression | Sources | Issue Field | Description |
|---|---|---|---|---|
| `xdm.event.id` | `to_string(id)` | `id` | `originalalertid` |  |
| `xdm.event.type` | `type` | `type` |  |  |
| `xdm.alert.original_alert_id` | `to_string(id)` | `id` |  |  |
| `xdm.alert.name` | `insight` | `insight` | `originalalertname` |  |
| `xdm.alert.description` | `json_extract_scalar(_alert_data, "$.alert_description")` | `_alert_data` | `alert_description` |  |
| `xdm.alert.severity` | `json_extract_scalar(_alert_data, "$.severity")` | `_alert_data` | `severity` | Raw Check Point severity (SEV_0X0_X). The correlation rule's pre_alter does the standard severity-string mapping; this XDM field preserves the raw vendor value for analytics. |
| `xdm.alert.category` | `arrayindex(split(insight, "."), 0)` | `insight` |  | First dot-segment of insight: "Behavioral" / "Threat" / "Reputation" / "Anomaly" — Check Point's top-level alert family. |
| `xdm.alert.subcategory` | `arrayindex(split(insight, "."), 1)` | `insight` |  | Second dot-segment: "Geo" / "Port" / etc. — the analytic dimension within the family. |
| `xdm.source.ipv4` | `json_extract_scalar(_alert_data, "$.sourceips[0]")` | `_alert_data` | `action_remote_ip` |  |
| `xdm.target.ipv4` | `json_extract_scalar(_alert_data, "$.destinationips[0]")` | `_alert_data` | `action_local_ip` |  |
| `xdm.target.port` | `to_integer(json_extract_scalar(_alert_data, "$.dstports[0]"))` | `_alert_data` | `action_remote_port` |  |

### Contributes (Artifacts.*)

Fields populated for downstream lifecycle Artifacts schemas:

- `Network.RemoteIP`
- `Network.LocalIP`
- `Network.RemotePort`

## Correlation Rules

### SOC CheckPoint NDR - Behavioral Alerts

| Field | Value |
|---|---|
| global_rule_id | `SOC CheckPoint NDR - Behavioral Alerts` |
| subtype | `passthrough` |
| fromversion | `6.10.0` |

Turns Check Point NDR Behavioral insights from checkpointndr_generic_alert_raw into SOC Framework issues in real time. Reads addresses, protection, application, file hash and byte counts from data.statistics, parses the port and service or the country from insight, and maps Check Point's SEV_0X0_* severity ladder in _alert_data to XSIAM severity.

**Tags:** `SOCFramework`, `Passthrough`, `Network`, `Check Point`

#### Schema Constants

| Field | Value |
|---|---|
| rule_id | `0` |
| alert_category | `User Defined` |
| alert_domain | `DOMAIN_SECURITY` |
| action | `ALERTS` |
| execution_mode | `REAL_TIME` |
| mapping_strategy | `CUSTOM` |
| user_defined_category | `cp_category` |
| user_defined_severity | `severity` |
| is_enabled | `✓` |
| drilldown_query_timeframe | `ALERT` |
| severity | `User Defined` |

#### Suppression

| Field | Value |
|---|---|
| enabled | `✓` |
| duration | `1 hours` |
| fields | `originalalertid` |

originalalertid sources from the dataset's `id` column —
Check Point NDR's per-alert unique identifier. Hourly
suppression handles cases where the same alert re-fires
on subsequent polling cycles before being closed.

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
| `mitretacticid` | `mitretacticid` | `mitre` |  |
| `mitretacticname` | `mitretacticname` | `mitre` |  |
| `mitretechniqueid` | `mitretechniqueid` | `mitre` |  |
| `mitretechniquename` | `mitretechniquename` | `mitre` |  |
| `action_local_ip` | `action_local_ip` | `computed` |  |
| `action_remote_ip` | `action_remote_ip` | `computed` |  |
| `action_remote_port` | `action_remote_port` | `computed` |  |
| `externalconfidence` | `originalalertconfidence` | `computed` |  |
| `checkpoint_protection` | `checkpoint_protection` | `computed` |  |
| `checkpoint_subcategory` | `checkpoint_subcategory` | `computed` |  |
| `checkpoint_bytes_sent` | `checkpoint_bytes_sent` | `computed` |  |

#### Pre-Alter XQL

```xql
// Scope to Behavioral insights. Other top-level types
// (Threat.*, Reputation.*, Anomaly.*) get their own rule entries
// with matching filters when samples appear.
| filter type = "Behavioral"

// Vendor / product (required for SOCProductCategoryMap routing)
| alter vendor_name = "Check Point", product_name = "NDR"

// Top-level columns, renamed for readability. data is read once as
// a JSON string; every data.statistics value comes from cp_data.
| alter
        cp_insight     = insight,
        cp_type        = type,
        cp_id          = id,
        cp_filter      = `filter`,
        cp_probability = to_integer(probability),
        cp_domain      = domain,
        cp_data        = to_json_string(`data`)

// insight has two shapes:
//   Behavioral.Port.<port>.<service>  the service can contain dots and slashes
//   Behavioral.Geo.<country>          the country can contain spaces and commas
// regextract keeps the whole service or country, where a split on "."
// would cut it.
| alter
        cp_port    = arrayindex(regextract(cp_insight, "^Behavioral\.Port\.(\d+)\."), 0),
        cp_service = arrayindex(regextract(cp_insight, "^Behavioral\.Port\.\d+\.(.+)$"), 0),
        cp_country = arrayindex(regextract(cp_insight, "^Behavioral\.Geo\.(.+)$"), 0)

| alter
        cp_category    = if(cp_port != null, "Port", cp_country != null, "Geo", "Behavioral"),
        cp_subcategory = coalesce(cp_service, cp_country)

// From the alert payload: severity, description and link.
| alter
        alert_description_raw = json_extract_scalar(_alert_data, "$.alert_description"),
        severity_raw          = json_extract_scalar(_alert_data, "$.severity"),
        external_link         = json_extract_scalar(_alert_data, "$.externallink")

// From data.statistics: the first entry of each top list, and totals.
| alter
        src_ip          = json_extract_scalar(cp_data, "$.statistics.top_src[0]"),
        dst_ip          = json_extract_scalar(cp_data, "$.statistics.top_dst[0]"),
        protection_name = json_extract_scalar(cp_data, "$.statistics.top_protection_name[0]"),
        app_name        = json_extract_scalar(cp_data, "$.statistics.top_appi_name[0]"),
        file_md5        = json_extract_scalar(cp_data, "$.statistics.top_file_md5[0]"),
        bytes_sent      = to_integer(json_extract_scalar(cp_data, "$.statistics.total_bytes_sent")),
        bytes_received  = to_integer(json_extract_scalar(cp_data, "$.statistics.total_bytes_received")),
        total_src_count = to_integer(json_extract_scalar(cp_data, "$.statistics.total_src")),
        total_dst_count = to_integer(json_extract_scalar(cp_data, "$.statistics.total_dst"))

| alter severity = if(
        severity_raw = "SEV_050_CRITICAL", "Critical",
        severity_raw = "SEV_040_HIGH",     "High",
        severity_raw = "SEV_030_MEDIUM",   "Medium",
        severity_raw = "SEV_020_LOW",      "Low",
        severity_raw = "SEV_010_INFO",     "Informational",
        "Low"
    )

// Check Point NDR sends no MITRE data: _alert_data has no tactic or
// technique keys (checked over 30 days of production rows), and
// data.statistics has none. The four fields stay null; the
// passthrough subtype needs the columns.
| alter
        mitretacticid       = null,
        mitretacticname     = null,
        mitretechniqueid    = null,
        mitretechniquename  = null

| alter alert_name = concat("[Network] ", if(
        cp_category = "Port", concat("Unusual port ", cp_port, " (", cp_service, ")"),
        cp_category = "Geo",  concat("Traffic with ", cp_country),
        cp_insight
    ))

| alter alert_description = concat(
        coalesce(alert_description_raw, "Check Point NDR Behavioral alert"),
        " | Source: ",       coalesce(src_ip,                     "Unknown"),
        " | Destination: ",  coalesce(dst_ip,                     "Unknown"),
        " | Port: ",         coalesce(cp_port,                    "Unknown"),
        " | Severity: ",     coalesce(severity,                   "Unknown"),
        " | Confidence: ",   coalesce(to_string(cp_probability),  "0"),
        " | Bytes Sent: ",   coalesce(to_string(bytes_sent),      "0"),
        if(protection_name != null, concat(" | Protection: ", protection_name), ""),
        if(app_name != null,        concat(" | Application: ", app_name), ""),
        if(file_md5 != null,        concat(" | File MD5: ", file_md5), "")
    )

// Canonical core
| alter
        vendor              = vendor_name,
        product             = product_name,
        originalalertid     = cp_id,
        originalalertname   = cp_insight,
        originalalertsource = "Check Point - NDR",
        externallink        = external_link,
        alert_description   = alert_description,
        severity            = severity,
        action_local_ip     = dst_ip,
        action_remote_ip    = src_ip,
        action_remote_port  = to_integer(cp_port)

// Check Point NDR-specific extensions preserved for analyst
// context and downstream enrichment.
| alter
        originalalertconfidence = cp_probability,
        originalalertfilter     = cp_filter,
        checkpoint_protection   = protection_name,
        checkpoint_subcategory  = cp_subcategory,
        checkpoint_total_src    = total_src_count,
        checkpoint_total_dst    = total_dst_count,
        checkpoint_bytes_sent   = bytes_sent
```
