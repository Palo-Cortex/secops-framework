# Wiz Defend (wiz) — Vendor Schema

<!-- GENERATED FILE — do not edit by hand. Run `python tools/generate_schema_docs.py` to regenerate. -->

> **Source:** [`schemas/vendors/wiz-defend/wiz-defend-detections.yaml`](https://github.com/Palo-Cortex/secops-framework/blob/main/schemas/vendors/wiz-defend/wiz-defend-detections.yaml)

## Identity

| Field | Value |
|---|---|
| vendor | `wiz` |
| product | `Wiz Defend` |
| data_source | `wizdefend_generic_alert_raw` |
| category | `Cloud` |

## Raw Schema

Fields available in the raw ingest dataset.

| Field | Type | Array | Status | JSON Subfields |
|---|---|---|---|---|
| `id` | `string` |  | declared |  |
| `severity` | `string` |  | declared |  |
| `description` | `string` |  | declared |  |
| `url` | `string` |  | declared |  |
| `createdAt` | `string` |  | declared |  |
| `issue` | `json` |  | declared | id, url, projects |
| `ruleMatch` | `json` |  | declared | rule |
| `primaryActor` | `json` |  | declared | id |
| `primaryResource` | `json` |  | declared | id |
| `actors` | `json` | ✓ | declared | id, name, externalId, type |
| `resources` | `json` | ✓ | declared | id, name, type, nativeType, region, externalId, cloudAccount, kubernetesClust... |
| `cloudAccounts` | `json` | ✓ | declared | cloudProvider, externalId, name |
| `triggeringEvents` | `json` |  | declared | nodes |

## Correlation Rules

### SOC Wiz Defend - Detection

| Field | Value |
|---|---|
| global_rule_id | `SOC Wiz Defend - Detection` |
| subtype | `passthrough` |
| fromversion | `6.10.0` |

Creates an XSIAM alert for each Wiz Defend detection, at the detection's own severity, and groups the detections of one Wiz issue into one case, so the case rises when Wiz adds a higher-severity detection. Repeats of the same Wiz rule at the same severity in a Wiz issue are suppressed. Detections Wiz takes from CrowdStrike are left to the CrowdStrike pack.

**Tags:** `SOCFramework`, `Passthrough`, `Cloud`, `WizDefend`

#### Schema Constants

| Field | Value |
|---|---|
| rule_id | `0` |
| alert_category | `User Defined` |
| alert_domain | `DOMAIN_SECURITY` |
| action | `ALERTS` |
| execution_mode | `REAL_TIME` |
| mapping_strategy | `CUSTOM` |
| user_defined_category | `detection_category` |
| user_defined_severity | `severity` |
| is_enabled | `✓` |
| drilldown_query_timeframe | `ALERT` |
| severity | `User Defined` |

#### Suppression

| Field | Value |
|---|---|
| enabled | `✓` |
| duration | `24 hours` |
| fields | `issue, ruleMatch, severity` |

One issue per Wiz issue, Wiz rule and severity in the window. issue
holds the Wiz issue (id, url, projects) and ruleMatch holds only the
rule (id, name, sourceType), so the three columns are the Wiz issue,
the rule and the severity. Suppression reads dataset columns, not the
query's alters, so the columns are named rather than computed ids.
A higher severity or a different rule in the same Wiz issue still
raises an issue and lands in the same case. One Wiz issue produced 412
detections in 30 days.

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
| `agent_hostname` | `agent_hostname` | `computed` |  |
| `actor_effective_username` | `actor_effective_username` | `computed` |  |
| `actor_process_image_path` | `actor_process_image_path` | `computed` |  |
| `actor_process_command_line` | `actor_process_command_line` | `computed` |  |
| `action_remote_ip` | `action_remote_ip` | `computed` |  |
| `causality_actor_causality_id` | `causality_synth` | `computed` |  |
| `xdmsourceprocesscausalityid` | `causality_synth` | `computed` |  |
| `user_principal` | `user_principal` | `computed` |  |
| `userid` | `user_principal` | `computed` |  |
| `username` | `actor_effective_username` | `computed` |  |
| `hostname` | `agent_hostname` | `computed` |  |
| `socfwidentityuserdisplayname` | `idr_display_name` | `cie` |  |
| `alert_name` | `alert_name` | `computed` |  |

#### Pre-Alter XQL

```xql
// About 2% of rows arrive with no fields at all.
| filter id != null
// Wiz re-raises CrowdStrike detections; the CrowdStrike pack already raises those.
// Every detection carries a rule source type.
| filter ruleMatch -> rule.sourceType != "CROWD_STRIKE"

// Vendor / product (required for SOCProductCategoryMap routing)
| alter vendor_name = "Wiz", product_name = "Wiz Defend"

| alter
    wiz_issue_id        = issue -> id,
    wiz_issue_url       = issue -> url,
    wiz_rule_name       = ruleMatch -> rule.name,
    wiz_rule_id         = ruleMatch -> rule.id,
    wiz_source_type     = ruleMatch -> rule.sourceType,
    primary_actor_id    = primaryActor -> id,
    primary_resource_id = primaryResource -> id

// Severity: one to one. Detections carry no Informational.
| alter severity = if(
        severity = "CRITICAL", "Critical",
        severity = "HIGH",     "High",
        severity = "MEDIUM",   "Medium",
        severity = "LOW",      "Low",
        "Medium"
    )

// Every detection of a Wiz issue carries the same causality id, so they group into one case.
| alter causality_synth = if(wiz_issue_id != null, concat("wiz-issue-", wiz_issue_id), null)

// ---- Primary actor. primaryActor carries only an id; the name is on the actors[]
//      element with that id. Detections carry one or two actors, so the second is
//      checked and the first is the fallback (no element test inside arrayfilter:
//      that form has stopped other real-time rules).
| alter actor_list = json_extract_array(to_json_string(actors), "$")
| alter actor_0 = arrayindex(actor_list, 0), actor_1 = arrayindex(actor_list, 1)
| alter primary_actor = if(json_extract_scalar(actor_1, "$.id") = primary_actor_id, actor_1, actor_0)
| alter
    actor_external_id = json_extract_scalar(primary_actor, "$.externalId"),
    actor_name        = json_extract_scalar(primary_actor, "$.name"),
    actor_type        = json_extract_scalar(primary_actor, "$.type")
// Only an email-shaped principal is a user pivot; roles and service principals are not.
| alter actor_email = if(actor_external_id ~= "@", lowercase(actor_external_id), actor_name ~= "@", lowercase(actor_name), null)

// ---- Primary resource, picked the same way.
| alter resource_list = json_extract_array(to_json_string(resources), "$")
| alter resource_0 = arrayindex(resource_list, 0), resource_1 = arrayindex(resource_list, 1)
| alter primary_resource = if(json_extract_scalar(resource_1, "$.id") = primary_resource_id, resource_1, resource_0)
| alter
    resource_name        = json_extract_scalar(primary_resource, "$.name"),
    resource_type        = json_extract_scalar(primary_resource, "$.type"),
    resource_native_type = json_extract_scalar(primary_resource, "$.nativeType"),
    resource_region      = json_extract_scalar(primary_resource, "$.region"),
    resource_external_id = json_extract_scalar(primary_resource, "$.externalId"),
    k8s_cluster          = json_extract_scalar(primary_resource, "$.kubernetesCluster.name"),
    k8s_namespace        = json_extract_scalar(primary_resource, "$.kubernetesNamespace.name"),
    resource_account     = json_extract_scalar(primary_resource, "$.cloudAccount.name"),
    resource_account_id  = json_extract_scalar(primary_resource, "$.cloudAccount.externalId"),
    resource_provider    = json_extract_scalar(primary_resource, "$.cloudAccount.cloudProvider")

// ---- Cloud account: the detection's first account, else the resource's.
| alter account_0 = arrayindex(json_extract_array(to_json_string(cloudAccounts), "$"), 0)
| alter
    cloud_provider   = coalesce(json_extract_scalar(account_0, "$.cloudProvider"), resource_provider),
    cloud_account    = coalesce(json_extract_scalar(account_0, "$.name"), resource_account),
    cloud_account_id = coalesce(json_extract_scalar(account_0, "$.externalId"), resource_account_id)

// ---- First triggering event: actor IP, category, and the process tree (39% of rows).
| alter event_list = json_extract_array(to_json_string(triggeringEvents), "$.nodes")
| alter event_0 = arrayindex(event_list, 0)
| alter
    actor_ip       = json_extract_scalar(event_0, "$.actorIP"),
    event_category = json_extract_scalar(event_0, "$.category")
| alter process_0 = arrayindex(json_extract_array(event_0, "$.extraDetails.processTree"), 0)
| alter
    process_command = json_extract_scalar(process_0, "$.command"),
    process_path    = json_extract_scalar(process_0, "$.path"),
    process_sha1    = json_extract_scalar(process_0, "$.hash"),
    process_user    = json_extract_scalar(process_0, "$.userName")

| alter detection_category = coalesce(event_category, "Cloud Detection")

// A compute resource's name is its host name, so the detection can group with
// endpoint detections on that host. Other resources leave the host empty.
| alter agent_hostname = if(
        lowercase(coalesce(resource_type, "")) ~= "virtual_?machine|instance|compute|ec2",
        resource_name, null)

// ---- Identity inputs for the shared email-first finalization
| alter user_principal           = actor_email,
        user_name                = coalesce(actor_external_id, actor_name),
        display_name             = actor_name,
        actor_effective_username = actor_email

// Title: [Cloud] {resource} - {Wiz rule}
| alter alert_name = concat(
        "[Cloud] ",
        coalesce(resource_name, cloud_account, "Unknown Resource"),
        " - ",
        coalesce(wiz_rule_name, "Wiz Defend detection")
    )

| alter alert_description = concat(
        coalesce(description, wiz_rule_name, "Wiz Defend detection"),
        " | Resource: ", coalesce(resource_name, "-"), " (", coalesce(resource_native_type, resource_type, "-"), ")",
        " | Resource ID: ", coalesce(resource_external_id, "-"),
        " | Account: ", coalesce(cloud_account, "-"), " ", coalesce(cloud_account_id, ""),
        " | Provider: ", coalesce(cloud_provider, "-"),
        " | Region: ", coalesce(resource_region, "-"),
        " | Cluster: ", coalesce(k8s_cluster, "-"),
        " | Namespace: ", coalesce(k8s_namespace, "-"),
        " | Actor: ", coalesce(actor_name, actor_external_id, "-"), " (", coalesce(actor_type, "-"), ")",
        " | Actor IP: ", coalesce(actor_ip, "-"),
        " | Process: ", coalesce(process_command, process_path, "-"),
        " | Process SHA1: ", coalesce(process_sha1, "-"),
        " | Wiz rule source: ", coalesce(wiz_source_type, "-"),
        " | Wiz issue: ", coalesce(wiz_issue_url, wiz_issue_id, "-"),
        " | Severity: ", severity
    )

// ============================================================
// CANONICAL CORE NORMALIZATION
// ============================================================
| alter
        vendor                               = vendor_name,
        product                              = product_name,
        originalalertid                      = id,
        originalalertname                    = alert_name,
        originalalertsource                  = "Wiz Defend",
        externallink                         = url,
        severity                             = severity,
        mitretacticid                        = null,
        mitretacticname                      = null,
        mitretechniqueid                     = null,
        mitretechniquename                   = null,
        agent_id                             = null,
        agent_device_domain                  = null,
        actor_process_image_name             = null,
        actor_process_image_path             = process_path,
        actor_process_image_sha256           = null,
        actor_process_command_line           = process_command,
        actor_process_os_pid                 = null,
        causality_actor_process_image_name   = null,
        causality_actor_process_image_path   = null,
        causality_actor_process_image_sha256 = null,
        action_file_name                     = null,
        action_file_path                     = null,
        action_file_sha256                   = null,
        action_local_ip                      = null,
        action_remote_ip                     = actor_ip
```
