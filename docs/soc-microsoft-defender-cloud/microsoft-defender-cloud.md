# Defender for Cloud (microsoft-defender) — Vendor Schema

<!-- GENERATED FILE — do not edit by hand. Run `python tools/generate_schema_docs.py` to regenerate. -->

> **Source:** [`schemas/vendors/microsoft-defender-cloud/microsoft-defender-cloud.yaml`](https://github.com/Palo-Cortex/secops-framework/blob/main/schemas/vendors/microsoft-defender-cloud/microsoft-defender-cloud.yaml)

## Identity

| Field | Value |
|---|---|
| vendor | `microsoft-defender` |
| product | `Defender for Cloud` |
| data_source | `msft_graph_security_alerts_raw` |
| category | `Cloud` |

## Raw Schema

Fields available in the raw ingest dataset.

| Field | Type | Array | Status | JSON Subfields |
|---|---|---|---|---|
| `id` | `string` |  | declared |  |
| `title` | `string` |  | declared |  |
| `description` | `string` |  | declared |  |
| `category` | `string` |  | declared |  |
| `severity` | `string` |  | declared |  |
| `status` | `string` |  | declared |  |
| `serviceSource` | `string` |  | declared |  |
| `detectionSource` | `string` |  | declared |  |
| `productName` | `string` |  | declared |  |
| `providerAlertId` | `string` |  | declared |  |
| `alertWebUrl` | `string` |  | declared |  |
| `incidentId` | `string` |  | declared |  |
| `tenantId` | `string` |  | declared |  |
| `firstActivityDateTime` | `string` |  | declared |  |
| `lastActivityDateTime` | `string` |  | declared |  |
| `mitreTechniques` | `json` | ✓ | declared |  |
| `evidence` | `json` | ✓ | declared | @odata.type, fileDetails, detectionStatus, mdeDeviceId, hostName, deviceDnsNa... |

## Correlation Rules

### SOC Microsoft Defender for Cloud - Alert

| Field | Value |
|---|---|
| global_rule_id | `SOC Microsoft Defender for Cloud - Alert` |
| subtype | `passthrough` |
| fromversion | `6.10.0` |

Creates an XSIAM alert for each Microsoft Defender for Cloud alert in the Microsoft Graph Security feed (productName = Microsoft Defender for Cloud) that isn't resolved or Informational. Takes the resource from the device or Azure resource evidence and the file from the file evidence, raises Low to Medium in the early-attacker tactics, says when an agentless disk scan found a file (not executed), and groups with the other Graph alerts of the same Microsoft incident.

**Tags:** `SOCFramework`, `Passthrough`, `Cloud`, `MicrosoftDefenderForCloud`

#### Schema Constants

| Field | Value |
|---|---|
| rule_id | `0` |
| alert_category | `User Defined` |
| alert_domain | `DOMAIN_SECURITY` |
| action | `ALERTS` |
| execution_mode | `REAL_TIME` |
| mapping_strategy | `CUSTOM` |
| user_defined_category | `tactic` |
| user_defined_severity | `severity` |
| is_enabled | `✓` |
| drilldown_query_timeframe | `ALERT` |
| severity | `User Defined` |

#### Suppression

| Field | Value |
|---|---|
| enabled | `✓` |
| duration | `1 hours` |
| fields | `providerAlertId` |

providerAlertId is Graph's per-alert unique id. Hourly suppression
absorbs back-to-back polls of the same alert.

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
| `mitretacticid` | `mitretacticid` | `computed` |  |
| `mitretacticname` | `mitretacticname` | `computed` |  |
| `mitretechniqueid` | `mitretechniqueid` | `computed` |  |
| `mitretechniquename` | `mitretechniquename` | `computed` |  |
| `agent_hostname` | `agent_hostname` | `computed` |  |
| `agent_id` | `agent_id` | `computed` |  |
| `actor_effective_username` | `actor_effective_username` | `computed` |  |
| `action_file_name` | `action_file_name` | `computed` |  |
| `action_file_path` | `action_file_path` | `computed` |  |
| `action_file_sha256` | `action_file_sha256` | `computed` |  |
| `action_remote_ip` | `action_remote_ip` | `computed` |  |
| `user_principal` | `user_principal` | `computed` |  |
| `userid` | `user_principal` | `computed` |  |
| `samaccountname` | `evidence_user_sam` | `computed` |  |
| `username` | `actor_effective_username` | `computed` |  |
| `causality_actor_causality_id` | `causality_synth` | `computed` |  |
| `xdmsourceprocesscausalityid` | `causality_synth` | `computed` |  |
| `hostname` | `agent_hostname` | `computed` |  |
| `agentid` | `agent_id` | `computed` |  |
| `filename` | `action_file_name` | `computed` |  |
| `filepath` | `action_file_path` | `computed` |  |
| `filesha256` | `action_file_sha256` | `computed` |  |
| `socfwidentityuserdisplayname` | `idr_display_name` | `cie` |  |
| `alert_name` | `alert_name` | `computed` |  |

#### Pre-Alter XQL

```xql
// Vendor / product (required for SOCProductCategoryMap routing)
| alter vendor_name = "Microsoft", product_name = productName

// ---- Scope: Defender for Cloud alerts that aren't resolved. They arrive
//      as serviceSource = unknownFutureValue, so scope on productName.
| filter productName = "Microsoft Defender for Cloud"
| filter status != "resolved"

// Severity: Graph severities are lowercase
| alter severity = if(
        lowercase(severity) = "high",   "High",
        lowercase(severity) = "medium", "Medium",
        lowercase(severity) = "low",    "Low",
        lowercase(severity) = "informational", "Informational",
        "Low"
    )

// Informational alerts raise no issue.
| filter severity != "Informational"

// MITRE — same derivation as the other Graph contracts
| alter cat_norm = replace(replace(replace(replace(lowercase(category), " ", ""), "-", ""), "_", ""), ".", "")

// MITRE tactic. Graph sends it on each alert in `category`, in camelCase
// ("InitialAccess"). Translate it to the ATT&CK name and ID. Categories
// that are not ATT&CK tactics (SuspiciousActivity, Malware, ...) leave
// both empty.
| alter
    mitre_tactic = if(
        cat_norm = "reconnaissance",      "Reconnaissance",
        cat_norm = "resourcedevelopment", "Resource Development",
        cat_norm = "initialaccess",       "Initial Access",
        cat_norm = "execution",           "Execution",
        cat_norm = "persistence",         "Persistence",
        cat_norm = "privilegeescalation", "Privilege Escalation",
        cat_norm = "defenseevasion",      "Defense Evasion",
        cat_norm = "credentialaccess",    "Credential Access",
        cat_norm = "discovery",           "Discovery",
        cat_norm = "lateralmovement",     "Lateral Movement",
        cat_norm = "collection",          "Collection",
        cat_norm = "commandandcontrol",   "Command and Control",
        cat_norm = "exfiltration",        "Exfiltration",
        cat_norm = "impact",              "Impact",
        null)
| alter
    mitre_tactic_id = if(
        mitre_tactic = "Reconnaissance",       "TA0043",
        mitre_tactic = "Resource Development", "TA0042",
        mitre_tactic = "Initial Access",       "TA0001",
        mitre_tactic = "Execution",            "TA0002",
        mitre_tactic = "Persistence",          "TA0003",
        mitre_tactic = "Privilege Escalation", "TA0004",
        mitre_tactic = "Defense Evasion",      "TA0005",
        mitre_tactic = "Credential Access",    "TA0006",
        mitre_tactic = "Discovery",            "TA0007",
        mitre_tactic = "Lateral Movement",     "TA0008",
        mitre_tactic = "Collection",           "TA0009",
        mitre_tactic = "Command and Control",  "TA0011",
        mitre_tactic = "Exfiltration",         "TA0010",
        mitre_tactic = "Impact",               "TA0040",
        null)

// Tactic alias — drives user_defined_category. Falls back to the
// vendor's own category when it is not an ATT&CK tactic.
| alter tactic = coalesce(mitre_tactic, category)

// A Low issue joins no case and starts no playbook, so a Low alert in one of
// these tactics is raised to Medium and its description says so.
| alter socfw_raise_tactic = if(mitre_tactic = "Execution", "yes", mitre_tactic = "Command and Control", "yes", mitre_tactic = "Credential Access", "yes", mitre_tactic = "Lateral Movement", "yes", mitre_tactic = "Discovery", "yes", mitre_tactic = "Persistence", "yes", "no")
| alter socfw_promote = if(severity = "Low", socfw_raise_tactic, "no")
| alter severity = if(socfw_promote = "yes", "Medium", severity)
| alter severity_note = if(socfw_promote = "yes", " | Original severity: Low (severity raised by SOCFW)", "")

| alter
    mitre_technique_first = replace(arrayindex(mitreTechniques -> [], 0), "\"", ""),
    mitre_technique_str   = arraystring(mitreTechniques -> [], ",")

// ---- Evidence: first element of each type
| alter
    deviceEvidence  = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "deviceEvidence"), 0),
    azureEvidence   = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "azureResourceEvidence"), 0),
    fileEvidence    = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "fileEvidence"), 0),
    userEvidence    = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "userEvidence"), 0),
    ipEvidence      = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "ipEvidence"), 0)

| alter
    device_host         = deviceEvidence -> hostName,
    device_dns          = deviceEvidence -> deviceDnsName,
    device_id           = deviceEvidence -> mdeDeviceId,
    device_vm_resource  = deviceEvidence -> vmMetadata.resourceId,
    azure_resource_name = azureEvidence -> resourceName,
    azure_resource_id   = azureEvidence -> resourceId,
    azure_resource_type = azureEvidence -> resourceType

| alter
    cloud_file_name   = fileEvidence -> fileDetails.fileName,
    cloud_file_path   = fileEvidence -> fileDetails.filePath,
    cloud_file_sha256 = fileEvidence -> fileDetails.sha256,
    cloud_file_status = fileEvidence -> detectionStatus

| alter
    evidence_user_upn     = userEvidence -> userAccount.userPrincipalName,
    evidence_user_sam     = userEvidence -> userAccount.accountName,
    evidence_user_display = userEvidence -> userAccount.displayName,
    evidence_ip           = ipEvidence -> ipAddress

// ---- The resource: the VM's host name, else the Azure resource's name
| alter cloud_host = coalesce(device_host, device_dns, azure_resource_name)
| alter cloud_resource_id = coalesce(azure_resource_id, device_vm_resource)

// ---- Identity: a user only when the evidence names one
| alter acting_user = lowercase(evidence_user_upn)
| alter user_principal = acting_user
| alter user_name      = coalesce(acting_user, evidence_user_sam)
| alter display_name   = evidence_user_display
| alter actor_effective_username = acting_user

// Cross-rule grouping: same synthetic causality as the other Graph rules
| alter causality_synth = if(incidentId != null, concat("msgraph-incident-", to_string(incidentId)), null)

// "(Agentless)" means a disk-snapshot scan found the file. Nothing ran.
| alter scan_note = if(title contains "(Agentless)", " | Found by an agentless disk scan: the file was on disk; no execution was observed.", "")

// Title: [Cloud] {resource} - {tactic or category}: {title}
| alter alert_name = concat(
        "[Cloud] ",
        coalesce(cloud_host, "Unknown Resource"),
        " - ",
        coalesce(tactic, "Alert"),
        ": ",
        coalesce(title, "Defender for Cloud alert")
    )

| alter alert_description = concat(
        coalesce(description, "Microsoft Defender for Cloud alert"),
        " | Resource: ", coalesce(cloud_host, "-"),
        " | Resource ID: ", coalesce(cloud_resource_id, "-"),
        " | File: ", coalesce(cloud_file_path, "-"), " ", coalesce(cloud_file_name, ""),
        " | Severity: ", coalesce(severity, "Unknown"),
        scan_note
    )
| alter alert_description = concat(alert_description, severity_note)

// ============================================================
// CANONICAL CORE NORMALIZATION
// ============================================================
| alter
        vendor                               = vendor_name,
        product                              = product_name,
        originalalertid                      = providerAlertId,
        originalalertname                    = alert_name,
        originalalertsource                  = productName,
        externallink                         = alertWebUrl,
        severity                             = severity,
        mitretacticid                        = mitre_tactic_id,
        mitretacticname                      = mitre_tactic,
        mitretechniqueid                     = mitre_technique_first,
        mitretechniquename                   = mitre_technique_str,
        agent_hostname                       = cloud_host,
        agent_id                             = device_id,
        agent_device_domain                  = null,
        actor_process_image_name             = null,
        actor_process_image_path             = null,
        actor_process_image_sha256           = null,
        actor_process_command_line           = null,
        actor_process_os_pid                 = null,
        causality_actor_process_image_name   = null,
        causality_actor_process_image_path   = null,
        causality_actor_process_image_sha256 = null,
        action_file_name                     = cloud_file_name,
        action_file_path                     = cloud_file_path,
        action_file_sha256                   = cloud_file_sha256,
        action_local_ip                      = null,
        action_remote_ip                     = evidence_ip
```
