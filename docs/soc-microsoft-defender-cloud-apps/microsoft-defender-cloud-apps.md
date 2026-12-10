# Defender for Cloud Apps (microsoft-defender) — Vendor Schema

<!-- GENERATED FILE — do not edit by hand. Run `python tools/generate_schema_docs.py` to regenerate. -->

> **Source:** [`schemas/vendors/microsoft-defender-cloud-apps/microsoft-defender-cloud-apps.yaml`](https://github.com/Palo-Cortex/secops-framework/blob/main/schemas/vendors/microsoft-defender-cloud-apps/microsoft-defender-cloud-apps.yaml)

## Identity

| Field | Value |
|---|---|
| vendor | `microsoft-defender` |
| product | `Defender for Cloud Apps` |
| data_source | `msft_graph_security_alerts_raw` |
| category | `SaaS` |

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
| `mitreTechniques` | `json` | ✓ | declared |  |
| `evidence` | `json` | ✓ | declared | @odata.type, userAccount, ipAddress, countryLetterCode, location, sessionId, ... |

## Correlation Rules

### SOC Microsoft Defender for Cloud Apps - Alert

| Field | Value |
|---|---|
| global_rule_id | `SOC Microsoft Defender for Cloud Apps - Alert` |
| subtype | `passthrough` |
| fromversion | `6.10.0` |

Creates an XSIAM alert for each Microsoft Defender for Cloud Apps alert in the Microsoft Graph Security feed (productName = Microsoft Defender for Cloud Apps) that isn't resolved or Informational. Takes the user from the user evidence (lowercase UPN) as the grouping pivot, with the source IP, location, cloud app and OAuth app, raises Low to Medium in the early-attacker tactics, and groups with the other Graph alerts of the same Microsoft incident.

**Tags:** `SOCFramework`, `Passthrough`, `SaaS`, `MicrosoftDefenderForCloudApps`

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
| `agent_device_domain` | `agent_device_domain` | `computed` |  |
| `actor_effective_username` | `actor_effective_username` | `computed` |  |
| `action_remote_ip` | `action_remote_ip` | `computed` |  |
| `user_principal` | `user_principal` | `computed` |  |
| `userid` | `user_principal` | `computed` |  |
| `usersid` | `evidence_user_sid` | `computed` |  |
| `samaccountname` | `evidence_user_sam` | `computed` |  |
| `username` | `actor_effective_username` | `computed` |  |
| `causality_actor_causality_id` | `causality_synth` | `computed` |  |
| `xdmsourceprocesscausalityid` | `causality_synth` | `computed` |  |
| `remoteip` | `action_remote_ip` | `computed` |  |
| `socfwidentityuserdisplayname` | `idr_display_name` | `cie` |  |
| `alert_name` | `alert_name` | `computed` |  |

#### Pre-Alter XQL

```xql
// ---- Scope: Defender for Cloud Apps alerts that aren't resolved
| filter productName = "Microsoft Defender for Cloud Apps"
| filter status != "resolved"

// Vendor / product (required for SOCProductCategoryMap routing)
| alter vendor_name = "Microsoft", product_name = productName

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
    userEvidence    = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "userEvidence"), 0),
    ipEvidence      = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "ipEvidence"), 0),
    appEvidence     = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "cloudApplicationEvidence"), 0),
    sessionEvidence = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "cloudLogonSessionEvidence"), 0),
    oauthEvidence   = arrayindex(arrayfilter(evidence -> [], "@element" -> ["@odata.type"] contains "oauthApplicationEvidence"), 0)

| alter
    evidence_user_upn     = userEvidence -> userAccount.userPrincipalName,
    evidence_user_sid     = userEvidence -> userAccount.userSid,
    evidence_user_display = userEvidence -> userAccount.displayName,
    evidence_user_domain  = userEvidence -> userAccount.domainName,
    evidence_user_sam     = userEvidence -> userAccount.accountName

| alter
    source_ip      = ipEvidence -> ipAddress,
    source_country = ipEvidence -> countryLetterCode,
    source_city    = ipEvidence -> location.city,
    cloud_app_name = appEvidence -> displayName,
    cloud_app_id   = appEvidence -> saasAppId,
    oauth_app_name = oauthEvidence -> displayName,
    oauth_app_id   = oauthEvidence -> appId,
    user_agent     = sessionEvidence -> userAgent

// ---- Identity: the user, email-first
| alter acting_user = lowercase(evidence_user_upn)
| alter user_principal = acting_user
| alter user_name      = coalesce(acting_user, evidence_user_sam)
| alter display_name   = evidence_user_display
| alter actor_effective_username = acting_user

// Cross-rule grouping: same synthetic causality as the other Graph rules
| alter causality_synth = if(incidentId != null, concat("msgraph-incident-", to_string(incidentId)), null)

// Title: [SaaS] {user} - {tactic or category}: {title}
| alter alert_name = concat(
        "[SaaS] ",
        coalesce(acting_user, "Unknown User"),
        " - ",
        coalesce(tactic, "Alert"),
        ": ",
        coalesce(title, "Defender for Cloud Apps alert")
    )

| alter alert_description = concat(
        coalesce(description, "Microsoft Defender for Cloud Apps alert"),
        " | User: ", coalesce(acting_user, evidence_user_sam, "-"),
        " | App: ", coalesce(cloud_app_name, "-"),
        " | OAuth app: ", coalesce(oauth_app_name, "-"),
        " | Source IP: ", coalesce(source_ip, "-"),
        " | Location: ", coalesce(source_city, "-"), ", ", coalesce(source_country, "-"),
        " | Severity: ", coalesce(severity, "Unknown")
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
        agent_hostname                       = null,
        agent_id                             = null,
        agent_device_domain                  = evidence_user_domain,
        actor_process_image_name             = null,
        actor_process_image_path             = null,
        actor_process_image_sha256           = null,
        actor_process_command_line           = null,
        actor_process_os_pid                 = null,
        causality_actor_process_image_name   = null,
        causality_actor_process_image_path   = null,
        causality_actor_process_image_sha256 = null,
        action_file_name                     = null,
        action_file_path                     = null,
        action_file_sha256                   = null,
        action_local_ip                      = null,
        action_remote_ip                     = source_ip
```
