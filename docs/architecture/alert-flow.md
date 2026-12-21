# Alert Flow

How an issue gets from a vendor's data to a lifecycle verdict, stage by stage, and what stays the same whichever vendor produced it. The second half of the page is the field-mapping reference for correlation rule authors.

## The path, end to end

```
Vendor data  →  Correlation rule  →  Issue  →  Entry point  →  Foundation chain  →  Lifecycle
(raw events)    (fires, maps          (case      (automation     (classify, normalize,   (assess, decide;
                 fields)               grouping)  rule starts it) enrich, ledger)        case analysis
                                                                                         and response)
```

Stages 1 and 2 change with each vendor. Stages 3 to 5 are the same for every vendor, because each reads only what the stage before it wrote in a fixed shape.

## Stage 1: vendor data lands

Events arrive from a data source (an EDR, an email gateway, an identity provider) into that vendor's dataset, such as `crowdstrike_falcon_event_raw` or `proofpoint_tap_v2_generic_alert_raw`. Each vendor pack documents its dataset and, where it ships one, the modeling rule that maps the data to XDM for the platform's own analytics and queries.

## Stage 2: a correlation rule raises the issue

The vendor pack's correlation rule reads the vendor's dataset and raises an issue when its condition matches. It maps its output columns to issue fields with `alert_fields`, native fields first, and stamps the MITRE and grouping fields the platform uses to build cases. How to choose the field for each column is below, under [Correlation rule field mapping](#correlation-rule-field-mapping).

## Stage 3: the platform groups the issue into a case

XSIAM groups related issues into cases, scores them, and applies the tenant's starring configuration. The framework adds nothing here; what it relies on is that the rule filled the fields grouping reads.

## Stage 4: the entry point runs the Foundation chain

An automation rule on the tenant starts the lifecycle's entry playbook (`EP_IR_NIST - AI`) on the issues it selects. The entry point stamps the lifecycle and runs `Foundation - Upon Trigger V3`, which classifies the issue's product from `SOCProductCategoryMap_V3`, maps its fields into `SOCFramework.Artifacts.*` through the lifecycle's normalize map, enriches it, and writes the case ledger row. After this stage nothing reads raw `issue.*` fields. See [Upon Trigger](upon-trigger.md).

## Stage 5: the lifecycle decides and acts

For NIST IR AI, at the issue:

1. Collect the intel the enrichment produced.
2. Assess the issue with the AI prompt.
3. Run the decisions in order: emergency response, elevate case, close decision.

And on a schedule, for each settled case of two or more issues: case analysis produces one verdict for the case, and case response runs the plan that verdict produced. Every action in either scope goes through the universal command, shadowed or live per action and actor, and every decision writes a row to `xsiam_socfw_ir_execution_raw`. See [NIST IR AI](../soc-framework-nist-ir-ai/nist-ir-ai.md) and its [phase contract](../soc-framework-nist-ir-ai/SOCFrameworkPhaseContract_V3.md).

## What changes per vendor, and what does not

| Changes with the vendor | Stays the same |
|---|---|
| The dataset, the modeling rule, the correlation rule | The Foundation chain and the lifecycle |
| The vendor's row in `SOCProductCategoryMap_V3` | The `SOCFramework.Artifacts.*` contract |
| The vendor's responses in `SOCFrameworkActions_V3` | The actions, Shadow Mode and the dataset rows |

---

## Correlation rule field mapping

A reference for anyone authoring or modifying a correlation rule.
Stage 3 above introduces the principle; this section is the operating
detail.

### The mapping order

When a correlation rule maps XQL output columns into `alert_fields`,
the mapping target order is non-negotiable:

1. **Native XSIAM alert field** if one semantically matches
   (`fw_email_sender`, `action_file_sha256`, `agent_hostname`,
   `causality_actor_*`, `mitretacticid`, `dns_query_name`, etc.)
2. **XDM field** the modeling rule can populate, which XSIAM
   auto-extracts to a native alert field
3. **`socfw*` custom field** only when neither of the above exists

`socfw*` is a documented fallback for genuinely vendor-specific data
with no native home. It is not the framework's default mapping pattern.

### Why this matters

Native fields are populated by XSIAM's preconfigured incident
enrichment. Mapping to them is what gives you native incident grouping,
automatic asset and artifact extraction, the analyst Alert View, MITRE
coverage dashboards, and full-text search across alerts — all without
configuration.

None of that works for `socfw*`. Custom fields are dark to the
platform. They live in playbook context and dataset writes and nowhere
else.

This is the lean build principle applied to alert normalization. Every
avoidable `socfw*` field is custom content the framework ships and
maintains forever, displacing what XSIAM already does natively. Every native
mapping is also one less thing the customer has to know about, configure,
or maintain.

### When `socfw*` is justified

A custom field earns its place only when the vendor delivers data the
platform doesn't model:

- A **lifecycle state** with no native equivalent (e.g., Proofpoint's
  `threatStatus` cycling through active / cleared / falsePositive)
- A **proprietary score** without a native home (`phishScore`,
  `spamScore`, `malwareScore`)
- A **vendor catalog or campaign identifier** that has meaning only
  inside that vendor (`threatId`, `campaignId`)
- A **proprietary taxonomy** the vendor invents (classification enums,
  threat-type strings)

If a proposed `socfw*` field doesn't fit one of those buckets, it is
doing work XSIAM already does — map to the native equivalent.

### Worked example — Proofpoint TAP

| TAP raw field | Mapping target | Why |
|---|---|---|
| `sender` | `fw_email_sender` (native) | Free incident enrichment |
| `recipient` | `fw_email_recipient` (native) | Native |
| `subject` | `fw_email_subject` (native) | Native |
| `senderIP` | `action_remote_ip` (native) | Native IP field |
| `messageID` | `email_message_id` (native if in tenant schema) | Verify first |
| `threatUrl` | native URL field if available, else `socfwemailthreaturl` | Check schema first |
| `threatId` | `socfwemailthreatid` (custom) | Vendor catalog, no native home |
| `threatStatus` | `socfwemailthreatstatus` (custom) | Vendor lifecycle state |
| `phishScore`, `spamScore`, `malwareScore` | `socfwemail*score` (custom) | Vendor scoring, no native |
| `threatsInfoMap[].campaignID` | `socfwemailcampaignid` (custom) | Vendor-specific grouping. Read from the threat map, where the vendor sends it; the top-level `campaignId` column is empty, so the rule does not read it. A click carries no threat map, so it has no campaign |
| `classification` | `socfwemailclassification` (custom) | Vendor taxonomy |

The split is roughly half-and-half. The native half lights up XSIAM's
incident enrichment for free. The `socfw*` half captures concepts the
platform doesn't model. Both halves are read from `issue.*` by the
email section of the lifecycle's normalize map — the namespace just
differs.

### The Endpoint normalizer model

The endpoint section of
[`SOCFrameworkNormalizeMap_NIST_IR`](../soc-framework-nist-ir-ai/SOCFrameworkNormalizeMap_NIST_IR.md)
is the canonical pattern. The Foundation chain hands the
issue's category and lifecycle to `SOCNormalizeFromList`, which applies that
section; there is no per-category playbook. It reads native `issue.*`
fields directly:

```
issue.initiatorsha256[0]   → SOCFramework.Artifacts.Process.SHA256
issue.filesha256[0]        → SOCFramework.Artifacts.Target.SHA256
issue.agentid              → SOCFramework.Artifacts.Endpoint.AgentID
issue.hostname             → SOCFramework.Artifacts.Endpoint.Hostname
issue.mitretacticname      → SOCFramework.Artifacts.MITRE.Tactic
```

A mapping row may carry `rejects:`, a list of patterns; a value that matches
one in full, in any letter case, is not written, and
`SOCFramework.NormalizeFromList.skipped_rejected_count` counts the row. The
endpoint section uses it to keep an IP address out of
`Artifacts.Process.Name`, and a placeholder such as `n/a` or an
`NT AUTHORITY` account out of `Artifacts.Identity.User.UPN` and
`Artifacts.Identity.User.Name`; every section's `UPN` rows reject a value
with no `@`, since a user name that is not a login is not a user principal
name.

There is no `socfwendpointhostname`. There is no
`socfwendpointagentid`. XDR Agent populates these natively, and
third-party EDR packs (CrowdStrike, SentinelOne, Defender) carry the
same shape via their modeling rules.

Email mixes native (`fw_email_sender`) and custom
(`socfwemailthreatstatus`) fields. What each category writes into
`SOCFramework.Artifacts.*` is exactly its section of the normalize map;
read the map page for the current coverage rather than this one.
