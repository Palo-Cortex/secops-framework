# SOC Wiz Defend

Turns Wiz Defend detections into SOC Framework issues on Cortex XSIAM, handled by NIST IR.

Wiz Defend writes one row per detection to `wizdefend_generic_alert_raw`. Each detection names the Wiz
issue it belongs to (`issue.id`). The rule raises one XSIAM issue per detection at the detection's own
severity and groups the detections of one Wiz issue into one case, so the case rises when Wiz adds a
higher-severity detection.

Wiz Cloud issues (`wiz_generic_alert_raw`, mostly posture findings such as toxic combinations) are a
different product and stay in the `soc-wiz-cloud` pack.

## What's Included

| Component | Description |
|---|---|
| **Correlation Rule** | `SOC Wiz Defend - Detection` — every Wiz Defend detection except those Wiz takes from CrowdStrike, as `[Cloud] {resource} - {Wiz rule}` issues. Real time. Suppression per Wiz issue, Wiz rule and severity / 24hr. |

## Severity

- Wiz severity maps one to one: Critical, High, Medium, Low. Detections carry no Informational.
- A Low issue joins no case and starts no playbook; a later Medium or higher detection in the same Wiz
  issue does.

## Scope

- Rows with no fields (about 2% in production) are skipped.
- Detections whose Wiz rule source is `CROWD_STRIKE` are skipped: the SOCFW CrowdStrike packs raise those.

## Suppression

One issue per Wiz issue, Wiz rule and severity in 24 hours (suppression fields `issue`, `ruleMatch`,
`severity`). A different rule or a different severity in the same Wiz issue still raises an issue and
joins the same case. A single Wiz issue can produce hundreds of detections.

## Grouping

- `causality_actor_causality_id` — `wiz-issue-<issue.id>`, so the detections of one Wiz issue land in
  one case
- `actor_effective_username` — the primary actor, when it is an email address (roles and service
  principals are not used for grouping)
- `agent_hostname` — the resource name when the resource is a virtual machine or compute instance

The description carries the resource, account, provider, region, Kubernetes cluster and namespace, actor,
actor IP, process command and SHA1, and the link to the Wiz issue. The issue's external link is the
detection in Wiz.

## Prerequisites

- Wiz Defend detections flowing into `wizdefend_generic_alert_raw`

See `POST_CONFIG_README.md` for the steps after installation.
