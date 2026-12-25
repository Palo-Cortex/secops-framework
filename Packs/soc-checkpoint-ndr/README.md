# SOC Check Point NDR Integration Enhancement

Enhancements for **Check Point NDR** (Network Detection & Response) telemetry used by the SOC Framework on Cortex XSIAM.

## What this pack provides

Replaces the OEM-default correlation rule that ships with the Check Point NDR integration. The default rule produced alerts with empty `alert_fields`, no source-data tags, and a broken severity mapping — causing SOC Framework playbooks to hang on unclassified alerts because Foundation Product Classification had no `DS:` tag to match against.

This pack ships one correlation rule:

- **SOC CheckPoint NDR - Behavioral Alerts** — Runs in real time on `checkpointndr_generic_alert_raw`. Reads source/destination IPs, protection name, application, file hash and byte counts from `data.statistics`, parses the port and service or the country from `insight`, and sets severity from `probability`.

After installing, follow [POST_CONFIG_README.md](POST_CONFIG_README.md) to enable the rule, and to run it on a schedule if a tenant needs that.

## Dependencies

- `soc-optimization-unified` — The corresponding `ds_check_point_ndr` entry must be present in `SOCProductCategoryMap_V3` for Network-category routing to work. That list update ships with this pack as a sibling change.
- Check Point NDR integration installed and configured on the tenant. The dataset `checkpointndr_generic_alert_raw` must be receiving events.

## Routing

Alerts produced by this rule carry:
- `originalalertsource: "Check Point - NDR"`
- `vendor: "Check Point"`, `product: "NDR"`

The platform sets the issue's `DS:` tag; a correlation rule cannot write `tags` on XSIAM. Foundation Product Classification normalizes the `DS:` tag, which keys into `SOCProductCategoryMap_V3` to set `SOCFramework.Product.category = Network`. Downstream the alert dispatches into `SOC NIST IR (800-61)_V3 → SOC Network Analysis_V3`.

## Severity mapping

Severity comes from `probability`, on Check Point's own thresholds:

| `probability` | XSIAM |
|---|---|
| below 60, or none | Low |
| 60 to 79 | Medium |
| 80 and above | High |

Low issues from a correlation rule join no case and start no playbook; Medium and High start the SOC Framework entry point.

## Issue description

The rule builds the description from columns and `data.statistics` only: the parsed insight (`Unusual port <port> (<service>)`, `Traffic with <country>`, or the insight itself), `<top_src> -> <top_dst>`, the port, the protection and application when present, and the probability. Check Point's own description and console link are not in the dataset, so the issue carries neither and `externallink` stays empty.

## Behavioral alert subtypes covered

The rule handles both `Behavioral.*` insight shapes observed:

| Insight | Category | Subcategory | Remote port | Issue name |
|---|---|---|---|---|
| `Behavioral.Port.<port>.<service>` | `Port` | the service (can contain dots and slashes) | `<port>` | `SOC CheckPoint NDR - [Network] Unusual port <port> (<service>)` |
| `Behavioral.Geo.<country>` | `Geo` | the country (can contain spaces and commas) | — | `SOC CheckPoint NDR - [Network] Traffic with <country>` |
| anything else | `Behavioral` | — | — | `SOC CheckPoint NDR - [Network] <insight>` |

`top_protection_name` is populated when a Threat Prevention signature matches. Check Point NDR sends no MITRE data, so the MITRE fields stay empty.

If `Threat.*`, `Reputation.*`, or other top-level `insight` types appear later, add additional rule entries to `schemas/vendors/checkpoint-ndr/ndr-generic-alerts.yaml` and regenerate.

## Field semantics — source vs. destination

Inbound NDR alerts (which is all we've observed for Behavioral) follow perimeter-IPS conventions:

- `data.statistics.top_src[0]` = external attacker → mapped to `action_remote_ip` (the IP the SOC Framework will block in Containment)
- `data.statistics.top_dst[0]` = target / internal asset → mapped to `action_local_ip`

This is intentionally inverse of Endpoint-source alerts where `action_local_ip` is the agent host. Foundation_-_Normalize_Network_V3 reads these consistently.
