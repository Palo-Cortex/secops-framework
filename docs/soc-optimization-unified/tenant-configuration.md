---
title: "Tenant Configuration"
---

# Tenant Configuration

One command, `!SOCFWConfig`, is how the framework is configured on a tenant after install: what is live or simulated for each actor, the customer values the vendor integrations need, which jobs run and who owns them, the emergency-response policies, the Auto Triage limits, the analyst assignment settings, which cases Case Analysis looks at, the reasons an issue is closed without an assessment, which product responds for identity, email and each endpoint data source, and the deployment mode. Every change is a dry run until you add `apply=yes`, and every applied change is written to the tenant override list, so it survives pack upgrades and is recorded in the execution dataset.

## 1. What it does

`SOCFWConfig` reads the shipped lists (`SOCFrameworkActions_V3`, `SOCFrameworkPhasePolicy_V3`, `SOCOptimizationConfig_V3`, `SOCFWConfigModes`) and the tenant's own overrides in `SOCFWTenantConfig`, shows the result, and writes only to `SOCFWTenantConfig`. The shipped lists are never edited on the tenant, which is what makes an upgrade safe: the pack replaces its lists, the override stays, and the tenant's choices still win.

| Sub-command | What it does |
|---|---|
| `status` | Every action with its shadow value per actor, the list field that decided each one, the customer values and whether they are set, the jobs and their owners |
| `shadow` | Take one action on or off Shadow Mode for named actors, or return it to the shipped value |
| `set` | Set or remove one customer value for a vendor integration (a block-list id, a proxy category, a live response script name or id, the `using` instance). A response whose required value is not set skips with "not configured" instead of calling the vendor |
| `job` | Turn a framework job on or off (`Auto Triage V3`, `SOC Case Analysis`, `SOC Case Response`, `SOCFW Analyst Assignment`) |
| `owner` | Set the user who owns a job; a job cannot run without one |
| `emergency` | List, edit or add issue-level emergency response policies and their guards |
| `triage` | Show or set Auto Triage's score threshold and age window |
| `assignment` | Show or set the analyst assignment settings: the roles and groups on duty when no schedule source is set up, which cases get an owner, the window, the per-analyst cap, online-only; see [Analyst Assignment](analyst-assignment.md) |
| `case` | Show or set which cases Case Analysis looks at: `window_hours` (only cases changed within this many hours), `max_analyses` (passes per case; `1` analyses a case once, more re-analyses it only when it has changed), `cases` (`all` analyses every case, starred or not; `unstarred` leaves starred cases to the analysts who own them). Shipped: `6`, `2`, `all` |
| `close` | Show or set the reasons an issue is closed without an assessment. The first is `report_mailboxes`: mail delivered to a listed abuse/report mailbox. `SOCFWCloseWithoutAssessment` checks the reasons before the assessment, and on a match the entry playbook skips the assessment and closes that issue with a note through the action `soc-close-issue-unassessed`. The action ships in Shadow Mode, so the close is only recorded until it is turned on. The case is never closed. A click to a listed mailbox is still assessed. `comment` adds your own text to the closing note. Nothing is set by default, which changes nothing |
| `respond_with` | Show or set which product responds for the whole tenant: one for identity actions (`identity=`), one for email actions (`email=`), and for endpoint actions one per data source (`source=<data source> endpoint=<product>`), with `source=default` for every data source without its own. The universal command reads these before the data source's own answer in the product map. A named product that has no implementation of an action skips that action with the reason in the War Room; no other product is tried. Naming a product puts every live changing action it can do back into Shadow Mode, for every actor, and the output says so; `default` in place of a product removes the name, leaves the shadow switches as they are, and says that too. Nothing is set by default, which changes nothing |
| `mode` | Apply a deployment mode; see [Deployment Modes](deployment-modes.md) |

## 2. Where the switch lives

| Where | Key | Shipped default | Evaluation | Production |
|---|---|---|---|---|
| Command | `command=` | `status` | as needed | as needed |
| Command | `apply=` | `no` (dry run) | `yes` only after reading the dry run | same |
| List `SOCFWTenantConfig` | `shadow.<action>.<actor>`, `value`, jobs, emergency, triage, assignment, case, close, respond_with, mode | does not exist until the first `apply=yes` | created on the first write | the one list that carries this customer's choices; back it up before a tenant rebuild |
| Shipped lists | read only through this command | pack values | never edited on the tenant | never edited on the tenant |

> Edit the shipped lists on a tenant only if you want the change gone on the next upgrade. Everything a customer decides goes through `!SOCFWConfig` so it lands in the override.

## 3. Use it

The pattern is the same for every sub-command: read, dry-run, apply, read again.

1. `!SOCFWConfig command=status` to see the current state. Add `action=soc-isolate-endpoint,soc-revoke-tokens` to narrow the table.
2. Run the change without `apply=yes` and read the plan it prints. A refused change says why (an argument that belongs to another sub-command, a job with no owner, a value that is not allowed).
3. Add `apply=yes`.
4. `command=status` again to confirm.

Examples:

```
!SOCFWConfig command=owner job="Auto Triage V3" owner=analyst@customer.example apply=yes
!SOCFWConfig command=set vendor=Zscaler arg=category-id value=12345 apply=yes
!SOCFWConfig command=triage score_threshold=30 window_hours=12 apply=yes
!SOCFWConfig command=assignment groups="SOC Analysts" roles=none apply=yes
!SOCFWConfig command=case window_hours=12 cases=unstarred apply=yes
!SOCFWConfig command=close report_mailboxes="abuse@customer.example, phish@customer.example" apply=yes
!SOCFWConfig command=respond_with identity="Active Directory Query v2" apply=yes
!SOCFWConfig command=respond_with source=default endpoint="Cortex Core - IR" apply=yes
```

For `close`, the addresses given replace the whole list and `default` removes a setting. Each matching issue writes a `close_without_assessment` row to `xsiam_socfw_ir_execution_raw` with the `reason` (`report_mailbox`) and `status = close`, followed by the `command` row for `soc-close-issue-unassessed` (shadow or production). A click to a listed mailbox writes `status = assessed_click` and is assessed as usual. To turn the close on:

```
!SOCFWConfig command=shadow action=soc-close-issue-unassessed actor=automation value=off apply=yes
```

## 4. Verify

```
config timeframe = 7d
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "config_change"
| fields _time, universal_command, action_actor, shadow_mode_state, job, action_status, action_taken
| sort desc _time
```

**Expected:** one row per applied change, with `action_taken` showing the before and after. `!SOCFWHealthCheck` reads the same override and grades **Configuration (SOCFWConfig)**, **Customer values**, the **JOB:** rows, **Auto Triage settings** and the assignment roster from it.

## 5. What it feeds

| Surface | What you see |
|---|---|
| `!SOCFWHealthCheck` | Configuration, customer values, jobs, triage, assignment and emergency sections are all read through this command's status |
| Dataset `xsiam_socfw_ir_execution_raw` | `config_change` rows: a dated, attributable history of every switch flipped on the tenant |
| List `SOCFWTenantConfig` | The single place a customer's framework choices live |
| Universal command | Reads the override on every call, so a change here is live on the next action |

---

Verified against **soc-optimization-unified** source on `main` (newer than 3.33.2) (`SOCFWConfig` arguments and row writer) · Tenant run: **2026-11-03** · Internal mapping: Notion, Capability Reference row *Tenant configuration CLI*
