# Universal Command and Shadow Mode

Why every framework action runs through one command, and why whether it runs for real is decided per action and per actor. For the switches and the steps, read the Reference pages: [Universal Command](../soc-optimization-unified/universal-command.md), [Shadow Mode](../soc-optimization-unified/shadow-mode.md) and [Deployment Modes](../soc-optimization-unified/deployment-modes.md).

## One command between the request and the vendor

A playbook, a layout button or a job never calls a vendor directly. It names a framework action, such as `soc-isolate-endpoint` or `soc-revoke-tokens`, and the universal command (`SOCCommandWrapper`) does the rest: it picks the vendor for this issue from lists, decides whether the action runs for real, runs or simulates it, and writes one row to `xsiam_socfw_ir_execution_raw`.

Three things follow from putting one command in that position:

- **Vendor-independent content.** The same playbook or button works whether the tenant isolates hosts with Cortex XDR, CrowdStrike or Defender. Swapping a vendor is a list change, never a playbook change.
- **One record of every action.** Every call writes the same row, shadowed or live, so the dashboards and the audit trail read one dataset.
- **One place to hold an action back.** Shadow Mode lives in the command, so nothing that calls it can get around it.

## Shadow Mode: would have run, against did run

A changing action in Shadow Mode prints what it would have done and against which target, and writes its row with `execution_mode = shadow`, without calling the vendor. Read-only actions, such as enrichment, always run. An unreadable flag means simulated.

This is what lets a tenant run the whole lifecycle on real issues from the first day. The rows show which actions would have fired, on which assets, how often and how fast, before anything in the environment changes.

## Why per action and per actor

The flag is set for each action, and within an action for each actor that can call it:

| Actor | Who calls the action |
|---|---|
| `analyst` | A person, from a layout button |
| `automation` | A playbook or job acting on its own, such as starring or assignment |
| `ai` | A lifecycle decision made from an AI verdict, such as closing an issue |
| `issue_emergency` | Emergency response acting on one issue before the case is analysed |

One flag per action would force a choice between letting an analyst isolate a host now and keeping automation from doing the same thing unattended. Per actor, both are true at once, and the move to production happens one action and one actor at a time.

## How a tenant moves to production

Nothing about the move changes a playbook. Each step is a setting written to the tenant override `SOCFWTenantConfig` with `!SOCFWConfig`, so it survives pack upgrades and is recorded as a `config_change` row. The usual order is a deployment mode at a time:

1. `pov`: everything that changes something is in shadow except starring, assignment and the AI close of benign issues.
2. `star_and_triage`, then `contain_identity_and_hosts`, then `contain_all`, each as the customer approves what the shadow rows showed.
3. `contain_by_analysts`, at any point, to let analysts' Contain and Undo Containment buttons act for real without changing what automation does.

Edit the shipped lists only if you want the change gone on the next upgrade; a customer's choices go through `!SOCFWConfig`.

## Reading the two side by side

Every row carries `execution_mode`, so any measure can be split into shadow and production. The lifecycle's dashboards do this: `NIST IR - Value Metrics Shadow Mode` reads only shadow rows, and `NIST IR - Value Metrics` and `NIST IR - Value Driver Metrics` read production rows. See [Value metrics](value-metrics.md).
