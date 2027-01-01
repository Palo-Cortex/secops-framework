---
title: "Call a framework action from your playbook"
---

# Call a framework action from your playbook

To isolate a host, disable a user, block a domain or star a case from your own playbook, add one task that runs `SOCCommandWrapper` with the action's name, instead of calling the vendor's command. The task works whichever vendor the tenant uses, can run in Shadow Mode, and records what it did where the dashboards and the health checks read it.

## What one task gets you that a vendor command does not

| You get | Because |
|---|---|
| The same playbook on every tenant | The command picks the vendor for this issue from lists, so CrowdStrike, Defender and Cortex XDR tenants run the same task |
| A safe evaluation | The action can run in Shadow Mode: it says what it would do, to which target, and changes nothing |
| Production cutover with no playbook edit | Taking the action live is a setting (`!SOCFWConfig command=shadow`, or a deployment mode) |
| Time saved on the dashboards | Every call writes a `command` row with the analyst minutes the action stands for |
| Failures you can find | Failed calls show on the framework health dashboard and in `!SOCFWHealthCheck` |
| The tenant's own response choices | The responding product named with `!SOCFWConfig command=respond_with`, and the instance named with `!SOCFWConfig command=set`, apply |

A vendor command called directly gets none of these: it runs live, on one vendor, and leaves no row.

## Before you start

- `soc-optimization-unified` is installed and the execution dataset writer is set up ([Install the SOC Framework](../evaluate/install.md)).
- The action you need is in the action registry `SOCFrameworkActions_V3`. It holds, among others, `soc-isolate-endpoint`, `soc-disable-user`, `soc-reset-password`, `soc-revoke-tokens`, `soc-clear-sessions`, `soc-quarantine-email`, `soc-retract-email`, `soc-block-sender`, `soc-block-domain`, `soc-block-network-indicator`, `soc-kill-process`, `soc-star-case`, `soc-raise-case-severity` and the `soc-enrich-*` lookups. Read the list on the tenant for the rest.
- Foundation has run on the issue (`Foundation - Upon Trigger V3`), so `SOCFramework.Artifacts.*` holds the user, host or indicator the action needs. An entry playbook runs it first.

## Steps

1. In your playbook, add a task that runs the script `SOCCommandWrapper`.
2. Set `action` to the action's name, for example `soc-isolate-endpoint`.
3. Set `Action_Actor` to who is acting:

    | `Action_Actor` | Use it when |
    |---|---|
    | `automation` | The playbook acts on its own |
    | `ai` | The playbook acts on an AI verdict |
    | `analyst` | A person started this, from a button or by hand. This is the default, so set the actor in any automated playbook |

    Shadow Mode is decided per action and per actor, so the actor decides whether the call runs for real.

4. Leave `target` empty to act on the issue's own artifacts. Set it only to name something else, for example a domain for `soc-block-domain`; separate several with commas.
5. Leave the other arguments at their defaults. The `shadow_mode` argument is ignored: the action registry and the tenant override decide.
6. Read the result from `SOCFramework.ActionOutput` (`success`, `command_executed`) and from the vendor's own context (`DBotScore`, `Endpoint` and so on). The command writes no copy of the vendor's result under a key of its own.

If the call fails, a read-only action (an enrichment or lookup) returns a warning so the playbook goes on without that result; an action that changes something stops the playbook, so a failed isolate is never read as one that ran.

## Verify

Run the playbook on one issue, then:

```
config timeframe = 1h
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "command" and universal_command = "soc-isolate-endpoint"
| fields _time, incident_id, action_actor, vendor, vendor_command, execution_mode, action_status, action_time_minutes
| sort desc _time
```

**Expected:** one row for the call, with your actor, the vendor the tenant uses, and `execution_mode = shadow` until the action is taken live for that actor. The War Room shows what the action did or would have done.

## If the action you need is not in the registry

Add it to `SOCFrameworkActions_V3` in the framework pack, with a response for each vendor and its shadow flags, and an entry in `SOCActionTimeMap_V3` for its minutes; the gate checks the vendor command and its arguments (`check_action_args.py`). See [Contributing](../contributing/index.md). That one row then serves every playbook and every tenant, which is what a direct vendor call can never do.

Related: [Universal Command](../soc-optimization-unified/universal-command.md) · [Shadow Mode](../soc-optimization-unified/shadow-mode.md) · [The execution dataset](../soc-optimization-unified/execution-dataset.md)
