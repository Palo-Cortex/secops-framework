# Entry Points

An entry point is the playbook that starts one lifecycle on an issue. It names the lifecycle, runs the framework's Foundation chain, and then hands the issue to that lifecycle's own steps.

## The entry points today

| Lifecycle | Entry point | Where it comes from |
|---|---|---|
| NIST IR AI | `EP_IR_NIST - AI` | Not in a pack: povkit installs it with the lifecycle's AI prompts, because it carries `aiTask` tasks bound to prompts on one tenant. See [AI Entry Point](../soc-framework-nist-ir-ai/entry-point.md) |

An automation rule on the tenant decides which issues an entry point runs on. The rule is created by hand at install; pointing it at another playbook, or removing it, is the rollback.

## What goes inside one

An entry point is a short, fixed sequence:

1. Stamp the lifecycle (`SOCFramework.lifecycle`, `SOCFramework.lifecycle_version`), so every row the issue writes says which lifecycle produced it.
2. Call `Foundation - Upon Trigger V3` ([Upon Trigger](upon-trigger.md)).
3. Run the lifecycle's own steps, which read only `SOCFramework.*`.
4. End with a `Done` task.

It holds no vendor branches and no copies of framework logic. Product categories come from `SOCProductCategoryMap_V3`, field mapping from the lifecycle's normalize map, and whether an action runs for real from the action registry and the tenant override.

## Why the entry point is named for its lifecycle

The framework is built so that more than one lifecycle can run on it, each sharing the Foundation chain and the actions. A named entry point keeps that clean in two places:

- **On the tenant:** the automation rule and the layout rules match on the playbook, so each lifecycle's issues get its own handling.
- **In the dataset:** every row carries the lifecycle, so a dashboard or a query can tell which lifecycle ran without inferring it from the actions.

## Adding a lifecycle

1. Create a pack for it under `Packs/`, with its own normalize, enrichment, profile and phase-contract lists.
2. Add an `EP_*` playbook that follows the four steps above.
3. Add the lifecycle's phase steps, calling framework actions through the universal command.
4. Point an automation rule at the new entry point, and a layout rule at its layout.

`soc-optimization-unified` does not change to add a lifecycle; that is the point of the split. Read [Contributing](../contributing/index.md) for the gate every new pack goes through.
