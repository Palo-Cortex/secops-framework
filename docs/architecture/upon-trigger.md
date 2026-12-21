# Upon Trigger

`Foundation - Upon Trigger V3` is the framework's chain of steps that turns a raw issue into the framework's contract. A lifecycle's entry playbook calls it first, before any lifecycle logic runs.

## What starts it

An automation rule on the tenant starts the lifecycle's entry playbook on each issue it selects (for NIST IR AI, `EP_IR_NIST - AI`; see [Entry points](entry-points.md)). The entry playbook stamps which lifecycle is running and then calls `Foundation - Upon Trigger V3` as a sub-playbook. The framework does not start itself: which issues enter is the automation rule's decision, made by hand on each tenant ([Install NIST IR AI](../evaluate/install-nist-ir-ai.md)).

## The steps

One script task per step, in this order:

| Step | Script | What it writes |
|---|---|---|
| Classify product | `SOCFWClassifyProduct` | `SOCFramework.Product.*`: the category (endpoint, email, identity and so on), type and responding vendors for the issue's data source, from `SOCProductCategoryMap_V3` |
| Extract indicators from issue | `extractIndicators` (built in) | Indicators from the issue's fields, for enrichment |
| Normalize from contract | `SOCNormalizeFromList` | `SOCFramework.Artifacts.*`: the issue's user, host, process, email and indicators, mapped from `issue.*` fields by the lifecycle's normalize map |
| Enrich from contract | `SOCEnrichFromList` | The enrichment lanes the lifecycle's enrichment map asks for: reputation lanes (`ip`, `domain`, `file` and so on) run the built-in reputation command, and named lanes run framework actions through the universal command |
| Write case ledger row | `SOCFWCaseLedgerWrite` | One row per issue to `xsiam_socfw_case_ledger_raw`, carrying the contract |
| Case status note | `SOCFWCaseStatusNote` | A "being worked" note on the case |

The normalize and enrichment maps belong to the lifecycle (`SOCFrameworkNormalizeMap_NIST_IR` and `SOCFrameworkEnrichmentMap_NIST_IR` for NIST IR AI). The chain reads the maps of the lifecycle the entry playbook stamped in `SOCFramework.lifecycle`, so the same steps serve any lifecycle.

## What never goes in the chain

- **Lifecycle decisions.** Whether to skip, close, star or contain belongs to the lifecycle that called the chain.
- **Vendor branches.** A step never tests for one vendor. What differs per vendor is a row in a list: the product map, the normalize map, the action registry.
- **Reads of `issue.*` outside it.** Only the Foundation chain reads raw issue fields. Everything after it reads `SOCFramework.*`, which is what keeps a lifecycle working across vendors.
- **Anything that waits for a person.** The chain runs before anyone has looked at the issue.

## Why one chain

Every issue that enters any lifecycle takes the same steps, so when something did not run there is one place to look. Adding a vendor is a list edit, not a new branch, and changing a step changes it for every lifecycle at once.

## Check it on an issue

Open the issue's War Room after the entry playbook has run: one entry per step, in the order above. The case ledger row confirms the contract was written:

```
config timeframe = 1h
| dataset = xsiam_socfw_case_ledger_raw
| sort desc _time
| limit 20
```

Related: [Alert flow](alert-flow.md) · [Entry points](entry-points.md) · [AI Entry Point](../soc-framework-nist-ir-ai/entry-point.md)
