# XQL practices for rules

What a correlation rule's XQL has to look like before it merges, and how the gate checks it. The practices are Palo Alto Networks' own: [XQL Query Best Practices](https://cortex-docs.paloaltonetworks.com/cortex-xsiam/reference-and-developer-docs/cortex-agentix-xql/build-xql-queries/how-to-build-xql-queries/xql-query-best-practices). This page says which of them apply to a rule and what the gate does about each; read the Palo page for the reasons.

A rule runs again and again, on a schedule or on every event, so an order that would be a small waste in a one-off query is paid for on every run.

## The checklist

Every new or changed rule follows it. Rules already in the repo are brought up to it when they are next changed for another reason.

| # | Practice | Checked by |
|---|---|---|
| 1 | The first stage after `dataset` is a `filter` on dataset columns (product, status, severity). No `alter` comes before it, including the vendor and product constants | Gate |
| 2 | A filter compares a dataset column directly (`=`, `!=`, `in`, `not in`). A function around the column runs on every row; if the filter needs one, the contract says why in a `#` comment | Gate |
| 3 | A filter that can run before JSON parsing or regex does | Review |
| 4 | A JSON array or `to_json_string` value is computed once in an `alter` and reused | Gate |
| 5 | A scheduled rule does not `dedup` before it has reduced its rows and columns | Gate |
| 6 | No `config case_sensitive`, no `search` stage, no `fields *` | Gate (`config`); the platform rejects `search` in a rule |
| 7 | A real-time rule uses only functions already proven in a real-time rule, and a change to one is proven by a value on a new issue, never by a query | Tenant test |
| 8 | Every rule comes from a contract in `schemas/vendors`. An emitted rule is never edited by hand | Gate |

## What the gate checks

`tools/check_rule_xql_practices.py` runs in `check_contribution.py` after the correlation rule preflight, for each pack in the change.

| Finding | What it means | Fix, in the contract |
|---|---|---|
| `alter-before-filter` | An `alter` runs before the first `filter`, or the rule has no filter | Move the gate filters to the top of `pre_alter`, above the vendor and product line |
| `function-on-raw-column-in-filter` | A filter calls a function on a dataset column, such as `lowercase(severity_name) != "informational"` | Compare the raw value (`not in ("Informational", "informational")`), or keep the function and say why |
| `repeated-extraction` | The same `json_extract*` or `to_json_string` call appears three or more times | Assign it once in an `alter` and use the column |
| `dedup-before-fields` | `dedup` runs before any `fields` stage | Put `fields` and the filters first, `dedup` last |
| `config-case-sensitive` | The query starts with `config case_sensitive` | Remove it; it has also failed pack installs |
| `no-contract` | No contract names the rule | Write the contract and emit the rule from it |

Commented-out XQL, such as the identity block a rule ships switched off, is not read.

### It only fails what the change made worse

The rules on `main` do not all meet the checklist, so the check compares each changed rule with its version on the base branch:

- For every finding, the count may stay the same or go down. It may not go up.
- A new rule must have no findings.
- A rule the change does not touch is not checked.

To see every rule's findings:

```
python3 tools/check_rule_xql_practices.py --all
```

## Clean-up and behaviour changes stay apart

Bringing a rule up to the checklist is a refactor: the rule must raise the same issues with the same field values afterwards. Follow [Refactoring and keeping it lean](refactoring.md):

1. Pin the rule with a test (`tools/test_<vendor>_rule.py`) before changing it.
2. One practice per commit: change the contract, validate, emit, gate.
3. Run the old and the new query over the same time window and compare the rows and every mapped column.
4. A behaviour change goes in its own pull request, after the clean-up.

Do not clean up a rule while it is the subject of an open platform support case; change one thing at a time.

## Measure before optimising

Do not rework a rule for speed without a before and an after. The Query Center, and the `xql_query_center_history` dataset behind it, record each scheduled rule run:

```
config timeframe = 7d
| dataset = xql_query_center_history
| filter xql_query_source = "correlation"
| comp count() as runs, avg(execution_duration_secs) as avg_secs, max(execution_duration_secs) as max_secs, avg(cpu_compute_time) as avg_cpu by xql_query_source_name, status
| sort desc runs
```

What it can and cannot tell you:

- Scheduled rules only. A real-time rule has no rows.
- `execution_duration_secs` and `cpu_compute_time` are filled; compute units are not recorded for rule runs.
- Duration is mostly platform overhead: on the lab tenant where this was measured, a one-line rule and a long one took about the same time. Compare `cpu_compute_time`.
- A `status` other than `STATUS_040_OK` is a run that failed or was retried, which is worth reading before anything else.

## Not decided

An early `fields` stage, listing only the columns the rule reads, is the Palo page's first recommendation. It is not on the checklist yet: a column missed from the list is a blank issue field with no error, and the gain has not been measured on a rule here. Do not add one to a vendor rule until it is.
