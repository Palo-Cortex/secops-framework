# Value Metrics

What the framework records about every action and decision, and how the lifecycle's dashboards turn those rows into time-to-detect, time-to-investigate, time-to-contain and analyst time saved.

## One dataset

Every framework action, decision and job writes rows to `xsiam_socfw_ir_execution_raw`. Each row has an `event_type`: `command` for an action run through the universal command, and one type per decision or job (`ai_reasoning`, `ai_close_decision`, `elevate_decision`, `emergency_decision`, `auto_triage`, `case_analysis` and others). A `command` row carries, among others:

| Field | What it holds |
|---|---|
| `universal_command`, `vendor`, `vendor_command` | The framework action, and the vendor and command that served it |
| `action_actor` | Who asked: `analyst`, `automation`, `ai` or `issue_emergency` |
| `execution_mode` | `shadow` or `production` |
| `action_status`, `has_error`, `error_message` | What happened, including `simulated`, `no_instance` and `failed` |
| `action_time_minutes`, `action_time_category` | The analyst minutes the action stands for, and its category, from `SOCActionTimeMap_V3` |
| `lifecycle` | The lifecycle that called the action |

Because every row carries `execution_mode`, any measure can be split into what would have happened and what did. Every row type, and how to query it for troubleshooting and for measuring the AI, is on [The Execution Dataset](../soc-optimization-unified/execution-dataset.md).

## Analyst minutes

`SOCActionTimeMap_V3` gives every action a category and the minutes a person would spend doing it by hand. The universal command writes both onto each row as it runs; a tenant value set with `!setValueTags` wins over the shipped one. Every action in `SOCFrameworkActions_V3` has an entry, and an Auto Triage close carries the value of `soc-auto-triage-close`.

Minutes are credited only for work that happened or would have happened: a failed call, or a simulated call with no enabled instance on the tenant (`no_instance`), records 0. The value is the sum across the issue volume, read from the tenant's own rows; the framework ships no typical figure.

## The dashboards that read it

| Dashboard | Comes from | What it reads |
|---|---|---|
| `NIST IR - Value Driver Metrics`, `NIST IR - Value Metrics` | The NIST IR AI lifecycle, added and updated through the dashboards API by povkit | Production rows |
| `NIST IR - Value Metrics Shadow Mode` | Same | Shadow rows only |
| `SOCFW Framework Health - Command Errors` | `soc-optimization-unified` | Command error rate, failed commands, minutes credited to failures, failure reasons, write failures |

The lifecycle's dashboards measure the lifecycle, using the framework's rows:

| Measure | From | To |
|---|---|---|
| MTTD | The issue's observation time (the point product's detection time) | The issue being created, for issues the lifecycle assessed |
| MTTI | The issue being created | The lifecycle's verdict (the `ai_close_decision` row) |
| MTTC | The issue being created | The first `containment` row in the dashboard's mode; plan rows are not counted |
| Time saved | | The sum of `action_time_minutes` on `command` rows with `has_error = false`, by category |

The issue-created time comes from `playbook_runs` (`issue_create_time`). MTTI and MTTC leave out an issue whose verdict or first containment came a day or more after it was created, so a rerun on an old issue does not count. Value widgets read the last 30 days and the two open-case tiles the last 7. A single-number tile with nothing in its window reads 0. The time-saved widgets count one row per issue, run, action and vendor command, so a run that takes several actions through one vendor command counts each.

The dashboards also show cases eradicated and recovered, alerts by source, ingestion lag and cases auto-triaged.

## Why not the platform's playbook metrics

XSIAM records how long every playbook run takes, and the framework leaves that to the platform. Playbook duration does not say which action ran, which actor asked, or whether it ran in shadow, and those are what the value measures need. The platform's playbook metrics stay the place to find a slow playbook.

## Check that rows are arriving

```
config timeframe = 24h
| dataset = xsiam_socfw_ir_execution_raw
| comp count() as rows by event_type, execution_mode
```

**Expected:** `command` rows in the mode each action is set to, plus a row type for each decision and job that is running. An empty dataset means the dataset writer instance is missing or the lifecycle is not running, and every dashboard will read empty or 0.

Related: [Shadow Mode](../soc-optimization-unified/shadow-mode.md) · [NIST IR AI](../soc-framework-nist-ir-ai/nist-ir-ai.md)
