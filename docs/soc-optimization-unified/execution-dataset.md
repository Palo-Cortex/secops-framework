---
title: "The Execution Dataset"
---

# The Execution Dataset

`xsiam_socfw_ir_execution_raw` is where the framework and its lifecycle write down everything they do: every action, every AI verdict, every decision and every job run, one row each, shadowed or live. It is what the value dashboards read, how you measure the AI's reasoning, and the first place to look when something did not happen.

## 1. What it holds

Every row has an `event_type`. Most also carry `incident_id` or `case_id`, `lifecycle`, `phase`, `action_actor` and `execution_mode`.

| `event_type` | Written by | One row per | Read it for |
|---|---|---|---|
| `command` | `SOCCommandWrapper` | Framework action run, shadowed or live | What was done or would have been, by which vendor, and whether it failed (`vendor`, `vendor_command`, `action_status`, `has_error`, `error_message`, `action_time_minutes`) |
| `config_change` | `SOCFWConfig` | Applied tenant setting | Who changed a switch, a job or a mode, and when |
| `ai_reasoning` | `SOCFWPromoteAssessment` | Issue assessment | The AI's verdict on an issue: `verdict`, `confidence`, `exposure`, `already_contained`, `escalate_recommended`, `closure_recommended`, `closure_confidence`, the `story` and `closure_blockers` that explain it, and the reply's size (`prompt_output_bytes`, `prompt_output_tokens_est`) |
| `ai_feedback` | `SOCFWAssessmentFeedback` | Analyst press of Correct, Wrong or Missing context | Whether analysts agree with the AI (`feedback`, `feedback_axis`, `feedback_note`, with the verdict as it stood) |
| `ai_close_decision` | `SOCFWCloseDecision` | Issue assessed | Whether the AI would close the issue and whether it did (`would_close`, `did_close`, `decision_reason`) |
| `elevate_decision`, `emergency_decision` | `SOCFWElevateCase`, `SOCFWEmergencyResponse` | Issue assessed | Whether the case was starred or raised, or emergency response acted, and why not (`status`, `decision_reason`) |
| `close_without_assessment` | `SOCFWCloseWithoutAssessment` | Issue matching a close reason | Report-mailbox closes, and clicks that were still assessed |
| `case_analysis_run` | `JOB - SOC Case Analysis` | Job run | What the job selected and skipped, and why (`cases_scanned`, `cases_analysed`, `skipped_*`, `xql_queries`) |
| `case_analysis` | `SOCFWCaseVerdictReport` | Case analysed | The case verdict (`verdict`, `confidence`, `response_recommended`, `reasoning_status`), its size (`issue_count`, `distinct_shapes`) and the prompt's size (`prompt_input_tokens_est`, `prompt_output_tokens_est`) |
| `phase_step`, `case_response` | `SOCFWPhaseExecutor`, `SOCFWCaseResponse` | Response step, and case | What the case response did with each planned step |
| `auto_triage` | `SOCAutoTriageScoreFilter` | Case closed | Auto Triage closes and their minutes |
| `analyst_assignment`, `on_duty_sync` | `SOCFWAnalystSelect`, `SOCFWOnDutySync` | Assignment, and roster sync | Who got a case, and who was on duty |

Two things it does not hold. The token and compute cost of each AI call is platform data, on the tenant's LLM consumption dashboard: the AI task hands back no token count. The `*_tokens_est` fields are estimates, the size in characters divided by four. A `case_analysis` row carries both the prompt's size and the reply's; an `ai_reasoning` row carries only the reply's, because the issue prompt is assembled from its inputs by the platform and its size is not visible to the framework. And how long each playbook ran is in the platform's `playbook_runs` dataset.

A second dataset, `xsiam_socfw_case_ledger_raw`, holds one row per issue with the contract Foundation built for it (`case_ledger`): what the issue's product, shape and fields were when the lifecycle started.

## 2. Use it to troubleshoot

Start with the rows for the issue or case in question. No rows at all means the lifecycle never reached it, or the dataset writer is not working.

**Everything the framework did on one issue:**

```
config timeframe = 7d
| dataset = xsiam_socfw_ir_execution_raw
| filter incident_id = "<issue id>"
| fields _time, event_type, action_actor, universal_command, execution_mode, action_status, decision_reason, verdict
| sort asc _time
```

**Actions that failed, by vendor command:**

```
config timeframe = 24h
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "command" and has_error = true
| comp count() as failures, max(_time) as last_failure by vendor, vendor_command, action_status
| sort desc failures
```

**Why an action ran in shadow, or who turned something on:**

```
config timeframe = 30d
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "config_change"
| fields _time, universal_command, action_actor, action_status, action_taken
| sort desc _time
```

**Why a case got no verdict:** `case_analysis_run` rows say what each job run skipped, and a `case_analysis` row's `reasoning_status` says what happened to the model call. See [A job ran but produced no verdict](../support/no-verdict.md).

## 3. Use it to measure the AI

The rows let you judge the AI on the tenant's own issues, before anything it decides is taken live.

**What the AI concludes, by category:**

```
config timeframe = 30d
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "ai_reasoning"
| comp count() as assessments, avg(prompt_output_tokens_est) as avg_reply_tokens_est by alert_category, verdict, confidence
| sort desc assessments
```

**Whether analysts agree:**

```
config timeframe = 30d
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "ai_feedback"
| comp count() as presses by feedback, feedback_axis, verdict, confidence
| sort desc presses
```

Silence is not agreement: only a pressed button counts.

**What the AI would close, and what held it back:**

```
config timeframe = 30d
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "ai_close_decision"
| comp count() as issues by would_close, did_close, decision_reason
| sort desc issues
```

**How case analysis is going:**

```
config timeframe = 7d
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "case_analysis"
| comp count() as cases, avg(prompt_input_tokens_est) as avg_input_tokens_est by reasoning_status, verdict
| sort desc cases
```

Read a verdict with its `story` and `closure_blockers` on the same row, so a reviewer can check the reasoning without opening the issue. [Issue Assessment](../soc-framework-nist-ir-ai/issue-assessment.md) and [AI Close Decision](../soc-framework-nist-ir-ai/close-decision.md) carry the measurement each decision needs before it is taken live.

## 4. Build on it

Any widget or query can split by `execution_mode`, so the same measure shows what would have happened in shadow and what did in production. The lifecycle's dashboards are built this way; see [Value metrics](../architecture/value-metrics.md). A playbook of your own writes here when its actions go through the universal command; see [Call a framework action from your playbook](../build/call-a-framework-action.md).

## 5. Where the switch lives

| Where | Key | Shipped default | Evaluation | Production |
|---|---|---|---|---|
| Integration instance | `socfw_ir_execution_writer` (SOC Framework Dataset Writer), posting to the execution collector | none; you create it at install | as installed | as installed |
| Integration instance | `socfw_case_ledger_writer`, posting to the case ledger collector | none; you create it at install | as installed | as installed |

The steps are in [Install the SOC Framework](../evaluate/install.md). A writer that fails never stops a playbook; the framework health dashboard counts write failures.

## 6. Verify

```
config timeframe = 24h
| dataset = xsiam_socfw_ir_execution_raw
| comp count() as rows by event_type, execution_mode
| sort desc rows
```

**Expected:** `command` rows, and a row type for each decision and job that ran. An empty result means no writer reached the dataset.

---

Verified against **soc-optimization-unified** and **soc-framework-nist-ir-ai 1.10.0** writer scripts on `main` · Tenant run: **pending**
