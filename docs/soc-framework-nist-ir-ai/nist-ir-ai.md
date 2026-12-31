---
title: "NIST IR AI"
---

# NIST IR AI

NIST IR AI is a lifecycle that runs on the SOC Framework: an AI assessment of every issue at trigger time, an AI analysis of every settled case on a schedule, and three deterministic decisions in between (elevate, emergency response, close) that call framework actions through the universal command. The framework supplies the normalized contract, the actions and the dataset; this lifecycle decides what to ask and when to act.

## 1. What it does

Two scopes: the issue, at trigger time, and the case, on a schedule.

**Issue scope** runs once per issue the automation rule selects. The entry point `EP_IR_NIST - AI` runs the framework's Foundation chain, gathers the reputation and intel the enrichment produced, asks the issue-assessment prompt for a disposition, writes the verdict to the War Room and to `Assessment.*`, then runs three decisions in order: emergency response (contain now if a policy matches), elevate case (star or raise severity), and close decision (close the issue if the closure policy allows). Every decision writes a row whether or not it acted.

**Case scope** runs every 10 minutes as `JOB - SOC Case Analysis`. It selects security cases that have settled, collapses each to its distinct alert shapes and entities with XQL, attaches one representative contract per shape, and hands one payload per case to `SOC Case Analysis Phase`, which asks the case-analysis prompt for a verdict over the whole case. The verdict lands in the case War Room and in `SOCFramework.Analysis.AI`. Where both scopes have run, the case verdict wins. A second job, `JOB - SOC Case Response` (shipped off), runs the response plan the case verdict produced.

Nothing in either scope calls a vendor directly. Every change goes through the universal command, so it is shadowed or live per action and per actor exactly as the framework's switches say.

## 2. How it runs

| Step | Scope | Component | What it writes |
|---|---|---|---|
| Foundation | issue | `Foundation - Upon Trigger V3` (framework) | `SOCFramework.Product.*`, `SOCFramework.Artifacts.*` |
| Collect intel | issue | `SOCFWCollectIntel` | `Assessment.Intel` |
| Issue assessment | issue | aiTask → prompt `SOCFWIssueAssessment` | `Assessment.AI` |
| Promote and render | issue | `SOCFWPromoteAssessment`, `SOCFWRenderAssessment` (run by `SOCFWAssessmentDecisions`) | `Assessment.*`, War Room verdict, `ai_reasoning` row; when the issue's case holds only this issue, the rendered assessment as a note on the case War Room (tag `socfw-case-issue-assessment`), superseded by the first case verdict |
| Emergency response | issue | `SOCFWEmergencyResponse` → framework actions | `emergency_decision` row; `command` rows if it acted |
| Elevate case | issue | `SOCFWElevateCase` → `soc-star-case`, `soc-raise-case-severity` | `elevate_decision` row |
| Close decision | issue | `SOCFWCloseDecision` → `soc-close-issue` | `ai_close_decision` row |
| Case selection and collapse | case | `JOB - SOC Case Analysis`: `SOCFWCaseSelect`, `SOCFWBuildCasePayload`, `SOCFWFetchShapeContracts` | `case_analysis_run` row |
| Case analysis | case | `SOC Case Analysis Phase`: `SOCFWCaseIterationSetup`, aiTask → prompt `SOCFWCaseAnalysis`, `SOCFWCaseVerdictReport`, `SOCFWCaseContractWrite` | `SOCFramework.Analysis.AI`, case War Room verdict as a note (tag `socfw-case-verdict`), `case_analysis` row |
| Case response | case | `JOB - SOC Case Response` (shipped off): `SOCFWCaseResponse` → `SOCFWPhaseExecutor` → framework actions, inside the issue that evidences each step | `phase_step` row per step that is new or changed, `case_response` row per case, `command` rows for steps that dispatched |

Three details of the case analysis step, because they explain what an analyst sees:

- `SOCFWCaseIterationSetup` adds the XSIAM risk score of up to five users and five hosts to the payload as `entity_risk`. Where the tenant gives no score it says `unavailable`, which the prompt never reads as low risk.
- The verdict is read only from this case's own aiTask entry. An answer to a prompt that carried no evidence, or another case's, is discarded (`reasoning_status` `empty_evidence` or `wrong_case_evidence`; see [A job ran but produced no verdict](../support/no-verdict.md)).
- A new verdict tags the earlier verdict, or the single-issue note, `socfw-superseded`.

## 3. Framework actions it calls

| Decision | Actions | Shadowed by |
|---|---|---|
| Emergency response | `soc-clear-sessions`, `soc-revoke-tokens`, `soc-isolate-endpoint`, `soc-retract-email`, `soc-block-domain`, `soc-block-network-indicator`, `soc-close-issue-contained`, `soc-star-case`, `soc-raise-case-severity` | each action's `issue_emergency` actor flag |
| Elevate case | `soc-star-case`, `soc-raise-case-severity` | each action's `automation` actor flag |
| Close decision | `soc-close-issue` | `soc-close-issue` for actor `ai` |
| Case analysis, when the verdict or a planned step needs a person | `soc-star-case` | `soc-star-case` for actor `ai` |

The deployment modes set these flags as a bundle: `pov` leaves every emergency action shadowed and lets star and benign close run; `contain_identity_and_hosts` and `contain_all` take emergency actions live in two steps. See [Deployment Modes](../soc-optimization-unified/deployment-modes.md).

## 4. Where the switches live

| What | Where | Shipped default | Evaluation | Production |
|---|---|---|---|---|
| Which issues enter the lifecycle | automation rule → `EP_IR_NIST - AI` | none; the rule is created at install | the two-branch rule on [Install NIST IR AI](../evaluate/install-nist-ir-ai.md) | same, sized on the tenant |
| Case jobs on/off and thresholds | `!SOCFWConfig command=job job="SOC Case Analysis"` and `job="SOC Case Response"`; `!SOCFWConfig command=case` (window, passes, starred cases in or out); `SOCOptimizationConfig_V3 → Case Analysis JOB.fields` | both off; `CaseMinIssues=2`, `CaseMinShapes=1`, `CaseCampaignIssues=20`, `CaseWindowHours=6`, `CaseCases=all` | analysis on, shipped thresholds | on, thresholds tuned to case volume |
| Case response floor and cap | `SOCFrameworkPhasePolicy_V3 → phases.containment` (`min_verdict`, `min_confidence`, `max_actions_per_case`) and `phases.recovery` (`reverse_only_live_actions`) | `malicious`, `medium`, `25`; `true` | shipped | per customer |
| Emergency policies and guards | `SOCFrameworkPhasePolicy_V3 → phases.triage.emergency`; `!SOCFWConfig command=emergency` | `enabled=true`, `containable_roles=[workstation]`, verdict malicious at high confidence | shipped | protect list and roles set for this estate |
| Elevate rules | `SOCFrameworkPhasePolicy_V3 → phases.triage.elevate` | star on malicious at high confidence with `escalate_recommended`; never unstar | shipped | shipped |
| Closure bar | `SOCFWClosurePolicy` | `min_closure_confidence=low`, `require_no_blockers=true` | shipped | per customer |
| Prompt bodies and model settings | the prompt master, distributed with the lifecycle | per master | per master | per master |

## 5. Verify

```
config timeframe = 24h
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type in ("ai_reasoning", "emergency_decision", "elevate_decision", "ai_close_decision", "case_analysis_run", "case_analysis", "phase_step", "case_response")
| comp count() as rows by event_type, execution_mode
```

**Expected:** one `ai_reasoning` row per issue the rule selected, one of each decision row per issue, `case_analysis_run` rows every 10 minutes while the job is on (a run that selects no case still writes one), `case_analysis` rows for cases that cleared the selection thresholds, and `phase_step` and `case_response` rows only while the case response job is on. In `pov` mode the decision rows read `execution_mode = shadow` except star and benign close.

## 6. What it feeds

| Surface | What you see |
|---|---|
| Issue layout `NIST IR Default Issue Layout` | Verdict, story, closure blockers, containment buttons, feedback buttons and export on the Assessment and Context tabs. Both pack layout rules serve it, so every Security issue gets the same layout; the tabs fill once the lifecycle has run |
| Case layout tab `Case Analysis` (`SOCFramework NIST IR AI Case Layout`, served by the `NIST IR AI Case` case layout rule to every Security case) | The case verdict, what needs a person, each planned response step with what happened to it, the scope, and a **Run Response Plan** button that runs the case response on that case under the same shadow and phase policy |
| Dashboards `NIST IR - Value Driver Metrics`, `NIST IR - Value Metrics`, `NIST IR - Value Metrics Shadow Mode` (added and updated through the dashboards API with povkit, not by the pack) | Time to detect, investigate and contain; cases auto-triaged and AI-would-close; analyst minutes returned (the time-saved widgets count only `command` rows with `has_error = false`, and the Shadow Mode dashboard reads only `execution_mode = shadow` rows); shadow against live |
| Dashboard `NIST IR - Mitigation Check` | Each mitigation that ran and each that would have run, with who asked, the product and the result. Read it before turning a response mode on, and again after |
| Dataset `xsiam_socfw_ir_execution_raw` | Every assessment and decision as a row, each carrying the assessment's `story` and `closure_blockers` flattened to one string, joinable to the framework's `command` rows |

---

Verified against **soc-framework-nist-ir-ai 1.10.0**, the AI playbooks and **soc-optimization-unified 3.33.3** source · Tenant run: **pending** · Internal mapping: Notion, AI › Issue Assessment and Case Analysis master pages
