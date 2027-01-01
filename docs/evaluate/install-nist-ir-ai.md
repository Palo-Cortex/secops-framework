---
title: "Install NIST IR AI"
---

# Install NIST IR AI

Add the NIST IR AI lifecycle on top of an installed framework: one pack through the Package Manager, two AI Prompts created by hand, two playbooks uploaded by hand and bound to those prompts, an automation rule, and a scheduled job. About 45 minutes. Until the last two steps the lifecycle is installed and inert.

## Before you start

- The framework is installed and `!SOCFWHealthCheck` reports no `FAIL` (see [Install the SOC Framework](install.md)).
- AI Prompts are available on this tenant: Investigation & Response → Automation → **AI Prompts** exists and you can create one.
- At least one evaluation data source is connected and its issues carry a category in `SOCProductCategoryMap_V3`. An uncategorised source falls through to `generic` and the assessment has nothing to read.
- You can upload playbooks through the UI.

Three parts of this lifecycle cannot ship in a pack: AI Prompts are created in the UI, the two playbooks that call them carry an `aiTaskId` that only resolves on the tenant it was created on, and a dashboard a pack installs can never be updated by it. Steps 2 to 4 exist for that reason, and step 4 repeats after every pack upgrade.

## 1. Install the pack

From the Playground:

```
!SOCFWPackManager action=apply pack_id=soc-framework-nist-ir-ai
```

This delivers the scripts, the two issue layouts and their two layout rules, the case layout and its case layout rule, the lists, the two case JOB playbooks, and the `SOC Case Analysis` and `SOC Case Response` job definitions (both installed off). Confirm the scripts landed: Settings → Automations should list `SOCFWCollectIntel`, `SOCFWRenderAssessment`, `SOCFWPromoteAssessment`, `SOCFWAssessmentDecisions`, `SOCFWCloseDecision`, `SOCFWCaseIterationSetup`, `SOCFWCaseVerdictReport`, `SOCFWCaseResponse` and `SOCFWCaseContractWrite`.

## 2. Create the two AI Prompts

Investigation & Response → Automation → **AI Prompts** → new prompt. Name each exactly as shown; the playbook tasks carry the same names, which is what makes step 4 unambiguous. The body and the input bindings of each prompt come from the prompt master distributed with the lifecycle (Palo Alto Networks internal; not published in this repository); paste the body verbatim and bind every input it lists. If a value on this page and the prompt master disagree, the master wins.

| Setting | `SOCFWIssueAssessment` | `SOCFWCaseAnalysis` |
|---|---|---|
| Model | Flash tier | Thinking tier |
| Temperature | `0` | `0` |
| Max output tokens | `16000` | `16000` |
| Timeout | `120s` | `120s` |
| Output context path | `Assessment.AI` | `Analysis.AI` |
| Use structured output | off | off |

Every `SOCFWIssueAssessment` input is bound through `SetIfEmpty` with default `no content`, so the model sees a value it can read rather than a missing variable. Every `SOCFWCaseAnalysis` input is bound to `CaseIter.*`, never to `inputs.Case.*`, which accumulates across iterations and produces duplicate verdicts.

> Do not lower the token ceilings. A reply that exceeds the ceiling is cut mid-string and arrives as unparseable JSON; both prompts have truncated at lower settings, and on the Thinking tier the model's reasoning draws on the same budget as its output. 16000 is the default for both. Structured output stays off because the schema is described in the prompt body.

## 3. Install the two playbooks and the dashboards

They carry `aiTask` tasks, so they are not in the pack. They are distributed with the lifecycle's AI content (Palo Alto Networks internal; not published in this repository) and installed with povkit: `povkit install <name>` with the NIST IR AI use case uploads them in this order:

1. `SOC Case Analysis Phase`
2. `EP_IR_NIST - AI`

Order matters: `JOB - SOC Case Analysis`, installed with the pack, resolves `SOC Case Analysis Phase` as its sub-playbook.

The four dashboards are not in the pack either. A pack can install a dashboard but cannot update or remove it afterwards, so they are distributed with the lifecycle's content and added through the dashboards API by the same `povkit install <name>`, which also updates them in place when they change: `NIST IR - Value Driver Metrics`, `NIST IR - Value Metrics`, `NIST IR - Value Metrics Shadow Mode` and `NIST IR - Mitigation Check`.

A dashboard added through the API is Restricted, private to whoever it is shared with. Open each one to the SOC once: Dashboards & Reports → Dashboard Manager, right-click the dashboard, **Share** (or **Manage Access**), set **General access** to **Public**, **Save**. The tenant keeps the setting through later updates.

**Expected:** the Dashboard Manager lists the four dashboards with Access `Public`.

A tenant that installed `soc-framework-nist-ir-ai` 1.8.3 or earlier also has three older dashboards named `NIST IR AI - …`, which that version of the pack installed. They stay as first installed until the pack is uninstalled.

## 4. Bind each aiTask to its prompt

The uploaded playbooks point at prompt ids from another tenant. Open each, select the task, choose the prompt created in step 2, save.

| Playbook | aiTask | Prompt |
|---|---|---|
| `EP_IR_NIST - AI` | the task named `SOCFWIssueAssessment` (id `9002` in the current file) | `SOCFWIssueAssessment` |
| `SOC Case Analysis Phase` | the task named `AI Case Analysis` (id `10` in the current file) | `SOCFWCaseAnalysis` |

Find the task by its name, not its number. Each playbook has exactly one aiTask, and its name matches the prompt it binds to; the numeric id can change when a playbook is re-exported. The task shows the prompt name once bound. Run `povkit install <name>` again after each release to bring both playbooks up to date; it keeps the binding when it updates a playbook. A playbook uploaded by hand loses its binding. The symptom of a lost binding is a playbook that completes with no verdict.

## 5. Create the automation rule

Investigation & Response → Automation → **Automation Rules**. Four platform behaviours shape how this rule is placed: rules run in order and only the first match runs for each issue; a manually created rule lands at the bottom of the table, below every recommended rule, so move it above any enrichment rule whose conditions overlap it; rules fire on initial ingestion only, so a later severity change or enrichment never re-triggers; and legacy XDR 3.x rules under **XDR Automation** still fire and do not appear in this table.

The rule, name `NIST IR (800-61)`:

```
WHEN  issue is created
IF    ( issue domain = Security
        AND observation time in last 24H
        AND starred = True )
   OR ( severity in (Medium, High, Critical)
        AND issue domain = Security
        AND observation time in last 24H )
THEN  EP_IR_NIST - AI
```

Two branches, each for a reason:

| Branch | Why |
|---|---|
| Starred | A person or the starring policy flagged the issue, at any severity. The way in for a Low detection that needs assessment one issue at a time. |
| Severity | Medium and above is the fidelity signal. Unstarred Low issues, including platform analytics, reach the lifecycle through the case they group into, where Case Analysis judges them with the rest of the case. |

A third branch on detection method (XDR Analytics BIOC, XDR BIOC, XDR IOC, XDR Analytics, XDR Agent) admits Low platform analytics one issue at a time. Add it only on a tenant whose playbook starts per hour stay well under its throughput with the branch in place, and remove it when a new data source raises the volume (see below).

Two conditions need a decision per tenant:

- **`observation time in last 24H`** on every branch is a guard against a platform re-run that processes issues back in time and starts the playbook against a whole backlog. It is a rare failure with a large blast radius, so it is cheap insurance, and it stays in. It also means a scenario replay must stamp events with the current time: a replay that carries the original event timestamps never matches this rule and nothing enters the lifecycle. The framework's replay tooling is being updated to send current timestamps; until a replay does, drop the bound on an evaluation tenant and put it back before handover.
- **`name doesn't contain "Spam Bot Traffic"`** belongs on the detection-method branch, if you add it, on a tenant ingesting Check Point natively: a defect in that ingestion makes one detector most of the analytics volume.

Size the rule on this tenant before saving it:

```
config timeframe = 30d
| dataset = issues
| filter xdm.issue.domain = "SECURITY"
| comp count() as issues by xdm.issue.detection.method, xdm.issue.severity
| sort desc issues
```

The platform applies its own floor underneath any rule. Automation rules act on Medium and higher severity issues, on Low severity Analytic issues (`MAGNIFIER` in the `issues` dataset), and on Low severity ABIOC issues (`ANALYTICS_BIOC`) tagged Identity or Cloud. A Low issue raised by a correlation rule never starts a playbook, however the rule is written.

The vendor packs work within that floor. Each pack's schema page carries its exact rule:

| Vendor rule | Drops | Raises Low to Medium when |
|---|---|---|
| CrowdStrike Falcon | Informational detections left after the raise | Low or Informational, and the tactic is Execution, Command and Control, Credential Access, Lateral Movement or Discovery, or CrowdStrike's own triage calls it a true positive (never one it calls a false positive) |
| CrowdStrike Falcon Identity Protection | Informational detections left after the raise | Low, and the tactic is one of the five above |
| CrowdStrike Falcon SaaS | Informational detections | never |
| Microsoft Graph: Defender Endpoint, Defender for Identity, Defender for Cloud, Defender for Cloud Apps, Entra ID Protection, Purview DLP | Informational alerts | Low, and the tactic is one of the five above or Persistence |

A raised issue says so at the end of its description (`severity raised by SOCFW`).

If a Low issue you expected is missing from the lifecycle, check its detection method and category before touching the rule. An analyst who thinks a Low issue matters can start the lifecycle on it by hand: the **Run lifecycle** button on `NIST IR Default Issue Layout` (`SOCFWRunLifecycle`) starts the entry playbook named by the `Lifecycle` entry in `SOCOptimizationConfig_V3`, `EP_IR_NIST - AI` when unset, and leaves an issue already on that playbook alone.

Keep the rule under the tenant's playbook throughput. Each matching issue starts its own run, and runs above what the tenant processes per hour wait in a queue, delaying every issue behind them. Volume grows without warning when a data source is connected: a new identity source fires new-baseline analytics (new country, new operating system) for every user until profiles settle. With the detection-method branch in place, every one of those Low Analytic issues starts its own run. After connecting a source, watch how many issues actually start the playbook each hour:

```
dataset = issues
| filter timestamp_diff(current_time(), _insert_time, "HOUR") <= 24
| filter playbook_run_status != null
| bin _insert_time span = 1h
| comp count() as issues_with_playbook by _insert_time
| sort asc _insert_time
```

If that count stays above the tenant's throughput, remove the detection-method branch if you added it, and check what else drives the count. See [The playbook queue is backing up](../support/queue-backlog.md).

## 6. Turn on the Case Analysis job

The job ships off. The thresholds it reads are the `Case Analysis JOB` block of `SOCOptimizationConfig_V3`; the shipped values are fine for an evaluation.

```
!SOCFWConfig command=job job="SOC Case Analysis" value=on owner=<email> apply=yes
```

It runs every 10 minutes with *trigger new instance while running* off. Keep the interval clear of run time; overlapping runs repeat work.

## 7. Verify

The automation rule is set by hand. The layout rules install with the pack, but the framework cannot inspect either today, so `!SOCFWHealthCheck` says nothing about them. Steps 1 to 3 are the only checks for those settings.

1. Open both uploaded playbooks: no missing-component warning, and the two tasks show their prompt names.
2. Run `EP_IR_NIST - AI` on one issue from the Playbooks page. The issue's War Room shows the rendered verdict, and context holds `Assessment.AI`.
3. Open the issue: the layout shows the **Assessment** tab with the verdict, the containment and feedback buttons, and the **Context** tab. If the Assessment section is missing, the layout rules did not install; re-upload the whole pack zipped, since a layout rule cannot be uploaded on its own. Open the issue's case: the **Case Analysis** tab is there, with its verdict, response plan and scope sections empty until case analysis has run, and the **Run Response Plan** button.
4. Query the execution dataset:

```
config timeframe = 1h
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type in ("ai_reasoning", "ai_close_decision", "elevate_decision", "emergency_decision")
| fields _time, event_type, execution_mode
| sort desc _time
```

**Expected:** an `ai_reasoning` row for the issue, and one decision row each from close, elevate and emergency, all `execution_mode = shadow` in evaluation mode. `!SOCFWHealthCheck` shows **JOB: SOC Case Analysis** on with your owner, and **JOB: SOC Case Response** off (it ships off; `!SOCFWConfig command=job job="SOC Case Response" value=on apply=yes` turns it on).

## Next

- **Run a scenario** — replay a known attack and watch the assessment, the case verdict and the shadowed containment.
- **Read the dashboards** — `NIST IR - Value Driver Metrics`, `NIST IR - Value Metrics` and `NIST IR - Value Metrics Shadow Mode`.
- **Check before turning a response mode on** — `NIST IR - Mitigation Check` lists each mitigation that ran and each that would have run, with who asked, the product and the result.
- **Take NIST IR AI live** (Deploy to production) — close decision, elevate and emergency response, one actor and one action at a time.

---

Verified against **soc-framework-nist-ir-ai 1.10.0** and the AI playbooks' source · Tenant run: **pending** · Internal mapping: Notion, Evaluate track › AI layer
