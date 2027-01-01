# AI content — NIST IR issue assessment and case analysis

Two AI steps at different scopes. **Issue assessment** runs once per issue, immediately after Upon Trigger, and decides whether an issue is worth a human's time. **Detection & Analysis** runs once per **case**, on a schedule, instead of once per issue.

Where both have run on the same issue, the case verdict wins — it sees what no single issue can.

**Install this pack only on AI-capable tenants.** It does nothing without its AI Prompts, which are not packageable content items and must be created by hand.

The two AI Prompts the lifecycle binds to are not in this repository: their bodies, input bindings and authoring notes are in the prompt master distributed with the lifecycle (Palo Alto Networks internal; not published in this repository).

Requires `soc-optimization-unified`, which carries the universal command and the configuration list.

## Capabilities

<!-- capabilities:begin -->
<!-- generated from docs/capabilities.yml by tools/generate_capability_catalog.py; edit the yml -->

| Often asked for as | Capability | What it does | Page |
|---|---|---|---|
| Run incident response the NIST 800-61 way. | NIST IR AI | The lifecycle in one picture: issue assessment on every issue, scheduled case analysis, and which framework actions each phase calls. | [NIST IR AI](https://palo-cortex.github.io/secops-framework/soc-framework-nist-ir-ai/nist-ir-ai/) |
| Triage every new alert automatically. | AI Entry Point | Stamps the lifecycle, runs the Foundation chain, collects intel, runs the issue-assessment prompt and renders the verdict; then emergency response, elevate and close by policy. | [AI Entry Point](https://palo-cortex.github.io/secops-framework/soc-framework-nist-ir-ai/entry-point/) |
| Tell the analyst whether an alert is real, and why. | Issue Assessment | Disposition prompt per issue: verdict, confidence, exposure, whether already contained, whether to escalate, whether it may close; promoted into the contract. | [Issue Assessment](https://palo-cortex.github.io/secops-framework/soc-framework-nist-ir-ai/issue-assessment/) |
| Close the benign alerts automatically, but never one a person has picked up. | AI Close Decision | Decides whether the assessment may close the issue; hard guards (starred, assigned, truncated, true positive) and a confidence bar per category. | [AI Close Decision](https://palo-cortex.github.io/secops-framework/soc-framework-nist-ir-ai/close-decision/) |
| Look at the whole incident, not one alert at a time. | Case analysis job | Selects settled cases, collapses each to distinct alert shapes and entities, runs the case-analysis prompt and reports one verdict per case. | page pending |
| One current verdict per case, not a pile of old ones. | Case verdict report | One War Room entry per case tagged socfw-case-verdict; earlier ones marked superseded. | page pending |
| Contain, clean up and recover in the right order across a whole case. | Case response job | `SOC Case Response` (ships off) runs each case's containment, eradication and recovery plans from the Analysis contract, in that order, through the phase executor inside the issue that evidences each step; steps that need a person are recorded as awaiting and never dispatched. Containment is held (`policy_blocked`) when the analysis is below the phase policy's `min_verdict` or `min_confidence`, and past `max_actions_per_case`. Recovery undoes only what was contained, in the mode it ran in (shadow undoes shadow), and waits until the same target's eradication has finished. A run stops taking new work before the script timeout and continues on the next pass; its War Room entry says what it read, what it worked and what is left. | page pending |
| Verdict, evidence and next actions on one screen. | Issue and case layouts | Issue layout with Assessment and Context tabs (assessment, buttons, feedback, work plan, notes, export) and a Case Analysis tab on the case: verdict, what needs a person, each planned response step with what happened to it, the scope, and a Run Response Plan button that runs the case response driver on that case under the same shadow and phase policy. | page pending |
| Let analysts tell us when the AI got it wrong. | Analyst feedback | Correct, wrong or missing-context against the verdict as it stood, with an optional note. | page pending |
| Give analysts a contain button that only offers what works on this tenant. | Containment options from the layout | Lists at click time, whatever the issue's category, the containment actions the universal command would route for it: a link where the routed product has an active instance on the tenant and the issue carries the artifacts, listed without a link and naming the empty context key where it does not. | page pending |
| A printable record of the incident for the report. | War Room export | Exports the issue War Room verbatim to a printable HTML file attached to the issue. | page pending |
| Prove our time to detect and respond improved. | Value Driver and Value Metrics dashboards | MTTD, MTTI, MTTC, cases eradicated and recovered, alerts by source, ingestion lag, cases auto-triaged, time saved by category. Added and updated through the dashboards API with povkit, not by the pack, since a pack can install a dashboard but never update or remove it. | page pending |
| Add our own step to the incident response lifecycle. | Phase contract | Declares per-phase reads, writes and routing for the lifecycle; consumers validate and build rows from it. | page pending |

<!-- capabilities:end -->

## Contents

| Item | What it is |
| --- | --- |
| `EP_IR_NIST - AI` | Entry point. Builds the contract at Upon Trigger, then runs the issue assessment aiTask. **Not in this pack**: installed with povkit (below) |
| `JOB - SOC Case Analysis` | The JOB playbook. Selects cases, collapses them, builds payloads |
| `JOB - SOC Case Response` | The JOB playbook for case response. Runs the containment, eradication and recovery plans from each case's Analysis contract through `SOCFWCaseResponse` |
| `SOC Case Analysis Phase` | Sub-playbook, once per case. **Not in this pack**: installed with povkit (below) |
| `SOCFWCaseResponse` | Runs a case's response plan step by step through the framework executor, so shadowed steps are recorded; writes each phase's contract |
| `SOCFWCaseContractWrite` | Writes a phase's declared contract to the case |
| `SOCFWCollectIntel` | Gathers the reputation context roots, and the roots the enrichment lanes' answers wrote, into one key for the issue prompt |
| `SOCFWAssessmentDecisions` | Acts on `Assessment.AI` in one task: runs `SOCFWPromoteAssessment`, `SOCFWRenderAssessment`, `SOCFWEmergencyResponse`, `SOCFWElevateCase` and `SOCFWCloseDecision` in that order, re-posts each one's War Room entries, and keeps going when one fails. Task timeout 10 minutes, since live containment calls vendor APIs through the universal command |
| `SOCFWPromoteAssessment` | Parses the assessment JSON, promotes the flat fields into `Assessment.*`, writes the `ai_reasoning` row |
| `SOCFWRenderAssessment` | Renders the issue verdict as a War Room entry |
| `SOCFWCloseDecision` | Decides whether the assessment may close the issue and records the decision either way (`ai_close_decision` row); the close itself is the action `soc-close-issue` |
| `SOCFWClosurePolicy` | List: the closure bar the close decision reads (`min_closure_confidence`, `require_no_blockers`, `category_overrides`) |
| `SOCFrameworkNormalizeMap_NIST_IR`, `SOCFrameworkProfileMap_NIST_IR`, `SOCFrameworkEnrichmentMap_NIST_IR`, `SOCFrameworkPhaseContract_V3` | Lists: the lifecycle's normalization, profile, enrichment and phase contract, generated from `schemas/soc-framework/soc-framework-nist-ir-ai` |
| `SOCFramework NIST IR AI Layout` | Two-tab issue layout (Assessment, Context). Shipped, but no layout rule serves it |
| `NIST IR Default Issue Layout` | Issue layout for every Security issue: the issue fields an XDR alert shows plus the Assessment and Context tabs, with Run lifecycle, Contain and Undo Containment |
| `SOCFWDisplayAssessment` | Renders the assessment in the layout's Assessment section |
| `SOCFramework NIST IR AI Case Layout` | Case layout: a Case Analysis tab (verdict, response plan, scope, Run Response Plan button) ahead of the standard case tabs |
| `SOCFWDisplayCaseResponse` | Renders the case response plan: what needs a person, then each planned step with what happened to it |
| `SOCFWDisplayCaseScope` | Renders the case scope: each entity, its role, and the issues that show it |
| `SOCFWDisplayAlertDetail` | Renders what fired — detection, MITRE, process, target, network, email |
| `SOCFWDisplayIdentityDevice` | Renders who and where — primary entity, user, sign-in source, endpoint, scope |
| `SOCFWAssessmentFeedback` | Records an analyst's judgement of the assessment to the dataset |
| `SOCFWFeedbackCorrect`, `SOCFWFeedbackWrong`, `SOCFWFeedbackMissingContext` | Layout button handlers |
| `SOCFWPhaseActions`, `SOCFWContainmentHint` | The Contain and Undo Containment buttons: offers, at click time, only the actions the universal command will route for this issue, with standing guidance beneath the buttons; on an issue the lifecycle has not run on it says so and offers nothing |
| `SOCFWPrintWarRoom` | Layout button handler. Exports the issue War Room verbatim to a printable HTML file attached to the issue |
| `NIST IR - Value Driver Metrics`, `NIST IR - Value Metrics`, `NIST IR - Value Metrics Shadow Mode`, `NIST IR - Mitigation Check` | Dashboards. **Not in this pack**: added and updated through the dashboards API with povkit (below) |
| `NIST IR AI Case` case layout rule | Serves `SOCFramework NIST IR AI Case Layout` to every Security case (`INCIDENT_DOMAIN` = `DOMAIN_SECURITY`) |
| `NIST IR AI` layout rule | Serves `NIST IR Default Issue Layout` to Security issues that ran `EP_IR_NIST - AI` |
| `NIST IR Default` layout rule | Serves the default issue layout to every other Security issue |
| AI Prompt `SOCFWIssueAssessment` | Issue-scope prompt; created on the tenant from the prompt master. Not installed by the pack |
| AI Prompt `SOCFWCaseAnalysis` | Case-scope prompt; created on the tenant from the prompt master. Not installed by the pack |

**Two playbooks are not in this pack.** `EP_IR_NIST - AI` and `SOC Case Analysis Phase` carry `aiTask` tasks, and an `aiTask` holds an `aiTaskId` bound to an AI Prompt on one specific tenant. A pack shipping them cannot install cleanly anywhere else, so they are distributed with the lifecycle's AI content (Palo Alto Networks internal; not published in this repository) and installed with povkit. povkit uploads them in order, walks through creating and binding the prompts, and brings them up to date when it is run again after a release.

**The four dashboards are not in this pack either.** A pack can install a dashboard but never update or remove it: tiles take a new query on upgrade, while the layout and tile list stay as first installed. So `NIST IR - Value Driver Metrics`, `NIST IR - Value Metrics`, `NIST IR - Value Metrics Shadow Mode` and `NIST IR - Mitigation Check` are distributed with the lifecycle's content and added, and later updated in place, through the dashboards API by the same povkit install. A tenant that installed 1.8.3 or earlier also has that version's `NIST IR AI - …` copies, which stay as first installed until the pack is uninstalled.

`JOB - SOC Case Analysis` and `JOB - SOC Case Response` have no `aiTask` and ship here. `JOB - SOC Case Analysis` calls `SOC Case Analysis Phase`, so it cannot resolve its sub-playbook until that playbook is installed.

**Installing this pack changes nothing on its own.** Nothing runs until the automation rule points at `EP_IR_NIST - AI`, and pointing it at another playbook is the rollback. The case JOBs are created off.

The supporting scripts ship in this pack: `SOCFWCaseSelect`, `SOCFWBuildCasePayload`, `SOCFWFetchShapeContracts`, `SOCFWCaseIterationSetup`, `SOCFWCaseVerdictReport`, `SOCFWCaseContractWrite`, `SOCFWCaseResponse`.

## Install

**1. Install this pack.** The automations, layout and JOB playbook arrive. The two `aiTask` playbooks do not: install them with povkit. [Install NIST IR AI](https://palo-cortex.github.io/secops-framework/evaluate/install-nist-ir-ai/) covers the prompts, the binding and the automation rule. Neither AI step produces a verdict until its prompt exists and is bound.


**2. Create the issue assessment prompt.** Name it `SOCFWIssueAssessment`. Paste the body and bind the inputs from the prompt master distributed with the lifecycle (Palo Alto Networks internal; not published in this repository). Settings:

| Setting | Value |
| --- | --- |
| Model | Flash tier |
| Temperature | `0` |
| Max output tokens | `16000` |
| Timeout | `120s` |
| Output context path | `Assessment.AI` |
| Use structured output | **off** — the schema is described in the body |

Every input is bound through `SetIfEmpty` with default `no content`: the model has to see a value it can read rather than a missing variable, because the prompt distinguishes "asked and got nothing" from "never asked". Do not lower the token ceiling; a reply that exceeds it is cut mid-string and arrives as unparseable JSON.

**3. Bind it.** Open `EP_IR_NIST - AI`, task `9002` — *SOCFWIssueAssessment* — and point its `aiTaskId` at the prompt created in step 2.

**Prompt ids are tenant-local.** The id shipped in the pack belongs to the tenant the content was authored on and will not resolve anywhere else, so this binding is required on every tenant and after every pack upgrade.

**4. Create the case analysis prompt.** Name it `SOCFWCaseAnalysis`. Paste the body and bind the inputs from the prompt master distributed with the lifecycle (Palo Alto Networks internal; not published in this repository). Settings:

| Setting | Value |
| --- | --- |
| Model | Thinking tier |
| Temperature | `0` |
| Max output tokens | `16000` |
| Timeout | `120s` |
| Output context path | `Analysis.AI` |
| Use structured output | **off** — the schema is described in the body |

Its inputs are written once per case by `SOCFWCaseIterationSetup` into `CaseIter.*`. **Bind to `CaseIter.*`, never to `inputs.Case.*`:** XSIAM runs a task once per element when an argument resolves to an array, and the sub-playbook input accumulates across forEach iterations, producing duplicate verdicts. On the Thinking tier the model's reasoning draws on the same token budget as its output, so the ceiling stays at 16000.

Create this before binding in step 5.

**5. Bind the case `aiTask`.** Open `SOC Case Analysis Phase`, replace task 10 — the *AI Case Analysis* title — with an aiTask pointed at the prompt from step 4. Save.

A pack upgrade replaces this playbook with the shipped placeholder, so re-check the binding after any upgrade and re-bind if needed. Nothing else is lost: the JOB, the entry point and all thresholds upgrade normally.

**6. Check the layout rules.** The pack ships two, split on the issue's playbook, so the layout follows whichever entry point the automation rules started. No issue matches both, and their order in the list does not matter:

1. `NIST IR AI` serves `NIST IR Default Issue Layout` to Security issues whose playbook is `EP_IR_NIST - AI`.
2. `NIST IR Default` serves `NIST IR Default Issue Layout` to every other Security issue.

Both rules serve the same layout: the issue fields an XDR alert shows plus the Assessment and Context tabs, with Run lifecycle, Contain and Undo Containment.

Pack rules install at the top of Settings → Configurations → Object Setup → Issues → Layout Rules. A hand-built rule that matches the same issues has to sit above them to win. Issues in other domains match neither rule and keep their own layouts.

`SOCFramework NIST IR AI Layout` still ships but no rule serves it. The Assessment and Context tabs it holds are also in the default issue layout:

- **Assessment** — the verdict, three feedback buttons, then Work Plan and Notes. What the analyst opens the issue for, and what they do about it.
- **Context** — Alert Detail, Alert Identity, Identity & Device Context, Endpoint Status, NIST IR Timeline, Email Threat Signal and Indicators.

Containment, Eradication and Recovery are gone, because in this lifecycle those are decided at case scope rather than per issue. The duplicate indicators section is gone too — it appeared on both original tabs.

`Alert Detail` and `Identity & Device` read `SOCFramework.Artifacts.*` directly rather than resolving through `Analysis.*`, which this lifecycle never populates — it writes `Assessment.*`. The NIST IR equivalents render empty here for that reason, which is why this pack carries its own.

Both draw only the groups that resolved, so an endpoint detection shows process and target detail with no empty network or email headings, and an identity alert shows sign-in source without an empty process block. A section that renders nothing at all means the contract is empty — check the alert's source has a category in `SOCProductCategoryMap_V3`, since an uncategorised source falls through to `generic` and populates no artifacts.

**Layout rules cannot be uploaded on their own.** The SDK rejects a standalone layout rule and requires the whole pack zipped:

```
demisto-sdk upload -i Packs/soc-framework-nist-ir-ai -z --marketplace marketplacev2
```

If the Assessment section does not appear, this is the first thing to check — an unzipped pack upload installs everything else and silently skips the rule.

**7. Configure.** Add or check the `Case Analysis JOB` block in `SOCOptimizationConfig_V3` — see Settings below.

**8. Point the automation trigger** at `EP_IR_NIST - AI` when ready to move to case scope. Until this step, the pack is installed and inert. Pointing the rule at another playbook, or removing it, is the rollback.

**9. Create the scheduled Job** in the Jobs UI:

| Setting | Value |
| --- | --- |
| Playbook | `JOB - SOC Case Analysis` |
| Recurring | Every 10 minutes |
| Trigger new instance while running | **Off** |
| Ending | Never |

Keep the interval well clear of run duration. Runs take minutes on a busy tenant, and overlapping executions repeat work.

## How the issue assessment runs

`EP_IR_NIST - AI` chains: **Foundation - Upon Trigger V3 → Collect Intel → SOCFWIssueAssessment → SOCFWAssessmentDecisions (promote, render, emergency response, elevate, close decision) → Done.**

**Why intel is collected separately.** Foundation's enrichment runs the reputation commands, but their verdicts land in standard context roots — `DBotScore`, `IP`, `Domain`, `File`, `URL` and friends — not inside `SOCFramework.Artifacts`. A prompt variable binds one path, so `SOCFWCollectIntel` gathers them into `Assessment.Intel` first. The root list comes from `SOCOptimizationConfig_V3` → `CaseIntelRoots`, shared with the case JOB, so adding Recorded Future or GTI there reaches both paths. On the issue path it is the floor: `SOCEnrichFromList` records the context roots each enrichment lane's answers wrote (`SOCFramework.EnrichFromList.intel_roots`; a lane marked `intel: false` is left out), and `SOCFWCollectIntel` collects those too, dropping reported roots before configured ones when over its size budget. The case JOB reads `CaseIntelRoots` only. Unit 42 Intelligence and VirusTotal are reputation providers and arrive through those roots with no extra binding.

**Why the aiTask is quiet.** An `aiTask` at the default echoes its entire rendered prompt into the War Room — roughly 10KB on every issue. Task `9002` runs `quietmode: 1`; `9003` prints the verdict instead.

**Why the decisions run in one task.** `SOCFWAssessmentDecisions` runs promote, render, emergency response, elevate and close in that order, re-posts each one's War Room entries, and keeps going when one fails, so an analyst still gets the verdict when a later step or the dataset write cannot run. Its task timeout is 10 minutes, since live containment calls vendor APIs through the universal command.

**What the assessment decides.** A disposition, not an investigation: `verdict`, `confidence`, `exposure`, `already_contained`, `escalate_recommended`, and the `closure_*` fields, with a short story. Verdict and exposure are deliberately separate — a detection can be correct and nothing can have happened, and calling that a false positive feeds bad signal into detection tuning.

**Where the issue verdict goes**

- `Assessment.AI` on the issue, plus the flat fields promoted into `Assessment.*`
- The issue War Room — one entry per issue, in the same format as the case verdict report
- The layout's **Assessment** section, via `SOCFWDisplayAssessment`
- `xsiam_socfw_ir_execution_raw` — an `ai_reasoning` row with `phase: Assessment`

The layout section shows the case verdict beneath the issue assessment where the case JOB has also run, with a note that the case verdict is the one to act on when they differ.

**Cost and concurrency.** One Flash call per issue on the trigger path, so both scale with issue volume. This is the step to watch on a busy tenant — measure wall time in shadow before pointing a high-volume trigger at this playbook. Each `ai_reasoning` row records the size of the reply (`prompt_output_bytes`, `prompt_output_tokens_est`, characters divided by four); the prompt's input size is not recorded, because the platform assembles it from the input bindings. Token and compute cost stay on the tenant's LLM consumption dashboard.

**If every verdict comes back `inconclusive`**, the contract is not reaching the prompt. Check that `SOCFrameworkNormalizeMap_NIST_IR` and `SOCFrameworkEnrichmentMap_NIST_IR` are installed and parse, and that the alert's source has a category in `SOCProductCategoryMap_V3` — a source with no category falls through to `generic`, which has no `Artifacts.*` structure and fires no enrichment lanes.

## Measuring the assessment

The Assessment tab carries three buttons, each writing an `ai_feedback` row to `xsiam_socfw_ir_execution_raw` through `SOCFWAssessmentFeedback`:

- **Correct** — the assessment reached the right answer for the right reasons
- **Wrong** — the assessment reached the wrong answer
- **Missing context** — it reasoned correctly over an incomplete contract

Each row snapshots the verdict, confidence, exposure and the escalate and closure flags as they stood when the button was pressed, plus the analyst, category and product key. That matters because an issue may stay open for days and be re-assessed in between.

The closing resolution already records most of the judgement: True Positive, False Positive or Known Issue is the verdict in the tenant's own vocabulary, and `closure_reason` in the prompt uses the same values so the two join directly. The buttons record what the resolution cannot:

- **Wrong** catches a right verdict reached for the wrong reason, or evidence cited that was not there. Wrong plus a Known Issue resolution is environment context; wrong plus True Positive on a benign verdict is a reasoning miss.
- **Missing context** has no resolution value at all, and it decides where the fix goes: a model problem is a prompt change, an incomplete contract is a normalization or routing one.

**Each button asks for an optional comment.** Give one: the button records that something happened, and only the comment records why. "No process lineage" and "no reputation on the C2 address" are different gaps with different fixes. Agreement is measurable from the rows whether or not anyone writes one.

Each button has its own thin handler script (`SOCFWFeedbackCorrect`, `SOCFWFeedbackWrong`, `SOCFWFeedbackMissingContext`) rather than one script taking an argument, because a layout button whose script declares an argument opens a prompt whose Submit never enables.

Explicit disagreement, by category:

```
dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "ai_feedback"
| comp count() as n by feedback, alert_category, verdict, confidence
| sort desc n
```

Verdict agreement across everything closed, which needs no analyst action:

```
dataset = xsiam_socfw_ir_execution_raw
| filter event_type = "ai_reasoning" and phase = "Assessment"
| join type = inner (dataset = issues | fields xdm.issue.id as iid, xdm.issue.status.resolution_reason as resolution) as i i.iid = incident_id
| comp count() as n by alert_category, verdict, resolution
```

The cell that decides whether auto-close is safe is narrower still: assessments that recommended closure where the issue was later escalated or resolved true positive. That has to be zero across a real sample in a category before closing anything in that category.

## Auto-close rules

Auto-close is `SOCFWCloseDecision`, run by `SOCFWAssessmentDecisions` after the assessment against `SOCFWClosurePolicy`; the close is the action `soc-close-issue` for actor `ai`, shadowed until it is taken live ([AI Close Decision](https://palo-cortex.github.io/secops-framework/soc-framework-nist-ir-ai/close-decision/)). These hold:

**A starred issue is always closed by a person.** Starring is set by configuration at alert creation and marks what the SOC has scoped in for analysts. That is a guard, not a setting: it sits above the confidence threshold and is not configurable, because a customer should not be able to configure away human ownership of an issue their own SOC scoped in.

**The threshold is per category, on `closure_confidence`, not `confidence`.** Those two are separate in the prompt on purpose — escalating an issue is recoverable, closing one is a silent miss, so closure is held to a higher bar. Reading the general confidence field would quietly discard that.

**Levels, not percentages.** Model-emitted confidence clusters at a handful of values and is not a probability, so a numeric threshold tunes on noise and invites reading 90 as nine-in-ten. The real decision space is close-on-high, or close-on-high-and-medium.

**Enable per category, each on its own evidence.** Endpoint normalizes 63 fields where an unrouted network source normalizes none, so a single threshold across both is meaningless.

**Never close on a true-positive verdict at any confidence.** Only benign, known issue, or no-exposure outcomes are closable; a high-confidence malicious verdict escalates.

## Settings

`SOCOptimizationConfig_V3` → `Case Analysis JOB` → `fields`. The window, passes and starred setting are set per tenant with `!SOCFWConfig command=case`, which wins over these.

### Which cases get analysed

| Field | Default | Effect |
| --- | --- | --- |
| `CaseDomain` | DOMAIN_SECURITY | Lifecycle scope. Posture cases have their own lifecycle |
| `CaseWindowHours` | 6 | Only consider cases modified within this window |
| `CaseCases` | all | `all` analyses every case, starred or not; `unstarred` leaves starred cases to analysts. |
| `CaseMinIssues` | 2 | Single-issue cases go to the per-category prompts instead |
| `CaseMinShapes` | 1 | Every case of two or more issues gets a verdict; raise to skip small cases of one repeated alert |
| `CaseCampaignIssues` | 20 | Above this, a single-shape case is a campaign and is analysed |
| `CaseMinScore` | 0 | Optional `predicted_score` floor. 0 disables it |

### When they get analysed

| Field | Default | Effect |
| --- | --- | --- |
| `CaseSettleMinutes` | 5 | Wait for a case to stop changing. Analysing once, late, beats three times, early |
| `CaseMaxWaitMinutes` | 20 | Analyse anyway past this age, so an always-active case still gets a verdict |
| `CaseMaxAnalyses` | 2 | Passes per case. 1 is one pass; more re-analyses a case only when it has changed |

### How much evidence travels

| Field | Default | Effect |
| --- | --- | --- |
| `CaseMaxShapes` | 40 | Distinct shapes carried per case, highest count first |
| `CaseMaxPayloadChars` | 80000 | Prompt budget. The platform rejects anything over 100,000 characters |
| `CaseMaxContractFetches` | 40 | Contract reads per case |
| `CaseMaxDeferrals` | 2 | Retries before a case is analysed without the unreadable parts |
| `CaseIntelRoots` | 8 roots | Context roots carrying reputation and threat intel. Add Recorded Future or GTI here |

### Paging

| Field | Default | Effect |
| --- | --- | --- |
| `CaseBatchSize` | 100 | Cases per page. Platform ceiling is 100 |
| `CaseMaxBatches` | 20 | Pages per run |

## Operating

**Where the verdict goes**

Issue assessment, per issue:

- `Assessment.AI` on the issue — deliberately not `Analysis.AI`, which the case verdict owns. Colliding on one key would let the last writer win silently, and keeping them apart lets the two be compared

Case analysis, per case:

- `SOCFramework.Analysis.AI` on the case — the current verdict, read by Containment and Auto Triage
- The case War Room — one entry per case, tagged `socfw-case-verdict`; earlier ones tagged `socfw-superseded`
- `xsiam_socfw_ir_execution_raw` — a `case_analysis` row per case, a `case_analysis_run` row per run

**Reading a run.** The JOB's own War Room shows selection counts — `scanned`, `candidates`, and each skip reason — payload size per case, and any deferred or skipped cases with the reason.

**Cost.** Issue assessment is one Flash call per issue on the trigger path, so its cost and its concurrency both scale with issue volume — it is the step to watch on a busy tenant. For the JOB: three XQL aggregates per run, flat regardless of case count, measured at roughly 0.07 compute units. AI cost scales per case, which is what the selection settings control.

**Another tenant.** Prompt ids are tenant-local. Install the pack, create both prompts there, then bind both aiTasks — steps 2 through 5 are per tenant.

**After a pack upgrade.** The JOB updates normally. `SOC Case Analysis Phase` reverts to the shipped placeholder, so re-check task 10 and re-bind. `EP_IR_NIST - AI` reverts task `9002` to the placeholder prompt id, so re-check that binding too. The symptoms are a JOB run that completes with no verdict on any case, and issues reaching Done with nothing at `Assessment.AI`.
