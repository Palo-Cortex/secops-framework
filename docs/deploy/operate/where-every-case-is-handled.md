---
title: "Where every case is handled"
---

# Where every case is handled

Every issue and every case on a tenant is handled by one of three things: a person, the AI, or Auto Triage. The star, the case's age and score, and a handful of settings decide which. This page is the map, with the shipped values, and it names the one state nobody handles until a setting is changed.

## By state

| State | Handled by | What happens | Decided by |
|---|---|---|---|
| Every issue, the moment it is created | **AI** | Issue assessment runs at trigger. Emergency response acts at once if a policy matches. A malicious verdict at high confidence that recommends escalation stars the case. The close decision may close the issue when the assessment recommends closure, its confidence meets the policy, it lists no blockers, and the issue is neither starred nor assigned. | `SOCFrameworkPhasePolicy_V3` (elevate, emergency), `SOCFWClosurePolicy` (`min_closure_confidence`, `require_no_blockers`), the `ai` actor's shadow flag on `soc-close-issue` (shipped `pov` mode takes it live; under review) |
| Case **starred**, by a person, by the assessment or by case analysis | **A person** | Analyst assignment gives it an owner from the on-duty roster, least-loaded first, within the assignment window. Neither Auto Triage nor the AI close decision will close it. | `cases: starred`, `window: 24 hours`, `max_per_analyst: 20` (`!SOCFWConfig command=assignment`); `soc-assign-case` for `automation` (live in `pov` mode) |
| Case **assigned** or with a **manual score** | **A person** | Same as starred: a person has claimed it. | Guards in `SOCAutoTriageScoreFilter` and `SOCFWCloseDecision`; not configurable |
| Case, **starred or not**, with **two or more issues**, `New` or `Under investigation`, changed in the last 6 hours, quiet for 5 minutes | **AI** | Case analysis produces one verdict per case, again only if the case changes, up to twice. A starred case is analysed too: the verdict posts beside the analyst's work and changes no owner (`cases=unstarred` leaves starred cases out). When the verdict or a planned step needs a person, case analysis also asks for a star. Case response (`JOB - SOC Case Response`, shipped off) runs the plan the verdict produced, step by step through the framework executor; every step records in shadow until its actor is taken live. | `CaseMinIssues: 2`, `CaseMinShapes: 1` (raise it to skip small cases of one repeated alert; `CaseCampaignIssues: 20` still analyses a large one), `CaseWindowHours: 6`, `CaseSettleMinutes: 5`, `CaseMaxAnalyses: 2`, `CaseCases: all`, set with `!SOCFWConfig command=case`; `soc-star-case` for `ai` (shipped in shadow, live in every mode from `pov` to `contain_all`) |
| Case **unstarred**, `New`, no manual score, score at or below the threshold, older than the window, and not flagged by an AI case verdict | **Auto Triage** | Closed as `Resolved - Other` with the Auto Triage comment, on the next run. | `TriageScoreThreshold: 100`, `TriageWindowHours: 6` (`!SOCFWConfig command=triage`); the verdict guard is in `SOCAutoTriageScoreFilter` and is not configurable |
| Case **unstarred**, `New`, older than the window, with **no score** (or a score above a lowered threshold), issues not closed by the AI | **Nobody** | It stays open with no owner. Nothing stars it, nothing assigns it, nothing closes it. | See [The gap](#the-gap-and-the-two-settings-that-close-it) |

The verdict guard: Auto Triage skips a case that case analysis judged malicious or suspicious, or for which it recommended a response or asked for a star, in the last 30 days. The skip happens before the score is read and carries the reason `AI verdict says a person must see this case`. A live run that cannot read the verdicts closes nothing.

Two more states worth knowing:

- A single-issue case gets the issue assessment only, never case analysis, by design (`CaseMinIssues`). The rendered assessment is posted to the case War Room as a note so the case shows something, and the case verdict supersedes it once a second issue joins.
- A case anyone has moved to `Under investigation` is out of Auto Triage for good, since Auto Triage only looks at `New`. Touching a case is claiming it.

## The gap, and the two settings that close it

The shipped threshold of 100 lets every scored case through, so with shipped values the case left over is one with no score at all, never starred, and not closed by the AI. It has no handler after six hours. Lower the threshold and every case scored above it joins that row. Either of these closes the gap; pick by how the SOC wants to work:

- **Assign every open case, not only starred ones:** `!SOCFWConfig command=assignment cases=all apply=yes`. The roster then owns everything open in the window, with the per-analyst cap still applied. Widen the window (`window="7 days"`) if cases can wait longer than a day before anyone sees them.
- **Let Auto Triage close more:** `!SOCFWConfig command=triage score_threshold=off apply=yes` closes every unstarred `New` case older than the window regardless of score, the unscored ones included, but never one an AI case verdict flagged. That is only right where starring is the SOC's working habit. If the threshold was lowered for this tenant, raising it again (`score_threshold=<n>`) after a week of reading the score distribution is the other lever.

Whichever you choose, the elevate rule is the backstop in the other direction: a high-confidence malicious assessment stars the case, so the cases most worth a person already reach one.

## A case, hour by hour, with shipped values

| When | What |
|---|---|
| T+0 | First issue: assessed, emergency response decided, starred if the assessment says so, closed if the close decision says so. |
| T+5 min after the last issue joined | Case analysis, once the case holds two or more issues. |
| T+6 h | Auto Triage closes it on its next run if it is unstarred, `New`, unscored by a person, at or below the threshold, and not flagged by an AI case verdict. Six hours after its last change it is also out of the case analysis window (`CaseWindowHours`). |
| T+24 h | Out of the assignment window: an unassigned starred case older than this is no longer picked up. |

## Check it on the tenant

```
config timeframe = 7d
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type in ("ai_close_decision", "elevate_decision", "analyst_assignment", "auto_triage")
| comp count() as decisions by event_type, action_status
```

**Expected:** rows for all four event types.

- An `auto_triage` row carries the minutes and category of `soc-auto-triage-close` (a tenant value set with `!setValueTags` wins over `SOCActionTimeMap_V3`; a close that failed records 0) and the command that closed the case, so the value dashboards count the close. Its `run_id` is fixed, so a case a dry run reports on every run counts once.
- Auto Triage rows that stop appearing while `New` unstarred cases pile up mean the job is off or has no owner.
- Assignment rows with everyone at the cap mean the roster is too small for the volume.

Related: [Let Auto Triage close a case](let-auto-triage-close.md) · [Keep a case for a person](keep-a-case.md) · [Set who is on duty for assignment](on-duty.md) · [Tune Auto Triage](tune-auto-triage.md)
