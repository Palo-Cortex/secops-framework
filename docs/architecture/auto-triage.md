# Auto Triage

`JOB - Auto Triage V3` closes low-signal cases on a schedule, so analysts see the cases that matter. It works on cases that already exist and that XSIAM has already scored; it never touches an issue as it arrives.

## What a run does

The JOB runs one script, `SOCAutoTriageScoreFilter`, which:

1. Reads open `New` cases through `/public_api/v1/incidents/get_incidents`, 100 per page, filtered on the server to cases created before the window.
2. Keeps the ones that pass every gate below.
3. Closes each one as `Resolved - Other` with the Auto Triage comment, one `update_incident` call per case.
4. Writes one `auto_triage` row per close to `xsiam_socfw_ir_execution_raw`, carrying the minutes of `soc-auto-triage-close` so the value dashboards count it.

A run stops cleanly before the script's timeout and returns what it has done; the next run picks up where it left off, because a closed case is no longer `New`.

## Which cases close

A case closes only when every one of these holds:

| Gate | Shipped value | Set with |
|---|---|---|
| Status is `New` | always | not configurable |
| Not starred | always | not configurable |
| No manual score | always | not configurable |
| Case domain | Security | the script's `domains` argument |
| Score at or below the threshold | `TriageScoreThreshold: 100` | `!SOCFWConfig command=triage score_threshold=<n>`; `off` ignores the score |
| Older than the window | `TriageWindowHours: 6` | `!SOCFWConfig command=triage window_hours=<n>` |
| Not flagged by an AI case verdict in the last 30 days | always | not configurable |

A case with no score at all is skipped unless the threshold is `off`.

## Why the guards are in code

Each fixed gate is a sign that a person or the AI has decided the case needs a person:

- **Starred, manual score, or moved out of `New`:** someone claimed it. The close path checks the star itself rather than trusting the search filter, so a starred case cannot reach the close call. Unstarring is the one deliberate act that hands a case back.
- **Flagged by an AI case verdict:** case analysis called it malicious or suspicious, or asked for a response or a star. A threshold set high to drain noisy sources cannot tell such a case apart by score, and the star that would protect it may still be in Shadow Mode, so the guard reads the verdict rows instead. A live run that cannot read the verdicts closes nothing.

No tenant setting can remove these guards, so no setting can make Auto Triage close a case someone claimed.

## Why the score threshold ships at 100

At 100 the score does not hold a case back: every unstarred, unworked `New` case past the window closes, whatever XSIAM scored it. That suits a SOC that stars what it wants to keep. To protect higher-scored cases, lower the threshold for the tenant after reading a week of the score distribution. [Where every case is handled](../deploy/operate/where-every-case-is-handled.md) shows what each choice leaves for a person.

## How many cases a run reads

`get_incidents` returns at most 100 cases per call, so the script pages through them: up to `max_batches` pages per run (shipped 20, so 2,000 cases), within a time budget kept under the script's timeout. If more open cases arrive between runs than that, raise `max_batches` on the JOB's task or run the JOB more often. Both are safe, since a case that already closed is not read again.

## Turning it on

The pack installs the JOB off, with an owner who is not a user on your tenant, and a JOB only runs with an owner who is. Set the owner, then turn it on. Each is a dry run until `apply=yes`:

```
!SOCFWConfig command=owner job="Auto Triage V3" owner=<user email> apply=yes
!SOCFWConfig command=job job="Auto Triage V3" value=on apply=yes
```

`value=off` turns it off and needs no owner. `!SOCFWConfig command=status` shows the owner, whether the owner is a user, and the next run. To see what a run would close without closing anything, run the script with `dry_run=true`.

## What Auto Triage is not

- **Not a filter on arriving issues.** Which issues the lifecycle runs on is the automation rule's decision, at issue creation. Auto Triage runs later, on cases.
- **Not a fix for a noisy rule.** A correlation rule that fires constantly on benign activity should be tuned. Auto Triage handles the remainder from a good rule.
- **Not a replacement for the lifecycle's verdicts.** Every issue the automation rule selected has already been assessed by the time Auto Triage looks at its case.

Related: [Let Auto Triage close a case](../deploy/operate/let-auto-triage-close.md) · [Change Auto Triage's threshold and window](../deploy/operate/tune-auto-triage.md) · [Keep a case for a person](../deploy/operate/keep-a-case.md)
