# Support

Something did not behave. Run the three checks under **Start here** first: between them they place most problems in one stage of the flow. Then find the symptom under that stage and follow its page.

## Start here

| Check | What it tells you |
|---|---|
| `!SOCFWHealthCheck` from the Playground | Configuration, jobs and owners, customer values, integration instances, missing lists, rules and dashboards, and the vendor calls that failed in the last 24 hours. See [Run the health check](../deploy/operate/health-check.md) |
| The execution dataset rows for the issue or case | What the framework did, decided or skipped on it, in order. No rows means the lifecycle never reached it. See [The execution dataset](../soc-optimization-unified/execution-dataset.md#2-use-it-to-troubleshoot) |
| `povkit health <name>`, where povkit is used | Playbook runs that never started or finished, slow rules, silent rules, and copies of framework rules, each with its next step |

## By stage

The stages follow an issue from the vendor's data to a verdict: [Alert flow](../architecture/alert-flow.md).

| Stage | Symptom | Page |
|---|---|---|
| Install | A vendor pack fails to install, often with `101704` | [A vendor pack will not install](pack-will-not-install.md) |
| Detection | Events arrive in the vendor's dataset, but the rule raises nothing and reports no error | [A rule raises no issues](rule-silent.md) |
| Detection | The rule raises its issues many minutes after the detection | [Issues are raised long after the detection](rule-slow.md) |
| Lifecycle | Issues wait minutes to hours before the lifecycle starts on them | [The playbook queue is backing up](queue-backlog.md) |
| Lifecycle | An action ran in shadow when you expected it live, or the other way round | [See what runs for real on this tenant](../deploy/operate/see-what-runs-live.md) |
| Verdicts | The case analysis job ran, but the case shows no verdict | [A job ran but produced no verdict](no-verdict.md) |
| Verdicts | A case stayed open with no owner, or closed when it should not have | [Where every case is handled](../deploy/operate/where-every-case-is-handled.md) |
| Measures | A dashboard tile reads 0 or a time looks wrong | [Value metrics](../architecture/value-metrics.md) |

## Opening a TAC case

Give only what was observed: the tenant, the rule or playbook id, the times as the tenant shows them with their time zone, counts, and the query that shows it. Times follow the time zone set for the tenant or your user, so name it rather than converting. The XQL on these pages, and the shareable result of `povkit health`, are written to be pasted into a case.
