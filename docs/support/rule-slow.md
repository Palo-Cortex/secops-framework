---
title: "Issues are raised long after the detection"
---

# Issues are raised long after the detection

A point product detected something, but the SOC Framework rule raised its issue many minutes later, so the lifecycle started late. Measure the wait per rule before changing anything: it tells you whether the rule's schedule, the platform, or the vendor's delivery is holding the issue back.

## Where to look, in order

**1. The wait per rule.** For each correlation rule, the time from the event to the issue being raised, median and worst:

```
config timeframe = 24h
| dataset = alerts
| filter alert_source = "CORRELATION" and alert_arrival_timestamp != null
| alter ds = arrayindex(arrayfilter(original_tags, "@element" ~= "^DS:"), 0),
        wait_s = divide(subtract(alert_arrival_timestamp, to_epoch(_time, "MILLIS")), 1000)
| filter wait_s >= 0
| comp count() as alerts, median(wait_s) as median_s, max(wait_s) as worst_s by rule_id, ds
| sort desc median_s
```

`povkit health` runs the same measure as its `rule-wait` check and judges each rule for you.

**2. Each slow rule's mode and schedule.** Detection & Threat Intel → Correlations. A real-time rule raises its issue as the event is ingested; a scheduled rule waits for its next run, so its wait includes its schedule. Judge a scheduled rule on the time beyond its schedule: 13 minutes on a 10-minute schedule is 3 minutes of delay.

**3. The vendor's own delay.** On live data the wait includes the time the vendor took to deliver the event. Compare the event time with the ingest time on the vendor's dataset:

```
config timeframe = 24h
| dataset = crowdstrike_falcon_event_raw
| alter ingest_lag_min = timestamp_diff(_insert_time, _time, "MINUTE")
| comp avg(ingest_lag_min) as avg_lag_min, max(ingest_lag_min) as max_lag_min
```

Use the slow rule's dataset in place of `crowdstrike_falcon_event_raw`.

## How long is too long

These are the lines `povkit health` draws, on the time a rule adds beyond its own schedule (all of the wait for a real-time rule):

| Level | Median wait | Meaning |
|---|---|---|
| OK | under 5 minutes | XSIAM raises a real-time rule's issue a few minutes after ingest, even on an idle tenant |
| Watch | 5 minutes, or a worst of 10 | Worth a look |
| Problem | 10 minutes or more | A real-time rule this slow is no faster than a scheduled one |

The rule raises issues from the point product's detection, and the product's own prevention acts first. The wait is the time before XSIAM can start the framework's response on what got past it.

## Causes seen, and the fix

| What the checks show | Cause | Fix |
|---|---|---|
| A scheduled copy of a framework rule, with a wait close to its schedule | The schedule is the delay | Go back to the framework's real-time rule: enable it, check it raises the issues the copy did, then disable the copy |
| A scheduled rule whose wait is well beyond its schedule | XSIAM ran it late | A TAC case. Going back to the real-time rule also removes the schedule's wait |
| A real-time rule at Problem | The platform raised the issue late | A TAC case, with the rule id and the wait query's output |
| The vendor's ingest lag accounts for most of the wait | The vendor or the collector delivered the event late | The data source's collection settings, or the vendor. Not the rule |

## Before you change the rule

- A real-time rule can be silent for a while after it is created or switched to real time, and detections in that time never get issues. Keep the scheduled copy running until the real-time rule has raised an issue; see [A rule raises no issues](rule-silent.md).
- Some vendor packs ship an optional scheduled setup for identity enrichment (CIE); that rule waits for its schedule by design. Each pack's `POST_CONFIG_README.md` says which.

Related: [A rule raises no issues](rule-silent.md) · [The playbook queue is backing up](queue-backlog.md)
