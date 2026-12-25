---
title: "Upgrade the packs on a running tenant"
---

# Upgrade the packs on a running tenant

Bring the framework pack and a lifecycle pack to their latest release without losing the tenant's settings, and prove afterwards that nothing was reset. Settings made with `!SOCFWConfig` live in the tenant configuration and survive an upgrade; this page is how to check that they did.

## Before you start

- Pick a quiet hour for the people who work the queue. An upgrade can change what an analyst sees on an issue.
- Read the release notes of every version between the installed one and the latest. Look for three things: a new step in a playbook that runs on every issue, a change to layouts or layout rules, and a change to a job.
- Upgrade the framework pack and the lifecycle pack only. A vendor pack carries correlation rules; upgrade it as its own change, on its own day.
- If the tenant runs edited copies of pack rules, playbooks or layouts, list them. A pack upgrade does not update a copy.

## Steps

1. Record the settings as they are now. From the Playground:

    ```
    !SOCFWConfig command=status
    ```

2. Record the health of the tenant as it is now:

    ```
    !SOCFWHealthCheck
    ```

    Keep both outputs. They are the picture to compare against.

3. See what is installed and what has an update:

    ```
    !SOCFWPackManager action=list
    ```

4. Upgrade the framework pack first:

    ```
    !SOCFWPackManager action=apply pack_id=soc-optimization-unified
    ```

5. Then the lifecycle pack:

    ```
    !SOCFWPackManager action=apply pack_id=soc-framework-nist-ir-ai
    ```

    The order matters: a lifecycle pack's lists can use options that only a newer framework pack reads.

## Verify

1. Confirm the versions:

    ```
    !SOCFWPackManager action=list
    ```

    **Expected:** both packs show the new version and no update available.

2. Run the two commands from steps 1 and 2 again and compare with what you kept.

    **Expected:** the status output is the same as before, apart from anything the release notes say is new. Check these by name:

    | Check | What to compare |
    |---|---|
    | Shadow settings | Every action and actor that ran for real before still does, and nothing new runs for real |
    | Customer values | Every value set with `command=set` is still set |
    | Jobs | Each job is on or off as before, with the same owner |
    | Dataset writers | The two Dataset Writer instances are still listed and neither is failing |
    | Thresholds | Auto Triage's threshold and window are unchanged |

3. Read **Integration failures** in the health check with its time. That check lists calls that failed in the last 24 hours, so a failure the upgrade fixed stays listed until it ages out.

    **Expected:** the time of the last failure is before the upgrade. A last failure after the upgrade is a failure the new version still has.

4. If the release changed layout rules, open the tenant's layout rules. A pack's rules install at the top of the list, so a hand-built rule that should win over them has to be dragged back above them. The NIST IR AI lifecycle's two rules, **NIST IR AI** and **NIST IR Default**, split on the issue's playbook and never match the same issue, so their order relative to each other does not matter. The lifecycle's case layout rule, **NIST IR AI Case**, matches every Security case and is the only pack rule on the case layout rules list, so there is nothing to order there.

5. If the release added a step to a playbook that runs on every issue, watch that step for the first hour. This example reads the indicator extraction step in `Foundation - Upon Trigger V3`:

    ```
    config timeframe = 2h
    | dataset = playbook_tasks
    | filter task_name = "Extract indicators from issue"
    | comp count() as runs, avg(duration) as avg_ms, max(duration) as max_ms by task_status
    ```

    **Expected:** every run `Completed`, and an average of a few seconds (`duration` is in milliseconds). An average many times higher means the step is waiting for the playbook engine; see [The playbook queue is backing up](../../support/queue-backlog.md).

## If something was reset

Set it again with `!SOCFWConfig`, using the output you kept from step 1 as the source. Every `!SOCFWConfig` change is a dry run until you add `apply=yes`.

Related: [Run the health check](health-check.md) · [See what runs for real on this tenant](see-what-runs-live.md) · [Turn a job on or off, and set its owner](jobs-and-owners.md)

Verified against soc-optimization-unified 3.33.0 and soc-framework-nist-ir-ai 1.9.1 source · Tenant run: 2026-12-15
