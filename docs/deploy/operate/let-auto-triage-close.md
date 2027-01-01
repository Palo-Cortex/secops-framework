---
title: "Let Auto Triage close a case"
---

# Let Auto Triage close a case

A starred case is never closed by Auto Triage; unstar it and the next run closes it, provided the case is still `New`, nobody has set a manual score on it, its score is at or below the threshold, it is older than the window, and no AI case verdict flagged it.

## Steps

1. Open the case and remove the star.
2. Leave its status at `New` and do not set a manual score; either one marks it as a person's.
3. Wait for the next scheduled run of **Auto Triage V3**.

**Expected:** the case closes as `Resolved - Other` with the comment "SOC Framework Auto Triage: case exceeded age threshold, aggregated_score below threshold, no analyst activity detected. Auto-closed by JOB." If it is still open after the run, check it against the five conditions:

```
!SOCFWConfig command=triage
```

shows the threshold and the window in force. A case above the threshold, younger than the window, not `New`, or carrying a manual score is skipped and stays as it is. So is a case the AI's case analysis flagged in the last 30 days (a verdict of malicious or suspicious, a response recommended, or a star requested): the run reports it under `skipped` with the reason `AI verdict says a person must see this case`, whatever the threshold. A live run that cannot read the case verdicts closes nothing and says so; a dry run still reports. Each close writes an `auto_triage` row to `xsiam_socfw_ir_execution_raw` carrying the minutes and category of `soc-auto-triage-close`, so the value dashboards count it.

## Why it works this way

The star is the backstop. The framework never removes one, and the close path checks the star itself rather than trusting the search filter, so a starred case cannot reach the close call. Unstarring is therefore the one deliberate act that hands a case back to automation. The AI verdict guard exists because a threshold set high to drain noisy sources cannot tell a flagged case apart by score, and the star that would protect it may still be shadowed; the guard reads the verdict rows, not the star, so it holds either way.

Related: [Keep a case for a person](keep-a-case.md) · [Change Auto Triage's threshold and window](tune-auto-triage.md)
