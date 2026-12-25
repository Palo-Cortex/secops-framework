---
title: "Act from the issue layout"
---

# Act from the issue layout

Every Security issue gets the lifecycle's issue layout, `NIST IR Default Issue Layout`: the assessment on the first tab, filled when the issue ran the AI entry point, and buttons that act as you, the `analyst` actor.

## Contain

1. Open the issue and choose **Contain**. The War Room lists the containment actions for this issue, whatever its product category, worked out at that moment from the action registry and the product map. An action is a link when the product the issue's data source routes it to has an active instance on this tenant and the issue carries the artifacts it needs. One the issue cannot run now is listed without a link and names the empty context key. An action no product on the data source answers, or whose product has no instance here, is not listed.
2. Choose one. It runs through the universal command as the `analyst` actor: in shadow it prints what it would do and writes its row; live, it calls the vendor.
3. **Undo Containment** reverses an action that has a reverse.

**Expected:** a War Room entry per action with the vendor it used and whether it was simulated, and one `command` row in the execution dataset with `action_actor = analyst`.

To make a button act for real, take that action live for the `analyst` actor; see [Take an action live, or put it back in shadow](shadow-on-off.md). To take every containment button live at once, apply `mode=contain_by_analysts`, and `mode=contain_by_analysts_off` to put them all back; neither changes anything else on the tenant. See [Deployment modes](../../soc-optimization-unified/deployment-modes.md). The shipped setting is shadow for every containment action and live for `soc-star-case`.

## Feedback

**Correct**, **Wrong** and **Missing context** record your judgement of the assessment as it stood, with an optional note, to the execution dataset. They change nothing on the issue; they are how the assessment is measured against people.

## Print War Room

**Print War Room** attaches a self-contained HTML copy of the issue's War Room to the issue, entries reproduced as written. Open it and print to PDF. It reads only, so no shadow setting applies.

Related: [See what runs for real on this tenant](see-what-runs-live.md) · [Issue Assessment](../../soc-framework-nist-ir-ai/issue-assessment.md)
