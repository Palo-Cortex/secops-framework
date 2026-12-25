---
title: "A rule raises no issues"
---

# A rule raises no issues

Events arrive in a vendor's dataset, but the SOC Framework rule that reads it raises no issues, and nothing reports an error. Check the four surfaces below in order before editing the rule.

## Where to look, in order

**1. Issues actually raised by the rule.** The Correlations page's issue count counts hits, not issues, so it can climb while no issue is created. Count issues from the `issues` dataset, by the rule's numeric id:

```
config timeframe = 24h
| dataset = issues
| filter to_string(xdm.issue.detection.rule_id) = "<rule id>"
| comp count() as issues, max(_insert_time) as last_issue
```

The time range picker overrides a time filter written inside the query, so set the range there too.

**2. Events the rule should have read.** Run the rule's own `dataset` and `filter` stages in XQL Search over the same window. Rows here and no issues in step 1 mean the rule is silent; no rows mean the data is not what the rule expects (see the vendor pack's schema page). `povkit health` runs this comparison as its `rule-silent` check, for every framework dataset on the tenant.

**3. The rule's state.** Detection & Threat Intel → Correlations: is the rule enabled, real time or scheduled, and when was it created or last switched? A pack rule can import disabled, and a disabled pack rule stays disabled when the pack is upgraded.

**4. Rule errors.** A rule that fails when it runs raises a Health issue named `Correlation rule error in <rule name>`, not an error on the Correlations page. Search Issues for that name.

## Causes seen, and the fix

| What the checks show | Cause | Fix |
|---|---|---|
| Rule disabled | Imported or left disabled | Enable it |
| A real-time rule created or switched to real time in the last hour, silent while events arrive | XSIAM takes time to start evaluating a new real-time rule: the platform's stated figure is usually up to 30 minutes, and it has run past an hour. Events that arrive before it starts never get issues | Keep a scheduled copy running until the real-time rule raises its first issue in the `issues` dataset, then disable the copy. Check for duplicate issues while both run. If the rule stays silent past an hour while events arrive, open a TAC case |
| A real-time rule that worked until its XQL was edited | Some functions stop a real-time rule from alerting without an error, though the same XQL runs in XQL Search (`array_length`, `arraystring`, `arrayrange`, `to_string` and `trim` have) | Change the rule through its vendor contract and regenerate it, not by hand; after any change, confirm one detection raises an issue |
| A `Correlation rule error` Health issue | The query references a field the dataset does not have, often a column the vendor sends only sometimes | Read optional fields from the raw JSON as the framework's vendor contracts do; see [Editing vendor contracts](../contributing/editing-vendor-contracts.md) |
| Rows in step 2, no issues, rule healthy | A later stage drops them on purpose, such as Informational detections | Read the pack's schema page for what the rule drops before calling it broken |

## Before you change anything

- Never leave a new real-time rule as the only coverage for a source until it has raised an issue: what arrives before it starts is lost.
- Don't send test detections to a customer's production tenant to prove a rule; measure on live data or use a lab tenant.
- A rule copy made with Save As gets none of the framework's later fixes. Prefer the framework rule, and list any copies before an upgrade; see [Upgrade the packs](../deploy/operate/upgrade.md).

Related: [Issues are raised long after the detection](rule-slow.md) · [A vendor pack will not install](pack-will-not-install.md)
