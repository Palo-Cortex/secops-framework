# Architecture

How an issue moves through the SOC Framework and the lifecycle that runs on it, and why the pieces are split the way they are. These pages explain; for the switch, the steps and the check of one capability, use [Reference](../reference/index.md).

| Page | What it explains |
|---|---|
| [Alert flow](alert-flow.md) | From vendor data to a verdict, stage by stage, and how a correlation rule maps vendor fields to issue fields |
| [Upon Trigger](upon-trigger.md) | The Foundation chain every lifecycle runs first, one script per step |
| [Entry points](entry-points.md) | How a lifecycle is started, and what goes in its entry playbook |
| [Auto Triage](auto-triage.md) | The scheduled close of low-signal cases, and the guards that keep a case for a person |
| [Universal Command and Shadow Mode](universal-command-shadow-mode.md) | Why every action goes through one command, and why Shadow Mode is set per action and per actor |
| [Value metrics](value-metrics.md) | What the execution dataset records and how the dashboards read it |

The lifecycle the framework runs today is [NIST IR AI](../soc-framework-nist-ir-ai/nist-ir-ai.md); what each of its phases reads and writes is its [phase contract](../soc-framework-nist-ir-ai/SOCFrameworkPhaseContract_V3.md). Which parts belong to the framework and which to the lifecycle is on the [home page](../index.md).
