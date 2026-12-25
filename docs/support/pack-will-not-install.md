---
title: "A vendor pack will not install"
---

# A vendor pack will not install

Installing a SOC Framework vendor pack fails or hangs, often with error `101704` and no field named. The cause is almost always the pack's correlation rule failing validation against the vendor's dataset as it exists on this tenant. The framework itself installs before any data source is connected; this page is about the vendor packs.

## Where to look, in order

**1. Whether the vendor's dataset exists, and what it holds.**

```
config timeframe = 7d
| dataset = crowdstrike_falcon_event_raw
| comp count() as rows, min(_time) as first_event, max(_time) as last_event
```

Use the pack's dataset in place of `crowdstrike_falcon_event_raw`; each vendor pack's schema page names it. A dataset that does not exist cannot fail validation, so the install should go through.

**2. The data source's collection setting.** Some data sources offer more than one kind of collection, and the framework's rules need the vendor's raw detection log, not its alerts setting. For CrowdStrike Falcon choose log collection; Proofpoint TAP's Marketplace data source also asks you to choose log collection. A dataset filled by the wrong option has different fields from the ones the rules read.

**3. The pack version.** Older releases of the CrowdStrike Falcon, Falcon Identity Protection, Falcon SaaS and Defender packs read some optional fields as dataset columns, which fails on a tenant that has never received them. Current releases read those fields from the raw JSON. Install the latest release.

## Causes seen, and the fix

| What you see | Cause | Fix |
|---|---|---|
| `101704`, the dataset exists with only a few events, or with fields from another collection option | The rule validates against fields this dataset does not have yet | Install that pack from the War Room with the Core REST API (below), then continue the install |
| `101704` on an older pack release | The rule reads a column the vendor sends only sometimes | Install the latest release of the pack |
| The dataset is filled by the vendor's alerts option | The wrong collection option | Change the data source to log collection; the framework's rules read the detection log |

**Install one pack from the War Room.** In the Playground or an issue's War Room, run the Core REST API command with the pack's release zip:

```
!core-api-install-packs file_url=<pack zip URL>
```

If the URL cannot be reached from the tenant, attach the zip to the War Room and pass its entry instead: `!core-api-install-packs entry_id=<entry ID>`. Then continue the install with the remaining packs.

## Before you work around it

- Don't send replay data into a customer's production dataset to create the missing fields. Replays belong on lab tenants.
- Installing the framework before the data sources are connected is supported. Only the vendor packs depend on the datasets.

Related: [A rule raises no issues](rule-silent.md) · [Install the SOC Framework](../evaluate/install.md)
