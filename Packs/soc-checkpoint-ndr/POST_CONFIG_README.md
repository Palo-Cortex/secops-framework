# SOC Check Point NDR — Post-Installation Steps

Complete these after installing the pack: two required (enable, verify) and one optional
(scheduled mode). Prerequisites are in the pack **README**.

---

## Step 1 — Enable the correlation rule

XSIAM imports pack correlation rules **disabled** by default, regardless of pack settings.

1. **Detection & Threat Intel → Correlations**
2. Find **`SOC CheckPoint NDR - Behavioral Alerts`** and enable it.
3. Disable any older copy of the rule, or the OEM-default Check Point NDR rule, so each
   insight raises one issue.

---

## Step 2 — Verify issues arrive

The rule runs **Real Time**: an issue is raised as each Behavioral insight is ingested.

1. Wait for the next Check Point NDR insight (or check the dataset has recent rows:
   `dataset = checkpointndr_generic_alert_raw | filter type = "Behavioral"`).
2. In **Cases & Issues → Issues**, filter on **Name** contains `SOC CheckPoint NDR -`.
3. Port insights read `[Network] Unusual port <port> (<service>)`, Geo insights
   `[Network] Traffic with <country>`.

---

## Step 3 — *(Optional)* Run the rule on a schedule instead of real time

Run it on a schedule only if a tenant needs it (for example, to add stages a real-time
rule can't run).

1. **Detection & Threat Intel → Correlations** → edit **`SOC CheckPoint NDR - Behavioral Alerts`**
2. Set **Execution Mode** to **Scheduled**: crontab `*/10 * * * *`, schedule `10 minutes`,
   search window `20 minutes`.
3. Leave **suppression** on (`originalalertid`, 1 hour). The window overlaps the schedule so
   insights that ingest late are still picked up; suppression stops the overlap from
   raising the same insight twice.

Issues now arrive on the schedule, up to 10 minutes after ingestion, instead of immediately.

> **If you edit the XQL while the rule is Real Time:** real-time rules accept only the
> `dataset`, `filter`, `alter`, `fields` and `config` stages, and some functions stop a
> real-time rule from alerting **without raising an error**, even though the same XQL runs
> fine in XQL Search. After any edit, confirm a new insight raises an issue before relying
> on the rule.
