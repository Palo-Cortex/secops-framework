---
title: "Responding Product"
---

# Responding Product

Name the one product that responds for identity actions, the one for email actions, and the one for endpoint actions on each data source, whichever product raised the issue. A tenant whose alerts come from several tools then disables accounts, pulls mail and isolates hosts through the products it chose.

## 1. What it does

The universal command picks a vendor for every action. By default the issue's data source decides, through its row in `SOCProductCategoryMap_V3`. A responding product the tenant names with `!SOCFWConfig command=respond_with` comes first:

| Kind of action | What you name | Applies to |
|---|---|---|
| Identity (disable user, reset password, revoke tokens …) | One product | Every issue on the tenant |
| Email (quarantine, retract, block sender …) | One product | Every issue on the tenant |
| Endpoint (isolate, kill process, remove file …) | One product per data source, plus a `default` | Issues from that data source; the `default` for every data source without its own |

The kind of each action comes from `SOCActionClassMap_V3`. When the named product has no implementation of an action, the call is skipped and the War Room entry names the setting; no other product is tried. With nothing named, the product map decides, as before.

## 2. Where the switch lives

| Where | Key | Shipped default | Evaluation | Production |
|---|---|---|---|---|
| Tenant override `SOCFWTenantConfig` | `respond_with.identity`, `respond_with.email` | unset (each data source's own answer) | unset, or the product the evaluation responds with | the customer's identity and email products |
| Tenant override `SOCFWTenantConfig` | `respond_with.endpoint.<data source>`, `respond_with.endpoint.default` | unset | unset, or the evaluation's endpoint product | the product that responds for each source |

Written only by `!SOCFWConfig command=respond_with`, so the choice survives pack upgrades.

## 3. Turn it on

1. List the products that can answer each kind, the data sources, and what is set now:

    ```
    !SOCFWConfig command=respond_with
    ```

2. Dry-run the change, and read which Shadow Mode switches it will move:

    ```
    !SOCFWConfig command=respond_with identity="Active Directory Query v2"
    !SOCFWConfig command=respond_with source=default endpoint="Cortex Core - IR"
    ```

3. Add `apply=yes` to each.
4. Naming a product puts every live changing action it can do back into Shadow Mode, for every actor, so nothing runs for real through a newly named product until you take it live again ([Take an action live, or put it back in shadow](../deploy/operate/shadow-on-off.md)).
5. To remove a name, use `default` in place of the product. That leaves the Shadow Mode switches as they are.

## 4. Verify

Run one action through the universal command on an issue, then:

```
config timeframe = 1h
| dataset = xsiam_socfw_ir_execution_raw
| filter event_type in ("config_change", "command")
| fields _time, event_type, universal_command, action_actor, vendor, action_status, action_taken
| sort desc _time
```

**Expected:** a `config_change` row for each name you set and each Shadow Mode switch it moved, then a `command` row whose `vendor` is the product you named. A skipped call reads as skipped in the War Room, naming `respond_with.<kind>`.

## 5. What it feeds

| Surface | What you see |
|---|---|
| Universal command | The named product answers the kind of action it was named for |
| `!SOCFWConfig command=status` | A respond_with section with each name |
| Dataset `xsiam_socfw_ir_execution_raw` | `config_change` rows for every change, `command` rows naming the vendor |

---

Verified against **soc-optimization-unified** source on `main` (newer than 3.33.2; `SOCFWConfig`, `SOCCommandWrapper`) · Tenant run: **pending** · Internal mapping: Notion, acting product design
