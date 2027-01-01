"""Configure the SOC Framework on this tenant.

Writes go to SOCFWTenantConfig, the one list a customer's settings live in. It
is created on the tenant by this script as a JSON list, never shipped in a pack,
so an upgrade cannot overwrite it and shipped lists never need detaching.

Commands
  status   Which mutating actions are live or simulated, per actor, and the exact
           field that decided each one; and which customer values are set.
  shadow   Take one action on or off shadow for named actors, or return it to
           what SOCFrameworkActions_V3 says. Dry run unless apply=yes.
  set      Set one customer value (a block-list id, a proxy category, an
           instance), or remove it with value=default. Dry run unless apply=yes.
  job      Turn a framework JOB's schedule on or off - the only on/off. A JOB
           cannot be turned on until it has an owner. Dry run unless apply=yes.
  owner    Give a framework JOB an owner who is a user on this tenant; the pack
           ships a placeholder. Dry run unless apply=yes.
  emergency
           List the emergency response policies (shipped and this tenant's), or
           edit one by its label, add one, or return one to what shipped with
           enabled=default. Dry run unless apply=yes.
  triage   Show or set Auto Triage's score threshold and age window for this
           tenant, or return either to what SOCOptimizationConfig_V3 ships with
           default. Dry run unless apply=yes.
  case     Show or set which cases Case Analysis looks at: the window, the passes
           per case (1 = one pass, more = re-pass only on change) and whether
           starred cases are left to analysts. Dry run unless apply=yes.
  close    Show or set the reasons an issue is closed without an assessment.
           The first is report_mailboxes: mail delivered to a listed abuse/report
           mailbox (a click is always assessed). comment adds the tenant's own
           text to the closing note. The close is the action
           soc-close-issue-unassessed, which ships in shadow and is turned on
           with command=shadow. Nothing is set by default. Dry run unless
           apply=yes.
  mode     List the modes in SOCFWConfigModes against this tenant, or apply one:
           the shadow settings it names and the Auto Triage JOB (owner=<email>
           optional). mode=default removes them and turns the JOB off.

Each command takes only its own arguments; one that belongs to another command
is refused rather than ignored.

Every command returns the same data twice: a War Room table for people and
SOCFWConfig.* context for the PoV harness. contract_version changes when a key
or a value of a key changes meaning.

SOCCommandWrapper reads what this script writes:
  {"shadow": {action: {actor: bool}}}   checked before the action's row
  {vendor: {arg: value}}                fills args the action ships empty
SOCFWEmergencyResponse reads:
  {"emergency": {"policies": {label: {field: value}}}}
SOCAutoTriageScoreFilter reads:
  {"triage": {"score_threshold": number or "off", "window_hours": number}}
SOCFWAnalystSelect and SOCFWOnDutySync read:
  {"assignment": {"roles": "a, b", "groups": "g", "cases": "starred"|"all", "domains": ...,
                  "window": "24 hours", "max_per_analyst": number or "unlimited", "online_only": bool}}
SOCFWCaseSelect reads:
  {"case": {"window_hours": number, "max_analyses": number, "cases": "unstarred"|"all"}}
SOCFWCloseWithoutAssessment reads:
  {"close": {"report_mailboxes": ["abuse@example.com", ...], "comment": "text"}}
"""

import json
import re
from functools import partial

CONTRACT_VERSION = 2

ACTIONS_LIST = "SOCFrameworkActions_V3"
TENANT_CONFIG_LIST = "SOCFWTenantConfig"

# The actors the framework passes to the wrapper. Status always shows these;
# any other actor named in the tenant config is shown as well.
ACTORS = ("analyst", "ai", "automation", "issue_emergency")

# Old actor names the wrapper still reads, and what they mean now. Kept in step
# with LEGACY_ACTOR_ALIASES in SOCCommandWrapper.
LEGACY_ACTOR_ALIASES = {"framework": "automation"}

# Actions in these phases only read. They run live and are never shadowed.
READ_ONLY_PHASES = ("enrichment", "investigation")

SHADOW_VALUES = {"on": True, "off": False, "default": None}

DATASET_COMMAND = "socfw-post-to-dataset"
DATASET_INSTANCE = "socfw_ir_execution_writer"

# Where each status cell came from.
# JOBs the framework ships. The pack installs them off; the owner must be a
# user on the customer's tenant or every run errors. The placeholder is treated
# as no owner wherever it appears.
JOBS = ("Auto Triage V3", "SOC Case Analysis", "SOC Case Response", "SOCFW Analyst Assignment")
OWNER_PLACEHOLDER = "set-owner-with-SOCFWConfig"
JOB_VALUES = {"on": True, "off": False}

FROM_TENANT = "tenant_config"          # SOCFWTenantConfig shadow.<action>.<actor>
FROM_ACTOR = "action_actor"            # SOCFrameworkActions_V3 <action>.shadow_mode_by_actor.<actor>
FROM_DEFAULT = "action_default"        # SOCFrameworkActions_V3 <action>.shadow_mode


class ConfigError(Exception):
    pass


# ── Lists ────────────────────────────────────────────────────────────────────

def _read_list(name):
    """(exists, parsed). parsed is None when the content is not a JSON object."""
    res = demisto.executeCommand("getList", {"listName": name})
    entry = res[0] if res and isinstance(res, list) and isinstance(res[0], dict) else {}
    raw = entry.get("Contents")
    # A missing list comes back as an error entry: " - Item not found (8) on list [<name>] (2609)".
    if not raw or "Item not found" in str(raw):
        return False, None
    if entry.get("Type") == 4:
        raise ConfigError(f"could not read {name}: {raw}")
    if isinstance(raw, dict):
        return True, raw
    try:
        parsed = json.loads(raw)
    except Exception:
        return True, None
    return True, parsed if isinstance(parsed, dict) else None


def load_actions():
    exists, actions = _read_list(ACTIONS_LIST)
    if not exists or actions is None:
        raise ConfigError(f"{ACTIONS_LIST} is missing or not valid JSON; "
                          "reinstall soc-optimization-unified")
    return {k: v for k, v in actions.items() if isinstance(v, dict) and "responses" in v}


def load_tenant_config():
    """(config, exists).

    A SOCFWTenantConfig that exists but is not a JSON object is an error rather
    than an empty config: writing over it would destroy whatever is in it.
    """
    exists, cfg = _read_list(TENANT_CONFIG_LIST)
    if exists and cfg is None:
        raise ConfigError(f"{TENANT_CONFIG_LIST} is not a JSON object; fix or empty it "
                          "in Settings > Lists before running SOCFWConfig")
    return (cfg or {}), exists


def write_tenant_config(cfg, exists):
    """Write, then read back: a write that did not land is reported, not assumed.

    A new list is created through the REST API so it is a JSON list; the
    built-in createList always makes a plain-text one. setList keeps the type of
    an existing list.
    """
    data = json.dumps(cfg, indent=2, sort_keys=True)
    if exists:
        how = "setList"
        res = demisto.executeCommand("setList", {"listName": TENANT_CONFIG_LIST, "listData": data})
    else:
        how = "core-api-post /xsoar/public/v1/lists/save"
        body = json.dumps({"name": TENANT_CONFIG_LIST, "data": data, "type": "json"})
        res = demisto.executeCommand("core-api-post", {"uri": "/xsoar/public/v1/lists/save",
                                                       "body": body})
    written_exists, written = _read_list(TENANT_CONFIG_LIST)
    if not written_exists or written != cfg:
        detail = _error_text(res) or "no error returned"
        hint = ("" if exists else "; creating it needs the Core REST API integration, the "
                "same one SOCFWHealthCheck uses")
        raise ConfigError(f"could not write {TENANT_CONFIG_LIST} ({how}: {detail}){hint}")


def _is_error(res):
    return any(isinstance(e, dict) and e.get("Type") == 4 for e in (res or []))


def _error_text(res):
    return "; ".join(str(e.get("Contents")) for e in (res or [])
                     if isinstance(e, dict) and e.get("Type") == 4)


def _record(rows):
    """Post config_change rows to the execution dataset, one object per call.

    No incident_id and no phase: the value dashboards group by incident and pick
    rows by phase, so a configuration change must not land in either. Recording
    never fails the command; the change is already written and read back.
    """
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()
    recorded = bool(rows)
    for row in rows:
        row = dict({"event_type": "config_change", "timestamp": now}, **row)
        try:
            res = demisto.executeCommand(DATASET_COMMAND,
                                         {"using": DATASET_INSTANCE, "JSON": json.dumps(row)})
            recorded = recorded and not _is_error(res)
        except Exception as e:  # noqa: BLE001
            demisto.debug(f"SOCFWConfig: config_change row not recorded: {e}")
            recorded = False
    return recorded


# ── Shadow resolution — the same rules SOCCommandWrapper applies ────────────

def _as_bool(value):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    return text == "true" if text in ("true", "false") else None


def is_read_only(row):
    return str(row.get("phase") or "").lower() in READ_ONLY_PHASES


def _shadow_actor(actor, named):
    alias = LEGACY_ACTOR_ALIASES.get(actor)
    return alias if alias and actor not in named else actor


def tenant_value(cfg, action, actor):
    section = cfg.get("shadow") if isinstance(cfg, dict) else None
    per_action = section.get(action) if isinstance(section, dict) else None
    if not isinstance(per_action, dict):
        return None
    actor = _shadow_actor(actor, per_action)
    if actor not in per_action:
        return None
    return _as_bool(per_action[actor])


def effective(cfg, action, row, actor):
    """(shadow, decided_by, field) - field is the exact setting that decided it."""
    override = tenant_value(cfg, action, actor)
    if override is not None:
        named = (cfg.get("shadow") or {}).get(action) or {}
        return override, FROM_TENANT, (f"{TENANT_CONFIG_LIST} shadow.{action}."
                                       f"{_shadow_actor(actor, named)}")
    by_actor = row.get("shadow_mode_by_actor")
    if isinstance(by_actor, dict):
        key = _shadow_actor(actor, by_actor)
        if key in by_actor and _as_bool(by_actor[key]) is not None:
            return (_as_bool(by_actor[key]), FROM_ACTOR,
                    f"{ACTIONS_LIST} {action}.shadow_mode_by_actor.{key}")
        if _as_bool(row.get("shadow_mode")) is None:
            # Per-actor row that does not name this actor: simulated.
            return (not is_read_only(row), FROM_DEFAULT,
                    f"{ACTIONS_LIST} {action}.shadow_mode_by_actor.{key} (not named)")
    value = _as_bool(row.get("shadow_mode"))
    if value is None:
        # Same fail-closed rule as the wrapper: missing or unreadable means
        # simulated for anything that can change something.
        return (not is_read_only(row), FROM_DEFAULT,
                f"{ACTIONS_LIST} {action}.shadow_mode (missing or unreadable)")
    return value, FROM_DEFAULT, f"{ACTIONS_LIST} {action}.shadow_mode"


def _state(shadow):
    return "shadow" if shadow else "live"


MARK = {FROM_TENANT: " ✱", FROM_ACTOR: "", FROM_DEFAULT: " †"}


# ── Customer values — the args the wrapper fills from the tenant config ─────

def value_slots(actions):
    """{(vendor, arg): {"used_by": [...], "required": bool}}.

    A slot is an arg a shipped response leaves empty for the customer to fill,
    which is exactly what SOCCommandWrapper fills from the tenant config.
    required means some action skips without it.
    """
    slots = {}
    for name, row in actions.items():
        for vendor, binding in (row.get("responses") or {}).items():
            if not isinstance(binding, dict):
                continue
            required = set(binding.get("required_args") or [])
            # The target arg is filled by the caller (target=), not by the tenant.
            target_arg = binding.get("target_arg") or row.get("target_arg")
            for arg, template in (binding.get("inline_args") or {}).items():
                if arg == target_arg:
                    continue
                if template in (None, ""):
                    slot = slots.setdefault((vendor, arg), {"used_by": [], "required": False})
                    slot["used_by"].append(name)
                    slot["required"] = slot["required"] or arg in required
    for slot in slots.values():
        slot["used_by"] = sorted(set(slot["used_by"]))
    return slots


def _current_value(cfg, vendor, arg):
    per_vendor = cfg.get(vendor)
    return per_vendor.get(arg) if isinstance(per_vendor, dict) else None


# ── status ───────────────────────────────────────────────────────────────────

def _status_actors(cfg: dict) -> list[str]:
    """The framework's actors, then any other actor the tenant config names, old names read as new."""
    named = set()
    section = cfg.get("shadow")
    if isinstance(section, dict):
        for per_action in section.values():
            if isinstance(per_action, dict):
                named |= {_shadow_actor(str(a).lower(), {}) for a in per_action}
    return list(ACTORS) + sorted(named - set(ACTORS))


def _shadow_status(actions: dict, cfg: dict, wanted: list[str], actors: list[str]) -> tuple[list, list, int]:
    """(rows, table, read_only): one row per action and actor, one table line per action, and how
    many actions are read-only. Without wanted, read-only actions are counted but not listed."""
    rows, table, read_only = [], [], 0
    for name in sorted(actions):
        row = actions[name]
        ro = is_read_only(row)
        read_only += ro
        listed = name in wanted if wanted else not ro
        if not listed:
            continue
        cells = []
        for actor in actors:
            shadow, decided_by, field = effective(cfg, name, row, actor)
            rows.append({"action": name, "actor": actor, "shadow": shadow,
                         "state": _state(shadow), "decided_by": decided_by,
                         "field": field, "read_only": ro})
            cells.append(_state(shadow) + MARK[decided_by])
        table.append([name] + cells)
    return rows, table, read_only


def _customer_values(actions: dict, cfg: dict) -> list[dict]:
    """Every customer value an action leaves empty: what the tenant has, and whether it is required."""
    values = []
    for (vendor, arg), slot in sorted(value_slots(actions).items()):
        current = _current_value(cfg, vendor, arg)
        values.append({"vendor": vendor, "arg": arg, "value": current,
                       "set": current not in (None, ""), "required": slot["required"],
                       "used_by": slot["used_by"]})
    return values


def _shadow_and_values_md(actors: list[str], table: list, values: list[dict], listed_all: bool,
                          read_only: int, exists: bool) -> list[str]:
    """The live-or-simulated table and the customer values table, with how to change each."""
    md = ["### SOC Framework — live or simulated, by actor", "",
          "| Action | " + " | ".join(actors) + " |",
          "|---|" + "---|" * len(actors)]
    md += ["| " + " | ".join(r) + " |" for r in table]
    md += ["",
           f"✱ `{TENANT_CONFIG_LIST}` → `shadow.<action>.<actor>`",
           f"(no mark) `{ACTIONS_LIST}` → `<action>.shadow_mode_by_actor.<actor>`",
           f"† `{ACTIONS_LIST}` → `<action>.shadow_mode`, one setting for every actor"]
    if listed_all:
        md.append(f"{read_only} read-only actions (enrichment, investigation) always run "
                  "live and are not listed.")
    md += ["", "Change one: `!SOCFWConfig command=shadow action=<action> actor=<actor> "
               "value=on|off|default` — add `apply=yes` to write."]

    md += ["", f"### Customer values in {TENANT_CONFIG_LIST}", "",
           "| Vendor | Setting | Value | Used by |", "|---|---|---|---|"]
    for v in values:
        shown = (f"`{v['value']}`" if v["set"]
                 else ("**missing** — required" if v["required"] else "not set (optional)"))
        md.append(f"| {v['vendor']} | {v['arg']} | {shown} | {', '.join(v['used_by'])} |")
    md += ["", "Set one: `!SOCFWConfig command=set vendor=<vendor> arg=<setting> "
               "value=<value>` — add `apply=yes` to write."]
    if not exists:
        md += ["", f"{TENANT_CONFIG_LIST} does not exist yet; the first `apply=yes` creates it."]
    return md


# Each status section below returns (outputs key, value, markdown lines), or raises
# ConfigError when what it reads is missing or malformed; status then says so and goes on.

def _mode_status(cfg: dict, job_rows: list[dict]) -> tuple[str, str, list[str]]:
    """The mode this tenant's settings match, judged with the installed JOBs when they could be read."""
    jobs_by_name = {r["job"]: {"scheduled": r.get("scheduled")} for r in job_rows if r.get("installed")}
    automation_modes, _ = split_modes(load_modes())
    current = matching_mode(cfg, automation_modes, jobs_by_name if job_rows else None) or "custom"
    return "mode", current, ["", "### Mode", "", f"This tenant matches: **{current}**. See the modes: "
                                                 "`!SOCFWConfig command=mode`"]


def _analyst_mode_status(cfg: dict) -> tuple[str, str, list[str]]:
    """The analyst mode this tenant's analyst buttons match; no line when the modes list has none.

    An unreadable modes list is already reported by the mode section, so it is not repeated here."""
    try:
        _, analyst_modes = split_modes(load_modes())
    except ConfigError:
        return "analyst_mode", "unknown", []
    current = matching_mode(cfg, analyst_modes, None) or "custom"
    return "analyst_mode", current, ([f"The analyst's buttons match: **{current}**."] if analyst_modes else [])


def _triage_status(cfg: dict) -> tuple[str, dict, list[str]]:
    """Auto Triage's threshold and window: shipped, this tenant's, and what the JOB uses."""
    view = _triage_view(cfg, shipped_triage())
    return "triage", view, ["", "### Auto Triage settings", ""] + _triage_table(view) + [
        "", "Change one: `!SOCFWConfig command=triage score_threshold=<n|off|default> "
            "window_hours=<n|default>` — add `apply=yes` to write."]


def _assignment_status(cfg: dict) -> tuple[str, dict, list[str]]:
    """The analyst assignment settings: shipped, this tenant's, and what assignment uses."""
    view = _assignment_view(cfg, shipped_assignment())
    return "assignment", view, (["", "### Analyst assignment settings", ""] + _assignment_table(view)
                                + ["", ASSIGNMENT_USAGE])


def _case_status(cfg: dict) -> tuple[str, dict, list[str]]:
    """Which cases Case Analysis looks at: shipped, this tenant's, and what it uses."""
    view = _case_view(cfg, shipped_case())
    return "case", view, ["", "### Case Analysis settings", ""] + _case_table(view) + ["", CASE_USAGE]


def _emergency_status(cfg: dict) -> tuple[str, dict, list[str]]:
    """Whether emergency response is on, and how many policies it has, edited or added here."""
    section = load_emergency_section()
    policies = merge_policies(section, cfg)
    local = sum(1 for p in policies if p.get("origin") != "shipped")
    on = section.get("enabled") is True
    summary = {"enabled": on, "policies": len(policies), "tenant_policies": local}
    return "emergency", summary, [
        "", "### Emergency response", "",
        f"{'On' if on else 'Off'}: {len(policies)} policies, "
        f"{local} edited or added on this tenant. See them: `!SOCFWConfig command=emergency`"]


def status(args: dict) -> CommandResults:
    """Which mutating actions are live or simulated per actor and why, the customer values, and the
    JOB, mode, triage, assignment, case and emergency settings. Reads only."""
    actions = load_actions()
    cfg, exists = load_tenant_config()

    wanted = _split(args.get("action"))
    unknown = [a for a in wanted if a not in actions]
    if unknown:
        raise ConfigError(f"unknown action {', '.join(unknown)}; run !SOCFWConfig "
                          "command=status to list them")

    actors = _status_actors(cfg)
    rows, table, read_only = _shadow_status(actions, cfg, wanted, actors)
    values = _customer_values(actions, cfg)
    outputs = {"contract_version": CONTRACT_VERSION, "command": "status",
               "tenant_config_list": TENANT_CONFIG_LIST, "tenant_config_exists": exists,
               "actors": actors, "rows": rows, "values": values}
    md = _shadow_and_values_md(actors, table, values, not wanted, read_only, exists)

    outputs["jobs"], job_md = _job_status()
    md += job_md
    sections = ((partial(_mode_status, cfg, outputs["jobs"]), "Modes unreadable"),
                (partial(_analyst_mode_status, cfg), "Modes unreadable"),
                (partial(_triage_status, cfg), "Auto Triage settings unreadable"),
                (partial(_assignment_status, cfg), "Analyst assignment settings unreadable"),
                (partial(_case_status, cfg), "Case Analysis settings unreadable"),
                (partial(_emergency_status, cfg), "Emergency response policies unreadable"),
                (partial(_respond_with_status, cfg), "respond_with unreadable"))
    for build, unreadable in sections:
        try:
            key, value, lines = build()
        except ConfigError as e:
            md += ["", f"{unreadable}: {e}"]
            continue
        outputs[key] = value
        md += lines
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Status",
                          outputs=outputs)


# ── shadow ───────────────────────────────────────────────────────────────────

def _valid_actors(actions: dict) -> set[str]:
    """The actors shadow accepts: the framework's own and any an action names, without the old names."""
    valid = set(ACTORS)
    for row in actions.values():
        valid |= {str(a).lower() for a in (row.get("shadow_mode_by_actor") or {})}
    return valid - set(LEGACY_ACTOR_ALIASES)


def _check_shadow_args(actions: dict, action: str, actors: list[str], value: str) -> None:
    """Refuse a missing or unknown action, value or actor, and an old actor name, naming the fix."""
    if not action:
        raise ConfigError("action is required, e.g. action=soc-star-case")
    if action not in actions:
        raise ConfigError(f"unknown action {action}; run !SOCFWConfig command=status to list them")
    if value not in SHADOW_VALUES:
        raise ConfigError("value must be on, off or default")
    if not actors:
        raise ConfigError("actor is required: one or more of " + ", ".join(ACTORS))
    renamed = [f"{a} is now {LEGACY_ACTOR_ALIASES[a]}" for a in actors if a in LEGACY_ACTOR_ALIASES]
    if renamed:
        raise ConfigError("; ".join(renamed) + " - use that name instead")
    unknown = [a for a in actors if a not in _valid_actors(actions)]
    if unknown:
        raise ConfigError(f"unknown actor {', '.join(unknown)}; use one or more of "
                          + ", ".join(ACTORS))


def _with_shadow(cfg: dict, action: str, row: dict, actors: list[str], value: str) -> tuple[dict, list[dict]]:
    """A copy of cfg with value set for each actor on action, and one change row per actor.

    default removes the actor's setting; an action or a shadow section left empty is removed too.
    """
    new_cfg = json.loads(json.dumps(cfg))
    section = new_cfg.setdefault("shadow", {})
    if not isinstance(section, dict):
        raise ConfigError(f"'shadow' in {TENANT_CONFIG_LIST} is not an object; fix it in "
                          "Settings > Lists")
    per_action = section.setdefault(action, {})
    if not isinstance(per_action, dict):
        raise ConfigError(f"'shadow.{action}' in {TENANT_CONFIG_LIST} is not an object; fix it "
                          "in Settings > Lists")

    changes = []
    for actor in actors:
        before, before_by, _ = effective(cfg, action, row, actor)
        if SHADOW_VALUES[value] is None:
            per_action.pop(actor, None)
        else:
            per_action[actor] = SHADOW_VALUES[value]
        after, after_by, after_field = effective(new_cfg, action, row, actor)
        changes.append({
            "actor": actor, "from": _state(before), "to": _state(after),
            "decided_by_before": before_by, "decided_by_after": after_by,
            "field_after": after_field,
            "changed": (before, before_by) != (after, after_by)})

    if not per_action:
        section.pop(action, None)
    if not section:
        new_cfg.pop("shadow", None)
    return new_cfg, changes


def shadow(args: dict) -> CommandResults:
    """Take one action on or off shadow for named actors, or back to what shipped. Dry run unless apply=yes."""
    actions = load_actions()
    action = str(args.get("action") or "").strip()
    actors = [a.lower() for a in _split(args.get("actor"))]
    value = str(args.get("value") or "").strip().lower()
    apply = _yes(args.get("apply"))
    _check_shadow_args(actions, action, actors, value)

    row = actions[action]
    outputs = {"contract_version": CONTRACT_VERSION, "command": "shadow",
               "dry_run": not apply, "applied": False, "action": action, "value": value,
               "changes": [], "refused": [], "tenant_config_list": TENANT_CONFIG_LIST,
               "creates_list": False, "recorded": False,
               "apply_command": (f"!SOCFWConfig command=shadow action={action} "
                                 f"actor={','.join(actors)} value={value} apply=yes")}

    if is_read_only(row):
        outputs["refused"].append({
            "action": action,
            "reason": f"read-only action (phase {row.get('phase')}); it always runs live "
                      "and is never shadowed"})
        return _shadow_result(outputs)

    cfg, exists = load_tenant_config()
    new_cfg, outputs["changes"] = _with_shadow(cfg, action, row, actors, value)
    if not any(c["changed"] for c in outputs["changes"]):
        return _shadow_result(outputs)

    outputs["creates_list"] = not exists
    if apply:
        write_tenant_config(new_cfg, exists)
        outputs["applied"] = True
        outputs["recorded"] = _record([
            {"universal_command": action, "action_actor": c["actor"],
             "shadow_mode_state": c["to"], "action_status": f"set {value}",
             "action_taken": f"{c['from']} -> {c['to']}"}
            for c in outputs["changes"] if c["changed"]])
    return _shadow_result(outputs)


def _shadow_result(o):
    md = []
    if o["refused"]:
        md.append(f"### {o['action']}: not changed")
        md += [f"- {r['reason']}" for r in o["refused"]]
    elif not any(c["changed"] for c in o["changes"]):
        md.append(f"### {o['action']}: already set — nothing to change")
    else:
        md.append(f"### {o['action']}: " + ("applied" if o["applied"]
                                             else "dry run, nothing written"))
    if o["changes"]:
        md += ["", "| Actor | Now | After | Decided by |", "|---|---|---|---|"]
        for c in o["changes"]:
            after = c["to"] + ("" if c["changed"] else " (unchanged)")
            md.append(f"| {c['actor']} | {c['from']} | {after} | `{c['field_after']}` |")
    md += _write_notes(o)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Shadow",
                          outputs=o)


# ── set ──────────────────────────────────────────────────────────────────────

def _pick_slot(slots: dict, vendor_arg: str, arg_arg: str) -> tuple[str, str]:
    """The (vendor, arg) slot the arguments name, matched without regard to case."""
    settable = ", ".join(f"{v} {a}" for v, a in sorted(slots))
    if not vendor_arg or not arg_arg:
        raise ConfigError(f"vendor and arg are required; settable values: {settable}")
    match = [(v, a) for v, a in slots
             if v.lower() == vendor_arg.lower() and a.lower() == arg_arg.lower()]
    if not match:
        raise ConfigError(f"{vendor_arg} {arg_arg} is not a customer value any action uses; "
                          f"settable values: {settable}")
    return match[0]


def _with_value(cfg: dict, vendor: str, arg: str, value: str, remove: bool) -> dict:
    """A copy of cfg with vendor.arg set to value, or removed (and the vendor with it once empty)."""
    new_cfg = json.loads(json.dumps(cfg))
    per_vendor = new_cfg.setdefault(vendor, {})
    if remove:
        per_vendor.pop(arg, None)
        if not per_vendor:
            new_cfg.pop(vendor, None)
    else:
        per_vendor[arg] = value
    return new_cfg


def _set_result(outputs: dict, slot: dict, remove: bool) -> CommandResults:
    """The War Room table and notes for set, with outputs as SOCFWConfig.Set."""
    vendor, arg = outputs["vendor"], outputs["arg"]
    if not outputs["changed"]:
        md = [f"### {vendor} {arg}: already set — nothing to change"]
    else:
        md = [f"### {vendor} {arg}: " + ("applied" if outputs["applied"] else "dry run, nothing written")]
    md += ["", "| Now | After | Used by |", "|---|---|---|",
           f"| {_shown(outputs['from'])} | {_shown(outputs['to'])} | {', '.join(slot['used_by'])} |"]
    if remove and slot["required"] and outputs["changed"]:
        md += ["", f"Without it, {', '.join(slot['used_by'])} skip for {vendor} with "
                   "\"not configured\"."]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Set",
                          outputs=outputs)


def set_value(args: dict) -> CommandResults:
    """Set one customer value in SOCFWTenantConfig, or remove it with value=default. Dry run unless apply=yes."""
    slots = value_slots(load_actions())
    vendor, arg = _pick_slot(slots, str(args.get("vendor") or "").strip(),
                             str(args.get("arg") or "").strip())
    value = "" if args.get("value") is None else str(args.get("value")).strip()
    if value == "":
        raise ConfigError("value is required; use value=default to remove the setting")
    remove = value.lower() == "default"
    apply = _yes(args.get("apply"))

    cfg, exists = load_tenant_config()
    if vendor in cfg and not isinstance(cfg[vendor], dict):
        raise ConfigError(f"'{vendor}' in {TENANT_CONFIG_LIST} is not an object; fix it in "
                          "Settings > Lists")
    new_cfg = _with_value(cfg, vendor, arg, value, remove)
    before, after = _current_value(cfg, vendor, arg), _current_value(new_cfg, vendor, arg)

    slot = slots[(vendor, arg)]
    outputs = {"contract_version": CONTRACT_VERSION, "command": "set",
               "dry_run": not apply, "applied": False, "vendor": vendor, "arg": arg,
               "from": before, "to": after, "changed": before != after,
               "required": slot["required"], "used_by": slot["used_by"],
               "tenant_config_list": TENANT_CONFIG_LIST, "creates_list": False,
               "recorded": False,
               "apply_command": f"!SOCFWConfig command=set vendor={vendor} arg={arg} "
                                f"value={value} apply=yes"}

    if outputs["changed"]:
        outputs["creates_list"] = not exists
        if apply:
            write_tenant_config(new_cfg, exists)
            outputs["applied"] = True
            outputs["recorded"] = _record([{
                "vendor": vendor, "action_status": f"set {arg}",
                "action_taken": f"{arg}: {_plain(before)} -> {_plain(after)}"}])
    return _set_result(outputs, slot, remove)


# ── job ──────────────────────────────────────────────────────────────────────

def _core_api(uri, body):
    """POST through the Core REST API integration; the response object, or ConfigError."""
    res = demisto.executeCommand("core-api-post", {"uri": uri, "body": json.dumps(body)})
    if _is_error(res):
        raise ConfigError(f"{uri} failed ({_error_text(res)}); jobs are read and written through "
                          "the Core REST API integration, the same one SOCFWHealthCheck uses")
    for e in res or []:
        contents = e.get("Contents") if isinstance(e, dict) else None
        if isinstance(contents, dict) and "response" in contents:
            return contents["response"]
    raise ConfigError(f"{uri} returned nothing readable")


def load_jobs():
    """The framework JOBs on this tenant, by name."""
    found = _core_api("/xsoar/public/v1/jobs/search", {"page": 0, "size": 200})
    data = found.get("data") if isinstance(found, dict) else found
    return {j.get("name"): j for j in (data or []) if isinstance(j, dict) and j.get("name") in JOBS}


USER_KEYS = ("username", "email", "id")


def _user_records(entry: object) -> list[dict]:
    """The user objects in one getUsers entry: its contents when that is a list, else its context values."""
    if not isinstance(entry, dict):
        return []
    if isinstance(entry.get("Contents"), list):
        records = entry["Contents"]
    else:
        records = []
        for value in (entry.get("EntryContext") or {}).values():
            records += value if isinstance(value, list) else [value]
    return [r for r in records if isinstance(r, dict)]


def load_users() -> set[str] | None:
    """Lowercased usernames, emails and ids of the tenant's users, or None if unreadable.

    A reply with no user objects in it (a markdown table only) is unreadable, not an empty tenant.
    """
    try:
        entries = demisto.executeCommand("getUsers", {})
    except Exception as e:  # noqa: BLE001
        demisto.debug(f"SOCFWConfig: getUsers failed: {e}")
        return None
    if _is_error(entries):
        return None
    records = [r for entry in entries or [] for r in _user_records(entry)]
    if not records:
        return None
    return {str(r[key]).strip().lower() for r in records for key in USER_KEYS if r.get(key)}


def _owner_ok(owner, users):
    """True a user, False not one, None when the user list could not be read."""
    if not owner or owner == OWNER_PLACEHOLDER:
        return False
    return None if users is None else owner.strip().lower() in users


def _on_off(scheduled):
    return "on" if scheduled else "off"


def _job_status():
    """Rows and table for status. Unreadable jobs are reported, never fatal."""
    md = ["", "### Framework JOBs", ""]
    try:
        jobs = load_jobs()
    except ConfigError as e:
        return [], md + [f"Could not read the jobs: {e}"]
    users = load_users()
    rows = []
    md += ["| Job | Schedule | Owner | Owner is a user | Next run |", "|---|---|---|---|---|"]
    for name in JOBS:
        j = jobs.get(name)
        if not j:
            rows.append({"job": name, "installed": False})
            md.append(f"| {name} | not installed | | | |")
            continue
        ok = _owner_ok(j.get("owner"), users)
        rows.append({"job": name, "installed": True, "scheduled": bool(j.get("scheduled")),
                     "owner": j.get("owner"), "owner_is_user": ok,
                     "next_run": j.get("nextRunTime") if j.get("scheduled") else None})
        md.append(f"| {name} | {_on_off(j.get('scheduled'))} | {_shown(j.get('owner'))} | "
                  f"{ {True: 'yes', False: '**no**', None: 'unknown'}[ok] } | "
                  f"{(j.get('nextRunTime') or '') if j.get('scheduled') else ''} |")
    md += ["", 'Owner: `!SOCFWConfig command=owner job="<job>" owner=<user>`; on or off: '
               '`!SOCFWConfig command=job job="<job>" value=on|off` — add `apply=yes` to write.']
    return rows, md


def _pick_job(args):
    name = str(args.get("job") or "").strip()
    match = [j for j in JOBS if j.lower() == name.lower()]
    if not match:
        raise ConfigError("job is required: one of " + ", ".join(JOBS))
    current = load_jobs().get(match[0])
    if not current:
        raise ConfigError(f"{match[0]} is not on this tenant; install soc-optimization-unified")
    return match[0], current


def _owner_command(name):
    return f'!SOCFWConfig command=owner job="{name}" owner=<user>'


def job(args):
    """Turn a framework JOB's schedule on or off. The owner is set by command=owner."""
    if str(args.get("owner") or "").strip():
        raise ConfigError("job turns the schedule on or off; set the owner with "
                          + _owner_command(str(args.get("job") or "<job>").strip()))
    value = str(args.get("value") or "").strip().lower()
    if value not in JOB_VALUES:
        raise ConfigError("value must be on or off")
    name, current = _pick_job(args)
    owner = current.get("owner") or ""
    before, after = bool(current.get("scheduled")), JOB_VALUES[value]
    if after and _owner_ok(owner, load_users()) is False:
        # Verified on deathstar 27 Oct 2026: the platform accepts it, then every run errors.
        raise ConfigError(f"{name} cannot run without an owner who is a user on this tenant "
                          f"(now {_plain(owner)}); set one first: {_owner_command(name)}")
    change = f"schedule: {_on_off(before)} -> {_on_off(after)}" if before != after else ""
    return _write_job(name, current, dict(current, scheduled=after), change,
                      f'!SOCFWConfig command=job job="{name}" value={value} apply=yes', args)


def owner(args):
    """Give a framework JOB an owner who is a user on this tenant. The schedule is unchanged."""
    who = str(args.get("owner") or "").strip()
    if not who:
        raise ConfigError("owner is required: an email or username on this tenant")
    name, current = _pick_job(args)
    ok = _owner_ok(who, load_users())
    if ok is None:
        raise ConfigError("could not read the tenant's users (getUsers) to check the owner")
    if not ok:
        raise ConfigError(f"{who} is not a user on this tenant; the owner must be one")
    before = current.get("owner") or ""
    change = f"owner: {_plain(before)} -> {who}" if before != who else ""
    return _write_job(name, current, dict(current, owner=who), change,
                      f'!SOCFWConfig command=owner job="{name}" owner={who} apply=yes', args)


def _write_job(name, current, updated, change, apply_cmd, args):
    """Dry run unless apply=yes; write, read back, record. Shared by job and owner."""
    apply = _yes(args.get("apply"))
    before = {"owner": current.get("owner") or "", "scheduled": bool(current.get("scheduled"))}
    after = {"owner": updated.get("owner") or "", "scheduled": bool(updated.get("scheduled"))}
    command = str(args.get("command") or "").strip().lower()
    outputs = {"contract_version": CONTRACT_VERSION, "command": command, "job": name,
               "dry_run": not apply, "applied": False, "changed": bool(change),
               "from": before, "to": after, "recorded": False, "apply_command": apply_cmd}
    if change and apply:
        _core_api("/xsoar/public/v1/jobs", updated)
        back = load_jobs().get(name) or {}
        landed = {"owner": back.get("owner") or "", "scheduled": bool(back.get("scheduled"))}
        if landed != after:
            raise ConfigError(f"{name} did not change on the tenant (read back owner "
                              f"{_plain(landed['owner'])}, schedule {_on_off(landed['scheduled'])})")
        outputs["applied"] = True
        outputs["next_run"] = back.get("nextRunTime") if after["scheduled"] else None
        outputs["recorded"] = _record([{"vendor": "SOCFramework", "job": name,
                                        "action_status": command,
                                        "action_taken": f"{name}: {change}"}])
    md = [f"### {name}: " + ("nothing to change" if not change
                             else "applied" if outputs["applied"] else "dry run, nothing written"),
          "", "| | Now | After |", "|---|---|---|",
          f"| Owner | {_shown(before['owner'])} | {_shown(after['owner'])} |",
          f"| Schedule | {_on_off(before['scheduled'])} | {_on_off(after['scheduled'])} |"]
    if outputs.get("next_run"):
        md += ["", f"Next run: {outputs['next_run']}"]
    if after["scheduled"] is False and _owner_ok(after["owner"], None) is False:
        md += ["", f"Before turning it on, set an owner: `{_owner_command(name)}`"]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Job",
                          outputs=outputs)


def _plain(value):
    return str(value) if value not in (None, "") else "(not set)"


def _shown(value):
    return f"`{value}`" if value not in (None, "") else "(not set)"


def _write_notes(o):
    changed = o["changed"] if "changed" in o else any(c["changed"] for c in o.get("changes", []))
    md = []
    if o.get("creates_list") and changed:
        md += ["", ("Created " if o["applied"] else "Will create ")
               + f"{o['tenant_config_list']} as a JSON list."]
    if o["applied"] and not o["recorded"]:
        md += ["", "The change is written, but its record in the execution dataset was not "
                   "(check the socfw_ir_execution_writer instance)."]
    if o["dry_run"] and changed:
        md += ["", f"To write it: `{o['apply_command']}`"]
    return md


# ── emergency ────────────────────────────────────────────────────────────────

POLICY_LIST = "SOCFrameworkPhasePolicy_V3"
EMERGENCY_ACTOR = "issue_emergency"
# Fields a policy can carry, in the order they are shown. Comma lists except
# confidence (a floor). about, source, rule_id, name_contains and tactic say which
# issues; verdict, confidence and exposure are the assessment gate.
EMERGENCY_FIELDS = ("about", "entity_type", "source", "rule_id", "name_contains", "tactic",
                    "verdict", "confidence", "exposure", "actions")
SUBJECT_FIELDS = ("about", "source", "rule_id", "name_contains", "tactic")
VERDICTS = ("malicious", "suspicious", "benign", "inconclusive", "any")
CONFIDENCES = ("low", "medium", "high", "any")
EXPOSURES = ("none", "attempted", "delivered", "executed", "unknown", "any")
ENABLED_VALUES = {"on": True, "off": False, "default": None}


def merge_policies(section, tenant_cfg):
    """Shipped policies edited by the tenant's, then the tenant's own, in order.

    The same merge SOCFWEmergencyResponse applies; a test holds the two to each other.
    """
    tenant = ((tenant_cfg or {}).get("emergency") or {}).get("policies") or {}
    if not isinstance(tenant, dict):
        tenant = {}
    out, seen = [], set()
    for p in (section or {}).get("policies") or []:
        if not isinstance(p, dict) or not p.get("policy"):
            continue
        name = p["policy"]
        merged = dict(p)
        edit = tenant.get(name)
        if isinstance(edit, dict):
            merged.update({k: v for k, v in edit.items() if k != "policy"})
            merged["origin"] = "shipped, edited on this tenant"
        else:
            merged["origin"] = "shipped"
        out.append(merged)
        seen.add(name)
    for name, p in tenant.items():
        if name in seen or not isinstance(p, dict):
            continue
        out.append(dict(p, policy=name, origin="this tenant"))
    return out


SECTION_SETTINGS = ("containable_roles", "containable_hosts", "protect", "role", "escalate_severity")
ROLES = ("workstation", "server", "domain_controller", "any")
SEVERITIES = ("low", "medium", "high", "critical")
ENTRY_KINDS = ("host", "ip", "cidr", "account", "domain", "list")


def merge_settings(section, tenant_cfg):
    """The section's host settings, each replaced whole by the tenant's when set.

    The same merge SOCFWEmergencyResponse applies; a test holds the two to each other.
    """
    tenant = (tenant_cfg or {}).get("emergency") or {}
    out = {}
    for key in SECTION_SETTINGS:
        if isinstance(tenant, dict) and key in tenant:
            out[key], out[f"{key}_from"] = tenant[key], "this tenant"
        else:
            out[key], out[f"{key}_from"] = (section or {}).get(key), "shipped"
    return out


def _check_entries(field, values, kinds):
    import ipaddress
    for v in values:
        kind, _, rest = v.partition(":")
        if kind.lower() not in kinds or not rest.strip():
            raise ConfigError(f"{field} entry {v!r} must be one of " + ", ".join(f"{k}:<...>" for k in kinds))
        if kind.lower() == "ip":
            try:
                ipaddress.ip_address(rest.strip())
            except ValueError:
                raise ConfigError(f"{field} entry {v!r}: {rest.strip()} is not an IP address")
        if kind.lower() == "cidr":
            try:
                ipaddress.ip_network(rest.strip(), strict=False)
            except ValueError:
                raise ConfigError(f"{field} entry {v!r}: {rest.strip()} is not a range like 10.0.5.0/24")


HOST_ENTRY_KINDS = ("host", "ip", "cidr", "list")


def _protect_entries(value: object) -> list[str]:
    """protect: hosts, addresses, ranges, accounts, domains or lists never to contain, as kind:<value>."""
    entries = _split(value)
    _check_entries("protect", entries, ENTRY_KINDS)
    return entries


def _containable_host_entries(value: object) -> list[str]:
    """containable_hosts: hosts, addresses, ranges or lists that may be contained, as kind:<value>."""
    entries = _split(value)
    _check_entries("containable_hosts", entries, HOST_ENTRY_KINDS)
    return entries


def _containable_roles(value: object) -> list[str]:
    """containable_roles: host roles that may be contained; any on its own turns the role check off."""
    roles = [r.lower() for r in _split(value)]
    unknown = [r for r in roles if r not in ROLES]
    if unknown:
        raise ConfigError(f"containable_roles {', '.join(unknown)} is not one of " + ", ".join(ROLES))
    if "any" in roles and len(roles) > 1:
        raise ConfigError("containable_roles=any turns the role check off; give it on its own")
    return roles


def _role_entries(value: object) -> list[str]:
    """role: host:<name or pattern>:<role> entries that say what a host is."""
    entries = _split(value)
    host_roles = ROLES[:-1]
    for entry in entries:
        parts = entry.split(":")
        well_formed = (len(parts) == 3 and parts[0].lower() == "host" and parts[1]
                       and parts[2].lower() in host_roles)
        if not well_formed:
            raise ConfigError(f"role entry {entry!r} must be host:<name or pattern>:<"
                              + "|".join(host_roles) + ">")
    return entries


def _escalate_severity(value: object) -> str:
    """escalate_severity: the severity a case is raised to when containment is blocked."""
    severity = str(value).strip().lower()
    if severity not in SEVERITIES:
        raise ConfigError("escalate_severity must be one of " + ", ".join(SEVERITIES))
    return severity


# Checked in this order, so the first bad setting named is the one reported.
SETTING_PARSERS = {"protect": _protect_entries, "containable_hosts": _containable_host_entries,
                   "containable_roles": _containable_roles, "role": _role_entries,
                   "escalate_severity": _escalate_severity}


def _settings_from_args(args: dict) -> dict:
    """{setting: value, or None for default} for the emergency settings this command names, validated."""
    edit = {}
    for setting, parse in SETTING_PARSERS.items():
        raw = str(args.get(setting) or "").strip()
        if not raw:
            continue
        edit[setting] = None if raw.lower() == "default" else parse(args.get(setting))
    return edit


def _settings_table(settings):
    def shown(key):
        v = settings.get(key)
        v = ", ".join(v) if isinstance(v, list) else v
        return f"`{v}`" if v not in (None, "", []) else "(none)"
    md = ["| Setting | Value | From |", "|---|---|---|"]
    for key in SECTION_SETTINGS:
        md.append(f"| {key} | {shown(key)} | {settings.get(key + '_from')} |")
    return md


def emergency_settings(args, section, cfg, exists, apply):
    edit = _settings_from_args(args)
    new_cfg = json.loads(json.dumps(cfg))
    em = new_cfg.setdefault("emergency", {})
    if not isinstance(em, dict):
        raise ConfigError(f"'emergency' in {TENANT_CONFIG_LIST} is not an object; fix it in Settings > Lists")
    for key, value in edit.items():
        if value is None:
            em.pop(key, None)
        else:
            em[key] = value
    if not em:
        new_cfg.pop("emergency", None)
    before, after = merge_settings(section, cfg), merge_settings(section, new_cfg)
    changed = before != after
    shown = " ".join(f"{k}={','.join(v) if isinstance(v, list) else ('default' if v is None else v)}"
                     for k, v in edit.items())
    outputs = {"contract_version": CONTRACT_VERSION, "command": "emergency", "settings": True,
               "dry_run": not apply, "applied": False, "changed": changed,
               "from": before, "to": after, "tenant_config_list": TENANT_CONFIG_LIST,
               "creates_list": False, "recorded": False,
               "apply_command": f"!SOCFWConfig command=emergency {shown} apply=yes"}
    if changed:
        outputs["creates_list"] = not exists
        if apply:
            write_tenant_config(new_cfg, exists)
            outputs["applied"] = True
            outputs["recorded"] = _record([{
                "universal_command": "emergency", "action_actor": EMERGENCY_ACTOR,
                "action_status": "settings", "action_taken": shown}])
    md = ["### Emergency response settings: " + ("nothing to change" if not changed
                                                  else "applied" if outputs["applied"]
                                                  else "dry run, nothing written"), ""]
    if changed:
        md += ["Now:"] + _settings_table(before) + ["", "After:"] + _settings_table(after)
    else:
        md += _settings_table(after)
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Emergency",
                          outputs=outputs)


def load_emergency_section():
    exists, doc = _read_list(POLICY_LIST)
    if not exists or doc is None:
        raise ConfigError(f"{POLICY_LIST} is missing or not valid JSON; "
                          "reinstall soc-optimization-unified")
    return ((doc.get("phases") or {}).get("triage") or {}).get("emergency") or {}


def _policy_on(p):
    return not (p.get("enabled") is False or str(p.get("enabled")).strip().lower() == "false")


def _gate(p):
    verdict = "/".join(_split(p.get("verdict")) or ["malicious"])
    confidence = str(p.get("confidence") or "high")
    gate = [f"verdict {verdict}"]
    if confidence != "any":
        gate.append(f"{confidence}+ confidence")
    if _split(p.get("exposure")):
        gate.append("exposure " + "/".join(_split(p.get("exposure"))))
    return ", ".join(gate)


def _subject(p):
    parts = []
    for field in SUBJECT_FIELDS:
        values = _split(p.get(field))
        if values:
            parts.append(f"{field} {', '.join(values)}")
    return "; ".join(parts) or "**nothing - never fires**"


def _name_only(p):
    return bool(_split(p.get("name_contains"))) and not any(
        _split(p.get(f)) for f in ("about", "source", "rule_id", "tactic"))


def _policy_view(p, actions, cfg):
    acts = []
    for a in _split(p.get("actions")):
        row = actions.get(a)
        state = "unknown action" if row is None else _state(effective(cfg, a, row, EMERGENCY_ACTOR)[0])
        acts.append({"action": a, "state": state})
    view = {f: p.get(f) for f in EMERGENCY_FIELDS
            if f != "actions" and p.get(f) not in (None, "", [])}
    view.update({"policy": p.get("policy"), "origin": p.get("origin"), "on": _policy_on(p),
                 "subject": _subject(p), "gate": _gate(p), "actions": acts,
                 "name_only": _name_only(p)})
    return view


def _emergency_table(views):
    md = ["| Policy | | Which issues | Gate | Actions (for issue_emergency) | From |",
          "|---|---|---|---|---|---|"]
    for v in views:
        acts = ", ".join(f"{a['action']} ({a['state']})" for a in v["actions"]) or "none"
        flag = " ⚠ name only" if v["name_only"] else ""
        md.append(f"| {v['policy']} | {'on' if v['on'] else 'off'} | {v['subject']}{flag} | "
                  f"{v['gate']} | {acts} | {v['origin']} |")
    return md


def _subject_fields(args: dict, shipped: bool) -> dict:
    """Which issues the policy is about: about, entity_type and source lowercased, rule_id, name_contains, tactic.

    rule_id and name_contains are refused on a shipped policy: rule ids are local to a tenant and names change.
    """
    fields = {}
    for field in ("about", "entity_type", "source"):
        if _split(args.get(field)):
            fields[field] = [v.lower() for v in _split(args.get(field))]
    for field in ("rule_id", "name_contains"):
        if _split(args.get(field)):
            if shipped:
                raise ConfigError(f"{field} belongs on a policy of this tenant's own, not on the "
                                  f"shipped {args.get('policy')}: rule ids are local to a tenant "
                                  "and names change. Give the new policy its own label.")
            fields[field] = _split(args.get(field))
    if _split(args.get("tactic")):
        fields["tactic"] = _split(args.get("tactic"))
    return fields


def _gate_fields(args: dict) -> dict:
    """The assessment gate: verdict and exposure lists and the confidence floor, each checked against its values."""
    fields = {}
    for field, allowed in (("verdict", VERDICTS), ("exposure", EXPOSURES)):
        values = [v.lower() for v in _split(args.get(field))]
        bad = [v for v in values if v not in allowed]
        if bad:
            raise ConfigError(f"{field} {', '.join(bad)} is not one of " + ", ".join(allowed))
        if values:
            fields[field] = values
    confidence = str(args.get("confidence") or "").strip().lower()
    if confidence:
        if confidence not in CONFIDENCES:
            raise ConfigError("confidence must be one of " + ", ".join(CONFIDENCES))
        fields["confidence"] = confidence
    return fields


def _policy_actions(args: dict, actions: dict) -> list[str]:
    """The actions named, each one that exists and is a containment action; empty when none is named."""
    wanted = _split(args.get("action"))
    unknown = [a for a in wanted if a not in actions]
    if unknown:
        raise ConfigError(f"unknown action {', '.join(unknown)}; run !SOCFWConfig "
                          "command=status to list them")
    not_containment = [a for a in wanted
                       if str(actions[a].get("phase") or "").lower() != "containment"]
    if not_containment:
        raise ConfigError(f"{', '.join(not_containment)} is not a containment action; emergency "
                          "response runs containment only - eradication and recovery wait for the case")
    return wanted


def _policy_enabled(args: dict) -> bool | None:
    """enabled=on or off as a bool; None when not given or default (default is handled by the caller)."""
    enabled = str(args.get("enabled") or "").strip().lower()
    if enabled and enabled not in ENABLED_VALUES:
        raise ConfigError("enabled must be on, off or default")
    return ENABLED_VALUES.get(enabled)


def _edit_from_args(args: dict, actions: dict, shipped: bool) -> dict:
    """The fields this command sets on the policy, validated, in the order they are shown."""
    edit = {**_subject_fields(args, shipped), **_gate_fields(args)}
    wanted = _policy_actions(args, actions)
    if wanted:
        edit["actions"] = wanted
    enabled = _policy_enabled(args)
    if enabled is not None:
        edit["enabled"] = enabled
    return edit


# The arguments that edit one policy; the section settings (SECTION_SETTINGS) apply to every policy.
POLICY_ARGS = ("about", "entity_type", "source", "rule_id", "name_contains", "tactic", "verdict",
               "confidence", "exposure", "action", "enabled")


def _given(args: dict, names: tuple | list) -> list[str]:
    """The names among these that the command was given a non-blank value for."""
    return [n for n in names if str(args.get(n) or "").strip()]


def _shipped_policy_names(section: dict) -> list[str]:
    """The shipped policies' labels, in list order; one with no label is skipped, as merge_policies does."""
    return [p["policy"] for p in (section.get("policies") or []) if isinstance(p, dict) and p.get("policy")]


def _emergency_listing(section: dict, actions: dict, cfg: dict) -> CommandResults:
    """Every policy, shipped and this tenant's, with each action's state for issue_emergency, and the settings."""
    views = [_policy_view(p, actions, cfg) for p in merge_policies(section, cfg)]
    on = section.get("enabled") is True
    md = ["### Emergency response policies", "",
          f"Issue-level response is **{'on' if on else 'off'}** in `{POLICY_LIST}` → "
          "`phases.triage.emergency.enabled`. Each action's state is what the wrapper "
          "does for `issue_emergency`; shadow records what would have happened.", ""]
    md += _emergency_table(views)
    md += ["", "**Which hosts and accounts may be contained** — every policy:", ""]
    md += _settings_table(merge_settings(section, cfg))
    md += ["", "A host action runs only on a host that is not protected and is either in "
               "containable_hosts (when set) or has a role in containable_roles. An unknown role "
               "is never contained. Blocked containment stars the case and raises its severity.",
           "", "Every policy that matches fires; each action runs once. The issue is closed "
               "as true positive, contained only when every action really ran.",
           "", "Edit or add: `!SOCFWConfig command=emergency policy=<label> ...` — "
               "add `apply=yes` to write. Back to shipped: `enabled=default`."]
    if any(v["name_only"] for v in views):
        md += ["", "⚠ name only: matches on the issue name alone, so it depends on how "
                   "the detection is named. Prefer rule_id where the issue has one."]
    return CommandResults(readable_output="\n".join(md),
                          outputs_prefix="SOCFWConfig.Emergency",
                          outputs={"contract_version": CONTRACT_VERSION, "command": "emergency",
                                   "enabled": on, "policies": views,
                                   "settings": merge_settings(section, cfg)})


def _check_new_policy(label: str, policy: dict) -> None:
    """A policy of this tenant's own must say which issues it is about and what it does."""
    if not any(_split(policy.get(f)) for f in SUBJECT_FIELDS):
        raise ConfigError(f"{label} is a new policy and needs at least one of about, "
                          "source, rule_id, name_contains or tactic")
    if not _split(policy.get("actions")):
        raise ConfigError(f"{label} is a new policy and needs action=<actions>")


def _policy_edited(cfg: dict, label: str, shipped: bool, edit: dict, reset: bool) -> tuple[dict, object, object]:
    """(new config, this tenant's entry for label before, and after). reset removes the entry;
    an edit is merged over it. A policies map or emergency section left empty is removed."""
    new_cfg = json.loads(json.dumps(cfg))
    em = new_cfg.setdefault("emergency", {})
    if not isinstance(em, dict) or not isinstance(em.setdefault("policies", {}), dict):
        raise ConfigError(f"'emergency' in {TENANT_CONFIG_LIST} is not an object; fix it in "
                          "Settings > Lists")
    tenant = em["policies"]
    before = tenant.get(label)
    if reset:
        tenant.pop(label, None)
    elif edit:
        merged = dict(before or {}, **edit)
        if not shipped:
            _check_new_policy(label, merged)
        tenant[label] = merged
    if not tenant:
        em.pop("policies", None)
    if not em:
        new_cfg.pop("emergency", None)
    after = (new_cfg.get("emergency") or {}).get("policies", {}).get(label)
    return new_cfg, before, after


def _named_policy_view(section: dict, actions: dict, cfg: dict, label: str) -> dict | None:
    """The merged view of the policy called label under cfg, or None when there is none."""
    return next((v for v in (_policy_view(p, actions, cfg) for p in merge_policies(section, cfg))
                 if v["policy"] == label), None)


def _policy_args_shown(args: dict) -> str:
    """The policy fields given, as they go back into the apply command."""
    return " ".join(f"{k}={','.join(_split(args.get(k)))}" if k != "confidence"
                    else f"confidence={args.get(k)}"
                    for k in _given(args, POLICY_ARGS))


def _policy_record(label: str, reset: bool, shipped: bool, after: object) -> dict:
    """The config_change row for a policy write."""
    removed = "returned to shipped" if shipped else "removed"
    taken = removed if reset else json.dumps(after, sort_keys=True)
    return {"universal_command": "emergency", "action_actor": EMERGENCY_ACTOR,
            "action_status": "reset" if reset else "set", "action_taken": f"policy {label}: {taken}"}


def _policy_result(outputs: dict, view_before: dict | None, view_after: dict | None) -> CommandResults:
    """The War Room table for one policy: now and after when both exist, else the one that does."""
    label, changed = outputs["policy"], outputs["changed"]
    md = [f"### Emergency policy {label}: " + ("nothing to change" if not changed
                                                else "applied" if outputs["applied"]
                                                else "dry run, nothing written"), ""]
    if changed and view_before and view_after:
        md += ["Now:"] + _emergency_table([view_before]) + ["", "After:"] + _emergency_table([view_after])
    elif view_after:
        md += _emergency_table([view_after])
    else:
        md += _emergency_table([view_before]) + ["", f"After: {label} is removed."]
    if view_after and view_after["name_only"]:
        md += ["", "⚠ This matches on the issue name alone. Prefer rule_id where the issue has one."]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Emergency",
                          outputs=outputs)


def emergency_policy(args: dict, actions: dict, section: dict, cfg: dict, exists: bool) -> CommandResults:
    """Edit one policy by its label, add one, or return one to what shipped with enabled=default."""
    label = str(args.get("policy") or "").strip()
    apply = _yes(args.get("apply"))
    shipped_names = _shipped_policy_names(section)
    shipped = label in shipped_names
    edit = _edit_from_args(args, actions, shipped)
    reset = str(args.get("enabled") or "").strip().lower() == "default"
    if reset and edit:
        raise ConfigError("enabled=default returns the policy to what shipped (or removes "
                          "this tenant's own); give it on its own")

    new_cfg, before, after = _policy_edited(cfg, label, shipped, edit, reset)
    view_before = _named_policy_view(section, actions, cfg, label)
    view_after = _named_policy_view(section, actions, new_cfg, label)
    if view_before is None and view_after is None:
        raise ConfigError(f"no policy {label}; shipped: {', '.join(shipped_names)}. To add one, "
                          "give it a subject (about, source, rule_id, name_contains or tactic) and action=")

    changed = before != after
    outputs = {"contract_version": CONTRACT_VERSION, "command": "emergency",
               "dry_run": not apply, "applied": False, "policy": label, "shipped": shipped,
               "changed": changed, "from": view_before, "to": view_after,
               "tenant_config_list": TENANT_CONFIG_LIST, "creates_list": False,
               "recorded": False,
               "apply_command": f"!SOCFWConfig command=emergency policy={label} "
                                f"{_policy_args_shown(args)} apply=yes"}
    if changed:
        outputs["creates_list"] = not exists
        if apply:
            write_tenant_config(new_cfg, exists)
            outputs["applied"] = True
            outputs["recorded"] = _record([_policy_record(label, reset, shipped, after)])
    return _policy_result(outputs, view_before, view_after)


def emergency(args: dict) -> CommandResults:
    """List the emergency response policies, set the settings every policy shares, or edit one policy."""
    actions = load_actions()
    section = load_emergency_section()
    cfg, exists = load_tenant_config()
    label = str(args.get("policy") or "").strip()
    shipped_names = _shipped_policy_names(section)

    setting_args = _given(args, SECTION_SETTINGS)
    if setting_args:
        if label or _given(args, POLICY_ARGS):
            raise ConfigError(f"{', '.join(setting_args)} apply to every policy; set them without "
                              "policy= or the policy fields")
        return emergency_settings(args, section, cfg, exists, _yes(args.get("apply")))
    if not label:
        if _given(args, POLICY_ARGS):
            raise ConfigError("policy is required to change one: the label of a shipped policy "
                              f"({', '.join(shipped_names)}) or a new one")
        return _emergency_listing(section, actions, cfg)
    return emergency_policy(args, actions, section, cfg, exists)


# ── triage ───────────────────────────────────────────────────────────────────

OPTIMIZATION_LIST = "SOCOptimizationConfig_V3"
TRIAGE_JOB_SECTION = "Triage Incidents JOB"
# Tenant key -> the field the JOB passes from SOCOptimizationConfig_V3. The tenant
# value wins in SOCAutoTriageScoreFilter, so a pack upgrade that rewrites the
# shipped list cannot undo it.
TRIAGE_FIELDS = {"score_threshold": "TriageScoreThreshold",
                 "window_hours": "TriageWindowHours"}


def shipped_triage():
    """The values SOCOptimizationConfig_V3 hands the Auto Triage JOB, or None each."""
    try:
        _, doc = _read_list(OPTIMIZATION_LIST)
    except ConfigError:
        doc = None
    fields = (((doc or {}).get(TRIAGE_JOB_SECTION) or {}).get("fields") or {})
    return {key: fields.get(field) for key, field in TRIAGE_FIELDS.items()}


def _number(text):
    n = float(text)
    return int(n) if n.is_integer() else n


def triage_value(key, raw):
    """What to store for key: a number, "off" (score only), or None to remove."""
    text = str(raw).strip().lower()
    if text == "default":
        return None
    if key == "score_threshold" and text == "off":
        return "off"
    try:
        n = _number(text)
    except ValueError:
        allowed = "a number, off or default" if key == "score_threshold" else "a number or default"
        raise ConfigError(f"{key} must be {allowed}, not {raw!r}")
    if key == "score_threshold" and n < 0:
        raise ConfigError("score_threshold must be 0 or more")
    if key == "window_hours" and n <= 0:
        raise ConfigError("window_hours must be more than 0; Auto Triage never closes a case "
                          "younger than this")
    return n


def _triage_section(cfg):
    section = cfg.get("triage", {})
    if not isinstance(section, dict):
        raise ConfigError(f"'triage' in {TENANT_CONFIG_LIST} is not an object; fix it in "
                          "Settings > Lists")
    return section


def _triage_view(cfg, shipped):
    section = _triage_section(cfg)
    view = {}
    for key in TRIAGE_FIELDS:
        tenant = section.get(key)
        view[key] = {"shipped": shipped.get(key), "tenant": tenant,
                     "effective": tenant if tenant not in (None, "") else shipped.get(key),
                     "from": "tenant" if tenant not in (None, "") else "shipped"}
    return view


def _triage_table(view):
    md = ["| Setting | Shipped | This tenant | Auto Triage uses |", "|---|---|---|---|"]
    for key, v in view.items():
        md.append(f"| {key} | {_shown(v['shipped'])} | {_shown(v['tenant'])} | "
                  f"{_shown(v['effective'])} |")
    return md


def triage(args):
    given = {k: args.get(k) for k in TRIAGE_FIELDS
             if str(args.get(k) if args.get(k) is not None else "").strip()}
    apply = _yes(args.get("apply"))
    cfg, exists = load_tenant_config()
    shipped = shipped_triage()
    before = _triage_view(cfg, shipped)

    if not given:
        md = ["### Auto Triage settings", ""] + _triage_table(before) + [
              "", f"Shipped values come from `{OPTIMIZATION_LIST}` → `{TRIAGE_JOB_SECTION}`; a value "
              f"set here is kept in `{TENANT_CONFIG_LIST}` and survives pack upgrades.",
              "score_threshold: cases scored at or below it may close; `off` ignores the score. "
              "window_hours: cases younger than this are never closed.",
              "", "Change one: `!SOCFWConfig command=triage score_threshold=<n|off|default> "
                  "window_hours=<n|default>` — add `apply=yes` to write."]
        return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Triage",
                              outputs={"contract_version": CONTRACT_VERSION, "command": "triage",
                                       "settings": before, "dry_run": True, "applied": False})

    new_cfg = json.loads(json.dumps(cfg))
    section = _triage_section(new_cfg)
    for key, raw in given.items():
        value = triage_value(key, raw)
        if value is None:
            section.pop(key, None)
        else:
            section[key] = value
    if section:
        new_cfg["triage"] = section
    else:
        new_cfg.pop("triage", None)
    after = _triage_view(new_cfg, shipped)

    changes = [{"setting": k, "from": before[k]["effective"], "to": after[k]["effective"],
                "from_source": before[k]["from"], "to_source": after[k]["from"],
                "changed": before[k]["tenant"] != after[k]["tenant"]} for k in given]
    changed = any(c["changed"] for c in changes)
    apply_args = " ".join(f"{k}={str(v).strip()}" for k, v in given.items())
    outputs = {"contract_version": CONTRACT_VERSION, "command": "triage",
               "dry_run": not apply, "applied": False, "changed": changed, "changes": changes,
               "settings": after, "tenant_config_list": TENANT_CONFIG_LIST,
               "creates_list": False, "recorded": False,
               "apply_command": f"!SOCFWConfig command=triage {apply_args} apply=yes"}

    if changed:
        outputs["creates_list"] = not exists
        if apply:
            write_tenant_config(new_cfg, exists)
            outputs["applied"] = True
            outputs["recorded"] = _record([
                {"universal_command": "auto_triage", "action_status": f"set {c['setting']}",
                 "action_taken": f"{c['setting']}: {_plain(c['from'])} ({c['from_source']}) -> "
                                 f"{_plain(c['to'])} ({c['to_source']})"}
                for c in changes if c["changed"]])

    md = ["### Auto Triage settings: " + ("nothing to change" if not changed else
                                          "applied" if outputs["applied"]
                                          else "dry run, nothing written"), ""]
    md += ["| Setting | Now | After |", "|---|---|---|"]
    md += [f"| {c['setting']} | {_shown(c['from'])} ({c['from_source']}) | "
           f"{_shown(c['to'])} ({c['to_source']}) |" for c in changes]
    if any(c["setting"] == "score_threshold" and c["to"] == "off" and c["changed"] for c in changes):
        md += ["", "With the score off, every unstarred New case older than the window closes. "
                   "Only starred cases are protected."]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Triage",
                          outputs=outputs)


# ── assignment ───────────────────────────────────────────────────────────────

ASSIGNMENT_JOB_SECTION = "Analyst Assignment JOB"
# Tenant key -> the field the JOB passes from SOCOptimizationConfig_V3. The tenant
# value wins in SOCFWAnalystSelect and SOCFWOnDutySync, so a pack upgrade that
# rewrites the shipped list cannot undo it, and nobody detaches the list.
ASSIGNMENT_FIELDS = {"roles": "AssignmentRoles", "groups": "AssignmentGroups",
                     "cases": "AssignmentCases", "domains": "AssignmentDomains",
                     "window": "AssignmentWindow", "max_per_analyst": "AssignmentMaxPerAnalyst",
                     "online_only": "AssignmentOnlineOnly"}
ASSIGNMENT_DOMAINS = ("security", "posture", "health")


def shipped_assignment():
    """The values SOCOptimizationConfig_V3 hands the assignment JOB, or None each."""
    try:
        _, doc = _read_list(OPTIMIZATION_LIST)
    except ConfigError:
        doc = None
    fields = (((doc or {}).get(ASSIGNMENT_JOB_SECTION) or {}).get("fields") or {})
    return {key: fields.get(field) for key, field in ASSIGNMENT_FIELDS.items()}


def _names_value(key: str, text: str) -> str:
    """roles or groups: a comma list of names, or none for no fallback."""
    names = [x.strip() for x in text.split(",") if x.strip()]
    if not names and text.lower() not in ("none", ""):
        raise ConfigError(f"{key} must be a comma list of names, none (no {key}) or default")
    return ", ".join(names) if names else "none"


def _cases_value(text: str) -> str:
    """cases: starred or all."""
    cases = text.lower()
    if cases not in ("starred", "all"):
        raise ConfigError("cases must be starred, all or default")
    return cases


def _domains_value(text: str) -> str:
    """domains: all, or a comma list of security, posture and health (a domain_ prefix is accepted)."""
    if text.lower() == "all":
        return "all"
    domains = [x.strip().lower() for x in text.split(",") if x.strip()]
    unknown = [x for x in domains if x.removeprefix("domain_") not in ASSIGNMENT_DOMAINS]
    if not domains or unknown:
        raise ConfigError("domains must be all, or a comma list of " + ", ".join(ASSIGNMENT_DOMAINS)
                          + ", or default")
    return ",".join(domains)


def _window_value(text: str) -> str:
    """window: how recent a case must be, as "<n> hours|days|months", or all."""
    window = text.lower()
    if window in ("all", "all time"):
        return "all"
    match = re.fullmatch(r"(\d+)\s*(hour|day|month)s?", window)
    if not match or int(match.group(1)) < 1:
        raise ConfigError("window must be a number of hours, days or months (24 hours, 7 days, "
                          "3 months), all or default")
    return f"{match.group(1)} {match.group(2)}s"


def _max_per_analyst_value(text: str) -> int | str:
    """max_per_analyst: open cases one analyst may hold, or unlimited (0, none and no limit mean the same)."""
    limit = text.lower()
    if limit in ("0", "unlimited", "none", "no limit"):
        return "unlimited"
    if not limit.isdigit():
        raise ConfigError("max_per_analyst must be a whole number, unlimited or default")
    return int(limit)


def _online_only_value(text: str) -> bool:
    """online_only: only analysts logged in now, as true/yes/1 or false/no/0."""
    answer = text.lower()
    if answer in ("true", "yes", "1"):
        return True
    if answer in ("false", "no", "0"):
        return False
    raise ConfigError("online_only must be true, false or default")


# Each takes the stripped text; roles and groups share a parser that names the setting in its refusal.
ASSIGNMENT_PARSERS = {"roles": partial(_names_value, "roles"), "groups": partial(_names_value, "groups"),
                      "cases": _cases_value,
                      "domains": _domains_value, "window": _window_value,
                      "max_per_analyst": _max_per_analyst_value, "online_only": _online_only_value}


def assignment_value(key: str, raw: object) -> object:
    """What to store for key, or None to remove. Same checks the scripts make, so a
    value that would stop the JOB is refused here instead."""
    text = str(raw).strip()
    if text.lower() == "default":
        return None
    parse = ASSIGNMENT_PARSERS.get(key)
    if parse is None:
        raise ConfigError(f"unknown assignment setting {key}")
    return parse(text)


def _assignment_section(cfg):
    section = cfg.get("assignment", {})
    if not isinstance(section, dict):
        raise ConfigError(f"'assignment' in {TENANT_CONFIG_LIST} is not an object; fix it in "
                          "Settings > Lists")
    return section


def _assignment_view(cfg, shipped):
    section = _assignment_section(cfg)
    view = {}
    for key in ASSIGNMENT_FIELDS:
        tenant = section.get(key)
        set_here = tenant not in (None, "")
        view[key] = {"shipped": shipped.get(key), "tenant": tenant,
                     "effective": tenant if set_here else shipped.get(key),
                     "from": "tenant" if set_here else "shipped"}
    return view


def _assignment_table(view):
    md = ["| Setting | Shipped | This tenant | Assignment uses |", "|---|---|---|---|"]
    for key, v in view.items():
        md.append(f"| {key} | {_shown(v['shipped'])} | {_shown(v['tenant'])} | "
                  f"{_shown(v['effective'])} |")
    return md


ASSIGNMENT_HELP = ("roles / groups: tenant roles and user groups that are on duty when no schedule "
                   "source is set up (none = no fallback). cases: starred or all. domains: security, "
                   "posture, health or all. window: how recent a case must be. max_per_analyst: open "
                   "cases one analyst may hold, or unlimited. online_only: only analysts logged in now.")
ASSIGNMENT_USAGE = ("Change one: `!SOCFWConfig command=assignment groups=<a,b> roles=<x,y> "
                    "cases=<starred|all> window=<24 hours> max_per_analyst=<n|unlimited> "
                    "online_only=<true|false> domains=<...>` — any subset, `default` removes one, "
                    "add `apply=yes` to write.")


def assignment(args):
    given = {k: args.get(k) for k in ASSIGNMENT_FIELDS
             if str(args.get(k) if args.get(k) is not None else "").strip()}
    apply = _yes(args.get("apply"))
    cfg, exists = load_tenant_config()
    shipped = shipped_assignment()
    before = _assignment_view(cfg, shipped)

    if not given:
        md = ["### Analyst assignment settings", ""] + _assignment_table(before) + [
              "", f"Shipped values come from `{OPTIMIZATION_LIST}` → `{ASSIGNMENT_JOB_SECTION}`; a value "
              f"set here is kept in `{TENANT_CONFIG_LIST}` and survives pack upgrades.",
              ASSIGNMENT_HELP, "", ASSIGNMENT_USAGE]
        return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Assignment",
                              outputs={"contract_version": CONTRACT_VERSION, "command": "assignment",
                                       "settings": before, "dry_run": True, "applied": False})

    new_cfg = json.loads(json.dumps(cfg))
    section = _assignment_section(new_cfg)
    for key, raw in given.items():
        value = assignment_value(key, raw)
        if value is None:
            section.pop(key, None)
        else:
            section[key] = value
    if section:
        new_cfg["assignment"] = section
    else:
        new_cfg.pop("assignment", None)
    after = _assignment_view(new_cfg, shipped)

    changes = [{"setting": k, "from": before[k]["effective"], "to": after[k]["effective"],
                "from_source": before[k]["from"], "to_source": after[k]["from"],
                "changed": before[k]["tenant"] != after[k]["tenant"]} for k in given]
    changed = any(c["changed"] for c in changes)
    apply_args = " ".join(f'{k}="{str(v).strip()}"' if "," in str(v) or " " in str(v).strip()
                          else f"{k}={str(v).strip()}" for k, v in given.items())
    outputs = {"contract_version": CONTRACT_VERSION, "command": "assignment",
               "dry_run": not apply, "applied": False, "changed": changed, "changes": changes,
               "settings": after, "tenant_config_list": TENANT_CONFIG_LIST,
               "creates_list": False, "recorded": False,
               "apply_command": f"!SOCFWConfig command=assignment {apply_args} apply=yes"}

    if changed:
        outputs["creates_list"] = not exists
        if apply:
            write_tenant_config(new_cfg, exists)
            outputs["applied"] = True
            outputs["recorded"] = _record([
                {"universal_command": "analyst_assignment", "action_status": f"set {c['setting']}",
                 "action_taken": f"{c['setting']}: {_plain(c['from'])} ({c['from_source']}) -> "
                                 f"{_plain(c['to'])} ({c['to_source']})"}
                for c in changes if c["changed"]])

    md = ["### Analyst assignment settings: " + ("nothing to change" if not changed else
                                                 "applied" if outputs["applied"]
                                                 else "dry run, nothing written"), ""]
    md += ["| Setting | Now | After |", "|---|---|---|"]
    md += [f"| {c['setting']} | {_shown(c['from'])} ({c['from_source']}) | "
           f"{_shown(c['to'])} ({c['to_source']}) |" for c in changes]
    if any(c["setting"] in ("roles", "groups") and c["changed"] for c in changes):
        md += ["", "The role and group fallback only fills the roster while no schedule source "
                   "(PagerDuty) is set up. The next JOB run replaces the fallback rows."]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Assignment",
                          outputs=outputs)


# ── case ─────────────────────────────────────────────────────────────────────

CASE_JOB_SECTION = "Case Analysis JOB"
# Tenant key -> the field the Case Analysis JOB passes from SOCOptimizationConfig_V3.
# The tenant value wins in the case selector, so a pack upgrade cannot undo it.
# max_analyses is also the re-pass setting: 1 analyses a case once, more re-analyses
# it only when it has changed since the last pass.
CASE_FIELDS = {"window_hours": "CaseWindowHours", "max_analyses": "CaseMaxAnalyses",
               "cases": "CaseCases"}


def shipped_case():
    """The values SOCOptimizationConfig_V3 hands the Case Analysis JOB, or None each."""
    try:
        _, doc = _read_list(OPTIMIZATION_LIST)
    except ConfigError:
        doc = None
    fields = (((doc or {}).get(CASE_JOB_SECTION) or {}).get("fields") or {})
    return {key: fields.get(field) for key, field in CASE_FIELDS.items()}


def case_value(key, raw):
    """What to store for key, or None to remove. Whole numbers only: the selector reads them as int."""
    text = str(raw).strip().lower()
    if text == "default":
        return None
    if key == "cases":
        if text not in ("unstarred", "all"):
            raise ConfigError("cases must be unstarred, all or default")
        return text
    if not text.isdigit() or int(text) < 1:
        raise ConfigError(f"{key} must be a whole number of 1 or more, or default")
    return int(text)


def _case_section(cfg):
    section = cfg.get("case", {})
    if not isinstance(section, dict):
        raise ConfigError(f"'case' in {TENANT_CONFIG_LIST} is not an object; fix it in "
                          "Settings > Lists")
    return section


def _case_view(cfg, shipped):
    section = _case_section(cfg)
    view = {}
    for key in CASE_FIELDS:
        tenant = section.get(key)
        set_here = tenant not in (None, "")
        view[key] = {"shipped": shipped.get(key), "tenant": tenant,
                     "effective": tenant if set_here else shipped.get(key),
                     "from": "tenant" if set_here else "shipped"}
    return view


def _case_table(view):
    md = ["| Setting | Shipped | This tenant | Case Analysis uses |", "|---|---|---|---|"]
    for key, v in view.items():
        md.append(f"| {key} | {_shown(v['shipped'])} | {_shown(v['tenant'])} | "
                  f"{_shown(v['effective'])} |")
    return md


CASE_HELP = ("window_hours: only cases changed within this many hours are analysed. max_analyses: "
             "passes per case - 1 is one pass, more re-analyses a case only when it has changed. "
             "cases: all analyses every case, starred or not; unstarred leaves starred cases to the "
             "analysts who own them.")
CASE_USAGE = ("Change one: `!SOCFWConfig command=case window_hours=<n> max_analyses=<n> "
              "cases=<unstarred|all>` — any subset, `default` removes one, add `apply=yes` to write.")


def case(args):
    given = {k: args.get(k) for k in CASE_FIELDS
             if str(args.get(k) if args.get(k) is not None else "").strip()}
    apply = _yes(args.get("apply"))
    cfg, exists = load_tenant_config()
    shipped = shipped_case()
    before = _case_view(cfg, shipped)

    if not given:
        md = ["### Case Analysis settings", ""] + _case_table(before) + [
              "", f"Shipped values come from `{OPTIMIZATION_LIST}` → `{CASE_JOB_SECTION}`; a value "
              f"set here is kept in `{TENANT_CONFIG_LIST}` and survives pack upgrades.",
              CASE_HELP, "", CASE_USAGE]
        return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Case",
                              outputs={"contract_version": CONTRACT_VERSION, "command": "case",
                                       "settings": before, "dry_run": True, "applied": False})

    new_cfg = json.loads(json.dumps(cfg))
    section = _case_section(new_cfg)
    for key, raw in given.items():
        value = case_value(key, raw)
        if value is None:
            section.pop(key, None)
        else:
            section[key] = value
    if section:
        new_cfg["case"] = section
    else:
        new_cfg.pop("case", None)
    after = _case_view(new_cfg, shipped)

    changes = [{"setting": k, "from": before[k]["effective"], "to": after[k]["effective"],
                "from_source": before[k]["from"], "to_source": after[k]["from"],
                "changed": before[k]["tenant"] != after[k]["tenant"]} for k in given]
    changed = any(c["changed"] for c in changes)
    apply_args = " ".join(f"{k}={str(v).strip()}" for k, v in given.items())
    outputs = {"contract_version": CONTRACT_VERSION, "command": "case",
               "dry_run": not apply, "applied": False, "changed": changed, "changes": changes,
               "settings": after, "tenant_config_list": TENANT_CONFIG_LIST,
               "creates_list": False, "recorded": False,
               "apply_command": f"!SOCFWConfig command=case {apply_args} apply=yes"}

    if changed:
        outputs["creates_list"] = not exists
        if apply:
            write_tenant_config(new_cfg, exists)
            outputs["applied"] = True
            outputs["recorded"] = _record([
                {"universal_command": "case_analysis", "action_status": f"set {c['setting']}",
                 "action_taken": f"{c['setting']}: {_plain(c['from'])} ({c['from_source']}) -> "
                                 f"{_plain(c['to'])} ({c['to_source']})"}
                for c in changes if c["changed"]])

    md = ["### Case Analysis settings: " + ("nothing to change" if not changed else
                                            "applied" if outputs["applied"]
                                            else "dry run, nothing written"), ""]
    md += ["| Setting | Now | After |", "|---|---|---|"]
    md += [f"| {c['setting']} | {_shown(c['from'])} ({c['from_source']}) | "
           f"{_shown(c['to'])} ({c['to_source']}) |" for c in changes]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Case",
                          outputs=outputs)


# ── close ────────────────────────────────────────────────────────────────────

CLOSE_ACTION = "soc-close-issue-unassessed"
# Tenant key -> what it is. Each is one reason an issue closes without an assessment,
# except comment, which is the tenant's own text added to every such closing note.
CLOSE_FIELDS = ("report_mailboxes", "comment")
ADDRESS = re.compile(r"^[\w.%+-]+@[\w-]+(\.[\w-]+)+$")
CLOSE_HELP = ("report_mailboxes: mail delivered to one of these abuse/report mailboxes is not assessed "
              "and its issue is closed with a note; a click is still assessed. comment: your own text, "
              "added to the closing note. The case is never closed. The close is the action "
              f"`{CLOSE_ACTION}`, which ships in shadow, so it is only recorded until you turn it on: "
              f"`!SOCFWConfig command=shadow action={CLOSE_ACTION} actor=automation value=off apply=yes`.")
CLOSE_USAGE = ("Change one: `!SOCFWConfig command=close report_mailboxes=\"abuse@example.com, "
               "phish@example.com\" comment=\"<text>\"` — any subset, the addresses given replace the "
               "whole list, `default` removes one, add `apply=yes` to write.")


def _close_section(cfg):
    section = cfg.get("close", {})
    if not isinstance(section, dict):
        raise ConfigError(f"'close' in {TENANT_CONFIG_LIST} is not an object; fix it in "
                          "Settings > Lists")
    boxes = section.get("report_mailboxes", [])
    if not isinstance(boxes, list) or not all(isinstance(v, str) for v in boxes):
        raise ConfigError(f"'close.report_mailboxes' in {TENANT_CONFIG_LIST} is not a list of "
                          "addresses; fix it in Settings > Lists")
    return section


def close_value(key, raw):
    """What to store for key, or None to remove it."""
    text = str(raw).strip()
    if text.lower() == "default":
        return None
    if key == "comment":
        return text
    out = []
    for item in _split(raw):
        address = item.lower()
        if not ADDRESS.match(address):
            raise ConfigError(f"{item} is not an email address; give full addresses separated "
                              "by commas, or default to empty the list")
        if address not in out:
            out.append(address)
    return out or None


def _close_shown(value):
    if isinstance(value, list):
        return ", ".join(value) or "(not set)"
    return _plain(value)


def _close_table(section):
    md = ["| Setting | This tenant |", "|---|---|"]
    md += [f"| {key} | {_close_shown(section.get(key))} |" for key in CLOSE_FIELDS]
    return md


def close(args):
    given = {k: args.get(k) for k in CLOSE_FIELDS
             if str(args.get(k) if args.get(k) is not None else "").strip() not in ("", "[]")}
    apply = _yes(args.get("apply"))
    cfg, exists = load_tenant_config()
    before = dict(_close_section(cfg))

    if not given:
        md = ["### Close without assessment", ""] + _close_table(before) + ["", CLOSE_HELP, "", CLOSE_USAGE]
        return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Close",
                              outputs={"contract_version": CONTRACT_VERSION, "command": "close",
                                       "settings": before, "dry_run": True, "applied": False})

    new_cfg = json.loads(json.dumps(cfg))
    section = _close_section(new_cfg)
    for key, raw in given.items():
        value = close_value(key, raw)
        if value is None:
            section.pop(key, None)
        else:
            section[key] = value
    if section:
        new_cfg["close"] = section
    else:
        new_cfg.pop("close", None)

    changes = [{"setting": k, "from": before.get(k), "to": section.get(k),
                "changed": before.get(k) != section.get(k)} for k in given]
    changed = any(c["changed"] for c in changes)
    apply_args = " ".join(
        '{}="{}"'.format(k, ", ".join(section[k]) if isinstance(section.get(k), list)
                         else section.get(k) if section.get(k) is not None else "default")
        for k in given)
    outputs = {"contract_version": CONTRACT_VERSION, "command": "close",
               "dry_run": not apply, "applied": False, "changed": changed, "changes": changes,
               "settings": dict(section), "tenant_config_list": TENANT_CONFIG_LIST,
               "creates_list": False, "recorded": False,
               "apply_command": f"!SOCFWConfig command=close {apply_args} apply=yes"}

    if changed:
        outputs["creates_list"] = not exists
        if apply:
            write_tenant_config(new_cfg, exists)
            outputs["applied"] = True
            outputs["recorded"] = _record([
                {"universal_command": "close_without_assessment", "action_status": f"set {c['setting']}",
                 "action_taken": f"{c['setting']}: {_close_shown(c['from'])} -> {_close_shown(c['to'])}"}
                for c in changes if c["changed"]])

    md = ["### Close without assessment: " + ("nothing to change" if not changed else
                                               "applied" if outputs["applied"]
                                               else "dry run, nothing written"), ""]
    md += ["| Setting | Now | After |", "|---|---|---|"]
    md += [f"| {c['setting']} | {_close_shown(c['from'])} | {_close_shown(c['to'])} |" for c in changes]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Close",
                          outputs=outputs)


# ── mode ─────────────────────────────────────────────────────────────────────

MODES_LIST = "SOCFWConfigModes"
DEFAULT_MODE = "default"


def load_modes():
    """{name: mode} from SOCFWConfigModes, checked against the actions list."""
    exists, doc = _read_list(MODES_LIST)
    modes = (doc or {}).get("modes") if exists else None
    if not isinstance(modes, dict) or not modes:
        raise ConfigError(f"{MODES_LIST} is missing or has no modes; reinstall soc-optimization-unified")
    return modes


def mode_switches(modes):
    """Every (action, actor) any mode sets, in list order. Each mode sets all of them."""
    seen = []
    for m in modes.values():
        for action, actors in (m.get("shadow") or {}).items():
            for actor in actors:
                if (action, actor) not in seen:
                    seen.append((action, actor))
    return seen


def mode_jobs(modes):
    seen = []
    for m in modes.values():
        for name in (m.get("jobs") or {}):
            if name not in seen:
                seen.append(name)
    return seen


ANALYST_ACTOR = "analyst"


def _is_analyst_mode(m: dict) -> bool:
    """A mode that names only the analyst's buttons. It leaves every other switch and the JOBs alone."""
    actors = {actor for per_action in (m.get("shadow") or {}).values() for actor in per_action}
    return actors == {ANALYST_ACTOR}


def split_modes(modes: dict) -> tuple[dict, dict]:
    """(the modes that set automation and the JOBs, the modes that set the analyst's buttons)."""
    analyst = {n: m for n, m in modes.items() if _is_analyst_mode(m)}
    return {n: m for n, m in modes.items() if n not in analyst}, analyst


def modes_like(modes: dict, name: str) -> dict:
    """The modes of the same kind as this one. Applying a mode sets and clears only what its kind names."""
    automation, analyst = split_modes(modes)
    return analyst if name in analyst else automation


def _apply_mode_shadow(cfg, modes, name):
    """A copy of cfg with this mode's shadow settings, or all of them removed for default."""
    new_cfg = json.loads(json.dumps(cfg))
    section = new_cfg.get("shadow", {})
    if not isinstance(section, dict):
        raise ConfigError(f"'shadow' in {TENANT_CONFIG_LIST} is not an object; fix it in Settings > Lists")
    wanted = (modes[name].get("shadow") or {}) if name != DEFAULT_MODE else {}
    for action, actor in mode_switches(modes):
        per_action = section.setdefault(action, {})
        if not isinstance(per_action, dict):
            raise ConfigError(f"'shadow.{action}' in {TENANT_CONFIG_LIST} is not an object; fix it "
                              "in Settings > Lists")
        value = (wanted.get(action) or {}).get(actor)
        if value is None:
            per_action.pop(actor, None)
        else:
            per_action[actor] = bool(value)
        if not per_action:
            section.pop(action, None)
    if section:
        new_cfg["shadow"] = section
    else:
        new_cfg.pop("shadow", None)
    return new_cfg


def matching_mode(cfg, modes, jobs):
    """The mode this tenant's settings equal, 'default' for none set, or None (custom)."""
    section = cfg.get("shadow") if isinstance(cfg.get("shadow"), dict) else {}

    def tenant(action, actor):
        per = section.get(action)
        return per.get(actor) if isinstance(per, dict) else None

    def job_on(name):
        j = (jobs or {}).get(name)
        return None if j is None else bool(j.get("scheduled"))

    switches, names = mode_switches(modes), mode_jobs(modes)
    if all(tenant(a, r) is None for a, r in switches) and all(job_on(n) in (False, None) for n in names):
        return DEFAULT_MODE
    for name, m in modes.items():
        sh, jb = m.get("shadow") or {}, m.get("jobs") or {}
        if all(tenant(a, r) == (sh.get(a) or {}).get(r) for a, r in switches) and \
                all(job_on(n) in (None, jb.get(n) == "on") for n in names):
            return name
    return None


def _mode_cell(m: dict, action: str, actor: str) -> str:
    """What one mode does to one switch; a dash where the mode leaves it alone."""
    value = (m.get("shadow") or {}).get(action, {}).get(actor)
    return "—" if value is None else _state(value)


def _mode_listing(modes: dict, cfg: dict, actions: dict, jobs: dict | None) -> list[str]:
    """The table of every mode against this tenant, then each mode's description."""
    names = list(modes)
    md = ["### SOC Framework modes", "", "| Setting | " + " | ".join(names) + " | This tenant |",
          "|---|" + "---|" * (len(names) + 1)]
    for action, actor in mode_switches(modes):
        row = actions.get(action)
        now = _state(effective(cfg, action, row, actor)[0]) if row else "not installed"
        cells = [_mode_cell(m, action, actor) for m in modes.values()]
        md.append(f"| {action} ({actor}) | " + " | ".join(cells) + f" | {now} |")
    for job_name in mode_jobs(modes):
        j = (jobs or {}).get(job_name)
        now = "unknown" if jobs is None else ("not installed" if j is None else _on_off(j.get("scheduled")))
        md.append(f"| {job_name} JOB | " + " | ".join("—" if _is_analyst_mode(m) else
                                                    (m.get("jobs") or {}).get(job_name, "off")
                                                    for m in modes.values()) + f" | {now} |")
    md += [""] + [f"- **{n}** — {m.get('description', '')}" for n, m in modes.items()]
    md += [f"- **{DEFAULT_MODE}** — removes these settings and turns the JOBs off: what the pack installs."]
    if split_modes(modes)[1]:
        md += ["", "A dash means the mode leaves that setting as it is."]
    return md


def _mode_listing_result(modes: dict, cfg: dict, actions: dict, jobs: dict | None,
                         current: str | None, analyst: str | None) -> CommandResults:
    """Every mode against this tenant, and which one it matches for automation and for the analyst's buttons."""
    md = _mode_listing(modes, cfg, actions, jobs)
    md += ["", f"This tenant matches: **{current or 'custom'}**"]
    if split_modes(modes)[1]:
        md += [f"The analyst's buttons match: **{analyst or 'custom'}**"]
    md += ["", "Apply one: `!SOCFWConfig command=mode mode=<name> owner=<email>` — add `apply=yes` to write."]
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Mode",
                          outputs={"contract_version": CONTRACT_VERSION, "command": "mode",
                                   "modes": list(modes), "current": current or "custom",
                                   "analyst": analyst or "custom"})


def _check_mode_args(name: str, who: str, modes: dict, actions: dict) -> None:
    """Refuse an unknown mode, a modes list naming actions not installed, and an owner that is not an email."""
    if name != DEFAULT_MODE and name not in modes:
        raise ConfigError(f"unknown mode {name}; use one of: " + ", ".join(list(modes) + [DEFAULT_MODE]))
    missing = sorted({a for a, _ in mode_switches(modes) if a not in actions})
    if missing:
        raise ConfigError(f"{MODES_LIST} names actions not in {ACTIONS_LIST}: {', '.join(missing)}")
    if who and "@" not in who:
        raise ConfigError("owner is the email of a user on this tenant")


def _mode_shadow_changes(cfg: dict, new_cfg: dict, modes: dict, actions: dict) -> list[dict]:
    """One row per switch any mode sets: live or shadow now and after, and whether the tenant value moves."""
    changes = []
    for action, actor in mode_switches(modes):
        row = actions[action]
        before, after = effective(cfg, action, row, actor)[0], effective(new_cfg, action, row, actor)[0]
        changes.append({"action": action, "actor": actor, "from": _state(before), "to": _state(after),
                        "changed": tenant_value(cfg, action, actor) != tenant_value(new_cfg, action, actor)})
    return changes


def _mode_job_plan(modes: dict, name: str, jobs: dict | None, who: str,
                   users: set | None) -> tuple[list[dict], list[str]]:
    """(plan, notes): for each JOB a mode names, its owner and schedule now and after, and the update to send.

    A JOB that is not installed, or that could not be read, is noted and left alone. A JOB the mode
    wants on stays off, with a note, while its owner is not a user on this tenant.
    """
    plan, notes = [], []
    for job_name in mode_jobs(modes):
        want_on = name != DEFAULT_MODE and (modes[name].get("jobs") or {}).get(job_name) == "on"
        if jobs is None:
            notes.append(f"{job_name}: could not read the jobs (Core REST API integration); not changed.")
            continue
        job_now = jobs.get(job_name)
        if job_now is None:
            notes.append(f"{job_name} is not installed; not changed.")
            continue
        owner_now = job_now.get("owner") or ""
        owner_after = who or owner_now
        if want_on and _owner_ok(owner_after, users) is False:
            notes.append(f"{job_name} stays off: it needs an owner who is a user on this tenant (now "
                         f"{_plain(owner_now)}). Run again with owner=<email>.")
            want_on = False
        change = [f"owner: {_plain(owner_now)} -> {owner_after}"] if owner_after != owner_now else []
        if bool(job_now.get("scheduled")) != want_on:
            change.append(f"schedule: {_on_off(job_now.get('scheduled'))} -> {_on_off(want_on)}")
        plan.append({"job": job_name,
                     "from": {"owner": owner_now, "scheduled": bool(job_now.get("scheduled"))},
                     "to": {"owner": owner_after, "scheduled": want_on}, "changed": bool(change),
                     "change": "; ".join(change),
                     "updated": dict(job_now, scheduled=want_on, owner=owner_after)})
    return plan, notes


def _write_mode_jobs(plan: list[dict], name: str) -> list[dict]:
    """Send each changed JOB, read it back, and return its config_change rows. A JOB that did not change
    on the tenant is an error: the shadow settings are already written by then."""
    rows = []
    for p in plan:
        if not p["changed"]:
            continue
        _core_api("/xsoar/public/v1/jobs", p["updated"])
        back = load_jobs().get(p["job"]) or {}
        landed = {"owner": back.get("owner") or "", "scheduled": bool(back.get("scheduled"))}
        if landed != p["to"]:
            raise ConfigError(f"the shadow settings were written, but {p['job']} did not change on "
                              f"the tenant (read back owner {_plain(landed['owner'])}, schedule "
                              f"{_on_off(landed['scheduled'])})")
        rows.append({"vendor": "SOCFramework", "job": p["job"], "action_status": f"mode {name}",
                     "action_taken": f"{p['job']}: {p['change']}"})
    return rows


def _mode_result(outputs: dict, plan: list[dict]) -> CommandResults:
    """The War Room table: each switch and JOB now and after, then the notes."""
    title = ("nothing to change" if not outputs["changed"] else "applied" if outputs["applied"]
             else "dry run, nothing written")
    matched = "The analyst's buttons matched" if outputs.get("analyst_only") else "This tenant matched"
    md = [f"### Mode {outputs['mode']}: {title}", "", f"{matched}: {outputs['from_mode']}", "",
          "| Setting | Now | After |", "|---|---|---|"]
    md += [f"| {c['action']} ({c['actor']}) | {c['from']} | {c['to']}{'' if c['changed'] else ' (no change)'} |"
           for c in outputs["changes"]]
    for p in plan:
        md.append(f"| {p['job']} JOB | {_on_off(p['from']['scheduled'])}, owner {_shown(p['from']['owner'])} | "
                  f"{_on_off(p['to']['scheduled'])}, owner {_shown(p['to']['owner'])} |")
    if outputs["notes"]:
        md += [""] + [f"- {n}" for n in outputs["notes"]]
    if outputs.get("analyst_only"):
        md += ["", "Not changed: starring, closing, assignment, automatic containment and the JOBs."]
    if outputs.get("undo"):
        md += ["", f"To put the buttons back: `!SOCFWConfig command=mode mode={outputs['undo']} apply=yes`"]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.Mode", outputs=outputs)


def mode(args: dict) -> CommandResults:
    """List the modes against this tenant, or apply one: its shadow settings and JOBs (owner=<email>
    optional). mode=default removes them and turns the JOBs off. Dry run unless apply=yes."""
    modes = load_modes()
    actions = load_actions()
    cfg, exists = load_tenant_config()
    name = str(args.get("mode") or "").strip().lower()
    who = str(args.get("owner") or "").strip()
    apply = _yes(args.get("apply"))
    try:
        jobs = load_jobs()
    except ConfigError:
        jobs = None
    automation_modes, analyst_modes = split_modes(modes)
    current = matching_mode(cfg, automation_modes, jobs)
    analyst = matching_mode(cfg, analyst_modes, None)

    if not name:
        if who:
            raise ConfigError("owner goes with a mode: !SOCFWConfig command=mode mode=<name> owner=<email>")
        return _mode_listing_result(modes, cfg, actions, jobs, current, analyst)
    _check_mode_args(name, who, modes, actions)

    analyst_only = name in analyst_modes
    all_modes, modes = modes, modes_like(modes, name)
    if analyst_only:
        current = analyst
    new_cfg = _apply_mode_shadow(cfg, modes, name)
    changes = _mode_shadow_changes(cfg, new_cfg, modes, actions)
    users = load_users() if (who or name != DEFAULT_MODE) else None
    if who and _owner_ok(who, users) is not True:
        raise ConfigError(f"{who} is not a user on this tenant" if users is not None
                          else "could not read the tenant's users (getUsers) to check the owner")
    plan, notes = _mode_job_plan(modes, name, jobs, who, users)

    shadow_changed = any(c["changed"] for c in changes)
    changed = shadow_changed or any(p["changed"] for p in plan)
    owner_arg = f" owner={who}" if who else ""
    outputs = {"contract_version": CONTRACT_VERSION, "command": "mode", "mode": name,
               "dry_run": not apply, "applied": False, "changed": changed, "from_mode": current or "custom",
               "changes": changes, "jobs": [{k: v for k, v in p.items() if k != "updated"} for p in plan],
               "notes": notes, "tenant_config_list": TENANT_CONFIG_LIST, "creates_list": False,
               "recorded": False, "apply_command": f"!SOCFWConfig command=mode mode={name}{owner_arg} apply=yes"}
    if analyst_only:
        outputs["analyst_only"] = True
        outputs["undo"] = all_modes[name].get("undo") or ""

    if changed and apply:
        rows = []
        if shadow_changed:
            outputs["creates_list"] = not exists
            write_tenant_config(new_cfg, exists)
            rows += [{"universal_command": c["action"], "action_actor": c["actor"],
                      "shadow_mode_state": c["to"], "action_status": f"mode {name}",
                      "action_taken": f"{c['from']} -> {c['to']}"} for c in changes if c["changed"]]
        rows += _write_mode_jobs(plan, name)
        outputs["applied"] = True
        outputs["recorded"] = _record(rows)
    return _mode_result(outputs, plan)


# ── respond_with ─────────────────────────────────────────────────────────────
CLASS_LIST = "SOCActionClassMap_V3"
SOURCE_LIST = "SOCProductCategoryMap_V3"
RESPOND_WITH = "respond_with"
# Kinds of action where one product answers for the whole tenant.
ONE_PRODUCT_KINDS = ("identity", "email")
# The kind where each data source names its own product: the integration an
# alert arrives on is not always the one that responds.
PER_SOURCE_KIND = "endpoint"
RESPOND_WITH_KINDS = ONE_PRODUCT_KINDS + (PER_SOURCE_KIND,)
SOURCE_DEFAULT = "default"
OWN_ANSWER = "each data source's own answer"
ENDPOINT_FORMS = ("endpoint is set per data source: `source=default endpoint=<product>` for the default, "
                  "`source=<data source> endpoint=<product>` for one data source")
RESPOND_WITH_USAGE = ('Name one: `!SOCFWConfig command=respond_with identity="<product>"` (or `email=`), '
                      '`source=default endpoint="<product>"`, `source=<data source> endpoint="<product>"`. '
                      "`default` in place of a product removes the name. Add `apply=yes` to write.")
SHADOW_LEFT = ("Shadow Mode switches were left as they are. `!SOCFWConfig command=status` shows them; "
               "change one with `!SOCFWConfig command=shadow action=<action> actor=<actor> value=on|off`.")


def _load_classes() -> dict:
    """The kind of each action (identity, email, endpoint ...), from the shipped class map."""
    exists, classes = _read_list(CLASS_LIST)
    if not exists or classes is None:
        raise ConfigError(f"{CLASS_LIST} is missing or not valid JSON; reinstall soc-optimization-unified")
    return classes


def _data_sources() -> list[str]:
    """The data source keys the framework knows, as issues carry them in SOCFramework.Product.key."""
    exists, sources = _read_list(SOURCE_LIST)
    if not exists or sources is None:
        raise ConfigError(f"{SOURCE_LIST} is missing or not valid JSON; reinstall soc-optimization-unified")
    return sorted(key for key, entry in sources.items() if isinstance(entry, dict) and "category" in entry)


def _products_by_kind(actions: dict, classes: dict) -> dict:
    """For each kind, the products with a response for at least one of its actions."""
    products: dict = {kind: set() for kind in RESPOND_WITH_KINDS}
    for action, row in actions.items():
        kind = classes.get(action)
        if kind in products:
            products[kind] |= {vendor for vendor, binding in (row.get("responses") or {}).items()
                               if isinstance(binding, dict)}
    return {kind: sorted(names) for kind, names in products.items()}


def _respond_with_section(cfg: dict) -> dict:
    """The respond_with section, refused when it is not in the shape this command writes."""
    section = cfg.get(RESPOND_WITH, {})
    fix = f"in {TENANT_CONFIG_LIST} is not {{}}; fix it in Settings > Lists"
    if not isinstance(section, dict):
        raise ConfigError(f"'{RESPOND_WITH}' " + fix.format("an object"))
    for kind in ONE_PRODUCT_KINDS:
        if kind in section and not isinstance(section[kind], str):
            raise ConfigError(f"'{RESPOND_WITH}.{kind}' " + fix.format("a product name"))
    by_source = section.get(PER_SOURCE_KIND, {})
    if not isinstance(by_source, dict) or not all(isinstance(v, str) for v in by_source.values()):
        raise ConfigError(f"'{RESPOND_WITH}.{PER_SOURCE_KIND}' "
                          + fix.format("an object of data source to product name"))
    return section


def _product_named(kind: str, raw: object, products: dict) -> str | None:
    """The product as the registry spells it, or None for default (remove the name)."""
    text = str(raw).strip()
    if text.lower() == "default":
        return None
    match = {name.lower(): name for name in products[kind]}.get(text.lower())
    if not match:
        raise ConfigError(f"{text} is not a product that can respond for {kind}; "
                          f"use one of: {', '.join(products[kind])}")
    return match


def _source_named(raw: object, sources: list[str]) -> str:
    """The data source key, or default for the entry every other source falls back to."""
    text = str(raw).strip().lower()
    if text != SOURCE_DEFAULT and text not in sources:
        raise ConfigError(f"{text} is not a data source the framework knows; "
                          "run `!SOCFWConfig command=respond_with` to list them")
    return text


def _has_value(value: object) -> bool:
    """Whether an argument was passed with something in it."""
    return str(value if value is not None else "").strip() not in ("", "[]")


def _respond_with_edits(args: dict, products: dict) -> list[dict]:
    """One edit per name given: the setting's label, where it lives in the section, and the product or None."""
    edits = [{"setting": kind, "kind": kind, "path": (kind,), "to": _product_named(kind, args[kind], products)}
             for kind in ONE_PRODUCT_KINDS if _has_value(args.get(kind))]
    has_endpoint, has_source = _has_value(args.get(PER_SOURCE_KIND)), _has_value(args.get("source"))
    if has_endpoint != has_source:
        raise ConfigError(ENDPOINT_FORMS)
    if has_endpoint:
        source = _source_named(args["source"], _data_sources())
        edits.append({"setting": f"{PER_SOURCE_KIND}.{source}", "kind": PER_SOURCE_KIND,
                      "path": (PER_SOURCE_KIND, source),
                      "to": _product_named(PER_SOURCE_KIND, args[PER_SOURCE_KIND], products)})
    return edits


def _with_respond_with(cfg: dict, edits: list[dict]) -> tuple[dict, list[dict]]:
    """A copy of cfg with each edit made, and one change row per edit. Empty parts are removed."""
    new_cfg = json.loads(json.dumps(cfg))
    section = new_cfg.setdefault(RESPOND_WITH, {})
    changes = []
    for edit in edits:
        holder = section
        for key in edit["path"][:-1]:
            holder = holder.setdefault(key, {})
        leaf = edit["path"][-1]
        before = holder.get(leaf)
        if edit["to"] is None:
            holder.pop(leaf, None)
        else:
            holder[leaf] = edit["to"]
        changes.append({"setting": edit["setting"], "kind": edit["kind"], "from": before, "to": edit["to"],
                        "changed": before != edit["to"]})
    if not section.get(PER_SOURCE_KIND):
        section.pop(PER_SOURCE_KIND, None)
    if not section:
        new_cfg.pop(RESPOND_WITH, None)
    return new_cfg, changes


def _into_shadow(cfg: dict, actions: dict, classes: dict, changes: list[dict]) -> tuple[dict, list[dict]]:
    """Put every live changing action a newly named product can do into Shadow Mode.

    A product that starts responding because it was named has not been proven on
    this tenant, so nothing runs for real through it until someone turns Shadow
    Mode off for the action.
    """
    moved = []
    for change in changes:
        if not change["changed"] or change["to"] is None:
            continue
        for action, row in actions.items():
            can_do = classes.get(action) == change["kind"] and change["to"] in (row.get("responses") or {})
            if not can_do or is_read_only(row):
                continue
            live = [actor for actor in ACTORS if not effective(cfg, action, row, actor)[0]]
            if live:
                cfg, _ = _with_shadow(cfg, action, row, live, "on")
                moved += [{"action": action, "actor": actor, "from": "live", "to": "shadow",
                           "product": change["to"]} for actor in live]
    return cfg, moved


def _respond_with_rows(section: dict) -> list[tuple[str, str]]:
    """(setting, product) rows for display, the data source's own answer where nothing is named."""
    rows = [(kind, section.get(kind) or OWN_ANSWER) for kind in ONE_PRODUCT_KINDS]
    by_source = section.get(PER_SOURCE_KIND) or {}
    rows.append((f"{PER_SOURCE_KIND}, default", by_source.get(SOURCE_DEFAULT) or OWN_ANSWER))
    rows += [(f"{PER_SOURCE_KIND}, {source}", product)
             for source, product in sorted(by_source.items()) if source != SOURCE_DEFAULT]
    return rows


def _respond_with_status(cfg: dict) -> tuple[str, dict, list[str]]:
    """The section for status: which product responds for each kind."""
    section = _respond_with_section(cfg)
    md = ["", "### Which product responds", "", "| Kind | Responds with |", "|---|---|"]
    md += [f"| {setting} | {product} |" for setting, product in _respond_with_rows(section)]
    md += ["", "Change one: `!SOCFWConfig command=respond_with`"]
    return RESPOND_WITH, dict(section), md


def _respond_with_listing(section: dict, products: dict) -> CommandResults:
    """What is named now, and what can be named. Reads only."""
    sources = _data_sources()
    md = ["### Which product responds", "", "| Kind | Responds with |", "|---|---|"]
    md += [f"| {setting} | {product} |" for setting, product in _respond_with_rows(section)]
    md += ["", "| Kind | Products that can be named |", "|---|---|"]
    md += [f"| {kind} | {', '.join(products[kind])} |" for kind in RESPOND_WITH_KINDS]
    md += ["", "Data sources for `source=`: default, " + ", ".join(sources), "", RESPOND_WITH_USAGE]
    return CommandResults(
        readable_output="\n".join(md), outputs_prefix="SOCFWConfig.RespondWith",
        outputs={"contract_version": CONTRACT_VERSION, "command": RESPOND_WITH, "settings": dict(section),
                 "products": products, "sources": sources, "dry_run": True, "applied": False})


def _respond_with_apply_args(args: dict) -> str:
    """The arguments as given, for the command that writes the change."""
    parts = [f'{kind}="{str(args[kind]).strip()}"' for kind in ONE_PRODUCT_KINDS if _has_value(args.get(kind))]
    if _has_value(args.get(PER_SOURCE_KIND)):
        parts.append(f'source={str(args["source"]).strip().lower()} '
                     f'{PER_SOURCE_KIND}="{str(args[PER_SOURCE_KIND]).strip()}"')
    return " ".join(parts)


def _respond_with_records(changes: list[dict], shadow_changes: list[dict]) -> list[dict]:
    """The config_change rows: one per name changed, one per Shadow Mode switch moved."""
    rows = [{"universal_command": RESPOND_WITH, "action_status": f"set {c['setting']}",
             "action_taken": f"{c['setting']}: {_plain(c['from'])} -> {_plain(c['to'])}"}
            for c in changes if c["changed"]]
    rows += [{"universal_command": s["action"], "action_actor": s["actor"], "shadow_mode_state": s["to"],
              "action_status": "set on", "action_taken": f"{s['from']} -> {s['to']}"}
             for s in shadow_changes]
    return rows


def _respond_with_result(outputs: dict) -> CommandResults:
    """The change as a table, the Shadow Mode switches it moved, and what to do next."""
    state = ("nothing to change" if not outputs["changed"] else "applied" if outputs["applied"]
             else "dry run, nothing written")
    md = [f"### Which product responds: {state}", "", "| Setting | Now | After |", "|---|---|---|"]
    md += [f"| {c['setting']} | {_plain(c['from'])} | {_plain(c['to'])} |" for c in outputs["changes"]]
    moved = outputs["shadow_changes"]
    if moved:
        md += ["", "| Put into Shadow Mode | Actor |", "|---|---|"]
        md += [f"| {s['action']} | {s['actor']} |" for s in moved]
    for product in sorted({c["to"] for c in outputs["changes"] if c["changed"] and c["to"]}):
        md += ["", f"Nothing runs for real through {product} until Shadow Mode is turned off: its actions "
                   "only record. Turn one on when it is proven on this tenant:"]
        its_own = [s for s in moved if s.get("product") == product]
        md += [f"- `!SOCFWConfig command=shadow action={s['action']} actor={s['actor']} value=off apply=yes`"
               for s in its_own] or ["- `!SOCFWConfig command=shadow action=<action> actor=<actor> value=off "
                                   "apply=yes` (`!SOCFWConfig command=status` shows each action)"]
    if any(c["changed"] and c["to"] is None for c in outputs["changes"]):
        md += ["", SHADOW_LEFT]
    md += _write_notes(outputs)
    return CommandResults(readable_output="\n".join(md), outputs_prefix="SOCFWConfig.RespondWith",
                          outputs=outputs)


def respond_with(args: dict) -> CommandResults:
    """Show or name which product responds for identity, email and each endpoint data source.

    Naming a product puts the changing actions it can do into Shadow Mode.
    Dry run unless apply=yes.
    """
    actions, classes = load_actions(), _load_classes()
    products = _products_by_kind(actions, classes)
    cfg, exists = load_tenant_config()
    before = _respond_with_section(cfg)
    edits = _respond_with_edits(args, products)
    if not edits:
        return _respond_with_listing(before, products)

    apply = _yes(args.get("apply"))
    new_cfg, changes = _with_respond_with(cfg, edits)
    new_cfg, shadow_changes = _into_shadow(new_cfg, actions, classes, changes)
    changed = any(c["changed"] for c in changes)
    outputs = {"contract_version": CONTRACT_VERSION, "command": RESPOND_WITH, "dry_run": not apply,
               "applied": False, "changed": changed, "changes": changes, "shadow_changes": shadow_changes,
               "settings": new_cfg.get(RESPOND_WITH, {}), "tenant_config_list": TENANT_CONFIG_LIST,
               "creates_list": changed and not exists, "recorded": False,
               "apply_command": f"!SOCFWConfig command={RESPOND_WITH} {_respond_with_apply_args(args)} apply=yes"}
    if changed and apply:
        write_tenant_config(new_cfg, exists)
        outputs["applied"] = True
        outputs["recorded"] = _record(_respond_with_records(changes, shadow_changes))
    return _respond_with_result(outputs)


# ── entry ────────────────────────────────────────────────────────────────────

# The arguments each command takes. One given to the wrong command is refused, so
# a typo never reads as "done". job lists owner only to give its own, better error.
COMMAND_ARGS = {
    "status": {"action"},
    "shadow": {"action", "actor", "value"},
    "set": {"vendor", "arg", "value"},
    "job": {"job", "value", "owner"},
    "owner": {"job", "owner"},
    "emergency": {"policy", "about", "entity_type", "source", "rule_id", "name_contains", "tactic", "verdict",
                  "confidence", "exposure", "action", "enabled", "protect", "containable_hosts",
                  "containable_roles", "role", "escalate_severity"},
    "triage": {"score_threshold", "window_hours"},
    "assignment": set(ASSIGNMENT_FIELDS),
    "case": set(CASE_FIELDS),
    "close": set(CLOSE_FIELDS),
    "mode": {"mode", "owner"},
    RESPOND_WITH: {"identity", "email", "endpoint", "source"},
}
ALWAYS_ARGS = {"command", "apply"}


def check_args(command, args):
    known = set().union(*COMMAND_ARGS.values())
    stray = sorted(k for k, v in (args or {}).items()
                   if k in known and k not in COMMAND_ARGS[command] | ALWAYS_ARGS
                   and str(v if v is not None else "").strip() not in ("", "[]"))
    if stray:
        owners = {k: sorted(c for c, a in COMMAND_ARGS.items() if k in a) for k in stray}
        raise ConfigError("; ".join(f"{k} is for command={'/'.join(owners[k])}" for k in stray)
                          + f", not {command}")


def _split(value):
    if value is None:
        return []
    items = value if isinstance(value, list) else str(value).split(",")
    return [str(i).strip() for i in items if str(i).strip()]


def _yes(value):
    return str(value or "").strip().lower() == "yes"


COMMANDS = {"status": status, "shadow": shadow, "set": set_value, "job": job, "owner": owner,
            "emergency": emergency, "triage": triage, "assignment": assignment,
            "case": case, "close": close, "mode": mode, RESPOND_WITH: respond_with}


def main():
    args = demisto.args()
    name = str(args.get("command") or "status").strip().lower()
    try:
        handler = COMMANDS.get(name)
        if not handler:
            raise ConfigError(f"unknown command {name}; use one of: " + ", ".join(COMMANDS))
        check_args(name, args)
        return_results(handler(args))
    except ConfigError as e:
        return_error(f"SOCFWConfig {name}: {e}")


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()
