"""Run the case's containment, eradication and recovery plans, in that order.

Case Analysis writes three ordered plans onto the case. This is the executor
side: it reads them back, works out which steps are already done from the
ledger, and hands each remaining step to SOCFWPhaseExecutor inside an issue of
the case whose contract carries what the vendor command needs (the agent id,
the message id, the hash). Nothing is resolved here, and every check the
executor and the Universal Command already make - environment denies, policy
mode and authority, shadow mode, missing integrations - applies exactly as it
does when an analyst presses the button.

A person stays in the middle of anything that would really run. While an
action is simulated (shadow, the default and the PoV setting) every step goes
to the wrapper, whose shadow record carries the action and its time, so
containment, eradication and recovery are measured before anything is turned
on. Once an action is live, a step the plan marks requires_human or the policy
rules approve is recorded as awaiting and never dispatched; when an analyst
runs it from the issue layout the wrapper writes its row and the next pass
counts the step as done. The executor makes that call - this driver only hands
it the step.

Each phase is recorded on the case as the contract SOCFrameworkPhaseContract_V3
declares for it - isolated_hosts, disabled_users, files_removed and the rest -
derived from the step results, so the next phase and the layout read one shape
whether a playbook, an analyst or this driver produced it.

Deliberately not a forEach over a sub-playbook: an argument that resolves to an
array runs a task once per element, which is what produced 118 verdict entries
for 16 cases. Everything loops in-process and reads the JOB's context directly.
"""

import json
import re
import time
from collections.abc import Callable
from datetime import datetime

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403

PHASES = ("containment", "eradication", "recovery")
PLAN_LEAF = {"containment": "containment_plan", "eradication": "eradication_plan",
             "recovery": "recovery_plan"}
ANALYSIS_ROOT = "SOCFramework.Analysis.AI"
POLICY_LIST = "SOCFrameworkPhasePolicy_V3"
TENANT_CONFIG_LIST = "SOCFWTenantConfig"
ACTIONS_LIST = "SOCFrameworkActions_V3"
CONTRACT_LIST = "SOCFrameworkPhaseContract_V3"
# The wrapper's statuses that mean the action happened, live or simulated.
DONE_STATUSES = ("success", "simulated", "shadow", "executed", "completed")
# Executor statuses that mean the step happened, live or simulated. A wrapper
# duplicate (already taken on this target in this case) is recorded as done.
# "dispatched" is what contracts written before soc-optimization-unified 3.31.8
# recorded; it still counts, so those steps are not sent again.
RAN = ("done", "executed", "shadow", "dispatched")
# A step that came back from the executor unable to run - skipped (no
# implementation for the source, nothing to act on), a contract gap (an argument
# the issue cannot fill) or no integration - is reported from the last pass, not
# sent again every few minutes: each send wrote the same row again. It is sent
# again when the tenant's respond_with changes, or when an analyst presses the
# button on the case.
REPORTED = ("skipped", "contract_gap", "integration_unavailable")
# Fields of an issue's artifacts that name each kind of scope entity: the paths
# SOCFrameworkNormalizeMap_NIST_IR writes, which a test holds this table to. A
# path the map never writes can never match, and a step aimed at that entity
# never finds an issue to run in.
AIM_FIELDS = {"host": ("Endpoint.Hostname", "Endpoint.FQDN", "Endpoint.IPAddress",
                       "Network.Source.Hostname"),
              "identity": ("Identity.User.Name", "Identity.User.UPN", "Identity.User.Email",
                           "Identity.User.SAM", "Identity.User.ID", "User"),
              "file": ("File", "Hash", "FilePath", "Target.SHA256", "Target.File", "Target.Path",
                       "Process.SHA256", "Process.Path"),
              "email": ("Email.From", "Email.To", "Email.MessageID"),
              "ip": ("Network.IP", "Network.Destination.IP", "Network.Source.IP",
                     "Endpoint.IPAddress", "Identity.Source.IP"),
              "domain": ("Network.DNS.Query", "Network.Destination.Hostname", "Email.ThreatURL")}
GAPS = ("environment_denied", "policy_blocked", "integration_unavailable",
        "contract_gap", "content_gap", "skipped", "failed", "error")
# Scope entity types as the agent writes them, mapped to the executor's.
ENTITY_TYPE = {"host": "host", "identity": "identity", "email": "artifact",
               "domain": "artifact", "file": "artifact", "ip": "artifact"}
# Which contract array each action fills with its target once it has run.
# Actions outside this table still count in status, story and Execution.
TARGET_OF = {"soc-isolate-endpoint": "isolated_hosts", "soc-disable-user": "disabled_users",
             "soc-delete-file": "files_removed", "soc-remove-file": "files_removed",
             "soc-remove-persistence": "persistence_removed"}
# The containment floor's scales, lowest first. A value off the scale ranks
# below everything, so a missing verdict never clears a floor.
VERDICT_RANK = {"benign": 0, "suspicious": 1, "malicious": 2}
CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}
# Seconds a run spends before it stops taking new work. The script times out at
# 5 minutes; a step is a round trip into an issue, so leave room for the last
# one and for writing what was done.
TIME_BUDGET_SECONDS = 210
_deadline = [float("inf")]
TEMPLATE = re.compile(r"\$\{([^}]+)\}")


def utc_now():
    return datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


def api(uri, body):
    """core-api-post, unwrapped to the response body. Raises on an error entry."""
    res = demisto.executeCommand("core-api-post", {"uri": uri, "body": json.dumps(body)})
    entry = res[0] if isinstance(res, list) and res else res
    if isinstance(entry, dict) and entry.get("Type") == entryTypes["error"]:
        raise DemistoException(str(entry.get("Contents"))[:200])
    contents = entry.get("Contents") if isinstance(entry, dict) else entry
    if isinstance(contents, str):
        try:
            contents = json.loads(contents)
        except Exception:
            return contents
    if isinstance(contents, dict) and "response" in contents:
        return contents["response"]
    return contents


def as_obj(value):
    """A JSON string or an object, to an object. Case context stores arrays as strings.

    setParentIncidentContext appends on every repeat write, so a leaf written by
    two analysis passes reads as two JSON strings. The last one is the current
    pass; the earlier ones are history the writer could not remove.
    """
    if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        value = value[-1]
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return None
    return value


def values_at(node: object, path: list) -> list:
    """Every value at a dotted path. A key written more than once comes back as a list, at any level."""
    if isinstance(node, list):
        return [v for item in node for v in values_at(item, path)]
    if not path:
        return [node]
    if isinstance(node, dict) and path[0] in node:
        return values_at(node[path[0]], path[1:])
    return []


def newest(values: list, stamp: Callable) -> object:
    """The value with the latest stamp. Appended entries are not kept in time order; on a tie the later wins."""
    best, best_at = None, None
    for v in values:
        at = str(stamp(v) or "")
        if best is None or at >= best_at:
            best, best_at = v, at
    return best


def in_case(case_id: str) -> bool:
    """True when this run is inside the case itself, as from the case layout button."""
    try:
        return str((demisto.investigation() or {}).get("id") or "").upper() == "INCIDENT-{}".format(case_id)
    except Exception:
        return False


def get_context(inv_id):
    """Another investigation's whole context, via the built-in getContext.

    The HTTP context endpoint needs its query wrapped in ${...}, and that gets
    template-expanded against the calling issue before the request ever leaves,
    so it answers with the wrong investigation's value. getContext takes the id
    directly and returns the context as a JSON string.
    """
    try:
        raw = demisto.executeCommand("getContext", {"id": str(inv_id)})
    except Exception as e:
        raise DemistoException("getContext failed: {}".format(str(e)[:80]))
    if isinstance(raw, list):
        raw = raw[0] if raw else {}
    if isinstance(raw, dict):
        raw = raw.get("Contents", raw)
    if isinstance(raw, str):
        raw = json.loads(raw)
    if isinstance(raw, dict) and isinstance(raw.get("context"), dict):
        raw = raw["context"]
    return raw if isinstance(raw, dict) else {}


def get_list(name: str) -> dict:
    """A JSON list as a dict; {} when it is missing or unreadable."""
    try:
        res = demisto.executeCommand("getList", {"listName": name})
        raw = res[0].get("Contents") if res else None
        found = json.loads(raw) if isinstance(raw, str) else (raw or {})
    except Exception as e:
        demisto.debug("SOCFWCaseResponse: cannot read {} ({})".format(name, e))
        return {}
    return found if isinstance(found, dict) else {}


def post_row(payload):
    try:
        demisto.executeCommand("socfw-post-to-dataset", {
            "using": "socfw_ir_execution_writer", "JSON": json.dumps(payload)})
    except Exception as e:
        demisto.debug("SOCFWCaseResponse: dataset post failed ({})".format(e))


def latest_analysis(whole: dict) -> dict | None:
    """The newest analysis in a case context, by analysed_at."""
    return newest([n for n in (as_obj(v) for v in values_at(whole, ANALYSIS_ROOT.split(".")))
                   if isinstance(n, dict)], lambda a: a.get("analysed_at"))


def case_context(case_id: str) -> tuple:
    """The case's whole context and its newest analysis.

    getContext called from inside the case does not return the case's context
    in a form that parses, and the case's own context is right there.
    """
    if in_case(case_id):
        whole = demisto.context() or {}
        return whole, latest_analysis(whole)
    whole = get_context("INCIDENT-{}".format(case_id))
    node = latest_analysis(whole)
    if node is None:
        whole = get_context(str(case_id))
        node = latest_analysis(whole)
    return whole, node


def read_contract(case_id: str) -> tuple:
    """The Analysis contract on the case: scope rows, the three plans and what to verify."""
    try:
        whole, node = case_context(case_id)
    except Exception as e:
        return None, "contract read failed: {}".format(str(e)[:80])
    if not isinstance(node, dict):
        return None, "no Analysis contract on the case"
    out = {"verdict": node.get("verdict"), "confidence": node.get("confidence"),
           "response_recommended": node.get("response_recommended"),
           "scope": as_obj(node.get("scope")) or [],
           "verify_by_human": [v for v in (as_obj(node.get("verify_by_human")) or []) if v],
           "recorded": {}}
    for phase, leaf in PLAN_LEAF.items():
        out[phase] = [s for s in (as_obj(node.get(leaf)) or []) if isinstance(s, dict)]
        record = newest([n for n in values_at(whole, ["SOCFramework", phase.title()]) if isinstance(n, dict)],
                        lambda n: (as_obj(n.get("Execution")) or {}).get("updated_at")) or {}
        prior = record.get("story")
        out["recorded"][phase] = as_obj(prior) if prior not in (None, "") else None
        execution = as_obj(record.get("Execution")) or {}
        out.setdefault("recorded_steps", {})[phase] = step_signature(execution.get("by_step") or [])
        # The last pass, keyed by step, target and the issue it ran in. A row
        # with no issue (written before the issue was recorded) matches nothing.
        out.setdefault("finished", {})[phase] = {
            (r.get("action"), r.get("target"), str(r.get("issue"))): {"status": r.get("status"),
                                                                    "reason": r.get("reason"),
                                                                    "vendor": r.get("vendor")}
            for r in (execution.get("by_step") or [])
            if isinstance(r, dict) and r.get("issue") and r.get("status") in RAN + REPORTED}
        out.setdefault("last", {})[phase] = last_reported(execution.get("by_step") or [])
        out.setdefault("routing", {})[phase] = execution.get("routing") or ""
    return out, None


def routing() -> str:
    """The tenant's respond_with section as text, or "" when nothing is named.

    A step reported as unable to run is sent again only when this changes:
    naming a product can make a skipped step runnable. A tenant that names
    nothing reads "", the same as a record written before this was kept.
    """
    section = get_list(TENANT_CONFIG_LIST).get("respond_with")
    return json.dumps(section, sort_keys=True) if isinstance(section, dict) and section else ""


def last_reported(rows):
    """What the last pass said about each step: (action, target) -> (status, reason).

    A step that has not moved since - the same gap for the same reason - already
    has its row in the dataset. Writing it again on every pass of the JOB only
    adds copies.
    """
    return {(r.get("action"), r.get("target")): (r.get("status"), r.get("reason"))
            for r in rows if isinstance(r, dict) and r.get("action")}


def step_signature(rows):
    """What a phase record says per step, with ran and done read as one.

    A story can stay the same while the record under it is missing or stale -
    a record written before Execution was declared - and a phase that never
    rewrites its record re-sends its steps on every pass.
    """
    return [(r.get("action"), r.get("target"), "ran" if r.get("status") in RAN else r.get("status"),
             str(r.get("issue")) if r.get("issue") else None)
            for r in rows if isinstance(r, dict)]


OPEN_CASE = ("new", "under_investigation")


def open_cases(case_ids):
    """The candidates that are still open. A resolved case gets no response.

    The candidate query reads analysis rows, which outlive the case, so without
    this a closed case was worked again on every pass. An unreadable status
    keeps the case: failing closed here would silently stop all response.
    """
    if not case_ids:
        return []
    try:
        res = api("/public_api/v1/incidents/get_incidents", {"request_data": {
            "filters": [{"field": "incident_id_list", "operator": "in", "value": list(case_ids)}],
            "search_from": 0, "search_to": 100}})
        found = demisto.get(res, "reply.incidents")
        if not isinstance(found, list):
            return list(case_ids)
    except Exception as e:
        demisto.debug("SOCFWCaseResponse: case status unreadable, keeping all ({})".format(e))
        return list(case_ids)
    status = {str(c.get("incident_id")): str(c.get("status") or "").lower() for c in found}
    return [c for c in case_ids if status.get(str(c), "new") in OPEN_CASE]


def member_issues(case_id):
    """Every issue of the case, so a step can run in any issue that evidences its artifact."""
    try:
        res = api("/xsoar/public/v1/incidents/search",
                  {"filter": {"query": "caseid:{}".format(case_id), "size": 200}})
        return [str(i.get("id")) for i in (res or {}).get("data") or [] if i.get("id")]
    except Exception as e:
        demisto.debug("SOCFWCaseResponse: member search failed ({})".format(e))
        return []


def active_brands():
    """Brands with an active instance. None when the registry is unreadable (fail open)."""
    try:
        modules = demisto.getModules() or {}
    except Exception:
        return None
    if not modules:
        return None
    brands = {}
    for module in modules.values():
        if isinstance(module, dict) and module.get("brand"):
            brands.setdefault(module["brand"], []).append(module.get("state"))
    return {b for b, states in brands.items() if "active" in states}


def resolve_path(ctx, path):
    node = ctx
    for part in path.split("."):
        if isinstance(node, dict):
            node = node.get(part)
        elif isinstance(node, list) and node:
            node = node[0].get(part) if isinstance(node[0], dict) else None
        else:
            return None
        if node is None:
            return None
    return node


def binding_gaps(entry, brands, ctx):
    """The fewest ${...} arguments an issue's contract leaves unresolved, over reachable bindings.

    The same check SOCFWPhaseExecutor makes before it dispatches, applied here
    so the step is sent to an issue where it can run. The executor still makes
    its own check in that issue; this only chooses where.
    """
    responses = entry.get("responses") or {}
    best = None
    for vendor, binding in responses.items():
        if brands is not None and vendor not in brands:
            continue
        missing = []
        for raw in TEMPLATE.findall(json.dumps(binding.get("inline_args") or {})):
            if raw.startswith("SOCFramework."):
                value = resolve_path(ctx.get("SOCFramework") or {}, raw[len("SOCFramework."):])
            else:
                value = resolve_path(ctx, raw)
            if value in (None, "", [], {}):
                missing.append(raw)
        if best is None or len(missing) < len(best):
            best = missing
    return best


def name_forms(value):
    """A name and its short forms: host.fqdn -> host, user@dom / DOM\\user -> user."""
    v = str(value or "").strip().lower()
    forms = {v}
    if "@" in v:
        forms.add(v.split("@", 1)[0])
    if "\\" in v:
        forms.add(v.rsplit("\\", 1)[1])
    if "." in v and "@" not in v and not v.replace(".", "").isdigit():
        forms.add(v.split(".", 1)[0])
    return {f for f in forms if f}


def aims_at(entity, ctx):
    """Whether the issue's artifacts are this entity, so a step run there acts on it.

    The universal command acts on the issue's own artifacts. A reset for one user
    run in an issue whose user is another resets the wrong account, so an issue
    is used for a step only when its artifacts name the step's target. Types the
    table does not know, and steps with no target, match any issue.
    """
    fields = AIM_FIELDS.get(entity.get("type"))
    want = name_forms(entity.get("name"))
    if not fields or not want:
        return True
    artifacts = (ctx.get("SOCFramework") or {}).get("Artifacts") or {}
    for path in fields:
        value = resolve_path(artifacts, path)
        for item in (value if isinstance(value, list) else [value]):
            if item not in (None, "") and want & name_forms(item):
                return True
    return False


def pick_issue(step, entity, entry, brands, members, contexts):
    """The issue to run the step in: the first whose contract fills the most of the binding.

    Candidates in order of how directly they evidence the step: the step's own
    evidence_refs, then the scope entity's, then every other issue of the case.
    On a case where the quarantine step cited an issue carrying only the host,
    the neighbouring issue held both the agent id and the hash; the executor
    would have reported a contract gap in the first and run in the second.
    """
    candidates = []
    for ref in list(step.get("evidence_refs") or []) + list(entity.get("evidence_refs") or []) + members:
        ref = str(ref)
        if ref and ref not in candidates:
            candidates.append(ref)
    if not candidates:
        return None, None
    chosen, chosen_gaps, aimed = None, None, False
    for ref in candidates:
        if ref not in contexts:
            try:
                contexts[ref] = get_context(ref)
            except Exception:
                contexts[ref] = {}
        if not aims_at(entity, contexts[ref]):
            continue
        aimed = True
        chosen = chosen or ref
        if not entry.get("responses"):
            return ref, None
        gaps = binding_gaps(entry, brands, contexts[ref])
        if gaps is None:
            continue
        if chosen_gaps is None or len(gaps) < len(chosen_gaps):
            chosen, chosen_gaps = ref, gaps
        if not gaps:
            break
    if not aimed:
        return None, ["no issue in the case carries {} {}".format(entity.get("type"), entity.get("name"))]
    return chosen, chosen_gaps


def ledger_index(rows):
    """What already happened, keyed by (issue, action) from the wrapper's rows.

    Returns (done, no_instance). A shadow dispatch for a command no enabled
    instance serves is recorded no_instance with no time; it is final for this
    tenant, so the step is reported rather than sent again on every pass.
    """
    done, no_instance = set(), set()
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        action = r.get("universal_command") or r.get("action_taken")
        status = str(r.get("action_status") or "").lower()
        key = (str(r.get("incident_id") or ""), action)
        if action and status in DONE_STATUSES:
            done.add(key)
        elif action and status == "no_instance":
            no_instance.add(key)
    return done, no_instance


def step_seen(step, entity, members, keys):
    """True when any issue of the case carries a wrapper row for the action in keys, whoever ran it."""
    refs = list(step.get("evidence_refs") or []) + list(entity.get("evidence_refs") or []) + members
    return any((str(ref), step.get("action")) in keys for ref in refs)


def plan_step_for(step: dict, entity: dict, phase: str) -> dict:
    """The one-step plan the executor reads, from a case plan step and its scope entity."""
    plan_step = {"action": step.get("action"), "phase": phase,
                 "entity_type": ENTITY_TYPE.get(entity.get("type"), "artifact"),
                 "entity_value": entity.get("name") or "",
                 "rationale": step.get("why") or "",
                 "requires_human": str(step.get("requires_human")).lower() == "true"}
    if step.get("shadow_only"):
        # Undoing what ran only in shadow must itself stay in shadow. The executor does
        # not read this marker yet; until it does, recovery's recommend_only authority
        # in the phase policy is what keeps the step from running live.
        plan_step["shadow_only"] = True
    return plan_step


def start_clock(budget_seconds: float) -> None:
    """Start this run's time budget."""
    _deadline[0] = time.monotonic() + budget_seconds


def out_of_time() -> bool:
    """True once this run has used its time budget; the rest waits for the next pass."""
    return time.monotonic() >= _deadline[0]


def dispatch(step: dict, entity: dict, phase: str, case_id: str, issue: str, shadow_only: bool) -> dict:
    """Send one step unless the run is out of time; a step not sent waits for the next pass."""
    if out_of_time():
        return {"status": "waiting", "reason": "the run used its time budget; the next pass continues"}
    return run_step(dict(step, shadow_only=True) if shadow_only else step, entity, phase, case_id, issue)


def run_step(step: dict, entity: dict, phase: str, case_id: str, issue: str) -> dict:
    """One step, inside the issue that evidences it. Returns the executor's decision."""
    plan_step = plan_step_for(step, entity, phase)
    blob = json.dumps([plan_step], separators=(",", ":")).replace("`", "'")
    try:
        res = api("/xsoar/public/v1/entry/execute/sync",
                  {"investigationId": str(issue),
                   "data": "!SOCFWPhaseExecutor phase={} case_id={} plan=`{}`".format(
                       phase, case_id, blob)})
    except Exception as e:
        return {"status": "error", "reason": str(e)[:120]}
    for entry in (res if isinstance(res, list) else [res]):
        if isinstance(entry, dict) and (entry.get("type") == 4 or entry.get("Type") == entryTypes["error"]):
            return {"status": "error", "reason": str(entry.get("contents") or entry.get("Contents"))[:120]}
    # The sync reply carries the rendered entry, not its context; the decision
    # is read back from the issue, where the executor writes it.
    try:
        after = get_context(issue)
    except Exception as e:
        return {"status": "error", "reason": "decision read failed: {}".format(str(e)[:80])}
    node = demisto.get(after, "SOCFramework.Phase.Plan")
    decisions = node if isinstance(node, list) else [node]
    for d in reversed(decisions):
        if isinstance(d, dict) and d.get("action") == step.get("action") and \
                (d.get("entity_value") or "") == (entity.get("name") or ""):
            # The executor's key merges by step number, so fields from an earlier
            # decision survive under this one: a reason under a run, a shadow flag
            # under a gap. Keep only what belongs to this status.
            if d.get("status") == "duplicate":
                d["status"] = "done"
            if d.get("status") == "executed":
                d.pop("reason", None)
            if d.get("status") != "shadow":
                d.pop("shadow", None)
            return d
    return {"status": "error", "reason": "executor returned no decision"}


def reversed_actions(actions: dict) -> dict:
    """For each action that undoes another, the actions it undoes, read from reversed_by in the actions list."""
    undoes = {}
    for name, entry in (actions or {}).items():
        if isinstance(entry, dict) and entry.get("reversed_by"):
            undoes.setdefault(entry["reversed_by"], set()).add(name)
    return undoes


def contained(results: list, finished: dict) -> dict:
    """(action, target) -> "live" or "shadow" for each containment step that happened, this pass or the last.

    "live" only for executed. A shadow step, a wrapper duplicate ("done") and a
    contract written before the mode was kept ("dispatched") show the action
    happened but not that it happened for real, so they count as shadow.
    """
    out = {}
    rows = [(r.get("action"), r.get("target"), r.get("status")) for r in results or []]
    rows += [(key[0], key[1], (prior or {}).get("status")) for key, prior in (finished or {}).items()]
    for action, target, status in rows:
        if status in RAN:
            mode = "live" if status == "executed" else "shadow"
            if out.get((action, target)) != "live":
                out[(action, target)] = mode
    return out


def recovery_gate(phase: str, cfg: dict, undoes: set | None, target: str, done_before: dict) -> tuple:
    """What the recovery policy says about a step that undoes containment: (settled row or None, shadow_only).

    reverse_only_live_actions: nothing contained on the target means nothing to
    undo, and what ran only in shadow is undone only in shadow. require_verification:
    the target comes back only once every eradication step on it has run.
    """
    if phase != "recovery" or not undoes:
        return None, False
    modes = {mode for (action, aimed), mode in (done_before.get("contained") or {}).items()
             if action in undoes and aimed == target}
    if cfg.get("reverse_only_live_actions") and not modes:
        return {"status": "not_needed",
                "reason": "nothing was contained on {}, so there is nothing to undo".format(target)}, False
    if cfg.get("require_verification"):
        pending = [r for r in done_before.get("eradication") or []
                   if r.get("target") == target and r.get("status") not in RAN]
        if pending:
            return {"status": "waiting", "reason": "eradication on {} is not finished: {} ({})".format(
                target, pending[0].get("action"), pending[0].get("status"))}, False
    return None, bool(cfg.get("reverse_only_live_actions")) and "live" not in modes


def _below(name: str, value: object, floor: object, ranks: dict) -> str | None:
    """Why value is below floor on one scale; None when it clears it or no floor is set."""
    floor = str(floor or "").strip().lower()
    if not floor:
        return None
    if floor not in ranks:
        return "containment floor {} {} is not one of {}".format(name, floor, ", ".join(ranks))
    value = str(value or "").strip().lower()
    if ranks.get(value, -1) < ranks[floor]:
        return "{} {} is below the containment floor ({})".format(name, value or "missing", floor)
    return None


def containment_hold(phase: str, contract: dict, cfg: dict) -> str | None:
    """Why the case's analysis does not clear the containment floor the policy sets; None when it does.

    min_verdict and min_confidence in the containment policy. A floor the code
    cannot read holds containment rather than letting every case through.
    """
    if phase != "containment":
        return None
    return (_below("verdict", contract.get("verdict"), cfg.get("min_verdict"), VERDICT_RANK)
            or _below("confidence", contract.get("confidence"), cfg.get("min_confidence"), CONFIDENCE_RANK))


def over_cap(cfg: dict, position: int) -> str | None:
    """Why the step at this position in the containment plan is past max_actions_per_case; None when it is not."""
    try:
        cap = int(cfg.get("max_actions_per_case") or 0)
    except (TypeError, ValueError):
        cap = 0
    if cap > 0 and position > cap:
        return "over the cap of {} containment steps per case".format(cap)
    return None


def step_policy(phase: str, cfg: dict, hold: str | None, position: int, gate: tuple) -> tuple:
    """What the phase policy settles before a step is sent: (settled row or None, shadow_only).

    Containment below the floor or past the per-case cap is policy_blocked;
    otherwise the recovery gate's answer stands.
    """
    held = hold or (over_cap(cfg, position) if phase == "containment" else None)
    if held:
        return {"status": "policy_blocked", "reason": held}, False
    return gate


def run_phase(phase: str, contract: dict, case_id: str, ledger: tuple, policy: dict, actions: dict,
              brands: set | None, members: list, contexts: dict, prior_outstanding: int,
              done_before: dict | None = None, retry: bool = False) -> tuple:
    """Every step of one phase. Returns (results, outstanding).

    done_before holds what earlier phases did this pass: "contained" (from
    contained()) and the "eradication" rows. Recovery reads it to undo only what
    was contained, in the mode it ran in, once the target's eradication is done.
    retry sends again a step the last pass reported as unable to run.
    """
    cfg = (policy.get("phases") or {}).get(phase) or {}
    executes = cfg.get("enabled", False) and cfg.get("mode") == "execute"
    _, no_instance = ledger
    finished = (contract.get("finished") or {}).get(phase)
    finished = finished if isinstance(finished, dict) else {}
    last = (contract.get("last") or {}).get(phase)
    last = last if isinstance(last, dict) else {}
    scope = {r.get("id"): r for r in contract["scope"] if isinstance(r, dict)}
    undoes = reversed_actions(actions)
    hold = containment_hold(phase, contract, cfg)
    results, outstanding = [], 0
    for position, step in enumerate(sorted(contract[phase], key=lambda s: int(s.get("step") or 0)), 1):
        action = step.get("action")
        entity = scope.get(step.get("target")) or {"type": "artifact", "name": step.get("target")}
        row = {"step": step.get("step"), "action": action, "target": entity.get("name"),
               "why": step.get("why") or ""}
        # Done is judged for this step's own target in the issue that carries it:
        # counting any row for the action anywhere in the case marked a host done
        # because a different host had been isolated. Who else acted on the same
        # target is the wrapper's ledger, which answers a repeat with duplicate.
        quiet = False
        settled, shadow_only = step_policy(phase, cfg, hold, position, recovery_gate(
            phase, cfg, undoes.get(action), entity.get("name"), done_before or {}))
        if settled:
            row.update(settled)
            outstanding += settled["status"] == "waiting"
        elif step_seen(step, entity, members, no_instance):
            row.update(status="integration_unavailable",
                       reason="simulated with no enabled instance for the command; no time credited")
        else:
            issue, gaps = pick_issue(step, entity, actions.get(action) or {}, brands, members, contexts)
            prior = finished.get((action, entity.get("name"), str(issue))) if issue else None
            if prior and prior.get("status") in RAN:
                row.update(status="done", issue=issue, vendor=prior.get("vendor"))
            elif not cfg.get("enabled", False):
                row.update(status="policy_blocked", reason="phase disabled in policy")
            elif executes and prior_outstanding:
                row.update(status="waiting", reason="earlier phase has steps awaiting approval")
                outstanding += 1
            elif not issue:
                row.update(status="contract_gap", reason=(gaps or ["step names no evidence issue"])[0])
                outstanding += 1
            elif prior and prior.get("status") in REPORTED and not retry:
                # Reported as last time; its row is already in the dataset.
                row.update(status=prior["status"], reason=prior.get("reason"), issue=issue,
                           vendor=prior.get("vendor"))
                quiet = True
            else:
                decision = dispatch(step, entity, phase, case_id, issue, shadow_only)
                row.update(status=decision.get("status"), reason=decision.get("reason"),
                           vendor=decision.get("vendor"), issue=issue,
                           shadow=bool(decision.get("shadow")))
                if decision.get("status") in RAN:
                    finished[(action, entity.get("name"), str(issue))] = {"status": decision.get("status"),
                                                                        "vendor": decision.get("vendor")}
                elif decision.get("status") in ("awaiting_approval", "waiting"):
                    # Only a step waiting on a person, or on the next pass, holds
                    # the next phase. A gap is final for this pass and is reported.
                    outstanding += 1
        if last.get((action, row["target"])) == (row["status"], row.get("reason")):
            quiet = True
        if row["status"] not in RAN and not quiet:
            post_row({"timestamp": utc_now(), "event_type": "phase_step",
                      "incident_id": case_id, "case_id": case_id, "phase": phase,
                      "action_taken": action, "action_status": row["status"],
                      "action_actor": "automation", "execution_mode": "plan",
                      "entity_value": entity.get("name"), "error_message": row.get("reason")})
        results.append(row)
    return results, outstanding


MARK = {"done": "\u2705", "executed": "\u2705", "shadow": "\U0001f7e1", "awaiting_approval": "\u23f8\ufe0f",
        "direction": "\U0001f4cb", "waiting": "\u23f3", "environment_denied": "\u26d4",
        "policy_blocked": "\u26d4", "integration_unavailable": "\U0001f50c",
        "contract_gap": "\u26a0\ufe0f", "content_gap": "\u26a0\ufe0f", "skipped": "\u26a0\ufe0f",
        "failed": "\u274c", "duplicate": "\u21bb", "not_needed": "\u2796"}


def phase_state(results, outstanding):
    if not results:
        return "nothing_to_do"
    if outstanding:
        return "in_progress"
    blocked = [r for r in results if r["status"] in GAPS]
    return "complete_with_gaps" if blocked else "complete"


def phase_story(results):
    def note(r):
        if r.get("shadow") and r.get("status") in RAN:
            return " (simulated - shadow mode)"
        return " ({})".format(r["reason"]) if r.get("reason") else ""
    return ["{} {}. {} -> {}{}".format(MARK.get(r["status"], "\u2022"), r.get("step"),
                                       r.get("action"), r.get("target"), note(r))
            for r in results]


def artifact_report(contract, eradication, telemetry):
    """What eradication acted on, what to watch after recovery, and what the case could see.

    Eradicated: every artifact an eradication step ran on (simulated in shadow).
    Monitor: every artifact eradication could not act on, with the reason first,
    then everything else the analysis put in scope - so nothing in scope is
    silently dropped. Eradication and monitoring are only as good as the
    telemetry, so the report names the sources the case's issues came from.
    """
    by_name = {}
    for e in contract.get("scope") or []:
        if isinstance(e, dict) and e.get("name"):
            by_name.setdefault(e["name"], e)
    eradicated, monitor, seen = [], [], set()
    for r in eradication:
        entity = by_name.get(r.get("target")) or {}
        kind = entity.get("type") or "artifact"
        if r["status"] in RAN:
            eradicated.append({"type": kind, "value": r.get("target"), "action": r.get("action"),
                               "status": "simulated" if r.get("shadow") else
                               ("recorded" if r["status"] == "done" else "executed")})
        elif r.get("target") and (kind, r["target"]) not in seen:
            seen.add((kind, r["target"]))
            monitor.append({"type": kind, "value": r["target"],
                            "why": "not eradicated: {}".format(r.get("reason") or r["status"])})
    for e in contract.get("scope") or []:
        if not isinstance(e, dict) or not e.get("name"):
            continue
        key = (e.get("type") or "artifact", e["name"])
        if key not in seen:
            seen.add(key)
            monitor.append({"type": key[0], "value": key[1],
                            "why": "in scope ({})".format(e.get("role") or "unspecified")})
    return eradicated, monitor, telemetry


def case_telemetry(members, contexts, limit=15):
    """The sources the case's issues came from, as one line: 'Endpoint: CrowdStrike Falcon (EDR)'.

    Read from each issue's SOCFramework.Product, which the normalize step writes.
    Bounded so a large case does not turn this into hundreds of reads.
    """
    sources = []
    for issue in members[:limit]:
        if issue not in contexts:
            try:
                contexts[issue] = get_context(issue)
            except Exception:
                contexts[issue] = {}
        product = demisto.get(contexts[issue], "SOCFramework.Product") or {}
        if isinstance(product, list):
            product = product[-1] if product else {}
        if not isinstance(product, dict) or not product.get("category"):
            continue
        line = "{}: {}{}".format(product.get("category"), product.get("response") or product.get("_prod") or "unknown",
                                 " ({})".format(product["type"]) if product.get("type") else "")
        if line not in sources:
            sources.append(line)
    return "; ".join(sources) or "unknown - no issue in the case names its source"


def flat(rows, keys):
    """A report list as one string for the dataset: 'file:abc (simulated); host:ws-01 (in scope)'."""
    return "; ".join("{}:{} ({})".format(r.get("type"), r.get("value"), ", ".join(
        str(r.get(k)) for k in keys if r.get(k))) for r in rows)


def phase_targets(phase, results, state, contract, declared, report=None, routing_now=""):
    """The values of the phase's declared targets, from the step results.

    Everything here is derived, never decided: the arrays hold the targets of
    steps that ran, the booleans say whether the plan asked for the phase and
    how far it got, and Recovery's monitoring comes from what the analysis said
    a person must verify. A target the contract declares but nothing here
    produces keeps its declared init, so the shape is always complete.
    """
    ran = [r for r in results if r["status"] in RAN]
    actions_ran = []
    for r in ran:
        if r.get("action") and r["action"] not in actions_ran:
            actions_ran.append(r["action"])
    derived = {"status": state, "story": phase_story(results),
               "Execution": {"steps": len(results), "ran": len(ran),
                             "outstanding": sum(1 for r in results if r["status"] in ("awaiting_approval", "waiting")),
                             "gaps": sum(1 for r in results if r["status"] in GAPS),
                             "by_step": [{k: r.get(k) for k in ("step", "action", "target", "status", "issue", "vendor",
                                                                "shadow", "reason")}
                                         for r in results],
                             "routing": routing_now,
                             "updated_at": utc_now()}}
    for r in ran:
        key = TARGET_OF.get(r.get("action"))
        if key and r.get("target"):
            derived.setdefault(key, [])
            if r["target"] not in derived[key]:
                derived[key].append(r["target"])
    if phase == "containment":
        derived.update(required=bool(results), action=", ".join(actions_ran))
    elif phase == "eradication":
        derived.update(attempted=bool(ran), success=(state == "complete"),
                       artifacts=(report or ([], [], ""))[0])
    elif phase == "recovery":
        eradicated, monitor, telemetry = report or ([], [], "")
        verify = contract.get("verify_by_human") or []
        derived.update(restore_required=bool(results), restore_method=", ".join(
            a for a in dict.fromkeys(r.get("action") for r in results) if a),
            monitor=monitor, telemetry=telemetry,
            monitoring_required=bool(monitor or verify),
            monitoring_scope="; ".join("{} {}".format(m["type"], m["value"]) for m in monitor))
    out = {}
    for w in declared:
        target = w.get("target") or ""
        leaf = target.split(".", 1)[1] if "." in target else target
        out[leaf] = derived.get(leaf, w.get("init"))
    return out or derived


def clear_phase(case_id: str, phase: str) -> None:
    """Remove the phase subtree from the case so the write that follows replaces it.

    setParentIncidentContext appends on every repeat write and ignores
    append=false, so without this the status reads as a list after the second
    pass. DeleteContext runs inside the case investigation, where !Set panics.
    """
    key = "SOCFramework.{}".format(phase.title())
    if in_case(case_id):
        # Already in the case (the layout button): a script call leaves no War Room entry.
        demisto.executeCommand("DeleteContext", {"key": key})
        return
    api("/xsoar/public/v1/entry/execute/sync",
        {"investigationId": "INCIDENT-{}".format(case_id), "data": "!DeleteContext key={}".format(key)})


def write_phase(case_id, issue, phase, values):
    """Record the phase on the case, under SOCFramework.<Phase>, in one call."""
    blob = json.dumps(values, separators=(",", ":")).replace("`", "'")
    try:
        clear_phase(case_id, phase)
    except Exception as e:
        # Writing over an uncleared subtree appends, so leave the old record intact.
        demisto.debug("SOCFWCaseResponse: phase clear failed, write skipped ({})".format(e))
        return False
    try:
        api("/xsoar/public/v1/entry/execute/sync",
            {"investigationId": str(issue),
             "data": "!SOCFWCaseContractWrite root=SOCFramework.{} contract=`{}`".format(
                 phase.title(), blob)})
    except Exception as e:
        demisto.debug("SOCFWCaseResponse: phase write failed ({})".format(e))
        return False
    return True


def post_to_case(case_id, markdown):
    try:
        api("/xsoar/public/v1/entry", {"investigationId": "INCIDENT-{}".format(case_id),
                                       "data": markdown, "markdown": True})
    except Exception as e:
        demisto.debug("SOCFWCaseResponse: War Room post failed ({})".format(e))


def carried_forward(phase: str, results: list, contract: dict) -> dict:
    """What a finished phase hands to the phases after it: what was contained, and the eradication rows."""
    if phase == "containment":
        return {"contained": contained(results, (contract.get("finished") or {}).get("containment"))}
    if phase == "eradication":
        return {"eradication": results}
    return {}


def respond(case_id: str, ledger_rows: list, policy: dict, actions: dict, declared: dict,
            brands: set | None, routing_now: str = "") -> dict:
    """Work one case's response plan phase by phase, write what changed to the case and post its row."""
    contract, err = read_contract(case_id)
    if err:
        return {"case_id": case_id, "note": err, "phases": {}}
    if str(contract.get("response_recommended")).lower() != "true":
        return {"case_id": case_id, "note": "analysis did not recommend a response", "phases": {}}
    ledger = ledger_index(ledger_rows)
    members = member_issues(case_id)
    contexts = {}
    # The phase record goes up through any member issue; the first evidenced one will do.
    refs = [str(s["evidence_refs"][0]) for p in PHASES for s in contract[p] if s.get("evidence_refs")]
    write_from = (refs or members or [None])[0]
    summary, lines, outstanding, changed = {}, ["## Response - case {}".format(case_id), ""], 0, False
    telemetry = case_telemetry(members, contexts)
    report = ([], [], telemetry)
    done_before = {}
    for phase in PHASES:
        rerouted = (contract.get("routing") or {}).get(phase, "") != routing_now
        results, outstanding = run_phase(phase, contract, case_id, ledger, policy, actions, brands,
                                         members, contexts, outstanding, done_before=done_before,
                                         retry=rerouted or in_case(case_id))
        done_before.update(carried_forward(phase, results, contract))
        if phase == "eradication":
            report = artifact_report(contract, results, telemetry)
        state = phase_state(results, outstanding)
        summary[phase] = {"state": state, "steps": len(results), "outstanding": outstanding}
        lines.append("**{}** - {}".format(phase.upper(), state.replace("_", " ")))
        story = phase_story(results)
        lines.extend("  " + x for x in story)
        lines.append("")
        # Only a change reaches the case. The same plan read every few minutes
        # must not write the same story and post the same entry every time.
        recorded_steps = (contract.get("recorded_steps") or {}).get(phase)
        if write_from and results and (story != contract["recorded"].get(phase)
                                       or step_signature(results) != recorded_steps or rerouted):
            values = phase_targets(phase, results, state, contract, declared.get(phase) or [], report,
                                   routing_now)
            if write_phase(case_id, write_from, phase, values):
                changed = True
    if not changed:
        return {"case_id": case_id, "phases": summary, "note": "unchanged"}
    eradicated, monitor, _ = report
    lines += ["### Eradicated", ""]
    lines += ["- {} `{}` - {} ({})".format(a["type"], a["value"], a["action"], a["status"]) for a in eradicated] \
        or ["- nothing yet"]
    lines += ["", "### Monitor for", ""]
    lines += ["- {} `{}` - {}".format(m["type"], m["value"], m["why"]) for m in monitor] or ["- nothing in scope"]
    verify = contract.get("verify_by_human") or []
    if verify:
        lines += ["", "### Verify by a person", ""] + ["- {}".format(v) for v in verify]
    lines += ["", "_Eradication and monitoring cover only what this case's telemetry shows: {}._".format(telemetry)]
    post_to_case(case_id, "\n".join(lines))
    post_row({"timestamp": utc_now(), "event_type": "case_response", "incident_id": case_id,
              "case_id": case_id, "action_actor": "automation", "execution_mode": "plan",
              "containment_state": summary["containment"]["state"],
              "eradication_state": summary["eradication"]["state"],
              "recovery_state": summary["recovery"]["state"],
              "eradicated_count": len(eradicated), "monitor_count": len(monitor),
              "eradicated_artifacts": flat(eradicated, ("action", "status")),
              "monitor_artifacts": flat(monitor, ("why",)),
              "telemetry": telemetry})
    return {"case_id": case_id, "phases": summary}


def query_results(ctx: dict, query_name: str) -> list:
    """The rows of the XQL task that ran with this query_name, found by walking context.

    The XQL command writes every result set under the same root, so the name set
    on the task is the only thing that tells the candidate rows from the ledger rows.
    Another task's result set is stepped over, not walked: the ledger grows with
    every pass, and walking its rows once used up the walk before the candidates
    were reached, so a run found no cases at all.
    """
    rows = []
    stack = [ctx]
    seen = 0
    while stack and seen < 10000:
        node = stack.pop()
        seen += 1
        if isinstance(node, dict):
            name = node.get("query_name") or node.get("QueryName")
            results = node.get("results") or node.get("Results")
            if name and isinstance(results, list):
                if name == query_name:
                    rows.extend(results)
                continue
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return rows


def own_case() -> list:
    """This case, when the run is inside one: the case layout button has no candidate query behind it."""
    inv = str((demisto.investigation() or {}).get("id") or "")
    return [inv.split("-", 1)[1]] if inv.upper().startswith("INCIDENT-") else []


def run_summary(candidates: int, ledger_rows: int, still_open: int, results: list, limit: int) -> list:
    """The opening lines of a run's War Room entry: what it read, what it kept and what it worked."""
    lines = ["## Case response - {} case(s)".format(len(results)), ""]
    if not candidates:
        lines.append("No candidate cases were read: no case has an analysis that recommends a response, "
                     "or the candidate query returned nothing.")
        return lines
    left = max(still_open - len(results), 0)
    lines.append("Read {} candidate case(s) and {} ledger row(s); {} still open; worked {} (at most {} a pass)"
                 "{}.".format(candidates, ledger_rows, still_open, len(results), limit,
                              "; {} left for the next pass".format(left) if left else ""))
    lines.append("")
    return lines


def main() -> None:
    """Work the response plan of each open candidate case, and say what was read and done."""
    args = demisto.args()
    ctx = demisto.context() or {}
    cases = as_obj(args.get("cases")) or query_results(ctx, args.get("cases_query") or "socfw_response_candidates")
    ledger = as_obj(args.get("ledger")) or query_results(ctx, args.get("ledger_query") or "socfw_response_ledger")
    cases = cases or own_case()
    if not isinstance(cases, list):
        # One case given as the argument parses as a number (cases=52950), or one row as a dict.
        cases = [cases]
    case_ids = []
    for c in cases:
        cid = c.get("case_id") if isinstance(c, dict) else c
        if cid and str(cid) not in case_ids:
            case_ids.append(str(cid))
    # Each step is a round trip into an issue, so a run is bounded by cases and
    # by time, not left to the script timeout. The rest wait for the next pass.
    limit = int(args.get("max_cases") or 3)
    budget = float(args.get("time_budget_seconds") or TIME_BUDGET_SECONDS)
    start_clock(budget)
    policy = get_list(POLICY_LIST)
    actions = {k: v for k, v in (get_list(ACTIONS_LIST) or {}).items() if isinstance(v, dict)}
    declared = (get_list(CONTRACT_LIST) or {}).get("writes_by_phase") or {}
    brands = active_brands()
    routing_now = routing()
    still_open = open_cases(case_ids)
    results = []
    for cid in still_open[:limit]:
        if out_of_time():
            break
        results.append(respond(cid, ledger, policy, actions, declared, brands, routing_now))
    lines = run_summary(len(case_ids), len(ledger), len(still_open), results, limit)
    if out_of_time():
        lines.insert(2, "Stopped at the {:.0f}-second time budget; what is left continues on the next pass.".format(
            budget))
    for r in results:
        if r.get("phases"):
            lines.append("- case {}: {}".format(r["case_id"], ", ".join(
                "{} {}".format(p, v["state"]) for p, v in r["phases"].items())))
        else:
            lines.append("- case {}: {}".format(r["case_id"], r.get("note")))
    return_results(CommandResults(outputs_prefix="SOCFramework.Response.Results",
                                  outputs=results, readable_output="\n".join(lines)))


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
