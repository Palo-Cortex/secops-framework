"""Contain an issue without waiting for its case to develop.

Emergency response is a short list of policies: when an issue matches one, run
its containment actions now, at issue level, as the issue_emergency actor. The
pack ships default policies in phases.triage.emergency of
SOCFrameworkPhasePolicy_V3; a tenant adds or edits its own in SOCFWTenantConfig
(emergency.policies), written by !SOCFWConfig command=emergency. A tenant policy
with the same label as a shipped one edits it, key by key; a new label adds a
policy. Every policy that matches fires, and each action runs once. Only
containment actions run here - eradication and recovery wait for the case.

A policy says what the issue is about and how sure the assessment must be:

  about          identity, endpoint, email ... - the issue's product category
                 (from the source key, subdivided by product_map)
  entity_type    optional: the assessment's primary_entity_type must be one of these
  source         source keys, e.g. ds_okta_systemlog
  rule_id        the detection rule's id (issue.ruleid). Local to a tenant, so
                 only ever in a tenant policy - but it survives a rename.
  name_contains  text in the issue name, case-insensitive. For issues with no rule
                 id; it depends on how the detection is named.
  tactic         MITRE tactic ids or names on the issue (TA0011, Command and
                 Control), case-insensitive
  verdict        assessment verdicts allowed (default malicious; "any" drops it)
  confidence     minimum assessment confidence (default high; "any" drops it)
  exposure       assessment exposure values allowed (default: any)
  actions        SOCFrameworkActions_V3 containment actions to run, in order

Which hosts and accounts may be contained is set once for the section:

  protect            never contained: host:<name or pattern>, ip:<address>,
                     cidr:<range>, account:<name or pattern>, domain:<name or
                     pattern>, list:<XSIAM list>
  containable_hosts  when set, a host action runs only on these (same entries)
  containable_roles  otherwise the host's role must be one of these (default
                     workstation; any turns the check off)
  role               host:<pattern>:<role> - a role for hosts that report none

A protection that cannot be read is never read as "nothing protected". A list:
entry naming a list that is missing or unreadable blocks every action that setting
guards, and a SOCFWTenantConfig that exists but cannot be read (a read error, not
JSON, not an object) blocks every action of the matched policies. Both escalate,
so a person decides. A tenant with no SOCFWTenantConfig, or an empty one, uses
the shipped settings.

The role is the first to answer: this tenant's role entries, the EDR
(SOCFramework.Endpoint.role, refreshed by soc-enrich-endpoint), the operating
system (macOS and Windows client editions read as workstation, Windows Server as
server, Linux as unknown). An unknown role is never contained. A host the EDR
already reports contained or pending is skipped as already done.

Containment that was needed but did not happen - protected, role or host not
containable, the vendor failed or the action skipped - stars the case and raises
its severity to escalate_severity, raise only, as automation, so a person
contains it by hand. Never acts on an issue the assessment says is already
contained.

A block of a network destination (an address or a domain) runs once
per value the issue carries - in the block keys, or where an endpoint issue
records what its host connected to and looked up - each checked on its own: not protected, not an
internal destination (a private or reserved address, or a domain with no public
suffix - one of this network's own machines, so a person decides), and scored
malicious by some reputation source (DBotScore 3). A value that fails is
blocked and escalated like a host. An issue with nothing to block is "none" -
not an escalation, since there was nothing to contain.

The actions go through SOCCommandWrapper like every other action, so shadow per
actor, tenant config, the execution row and the environment checks apply
without being reimplemented here. Whether a call really ran is the wrapper's
answer, read from the entries it returns - not assumed.

The issue is closed as true positive, contained only when every action of the
matched policies really ran, or the EDR already reported the host contained.
When any was simulated, skipped or failed it records what would have been done
and leaves the issue open for the rest of the entry point, so a shadowed PoV
never closes a malicious issue on the strength of a simulated containment. The
close is its own action, soc-close-issue-contained, run as automation.
"""
import fnmatch
import ipaddress
import json
from datetime import datetime, timezone

import demistomock as demisto
from CommonServerPython import *

POLICY_LIST = "SOCFrameworkPhasePolicy_V3"
TENANT_CONFIG_LIST = "SOCFWTenantConfig"
ACTIONS_LIST = "SOCFrameworkActions_V3"
ACTOR = "issue_emergency"          # containment only
TRIAGE_ACTOR = "automation"        # the close and the escalation
CLOSE_ACTION = "soc-close-issue-contained"
STAR_ACTION = "soc-star-case"
SEVERITY_ACTION = "soc-raise-case-severity"
HOST_SCOPE = "host"
IDENTITY_SCOPE = "identity"
ARTIFACT_SCOPE = "artifact"
# The destinations a block acts on, and where else the issue records them. An
# endpoint issue keeps what its host connected to and looked up out of the block
# keys - a host's traffic is not a block list - so those are read here and each
# one blocked with target= only after the checks below.
NETWORK_PATHS = {
    "SOCFramework.Artifacts.Network.Destination.IP": ("SOCFramework.Endpoint.remote_ips",),
    "SOCFramework.Artifacts.Network.DNS.Query": ("SOCFramework.Endpoint.dns_queries",),
}
DISPATCH_KEY = "SOCFramework.Emergency.Dispatch"
NOTES_KEY = "SOCFramework.Emergency.close_notes"

CONFIDENCE = {"low": 1, "medium": 2, "high": 3}
DEFAULT_VERDICT = ["malicious"]
DEFAULT_CONFIDENCE = "high"
SUBJECT_FIELDS = ("about", "source", "rule_id", "name_contains", "tactic")
MALICIOUS_SCORE = 3
# Suffixes that never resolve on the internet: a domain under one is internal.
INTERNAL_SUFFIXES = ("local", "lan", "internal", "intranet", "corp", "home", "localdomain", "arpa")
ABSENT = (None, "", [], {})
SEVERITY_RANK = {"info": 1, "informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
CONTAINED_STATES = ("contained", "containment_pending")
SECTION_SETTINGS = ("containable_roles", "containable_hosts", "protect", "role", "escalate_severity")


# ── Reading ──────────────────────────────────────────────────────────────────

def _read_list(name):
    """(raw contents, problem). A list that does not exist is (None, None); a list
    that exists but cannot be read is (None, why)."""
    try:
        res = demisto.executeCommand("getList", {"listName": name})
    except Exception as e:  # noqa: BLE001
        return None, f"getList raised: {e}"
    first = res[0] if isinstance(res, list) and res and isinstance(res[0], dict) else {}
    raw = first.get("Contents")
    if isinstance(raw, str) and "Item not found" in raw:
        return None, None
    if not res or isError(res):
        return None, f"getList failed: {str(raw)[:120]}"
    return raw, None


def _load_doc(name):
    """(dict, problem). Missing reads as {} with no problem; unparseable or not an
    object is a problem."""
    raw, problem = _read_list(name)
    if problem or raw is None:
        return {}, problem
    if isinstance(raw, dict):
        return raw, None
    if isinstance(raw, str) and not raw.strip():
        return {}, None
    try:
        doc = json.loads(raw)
    except (TypeError, ValueError) as e:
        return {}, f"not valid JSON: {e}"
    return (doc, None) if isinstance(doc, dict) else ({}, "not a JSON object")


def _get_list(name):
    doc, problem = _load_doc(name)
    if problem:
        demisto.debug(f"SOCFWEmergencyResponse: {name} unreadable: {problem}")
    return doc


def _as_list(value):
    if value in ABSENT:
        return []
    items = value if isinstance(value, list) else str(value).split(",")
    return [str(i).strip() for i in items if str(i).strip()]


def merge_policies(section, tenant_cfg):
    """Shipped policies edited by the tenant's, then the tenant's own, in order.

    The same merge SOCFWConfig shows in command=emergency; a test holds the two
    to each other.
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


def facts_for(assessment: dict, ctx: dict, incident: dict) -> dict:
    """What the policies and the explanation read: the assessment's decision and the issue's own fields."""
    custom = incident.get("CustomFields") or {}
    rule_id = incident.get("ruleid") or incident.get("ruleId") or custom.get("ruleid")
    return {
        "category": str(demisto.get(ctx, "SOCFramework.Product.category") or "").strip().lower(),
        "source": str(demisto.get(ctx, "SOCFramework.Product.key") or "").strip().lower(),
        "rule_id": str(rule_id).strip() if rule_id not in ABSENT else "",
        "name": str(incident.get("name") or ""),
        "entity_type": str(assessment.get("primary_entity_type") or "").strip().lower(),
        "verdict": str(assessment.get("verdict") or "").strip().lower(),
        "confidence": str(assessment.get("confidence") or "").strip().lower(),
        "exposure": str(assessment.get("exposure") or "").strip().lower(),
        "already_contained": assessment.get("already_contained"),
        "hostnames": _values(ctx, "SOCFramework.Artifacts.Endpoint.Hostname", "SOCFramework.Endpoint.hostname"),
        "ips": _values(ctx, "SOCFramework.Artifacts.Endpoint.IPAddress", "SOCFramework.Endpoint.ip_address"),
        "os": " ".join(_values(ctx, "SOCFramework.Artifacts.Endpoint.OSVersion",
                               "SOCFramework.Artifacts.Endpoint.OS", "SOCFramework.Endpoint.os")),
        "reported_role": str(demisto.get(ctx, "SOCFramework.Endpoint.role") or "").strip().lower(),
        "containment_status": str(demisto.get(ctx, "SOCFramework.Endpoint.containment_status") or "").strip().lower(),
        "product_action": str(demisto.get(ctx, "SOCFramework.Endpoint.alert_action") or custom.get("action")
                              or incident.get("action") or "").strip().lower(),
        "accounts": _values(ctx, "SOCFramework.Artifacts.Identity.User.UPN", "SOCFramework.Artifacts.Identity.User.Email",
                            "SOCFramework.Artifacts.Identity.User.SAM", "SOCFramework.Primary.User"),
        "tactics": [t.lower() for t in _values(custom, "mitretacticid", "mitretacticname")],
        "reputation": reputation(ctx),
    }


def reputation(ctx):
    """Highest DBotScore per indicator, keyed lowercase."""
    out = {}
    scores = demisto.get(ctx, "DBotScore") or []
    for s in (scores if isinstance(scores, list) else [scores]):
        if not isinstance(s, dict) or s.get("Indicator") in ABSENT:
            continue
        try:
            score = int(s.get("Score") or 0)
        except (TypeError, ValueError):
            continue
        key = str(s["Indicator"]).strip().lower()
        out[key] = max(out.get(key, 0), score)
    return out


def _values(ctx, *paths):
    out = []
    for path in paths:
        v = demisto.get(ctx, path)
        for item in (v if isinstance(v, list) else [v]):
            if item not in ABSENT and str(item).strip() and str(item).strip() not in out:
                out.append(str(item).strip())
    return out


# ── Which hosts and accounts may be contained ────────────────────────────────

def merge_settings(section, tenant_cfg):
    """The section's host settings, each replaced whole by the tenant's when set.

    The same merge SOCFWConfig shows; a test holds the two to each other.
    """
    tenant = (tenant_cfg or {}).get("emergency") or {}
    out = {}
    for key in SECTION_SETTINGS:
        if isinstance(tenant, dict) and key in tenant:
            out[key], out[f"{key}_from"] = tenant[key], "this tenant"
        else:
            out[key], out[f"{key}_from"] = (section or {}).get(key), "shipped"
    return out


def expand_entries(entries):
    """(typed entries, problems): entries with list:<name> replaced by that XSIAM
    list's lines, and one problem per named list that is missing or unreadable.

    A line may carry its own prefix; a bare line reads as ip, cidr or host by its shape.
    A list named here was meant to say something, so a missing one is a problem,
    never an empty list: the callers refuse to act rather than read it as "nothing".
    """
    out, problems = [], []
    for entry in _as_list(entries):
        if entry.lower().startswith("list:"):
            name = entry.split(":", 1)[1].strip()
            text, problem = _list_text(name)
            if problem:
                problems.append(f"list {name} {problem}")
                continue
            out += [line.strip() for line in text.splitlines()
                    if line.strip() and not line.strip().startswith("#")]
        else:
            out.append(entry)
    return [_typed(e) for e in out], problems


def _list_text(name):
    """(text, problem). Missing and unreadable are both problems here."""
    raw, problem = _read_list(name)
    if problem:
        return "", f"is unreadable ({problem})"
    if raw is None:
        return "", "does not exist"
    if not isinstance(raw, str):
        return "", "is not text"
    return raw, None


def _entries(settings, which):
    """(typed entries, why they cannot be trusted or ''). An unreadable tenant
    config, or a list the setting names that cannot be read, means the setting
    may say more than we can see - so nothing it guards is acted on."""
    if settings.get("unreadable"):
        return [], f"{TENANT_CONFIG_LIST} is unreadable ({settings['unreadable']}) - a person decides"
    typed, problems = expand_entries(settings.get(which))
    if problems:
        return [], f"{which} cannot be read ({'; '.join(problems)}) - a person decides"
    return typed, ""


def _typed(entry):
    if ":" in entry and entry.split(":", 1)[0].lower() in ("host", "ip", "cidr", "account", "domain"):
        kind, value = entry.split(":", 1)
        return kind.lower(), value.strip()
    try:
        if "/" in entry:
            ipaddress.ip_network(entry, strict=False)
            return "cidr", entry
        ipaddress.ip_address(entry)
        return "ip", entry
    except ValueError:
        return "host", entry


def _short(name):
    return str(name).strip().lower().split(".")[0]


def _ip_in(ip, net):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(net, strict=False)
    except ValueError:
        return False


def host_matches(entries, f):
    """The first entry naming this host, or None."""
    for kind, value in entries:
        if kind == "host" and any(fnmatch.fnmatch(_short(h), _short(value)) for h in f["hostnames"]):
            return f"host {value}"
        if kind == "ip" and value in f["ips"]:
            return f"ip {value}"
        if kind == "cidr" and any(_ip_in(ip, value) for ip in f["ips"]):
            return f"cidr {value}"
    return None


def _account_key(name):
    n = str(name).strip().lower()
    return n.split("\\")[-1].split("@")[0]


def account_matches(entries, f):
    for kind, value in entries:
        if kind == "account" and any(
                fnmatch.fnmatch(str(a).lower(), value.lower())
                or fnmatch.fnmatch(_account_key(a), _account_key(value)) for a in f["accounts"]):
            return f"account {value}"
    return None


def os_role(os_text):
    t = (os_text or "").lower()
    if not t:
        return ""
    if "windows" in t and "server" in t:
        return "server"
    if any(m in t for m in ("mac", "darwin", "os x")):
        return "workstation"
    if "windows" in t:
        return "workstation"
    return ""


def host_role(settings, f):
    """(role, where it came from). The first source to answer wins."""
    for entry in _as_list(settings.get("role")):
        parts = entry.split(":")
        if len(parts) == 3 and parts[0].lower() == "host" and any(
                fnmatch.fnmatch(_short(h), _short(parts[1])) for h in f["hostnames"]):
            return parts[2].strip().lower(), f"tenant role entry {parts[1]}"
    if f["reported_role"] and f["reported_role"] != "unknown":
        return f["reported_role"], "EDR"
    r = os_role(f["os"])
    if r:
        return r, f"operating system ({f['os']})"
    return "unknown", "no source reported one"


GO = (True, "", "")


def _not_containable(settings: dict, f: dict) -> str:
    """Why this host may not be contained, or '' when it may: in containable_hosts when that is
    set, otherwise a role in containable_roles (any turns the role check off)."""
    listed, why = _entries(settings, "containable_hosts")
    if why:
        return why
    if listed:
        return "" if host_matches(listed, f) else \
            f"not in containable_hosts ({settings.get('containable_hosts_from')})"
    roles = [r.lower() for r in _as_list(settings.get("containable_roles"))]
    if "any" in roles:
        return ""
    role, source = host_role(settings, f)
    if role in roles:
        return ""
    return f"role {role} ({source}) is not in containable_roles {'/'.join(roles) or '(none)'}"


def _host_gate(protect: list, settings: dict, f: dict) -> tuple[bool, str, str]:
    """A host action: not protected, containable, and not already contained by the EDR."""
    hit = host_matches(protect, f)
    if hit:
        return False, "blocked", f"protected ({settings.get('protect_from')}: {hit})"
    refused = _not_containable(settings, f)
    if refused:
        return False, "blocked", refused
    if f["containment_status"] in CONTAINED_STATES:
        return False, "already", f"the EDR reports the host {f['containment_status']}"
    return GO


def _identity_gate(protect: list, settings: dict, f: dict) -> tuple[bool, str, str]:
    """An account action: the account is not protected."""
    hit = account_matches(protect, f)
    if hit:
        return False, "blocked", f"protected ({settings.get('protect_from')}: {hit})"
    return GO


def gate(scope: str, settings: dict, f: dict) -> tuple[bool, str, str]:
    """(go, outcome, why) for one action on this issue's host or account.

    Actions on anything else go. A protect setting that cannot be read blocks both kinds.
    """
    if scope not in (HOST_SCOPE, IDENTITY_SCOPE):
        return GO
    protect, why = _entries(settings, "protect")
    if why:
        return False, "blocked", why
    check = _host_gate if scope == HOST_SCOPE else _identity_gate
    return check(protect, settings, f)


def network_paths(row):
    """The network destinations an action blocks, from its responses' target args.

    Empty for every other action - a retract or a file quarantine is not a block.
    """
    paths = []
    for data in (row.get("responses") or {}).values():
        arg = (data or {}).get("target_arg") or row.get("target_arg")
        raw = str(((data or {}).get("inline_args") or {}).get(arg) or "").strip()
        if raw.startswith("${") and raw.endswith("}") and raw[2:-1] not in paths:
            paths.append(raw[2:-1])
    return paths if paths and all(p in NETWORK_PATHS for p in paths) else []


def _internal(value):
    try:
        return not ipaddress.ip_address(value).is_global
    except ValueError:
        name = value.strip().lower().rstrip(".")
        return "." not in name or name.rsplit(".", 1)[1] in INTERNAL_SUFFIXES


def _domain_hit(value, pattern):
    v, p = value.strip().lower().rstrip("."), pattern.strip().lower().rstrip(".")
    return fnmatch.fnmatch(v, p) or v == p or v.endswith("." + p)


def gate_indicator(value, settings, f):
    """(go, outcome, why) for blocking one destination address or domain."""
    protect, why = _entries(settings, "protect")
    if why:
        return False, "blocked", why
    for kind, entry in protect:
        if ((kind == "ip" and value == entry) or (kind == "cidr" and _ip_in(value, entry))
                or (kind in ("domain", "host") and _domain_hit(value, entry))):
            return False, "blocked", f"protected ({settings.get('protect_from')}: {kind} {entry})"
    if _internal(value):
        return False, "blocked", "internal destination - one of this network's own; a person decides"
    score = f["reputation"].get(value.strip().lower(), 0)
    if score < MALICIOUS_SCORE:
        return False, "blocked", ("no malicious reputation (" + (f"score {score}" if score else "not scored")
                                  + ") - a person decides")
    return True, "", ""


# ── Matching ─────────────────────────────────────────────────────────────────

def _off(policy):
    return policy.get("enabled") is False or str(policy.get("enabled")).strip().lower() == "false"


# Each check returns (holds, detail): what held, for the trail, or why the
# policy does not match. A condition the policy does not name holds with no detail.

def _unusable(policy: dict) -> str:
    """Why this policy can never fire (turned off, no subject, no actions), or ''."""
    if _off(policy):
        return "turned off"
    if not any(_as_list(policy.get(k)) for k in SUBJECT_FIELDS):
        return "names no subject (about, source, rule_id, name_contains or tactic)"
    if not _as_list(policy.get("actions")):
        return "lists no actions"
    return ""


def _about(policy: dict, f: dict) -> tuple[bool, str]:
    """The issue's product category is one the policy is about."""
    about = [v.lower() for v in _as_list(policy.get("about"))]
    if not about:
        return True, ""
    if f["category"] not in about:
        return False, f"about {'/'.join(about)}, issue is category {f['category'] or '(none)'}"
    return True, f"category {f['category']}"


def _entity_type(policy: dict, f: dict) -> tuple[bool, str]:
    """The assessment's primary entity type is one the policy names."""
    entities = [v.lower() for v in _as_list(policy.get("entity_type"))]
    if not entities:
        return True, ""
    if f["entity_type"] not in entities:
        return False, f"entity {f['entity_type'] or '(none)'} not in {', '.join(entities)}"
    return True, f"entity {f['entity_type']}"


def _source(policy: dict, f: dict) -> tuple[bool, str]:
    """The issue's source key is one the policy names."""
    sources = [v.lower() for v in _as_list(policy.get("source"))]
    if not sources:
        return True, ""
    if f["source"] not in sources:
        return False, f"source {f['source'] or '(none)'} not in {', '.join(sources)}"
    return True, f"source {f['source']}"


def _rule_id(policy: dict, f: dict) -> tuple[bool, str]:
    """The issue's detection rule id is one the policy names (exact, as rule ids are)."""
    rule_ids = _as_list(policy.get("rule_id"))
    if not rule_ids:
        return True, ""
    if not f["rule_id"] or f["rule_id"] not in rule_ids:
        return False, f"rule id {f['rule_id'] or '(none)'} not in {', '.join(rule_ids)}"
    return True, f"rule {f['rule_id']}"


def _name_contains(policy: dict, f: dict) -> tuple[bool, str]:
    """The issue name contains one of the policy's texts, case-insensitive."""
    contains = _as_list(policy.get("name_contains"))
    if not contains:
        return True, ""
    hit = next((c for c in contains if c.lower() in f["name"].lower()), None)
    if not hit:
        return False, f"issue name contains none of {', '.join(contains)}"
    return True, f"name contains {hit!r}"


def _tactic(policy: dict, f: dict) -> tuple[bool, str]:
    """One of the issue's MITRE tactics, by id or name, is one the policy names."""
    tactics = [t.lower() for t in _as_list(policy.get("tactic"))]
    if not tactics:
        return True, ""
    hit = next((t for t in tactics if t in f["tactics"]), None)
    if not hit:
        return False, f"tactic {'/'.join(f['tactics']) or '(none)'} not in {', '.join(tactics)}"
    return True, f"tactic {hit}"


def _verdict(policy: dict, f: dict) -> tuple[bool, str]:
    """The assessment's verdict is one the policy allows (default malicious; any drops the check)."""
    verdicts = [v.lower() for v in (_as_list(policy.get("verdict")) or DEFAULT_VERDICT)]
    if "any" in verdicts:
        return True, ""
    if f["verdict"] not in verdicts:
        return False, f"verdict {f['verdict'] or '(none)'}, needs {'/'.join(verdicts)}"
    return True, f["verdict"]


def _confidence(policy: dict, f: dict) -> tuple[bool, str]:
    """The assessment's confidence is at least the policy's floor (default high; any drops the check)."""
    floor = str(policy.get("confidence") or DEFAULT_CONFIDENCE).strip().lower()
    if floor == "any":
        return True, ""
    if floor not in CONFIDENCE:
        return False, f"confidence {floor!r} is not low, medium, high or any"
    if CONFIDENCE.get(f["confidence"], 0) < CONFIDENCE[floor]:
        return False, f"confidence {f['confidence'] or '(none)'}, needs {floor} or higher"
    return True, f"{f['confidence']} confidence"


def _exposure(policy: dict, f: dict) -> tuple[bool, str]:
    """The assessment's exposure is one the policy allows (default any)."""
    exposures = [v.lower() for v in _as_list(policy.get("exposure"))]
    if not exposures or "any" in exposures:
        return True, ""
    if f["exposure"] not in exposures:
        return False, f"exposure {f['exposure'] or '(none)'}, needs {'/'.join(exposures)}"
    return True, f"exposure {f['exposure']}"


# Which issues first, then the assessment gate; the first that fails is the one reported.
POLICY_CHECKS = (_about, _entity_type, _source, _rule_id, _name_contains, _tactic,
                 _verdict, _confidence, _exposure)


def evaluate(policy: dict, f: dict) -> tuple[bool, str]:
    """(matched, detail). Every condition the policy names must hold."""
    name = policy.get("policy") or "unnamed"
    unusable = _unusable(policy)
    if unusable:
        return False, f"{name}: {unusable}"
    held = []
    for check in POLICY_CHECKS:
        holds, detail = check(policy, f)
        if not holds:
            return False, f"{name}: {detail}"
        if detail:
            held.append(detail)
    return True, f"{name}: " + ", ".join(held)


def plan(policies, f):
    """(matched policies, ordered unique actions, trail)."""
    matched, actions, trail = [], [], []
    for p in policies:
        hit, detail = evaluate(p, f)
        trail.append(("match" if hit else "no") + f" — {detail} ({p.get('origin')})")
        if hit:
            matched.append(p)
            for a in _as_list(p.get("actions")):
                if a not in actions:
                    actions.append(a)
    return matched, actions, trail


# ── Outcome of what the wrapper did ──────────────────────────────────────────

def records_from(action, entries):
    """The wrapper's record of each call, from the entries executeCommand returns.

    The wrapper logs each record as a structured War Room entry - SHADOW MODE,
    Command Success, Command Failure, Command Execution Error - whose Contents is
    the record itself, and each skip under a "<action>: skipped" title with its
    reason. Read from the entries because what a nested script writes to context
    is not visible to its caller until the caller finishes - measured on
    deathstar, 28 Oct 2026.
    """
    records = []
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        contents = e.get("Contents")
        title = str(e.get("HumanReadable") or "").split("\n", 1)[0]
        if e.get("Type") == 4:
            records.append({"action": action, "success": False, "shadow_mode": False,
                            "error": str(contents)[:300]})
        elif isinstance(contents, dict) and "success" in contents and contents.get("action") == action:
            records.append(contents)
        elif isinstance(contents, dict) and f"{action}: skipped" in title:
            records.append({"action": action, "skipped": True,
                            "skip_reason": str(contents.get("reason") or title)})
    return records


def outcome_of(action, records):
    """(executed | shadow | skipped | failed | duplicate | no_record, why)."""
    mine = [r for r in records if isinstance(r, dict) and r.get("action") == action]
    if not mine:
        return "no_record", "the wrapper reported nothing for it"
    # The wrapper acts once per target per case. A repeat comes back as a
    # duplicate of what already ran, live or simulated: done, not failed.
    dups = [r for r in mine if r.get("duplicate")]
    if dups and len(dups) == len(mine):
        prior = dups[0].get("duplicate_of") or {}
        return "duplicate", "already {} by {}".format(
            "simulated" if prior.get("m") == "shadow" else "done", prior.get("by") or "another path")
    mine = [r for r in mine if not r.get("duplicate")]
    skipped = [r for r in mine if r.get("skipped")]
    if skipped:
        return "skipped", str(skipped[0].get("skip_reason") or "skipped")
    errors = [r for r in mine if r.get("error")]
    if errors:
        return "failed", str(errors[0].get("error"))
    if any(r.get("shadow_mode") for r in mine):
        return "shadow", "simulated (shadow mode)"
    if all(r.get("success") is True for r in mine):
        return "executed", "ran on " + ", ".join(sorted({str(r.get("vendor")) for r in mine}))
    return "failed", "the wrapper did not report success"


def _dispatch(action, phase, actor=ACTOR, target=None):
    """(outcome, why, record) for one wrapper call."""
    args = {"action": action, "Phase": phase, "Action_Actor": actor, "output_key": DISPATCH_KEY}
    if target:
        args["target"] = target
    try:
        entries = demisto.executeCommand("SOCCommandWrapper", args)
    except Exception as e:  # noqa: BLE001
        return "failed", f"the wrapper raised: {e}", {}
    records = records_from(action, entries)
    status, why = outcome_of(action, records)
    if status == "duplicate":
        # Already taken on this target in this case. A live prior counts as
        # contained; a simulated one is still only a simulation.
        prior = (records[0].get("duplicate_of") or {}) if records else {}
        status = "shadow" if prior.get("m") == "shadow" else "already"
    return status, why, (records[0] if records else {})


def case_severity(incident):
    """(case id, current severity) of the issue's case, or (None, None)."""
    raw = incident.get("parentXDRIncident") or (incident.get("CustomFields") or {}).get("parentxdrincident")
    cid = str(raw or "").strip()
    if cid.upper().startswith("INCIDENT-"):
        cid = cid.split("-", 1)[1]
    if not cid.isdigit():
        return None, None
    body = json.dumps({"request_data": {"filters": [
        {"field": "case_id", "operator": "in", "value": [int(cid)]}]}})
    try:
        res = demisto.executeCommand("core-api-post", {"uri": "/public_api/v1/case/search", "body": body})
        res = res[0] if isinstance(res, list) and res else (res or {})
        for base in (demisto.get(res, "Contents") or {}, res):
            rows = (demisto.get(base, "response.reply.DATA") or demisto.get(base, "reply.DATA")
                    or demisto.get(base, "DATA") or [])
            if rows:
                return cid, str(rows[0].get("severity") or "").lower() or None
    except Exception as e:  # noqa: BLE001
        demisto.debug(f"SOCFWEmergencyResponse: cannot read case {cid}: {e}")
    return cid, None


def escalate(incident, target, reasons):
    """Star the case and raise its severity to target - raise only - as automation.

    Returns (star outcome, severity outcome, note). A severity that cannot be
    read is not raised blind; the star still goes.
    """
    star, _, _ = _dispatch(STAR_ACTION, "triage", actor=TRIAGE_ACTOR)
    target = str(target or "critical").lower()
    if target not in SEVERITY_RANK or target in ("info", "informational"):
        return star, "skipped", f"escalate_severity {target!r} is not low, medium, high or critical"
    cid, current = case_severity(incident)
    if cid is None:
        return star, "skipped", "the issue has no case yet"
    if current is None:
        return star, "skipped", f"case {cid} severity unreadable - not raising blind"
    if SEVERITY_RANK.get(current, 0) >= SEVERITY_RANK[target]:
        return star, "no_change", f"case {cid} already {current}"
    sev, why, _ = _dispatch(SEVERITY_ACTION, "triage", actor=TRIAGE_ACTOR, target=target)
    return star, sev, f"case {cid} {current} -> {target} ({why})"


def reasoning(assessment):
    """The assessment's own reasoning, flattened for the dataset.

    story is the four labelled lines the analyst reads (WHAT FIRED, EXPOSURE,
    VERDICT, NEXT CHECK); closure_blockers is what a human still has to verify.
    Both arrive as lists and are written as one string each, so every decision
    row can carry the why alongside the what.
    """
    out = {}
    if not isinstance(assessment, dict):
        return out
    story = assessment.get("story")
    if isinstance(story, list):
        lines = [str(s).strip() for s in story if str(s).strip()]
        if lines:
            out["story"] = " | ".join(lines)
    blockers = assessment.get("closure_blockers")
    if isinstance(blockers, list):
        items = [str(b).strip() for b in blockers if str(b).strip()]
        if items:
            out["closure_blockers"] = "; ".join(items)
    return out


def _row(**kw):
    row = {"event_type": "emergency_decision", "phase": "triage", "action_actor": ACTOR,
           "decided_at": datetime.now(timezone.utc).isoformat()}
    row.update(reasoning(kw.pop("assessment", None)))
    row.update({k: v for k, v in kw.items() if v not in ABSENT})
    try:
        demisto.executeCommand("socfw-post-to-dataset",
                               {"using": "socfw_ir_execution_writer", "JSON": json.dumps(row, default=str)})
    except Exception as e:  # noqa: BLE001 - telemetry must never fail the phase
        demisto.debug(f"SOCFWEmergencyResponse: emergency_decision row not written: {e}")


ICON = {"executed": "✅", "shadow": "🟡", "skipped": "⚪", "failed": "🔴", "no_record": "⚠️",
        "blocked": "⛔", "already": "☑️", "excluded": "➖", "none": "∅"}


def _assessment(ctx, source_key):
    obj = demisto.get(ctx, source_key)
    if isinstance(obj, list):
        obj = obj[0] if obj else None
    if isinstance(obj, str):
        try:
            obj = json.loads(obj)
        except (ValueError, TypeError):
            obj = None
    return obj if isinstance(obj, dict) else {}


def _block_each(action: str, paths: list[str], ctx: dict, settings: dict, f: dict) -> list[tuple]:
    """Block each network destination the issue carries, each checked on its own; none is 'none'."""
    seen = [q for p in paths for q in (p,) + NETWORK_PATHS[p]]
    values = _values(ctx, *seen)
    if not values:
        return [(action, "none", f"nothing to block ({', '.join(seen)} empty)")]
    results = []
    for value in values:
        go, outcome, why = gate_indicator(value, settings, f)
        if go:
            outcome, why, _ = _dispatch(action, "containment", target=value)
        results.append((f"{action} {value}", outcome, why))
    return results


def _contain(action: str, row: dict, settings: dict, f: dict) -> tuple:
    """Gate and run one host, account or other action. A host really isolated is marked
    containment_pending, so the next issue on it - and the analyst - see it is under way."""
    go, outcome, why = gate(row.get("entity_scope"), settings, f)
    if not go:
        return action, outcome, why
    status, why, _ = _dispatch(action, "containment")
    if status == "executed" and row.get("entity_scope") == HOST_SCOPE:
        demisto.setContext("SOCFramework.Endpoint.containment_status", "containment_pending")
        demisto.executeCommand("setIssue", {"endpointisolationstatus": "containment_pending"})
    return action, status, why


def _take(action: str, rows: dict, ctx: dict, settings: dict, f: dict, cfg_problem: str | None) -> list[tuple]:
    """(action, outcome, why) for each thing one action did: held when the tenant config cannot be
    read, skipped when it is not an action, excluded when it is not containment, else run."""
    if cfg_problem:
        return [(action, "blocked", f"{TENANT_CONFIG_LIST} is unreadable ({cfg_problem}) - a person decides")]
    row = rows.get(action)
    if not isinstance(row, dict) or "responses" not in row:
        return [(action, "skipped", f"not in {ACTIONS_LIST}")]
    if str(row.get("phase") or "").lower() != "containment":
        return [(action, "excluded", f"{row.get('phase')} action - emergency response runs containment only")]
    paths = network_paths(row) if row.get("entity_scope") == ARTIFACT_SCOPE else []
    if paths:
        return _block_each(action, paths, ctx, settings, f)
    return [_contain(action, row, settings, f)]


DONE = ("executed", "already", "excluded", "none")
NEEDS_PERSON = ("blocked", "failed", "skipped", "no_record")


def _close(section: dict, contained: bool, results: list[tuple], rows: dict, names: str,
           f: dict) -> tuple[str, str]:
    """(close status, why). Closes as contained, through the close action as automation, only
    when every action really ran and closing is on; records the closing note first."""
    if section.get("close_when_contained", True) is not True:
        return "not_attempted", "closing is off (phases.triage.emergency.close_when_contained)"
    if not contained:
        held = [a for a, s, _ in results if s not in DONE]
        return "not_attempted", ("not closed: " + ", ".join(held) + " did not run for real, so the "
                                 "issue is not contained")
    if CLOSE_ACTION not in rows:
        return "skipped", f"{CLOSE_ACTION} is not in {ACTIONS_LIST}"
    demisto.setContext(NOTES_KEY, (
        f"Contained by SOC Framework emergency response ({names}): "
        + ", ".join(f"{a} ({s})" for a, s, _ in results)
        + f". Assessment: {f['verdict']}, {f['confidence']} confidence."))
    status, why, _ = _dispatch(CLOSE_ACTION, "triage", actor=TRIAGE_ACTOR)
    return status, why


# ── the explanation ──────────────────────────────────────────────────────────
# Each action is explained from what the framework held when it decided: the
# assessment's own lines, the issue's fields and the actions list. Nothing is
# added from outside, and what the assessment did not say is stated as missing.

# What the action is called for a reader, with {target} filled from the issue.
ACTION_LABEL = {
    "soc-isolate-endpoint": "Isolate {target}",
    "soc-clear-sessions": "End the sessions of {target}",
    "soc-revoke-tokens": "Revoke the tokens of {target}",
    "soc-retract-email": "Retract the message",
    "soc-block-domain": "Block the domain",
    "soc-block-network-indicator": "Block the address",
}

# Why this action and not a smaller one. One sentence a SOC lead would say out loud.
WHY_ACTION = {
    "soc-isolate-endpoint": "Isolating the host prevents lateral movement while the open questions are checked. "
                            "Ending the process alone would leave the host free to reach other systems.",
    "soc-clear-sessions": "Ending the account's sessions stops a stolen session from being used. "
                          "The account stays enabled, so the person can sign in again.",
    "soc-revoke-tokens": "Revoking the account's tokens stops a stolen token from being used. "
                         "The account stays enabled, so the person can sign in again.",
    "soc-retract-email": "Removing the message stops anyone else from opening it.",
    "soc-block-domain": "Blocking the domain stops every host from reaching it, not only this one.",
    "soc-block-network-indicator": "Blocking the address stops every host from reaching it, not only this one.",
}

# What the situation is, by how far the assessment says it got.
SITUATION = {
    "executed": "Malicious code has run and nothing has stopped it.",
    "delivered": "A malicious message was delivered and nothing has removed it.",
}

# Actions that wear off without an undo: the person signs in again.
SELF_HEALING = ("soc-clear-sessions", "soc-revoke-tokens")

# The word that marks an assessment's to-do item as this action, so a step just taken is not listed as left.
ACTION_WORD = {"soc-isolate-endpoint": "isolat", "soc-clear-sessions": "session", "soc-revoke-tokens": "token",
               "soc-retract-email": "retract", "soc-block-domain": "block", "soc-block-network-indicator": "block"}

STORY_LABELS = ("WHAT FIRED", "EXPOSURE", "VERDICT", "NEXT CHECK")


def story_lines(assessment: dict) -> dict:
    """The assessment's labelled lines, by label, with the label removed. A line it did not write is absent."""
    lines = {}
    for line in (assessment or {}).get("story") or []:
        label, sep, text = str(line).partition(":")
        if sep and label.strip().upper() in STORY_LABELS and text.strip():
            lines[label.strip().upper()] = text.strip()
    return lines


def product_did(action_scope: str, f: dict) -> str:
    """What the reporting product did about it, from the issue's own action and the host's containment state."""
    said = f.get("product_action") or ""
    if any(word in said for word in ("block", "prevent", "quarantin")):
        did = "Blocked it."
    elif any(word in said for word in ("report", "detect")):
        did = "Reported it. It did not block it."
    else:
        did = "The issue does not say what the product did."
    if action_scope == HOST_SCOPE and f.get("containment_status"):
        contained = f["containment_status"] in CONTAINED_STATES
        did += " The host is already contained." if contained else " The host is not contained."
    return did


def _target(scope: str, f: dict) -> str:
    """The host or account the action is about, as the issue names it."""
    names = f["hostnames"] if scope == HOST_SCOPE else f["accounts"] if scope == IDENTITY_SCOPE else []
    return names[0] if names else ("the host" if scope == HOST_SCOPE else "the account")


def _kind_and_rollback(action: str, row: dict) -> tuple[str, str]:
    """(kind of containment, how it is rolled back), read from the actions list."""
    undo = row.get("reversed_by")
    if undo:
        what = "the host" if row.get("entity_scope") == HOST_SCOPE else "it"
        return "reversible containment", f"Undo Containment releases {what} (`{undo}`)."
    if action in SELF_HEALING:
        return "self-healing containment", "None needed. The person signs in again."
    return "containment with no rollback yet", "None yet. A person removes the block."


OUTCOME_SENTENCE = {
    "shadow": "Automatic containment is in observe for this action, so it was recorded and not run.",
    "already": "This was already done on this case.",
}


def _outcome(status: str, why: str) -> str:
    """What happened to the action, in one sentence."""
    if status in OUTCOME_SENTENCE:
        return OUTCOME_SENTENCE[status]
    if status == "executed":
        return f"It ran: {why}."
    if status == "blocked":
        return f"Held for a person to decide: {why}."
    return f"Not run: {why}."


def explain(result: tuple, rows: dict, settings: dict, f: dict, assessment: dict) -> list[str]:
    """The explanation of one action from its (action, outcome, why): what was seen, what the product did,
    what is not known, why this action, the confidence path and outcome, the rollback, and what is left to do."""
    action, status, why = result
    row = rows.get(action) if isinstance(rows.get(action), dict) else {}
    scope = row.get("entity_scope")
    kind, rollback = _kind_and_rollback(action, row)
    story = story_lines(assessment)
    seen = " ".join(story[k] for k in ("WHAT FIRED", "EXPOSURE") if k in story)
    reason = [SITUATION.get(f.get("exposure"), "The assessment judged this malicious.")]
    if scope == HOST_SCOPE:
        role, source = host_role(settings, f)
        reason.append(f"{_target(scope, f)} is a {role} ({source}).")
    reason.append(WHY_ACTION.get(action, ""))
    confidence = (f.get("confidence") or "not stated").capitalize()
    md = [f"#### {ACTION_LABEL.get(action, action).format(target=_target(scope, f))}: {kind}", "",
          f"- **What was seen:** {seen or 'The assessment gave no description.'}",
          f"- **What the product did:** {product_did(scope, f)}",
          f"- **Not yet known:** {story.get('NEXT CHECK') or 'The assessment named nothing to check.'}",
          f"- **Why this action:** {' '.join(part for part in reason if part)}",
          "- **Confidence path:** " + " ".join(
              part for part in (confidence + ".", story.get("VERDICT"), _outcome(status, why)) if part),
          f"- **Rollback:** {rollback}"]
    word = ACTION_WORD.get(action, "")
    left = [str(b).strip() for b in (assessment or {}).get("closure_blockers") or [] if str(b).strip()
            and not (status == "executed" and word and word in str(b).lower())]
    if left:
        md.append("- **Left to do:** " + "; ".join(left) + ".")
    return md + [""]


def with_explanation(report_md: str, explanation: list[str]) -> str:
    """The War Room entry with the explanation placed under its heading, ahead of the outcome table."""
    heading, _, rest = report_md.partition("\n\n")
    return "\n".join([heading, ""] + explanation) + rest if explanation else report_md


def _report(names: str, results: list[tuple], escalation: str, close_status: str, close_why: str,
            trail_md: str) -> str:
    """The War Room table: each action's outcome, the escalation, the close, and the policy trail."""
    md = [f"### 🚨 Emergency response — {names}", "", "| Action | Outcome | |", "|---|---|---|"]
    md += [f"| {a} | {ICON.get(s, '')} {s} | {w} |" for a, s, w in results]
    if escalation:
        md += ["", f"**Escalated** for a person to contain: {escalation}."]
    if close_status == "executed":
        md += ["", f"**Closed** as true positive, contained ({CLOSE_ACTION})."]
    else:
        md += ["", f"**Close:** {close_status} — {close_why}."]
    md += ["", "Policies:" + trail_md]
    return "\n".join(md)


def main() -> None:
    """Contain the issue now when an emergency policy matches; escalate what could not be
    contained; close it as contained only when every action really ran."""
    args = demisto.args() or {}
    ctx = demisto.context() or {}
    incident = demisto.incident() or {}
    issue_id = str(incident.get("id") or "")
    source_key = args.get("source_key") or "Assessment.AI"

    assessment = _assessment(ctx, source_key)
    section = ((_get_list(POLICY_LIST).get("phases") or {}).get("triage") or {}).get("emergency") or {}
    f = facts_for(assessment, ctx, incident)

    def stop(status, reason, extra=""):
        _row(incident_id=issue_id, status=status, decision_reason=reason,
             verdict=f["verdict"], confidence=f["confidence"], assessment=assessment)
        return_results(CommandResults(readable_output=f"⚪ **No emergency response** — {reason}.{extra}"))

    if section.get("enabled") is not True:
        return stop("disabled", f"phases.triage.emergency.enabled is not true in {POLICY_LIST}")
    if not assessment:
        return stop("unavailable", f"no assessment at `{source_key}`")
    if str(f["already_contained"]).strip().lower() == "true":
        return stop("already_contained", "the assessment says the issue is already contained")

    # A tenant config that exists but cannot be read may protect hosts, turn a
    # shipped policy off or narrow what may be contained - none of which can be
    # seen. The shipped policies still decide whether this is an emergency, but
    # nothing is contained: every action is held and the case escalated.
    tenant_cfg, cfg_problem = _load_doc(TENANT_CONFIG_LIST)
    policies = merge_policies(section, tenant_cfg)
    settings = merge_settings(section, tenant_cfg)
    if cfg_problem:
        settings["unreadable"] = cfg_problem
    matched, actions, trail = plan(policies, f)
    trail_md = "\n" + "\n".join(f"- {t}" for t in trail)
    if not matched:
        return stop("no_match", "no policy matched", extra=trail_md)

    rows = _get_list(ACTIONS_LIST)
    names = ", ".join(p["policy"] for p in matched)
    results = [r for action in actions for r in _take(action, rows, ctx, settings, f, cfg_problem)]

    contained = (any(s in ("executed", "already") for _, s, _ in results)
                 and all(s in DONE for _, s, _ in results))
    needs_person = [(a, s, w) for a, s, w in results if s in NEEDS_PERSON]
    escalation = ""
    if needs_person:
        star, sev, note = escalate(incident, settings.get("escalate_severity"),
                                   [w for _, _, w in needs_person])
        escalation = f"star {star}; severity {sev} ({note})"
    close_status, close_why = _close(section, contained, results, rows, names, f)

    _row(incident_id=issue_id, status="contained" if contained else "responded",
         policy=names, action=",".join(actions),
         action_status="; ".join(f"{a}={s}" for a, s, _ in results),
         blocked_reason="; ".join(f"{a}: {w}" for a, s, w in results if s == "blocked"),
         escalation=escalation,
         contained=contained, close_status=close_status,
         decision_reason=close_why or f"closed through {CLOSE_ACTION}",
         verdict=f["verdict"], confidence=f["confidence"], exposure=f["exposure"],
         entity_type=f["entity_type"], rule_id=f["rule_id"],
         entity_value=",".join(f["hostnames"]) or None, assessment=assessment)

    demisto.setContext("SOCFramework.Emergency.policies", [p["policy"] for p in matched])
    demisto.setContext("SOCFramework.Emergency.contained", contained)
    demisto.setContext("SOCFramework.Emergency.closed", close_status == "executed")
    demisto.setContext("SOCFramework.Emergency.escalated", bool(needs_person))
    explanation, explained = [], set()
    for result in results:
        if result[0] not in explained:
            explained.add(result[0])
            explanation += explain(result, rows, settings, f, assessment)
    report = _report(names, results, escalation, close_status, close_why, trail_md)
    return_results(CommandResults(readable_output=with_explanation(report, explanation)))
    return None


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
