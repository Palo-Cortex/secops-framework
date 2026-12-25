"""List the containment actions available on this issue.

Issue scope is assessment and containment escalation only. Eradication and
recovery are case-level phases and have no meaning against a single issue.

Layout buttons are static - a section item carries a fixed scriptId and has no
condition - so the layout cannot show or hide a button per issue. This runs
behind one button per phase and works the list out at click time, then prints
each action as a clickable War Room link.

For each action in the phase, whatever the issue's category:
  link      - the product SOCCommandWrapper would route to for this issue's data
              source (its response integration in SOCProductCategoryMap_V3) has
              an active instance on the tenant and the issue carries its artifacts.
  no link   - the product is routed but an artifact is missing (the line names
              the empty context key), or every instance of it is switched off.
  nothing   - no product on this source answers the action, or the tenant has no
              instance of the one that does. The analyst is never offered a
              product that does not own the alert.
"""
import json
import re

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403

ACTIONS_LIST = "SOCFrameworkActions_V3"
CLASS_LIST = "SOCActionClassMap_V3"
TENANT_CONFIG_LIST = "SOCFWTenantConfig"
# respond_with, as SOCCommandWrapper reads it: one product for the tenant for these
# kinds of action, and for endpoint a product per data source with a default.
ONE_PRODUCT_KINDS = ("identity", "email")
PER_SOURCE_KIND = "endpoint"

TEMPLATE = re.compile(r"\$\{([^}]+)\}")

def get_list(name):
    try:
        res = demisto.executeCommand("getList", {"listName": name})
        raw = res[0]["Contents"] if res else None
        return json.loads(raw) if isinstance(raw, str) else (raw or {})
    except Exception as e:
        demisto.debug("SOCFWPhaseActions: cannot read {} ({})".format(name, e))
        return {}


def resolve(root, path):
    node = root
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


def tenant_commands() -> tuple | None:
    """(commands an active instance serves, commands only switched-off instances serve).

    None when the tenant's instances cannot be read. Asked by command name, not
    brand: registry labels do not always equal the installed brand ('CrowdStrike
    Falcon' vs 'CrowdstrikeFalcon'), and the platform runs commands by name.
    """
    try:
        supported = demisto.getAllSupportedCommands() or {}
        modules = demisto.getModules() or {}
    except Exception:
        return None
    if not isinstance(supported, dict) or not supported:
        return None
    active, switched_off = set(), set()
    for instance, commands in supported.items():
        module = modules.get(instance) if isinstance(modules, dict) else None
        off = isinstance(module, dict) and module.get("state") != "active"
        for command in commands or []:
            (switched_off if off else active).add(command.get("name") if isinstance(command, dict) else command)
    return active, switched_off - active


def on_tenant(vendor: str, binding: dict, served: tuple | None) -> str:
    """Whether the tenant can run this response: "yes", "off" or "absent".

    "off" is a product whose every instance is switched off; "absent" is a
    product with no instance at all. When the tenant cannot be read, or the
    response names no command to look up, the answer is "yes": a check that
    cannot be made must not be the reason a working action disappears.
    """
    command = (binding or {}).get("command")
    if served is None or vendor == "Builtin" or not command:
        return "yes"
    active, switched_off = served
    if command in active:
        return "yes"
    return "off" if command in switched_off else "absent"


def tenant_config() -> dict:
    """The tenant's own settings, or {} when the list is missing or cannot be read."""
    config = get_list(TENANT_CONFIG_LIST)
    return config if isinstance(config, dict) else {}


def named_product(config: dict | None, action_class: str | None, ctx: dict) -> str | None:
    """The product the tenant names in respond_with for this kind of action, or None.

    The same rule as SOCCommandWrapper._named_product; a test compares the two over
    every shipped action and data source.
    """
    named = (config or {}).get("respond_with")
    if not isinstance(named, dict):
        return None
    if action_class in ONE_PRODUCT_KINDS:
        choice = named.get(action_class)
    elif action_class == PER_SOURCE_KIND and isinstance(named.get(PER_SOURCE_KIND), dict):
        by_source = named[PER_SOURCE_KIND]
        choice = by_source.get(resolve(ctx, "SOCFramework.Product.key")) or by_source.get("default")
    else:
        return None
    return choice.strip() if isinstance(choice, str) and choice.strip() else None


def routed_vendors(entry: dict, action_class: str | None, ctx: dict, config: dict | None = None) -> list:
    """The vendors SOCCommandWrapper would dispatch this action to on this issue.

    The product the tenant names in respond_with comes first, and is returned even
    when it has no branch for the action: the wrapper skips that click, so no other
    product is offered in its place. Otherwise the
    same ladder as the wrapper: the data source's response integration for
    the action's class (SOCProductCategoryMap_V3, via SOCFramework.Product.responses),
    then a Builtin-only action, then the legacy SOCFramework.Product.response. No
    fallback to another vendor's branch - the wrapper skips rather than run a
    vendor that does not own the alert. An all_applicable action goes to every
    branch it declares.
    """
    responses = entry.get("responses") or {}
    if str(entry.get("dispatch") or "routed").strip().lower() == "all_applicable":
        return list(responses)
    named = named_product(config, action_class, ctx)
    if named:
        return [named]
    by_class = resolve(ctx, "SOCFramework.Product.responses") or {}
    if isinstance(by_class, str):
        try:
            by_class = json.loads(by_class)
        except ValueError:
            by_class = {}
    vendor = by_class.get(action_class) if action_class and isinstance(by_class, dict) else None
    if vendor in responses:
        return [vendor]
    if set(responses) == {"Builtin"}:
        return ["Builtin"]
    legacy = resolve(ctx, "SOCFramework.Product.response")
    if legacy in responses:
        return [legacy]
    return []


def availability(entry: dict, action_class: str | None, ctx: dict, served: tuple | None,
                 config: dict | None = None) -> tuple:
    """(product, why not) for the action on this issue.

    (product, "")      a product on the tenant has every artifact: a link.
    (product, reason)  a product is routed but cannot run it now: listed without a link.
    (None, "")         no product on this source answers the action, or the tenant
                       has no instance of the one that does: not listed.
    """
    held_back = None
    for vendor in routed_vendors(entry, action_class, ctx, config):
        if vendor not in entry["responses"]:
            return vendor, "{}, named in `respond_with.{}`, cannot do this".format(vendor, action_class)
        binding = entry["responses"][vendor] or {}
        presence = on_tenant(vendor, binding, served)
        if presence == "absent":
            continue
        if presence == "off":
            held_back = held_back or (vendor, "{} has no active instance".format(vendor))
            continue
        paths = dict.fromkeys(TEMPLATE.findall(json.dumps(binding.get("inline_args") or {})))
        missing = [path for path in paths if resolve(ctx, path) in (None, "", [], {})]
        if not missing:
            return vendor, ""
        held_back = held_back or (vendor, "no artifact in the data context ({} {} empty)".format(
            ", ".join("`{}`".format(path) for path in missing), "is" if len(missing) == 1 else "are"))
    return held_back or (None, "")


def action_button(label, action):
    """A clickable War Room action entry.

    The %%%...%%% payload must be well-formed JSON and must sit alone on its
    line - trailing text after the closing parens is parsed as part of the entry
    and breaks it. Anything the analyst needs to read goes in the label.

    Dispatches SOCCommandWrapper rather than a vendor command, so shadow mode,
    the action registry and the execution row apply exactly as when a playbook
    fires the same action.
    """
    # Capability labels carry em dashes, which serialise to \u2014 escapes. Keep
    # the payload plain ASCII so the entry parser has nothing to choke on.
    clean = "".join(c if 32 <= ord(c) < 127 else "-" for c in str(label))
    payload = json.dumps({
        "message": clean,
        "action": "SOCCommandWrapper",
        # Identifies the caller so shadow_mode_by_actor can let an analyst act
        # for real while the JOB still only simulates.
        "params": {"action": action, "Action_Actor": "analyst"},
    }, separators=(",", ":"))
    # Bare %%%...%%% per the markdown reference. Wrapping it in colour markdown
    # breaks the parse, and anything between the markers that is not valid JSON
    # is rendered as a command instead of a button.
    return "%%%" + payload + "%%%"


def entity_for(entry, ctx):
    """The most specific argument that resolved, for display next to the button."""
    pref = ("Process.PID", "Process.Name", "Email.MessageID", "Email.From",
            "Hash", "FilePath", "File", "Network.Destination.IP",
            "Identity.User.UPN", "Identity.User.Name", "Endpoint.Hostname",
            "EndPointID")
    found = {}
    for binding in (entry.get("responses") or {}).values():
        for p in TEMPLATE.findall(json.dumps(binding.get("inline_args") or {})):
            v = resolve(ctx, p)
            if isinstance(v, (str, int)) and str(v).strip():
                found[p] = str(v)
    for suffix in pref:
        for path, val in found.items():
            if path.endswith(suffix):
                return val
    return ""


def main() -> None:
    """Render the phase's action buttons, or say the lifecycle has not run yet."""
    args = demisto.args()
    phase = (args.get("phase") or "containment").lower()
    heading = ("Undo containment" if phase == "recovery"
               else "{} actions".format(phase.title()))
    ctx = demisto.context() or {}

    # No artifacts means the lifecycle never normalized this issue, not that it
    # has nothing to act on. Say so rather than list every action as missing
    # its arguments.
    if resolve(ctx, "SOCFramework.Artifacts") is None:
        return_results(CommandResults(readable_output="\n".join([
            "### {}".format(heading),
            "",
            "_The framework has not run on this issue yet. Run the lifecycle first._"])))
        return

    actions = get_list(ACTIONS_LIST) or {}
    classes = get_list(CLASS_LIST) or {}
    served = tenant_commands()
    config = tenant_config()

    offered, unlinked = [], []
    for name, entry in actions.items():
        if not isinstance(entry, dict) or entry.get("phase") != phase:
            continue
        vendor, why_not = availability(entry, classes.get(name), ctx, served, config)
        if not vendor:
            continue
        label = entry.get("capability") or name
        if why_not:
            unlinked.append((label, why_not))
        else:
            offered.append((entry.get("sequence_rank", 999), label, name,
                            entity_for(entry, ctx)))

    lines = ["### {}".format(heading),
             "",
             "_Actions available on this issue. An action that cannot run now "
             "is listed below with the reason._"]
    if offered:
        # Registry order, so the suggested sequence is the same one the
        # deterministic planner would use.
        for _, label, name, entity in sorted(offered):
            lines.append("")
            lines.append(action_button(
                "{} — {}".format(label, entity) if entity else label, name))
    else:
        lines.append("")
        lines.append("_Nothing to {} on this issue._".format(
            "undo" if phase == "recovery" else "contain"))

    if unlinked:
        lines.append("")
        lines.append("**Not available**")
        for label, why_not in sorted(unlinked):
            lines.append("- _{}_ — {}".format(label, why_not))

    return_results(CommandResults(readable_output="\n".join(lines)))


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()
