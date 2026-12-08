"""Render who and where, from the normalized contract.

Reads SOCFramework.Artifacts.* and SOCFramework.Primary.* directly, for the same
reason as the alert detail script: the NIST IR equivalent resolves through
Analysis.* first, which the AI lifecycle does not populate.

Identity and endpoint are drawn as separate blocks so an alert carrying only one
of them renders cleanly rather than showing an empty half.
"""
import html
import json

import demistomock as demisto
from CommonServerPython import *

_DOT = (
    "<span style='color:{color};font-size:13px;line-height:1;'>&#9679;</span>"
    "<span style='color:{color};margin-left:5px;'>{label}</span>"
)

_STATES = {
    "contained": ("#e53935", "ISOLATED"),
    "containment_pending": ("#ffa000", "ISOLATION PENDING"),
    "normal": ("#43a047", "NORMAL"),
    "unknown": ("#9e9e9e", "STATUS UNKNOWN"),
}

_VENDOR_MAP = {
    "contained": "contained",
    "isolated": "contained",
    "containment_requested": "containment_pending",
    "containment_pending": "containment_pending",
    "isolation_requested": "containment_pending",
    "pending isolation": "containment_pending",
    "lift_containment_approved": "containment_pending",
    "normal": "normal",
    "not isolated": "normal",
}


def esc(value):
    """Model output and artifact values carry attacker-controlled text: email
    subjects, command lines, user agents. None of it may reach the layout as
    markup (same rule as SOCFWDisplayCaseAnalysis)."""
    return html.escape(str(value), quote=False)


PROFILE_LIST = "SOCFrameworkProfileMap_NIST_IR"


def load_profile_map():
    """Vendor source paths per contract field, in preference order.

    Upon Trigger enrichment leaves vendor output in context under its own
    namespace (MSGraphUser.*, MicrosoftATP.MachineUser.*), not on the contract.
    This list is what maps one to the other, and per-tenant variance is a list
    edit rather than a content change. A missing list just means no fallback.
    """
    try:
        res = demisto.executeCommand("getList", {"listName": PROFILE_LIST})
        data = res[0].get("Contents") if res else None
        if isinstance(data, str):
            data = json.loads(data)
        return (data or {}).get("fields") or {}
    except Exception as e:
        demisto.debug(f"SOCFWDisplayIdentityDevice: profile map unavailable - {e}")
        return {}


def _v(ctx, path):
    # Contract paths are plain dotted keys, so demisto.get resolves them locally.
    # Only the profile map's vendor paths need bracket indexing, and those go to
    # demisto.dt, which evaluates server-side and returns HTTP 400 when the path
    # does not fit the data — a [0] index against a map, for instance. Profile
    # paths are vendor-shaped guesses by design, so a miss is the normal case and
    # must not take the panel down with it.
    if "[" in path:
        try:
            val = demisto.dt(ctx, path)
        except Exception as e:
            demisto.debug(f"SOCFWDisplayIdentityDevice: dt failed on {path} - {e}")
            return None
    else:
        val = demisto.get(ctx, path)

    if isinstance(val, list):
        val = ", ".join(str(v) for v in val if v not in (None, "")) or None
    return val if val not in (None, "", [], {}, "null") else None


def _rows(ctx, pairs, prefix, profile=None):
    """Contract first, then vendor output resolved through the profile map.

    A vendor-sourced value is labelled with its namespace so an analyst can tell
    what the framework normalized from what a live lookup returned.
    """
    profile = profile or {}
    out = []
    for label, suffix in pairs:
        v = _v(ctx, prefix + suffix)
        tag = ""
        if v is None:
            for src in (profile.get(suffix) or []):
                v = _v(ctx, src)
                if v is not None:
                    tag = (f" <span style='color:#666;font-size:10px;'>"
                           f"{esc(src.split('.')[0])}</span>")
                    break
        if v is not None:
            out.append(
                f"<div style='margin:2px 0;'><span style='color:#888;'>{label}</span> "
                f"<span style='color:#ddd;'>{esc(v)}</span>{tag}</div>"
            )
    return "".join(out)


def _block(title, body, color="#0288d1"):
    if not body:
        return ""
    return (
        f"<div style='margin-bottom:12px;border-left:3px solid {color};padding-left:10px;'>"
        f"<div style='font-size:10px;color:#888;text-transform:uppercase;letter-spacing:1px;"
        f"margin-bottom:4px;'>{title}</div>"
        f"<div style='font-size:12px;line-height:1.5;'>{body}</div></div>"
    )


def _dot(state):
    color, label = _STATES[state]
    return _DOT.format(color=color, label=label)


def _endpoint_status(ctx):
    """Current containment state, read live through the Universal Command.

    The rest of this panel is contract data frozen at playbook time. Containment
    state is the one field that changes after the alert and that an analyst
    reads to decide what to do next, so it is fetched at render instead.

    Action_Actor 'layout' keeps the render out of the execution dataset. Nothing
    is written back to context: a render must not move what C/E/R reads.
    """
    if not (_v(ctx, "SOCFramework.Artifacts.Endpoint.AgentID")
            or _v(ctx, "SOCFramework.Primary.Endpoint")
            or _v(ctx, "SOCFramework.Artifacts.EndPointID")):
        return ""

    raw = ""
    try:
        result = demisto.executeCommand("SOCCommandWrapper", {
            "action": "soc-enrich-endpoint",
            "Action_Actor": "layout",
            "Phase": "StatusCheck",
            "tags": "Status Check",
        })
        if is_error(result):
            return _dot("unknown")

        # The wrapper reads the vendor's containment state and returns it on its
        # own record of the call - the entry whose Contents carries success. Read
        # only that record: other entries carry unrelated status fields (the
        # issue's own status on the dataset row, the vendor's raw device), and the
        # vendor's context is not visible to this script until the wrapper ends.
        for entry in (result or []):
            contents = entry.get("Contents") if isinstance(entry, dict) else None
            if isinstance(contents, str):
                try:
                    contents = json.loads(contents)
                except ValueError:
                    continue
            if isinstance(contents, dict) and contents.get("success") is True and contents.get("status"):
                raw = contents["status"]
                break
    except Exception as e:
        demisto.debug(f"SOCFWDisplayIdentityDevice: status lookup failed - {e}")
        return _dot("unknown")

    # An unrecognized or absent status means the EDR did not report one, which
    # is not the same as the endpoint being healthy.
    return _dot(_VENDOR_MAP.get(str(raw).lower().strip(), "unknown"))


def _enrich_identity():
    """Directory attributes fetched at render, returning refreshed context.

    CIE supplies only part of what this panel shows, so the rest comes from a
    live directory lookup rather than the contract. Action_Actor 'layout' keeps
    these out of the execution dataset, and the results are read back through
    the profile map instead of being written to the contract, so a render still
    does not move what C/E/R reads.
    """
    for action in ("soc-enrich-user", "soc-enrich-user-manager"):
        try:
            demisto.executeCommand("SOCCommandWrapper", {
                "action": action,
                "Action_Actor": "layout",
                "Phase": "IdentityLookup",
                "tags": "Identity Lookup",
            })
        except Exception as e:
            demisto.debug(f"SOCFWDisplayIdentityDevice: {action} failed - {e}")

    return demisto.context()


# No Artifacts at all means the lifecycle never normalized this issue, which the
# default issue layout serves. Saying "nothing resolved" there would read as a
# finding; it is not one.
NOT_RUN = ("<div style='padding:4px;'><div style='color:#888;font-style:italic;padding:8px;'>"
           "The framework has not run on this issue yet. Run the lifecycle first.</div></div>")


def _not_run(ctx: dict) -> bool:
    """True when the lifecycle never normalized this issue."""
    return demisto.get(ctx, "SOCFramework.Artifacts") is None


def main() -> None:
    """Draw who and where from the contract, or say the lifecycle has not run yet."""
    ctx = demisto.context()
    if _not_run(ctx):
        demisto.results({"ContentsFormat": formats["html"], "Type": entryTypes["note"],
                         "Contents": NOT_RUN})
        return
    ART = "SOCFramework.Artifacts."
    profile = load_profile_map()
    ctx = _enrich_identity()
    out = ""

    # The primary entity is what the framework resolved as the subject of the
    # issue, which is not always the same as the identity fields on the alert.
    out += _block("Primary entity", _rows(ctx, [
        ("User", "User"), ("Email", "Email"), ("SAM", "SamAccountName"),
    ], "SOCFramework.Primary."), "#4a148c")

    out += _block("User", _rows(ctx, [
        ("Name", "Identity.User.Name"), ("Display name", "Identity.User.DisplayName"),
        ("Email", "Identity.User.Email"), ("UPN", "Identity.User.UPN"),
        ("SAM", "Identity.User.SAM"), ("ID", "Identity.User.ID"),
        ("Job title", "Identity.User.JobTitle"),
        ("Department", "Identity.User.Department"), ("City", "Identity.User.City"),
        ("Office", "Identity.User.OfficeLocation"),
        ("Employee ID", "Identity.User.EmployeeID"),
        ("Employment status", "Identity.User.EmploymentStatus"),
        ("Manager", "Identity.User.Manager"),
    ], ART, profile), "#0277bd")

    out += _block("Sign-in source", _rows(ctx, [
        ("IP", "Identity.Source.IP"), ("Hostname", "Identity.Source.Hostname"),
        ("Country", "Identity.Source.Country"), ("User agent", "Identity.Source.UserAgent"),
        ("Event", "Identity.Provider.EventType"),
    ], ART), "#1a237e")

    status = _endpoint_status(ctx)
    out += _block(f"Endpoint&nbsp;&nbsp;{status}" if status else "Endpoint", _rows(ctx, [
        ("Hostname", "Endpoint.Hostname"), ("FQDN", "Endpoint.FQDN"),
        ("IP", "Endpoint.IPAddress"), ("MAC", "Endpoint.MACAddress"),
        ("Domain", "Endpoint.Domain"), ("OS", "Endpoint.OS"),
        ("OS version", "Endpoint.OSVersion"), ("Agent ID", "Endpoint.AgentID"),
        ("Most logon", "Endpoint.MostLogonUser"),
        ("Newest logon", "Endpoint.NewestLogonUser"),
        ("Tags", "Endpoint.Tags"),
    ], ART, profile), "#00695c")

    out += _block("Scope", _rows(ctx, [
        ("Risk score", "RiskScore"), ("Linked issues", "LinkedCount"),
        ("Hosts", "HostCount"), ("Users", "UserCount"),
    ], "SOCFramework.Investigation."), "#37474f")

    if not out:
        out = ("<div style='color:#888;font-style:italic;padding:8px;'>"
                "No identity or device context resolved for this alert.</div>")

    demisto.results({"ContentsFormat": formats["html"], "Type": entryTypes["note"],
                     "Contents": f"<div style='padding:4px;'>{out}</div>"})


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
