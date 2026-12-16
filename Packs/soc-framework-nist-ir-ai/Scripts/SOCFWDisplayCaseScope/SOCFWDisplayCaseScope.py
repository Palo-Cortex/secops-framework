"""Render the case scope in the case layout: every entity case analysis found,
what part it played, and which issues show it.

Reads the scope list in SOCFramework.Analysis.AI, the same list the response
plan names its targets from.
"""
import json
from collections.abc import Callable

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403

_MSG = "<div style='opacity:.7;font-style:italic;padding:8px;'>{}</div>"
NOT_RUN = _MSG.format("No scope yet. It appears once case analysis has run on this case.")
NO_SCOPE = _MSG.format("Case analysis named no entities for this case.")

# Where the attack started first, what it reached next, then the artifacts it left.
ROLE_ORDER = {"origin": 0, "victim": 1, "lateral": 2, "artifact": 3}
ROLE_COLOUR = {"origin": "#c62828", "victim": "#e65100", "lateral": "#6a1b9a", "artifact": "#455a64"}


def esc(value: object) -> str:
    """Entity names are attacker-controlled; none may reach the layout as markup."""
    return (str(value)
            .replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def parse(value: object, default: object) -> object:
    """Case context holds objects and lists as JSON strings, and repeat writes append."""
    if isinstance(value, list) and value and isinstance(value[-1], str) and isinstance(default, dict):
        value = value[-1]
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:
            return default
    if isinstance(default, dict) and isinstance(value, list):
        value = value[-1] if value else default
    return value if isinstance(value, type(default)) else default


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


def render(ctx: dict) -> str:
    """The section's HTML for this case context."""
    ai = newest([parse(v, {}) for v in values_at(ctx, ["SOCFramework", "Analysis", "AI"])],
                lambda a: a.get("analysed_at")) or {}
    if not ai:
        return NOT_RUN
    scope = [e for e in parse(ai.get("scope"), []) if isinstance(e, dict)]
    if not scope:
        return NO_SCOPE
    scope.sort(key=lambda e: ROLE_ORDER.get(str(e.get("role")), 9))
    rows = []
    for e in scope:
        role = str(e.get("role") or "")
        refs = e.get("evidence_refs") or []
        rows.append(
            "<tr style='border-top:1px solid #eee;'>"
            "<td style='padding:5px 10px 5px 0;'>{}</td>"
            "<td style='padding:5px 10px 5px 0;opacity:.7;'>{}</td>"
            "<td style='padding:5px 10px 5px 0;color:{};font-weight:600;'>{}</td>"
            "<td style='padding:5px 0;opacity:.75;'>{}</td></tr>".format(
                esc(e.get("name")), esc(e.get("type")), ROLE_COLOUR.get(role, "#455a64"), esc(role),
                esc(", ".join(str(r) for r in refs)) if isinstance(refs, list) else esc(refs)))
    header = "".join("<th style='text-align:left;padding:4px 10px 4px 0;opacity:.7;font-weight:600;'>{}</th>".format(h)
                     for h in ("Entity", "Type", "Role", "Seen in issues"))
    return ("<div style='font-family:-apple-system,Segoe UI,Roboto,sans-serif;'>"
            "<table style='font-size:13px;border-collapse:collapse;width:100%;'><tr>{}</tr>{}</table></div>".format(
                header, "".join(rows)))


def main() -> None:
    """Render the section for the case this layout is showing."""
    return_results({"ContentsFormat": formats["html"], "Type": entryTypes["note"],
                    "Contents": render(demisto.context() or {})})


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()
