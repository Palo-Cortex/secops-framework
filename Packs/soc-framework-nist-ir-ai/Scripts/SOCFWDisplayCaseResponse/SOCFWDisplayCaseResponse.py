"""Render the case response plan in the case layout: what a person must do,
then every planned step with what happened to it.

The plan comes from SOCFramework.Analysis.AI and what happened from each
phase's SOCFramework.<Phase>.Execution record, which the case response driver
writes. They are joined on action and target rather than step number, because
the driver orders and numbers steps its own way and a step it never reached has
no record at all.
"""
import json
from collections.abc import Callable

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403

PHASES = ("containment", "eradication", "recovery")

_MSG = "<div style='opacity:.7;font-style:italic;padding:8px;'>{}</div>"
NOT_RUN = _MSG.format("No response plan yet. It appears once case analysis has run on this case.")
NO_PLAN = _MSG.format("Case analysis planned no response for this case.")
NOT_RECOMMENDED = ("Case analysis did not recommend a response. These steps are suggestions only; "
                   "Run Response Plan will not act on them.")

# (label, colour) for the driver's step statuses. Anything unknown shows as is.
STATUS = {
    "done": ("Done", "#2e7d32"), "executed": ("Done", "#2e7d32"), "dispatched": ("Sent", "#2e7d32"),
    "duplicate": ("Done earlier", "#2e7d32"),
    "shadow": ("Simulated", "#1565c0"), "simulated": ("Simulated", "#1565c0"),
    "awaiting_approval": ("Needs approval", "#e65100"),
    "waiting": ("Waiting", "#757575"), "not_needed": ("Not needed", "#757575"),
    "skipped": ("Skipped", "#ef6c00"),
    "contract_gap": ("Can't run", "#c62828"), "policy_blocked": ("Blocked by policy", "#c62828"),
    "integration_unavailable": ("No integration", "#c62828"),
    "environment_denied": ("Not allowed here", "#c62828"),
}
NOT_YET = ("Not run yet", "#9e9e9e")

HEAD = ("<div style='font-weight:600;font-size:12px;opacity:.75;text-transform:uppercase;"
        "letter-spacing:.6px;margin:14px 0 6px 0;'>{}</div>")


def esc(value: object) -> str:
    """Contract values include attacker-controlled strings; none may reach the layout as markup."""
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
            return default if not value.strip() else ([value] if isinstance(default, list) else default)
    if isinstance(default, dict) and isinstance(value, list):
        value = value[-1] if value else default
    return value if isinstance(value, type(default)) else default


def truthy(value: object) -> bool:
    """Whether a contract flag reads as true; context stores booleans as strings."""
    return value in (True, "true", "True")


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


def read(ctx: dict) -> tuple:
    """The newest analysis and each phase's newest step record."""
    ai = newest([parse(v, {}) for v in values_at(ctx, ["SOCFramework", "Analysis", "AI"])],
                lambda a: a.get("analysed_at")) or {}
    records = {}
    for p in PHASES:
        run = newest([parse(v, {}) for v in values_at(ctx, ["SOCFramework", p.title(), "Execution"])],
                     lambda e: e.get("updated_at")) or {}
        records[p] = run.get("by_step") or []
    return ai, records


def key(action: object, target: object) -> tuple:
    """The join key between a planned step and the driver's record of it."""
    return (str(action or "").lower(), str(target or "").strip().lower())


def plan_rows(ai: dict, records: dict) -> list:
    """One row per planned step, with the driver's record for it when there is one."""
    names = {str(e.get("id")): e.get("name") for e in parse(ai.get("scope"), []) if isinstance(e, dict)}
    rows = []
    for phase in PHASES:
        done = {key(r.get("action"), r.get("target")): r for r in records[phase] if isinstance(r, dict)}
        for s in parse(ai.get("{}_plan".format(phase)), []):
            if not isinstance(s, dict):
                continue
            target = names.get(str(s.get("target")), s.get("target"))
            record = done.get(key(s.get("action"), target)) or {}
            rows.append({"phase": phase, "action": s.get("action"), "target": target, "why": s.get("why"),
                         "requires_human": truthy(s.get("requires_human")), "status": record.get("status"),
                         "reason": record.get("reason"), "shadow": record.get("shadow")})
    return rows


def badge(status: object) -> str:
    """A step status as a coloured word."""
    label, colour = STATUS.get(str(status or ""), (status, "#757575")) if status else NOT_YET
    return ("<span style='display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;"
            "color:#fff;background:{};white-space:nowrap;'>{}</span>").format(colour, esc(label))


def people_block(ai: dict, rows: list) -> str:
    """What only a person can do: steps the plan reserved for a human, and checks before closing."""
    items = ["<li><b>{}</b> {} on {}</li>".format(esc(r["phase"].title()), esc(r["action"]), esc(r["target"]))
             for r in rows if r["requires_human"]]
    items += ["<li>{}</li>".format(esc(v)) for v in parse(ai.get("verify_by_human"), [])]
    if not items:
        return HEAD.format("Needs a person") + "<div style='font-size:13px;opacity:.7;'>Nothing recorded.</div>"
    return (HEAD.format("Needs a person")
            + "<ul style='margin:0;padding-left:20px;font-size:13px;line-height:1.5;'>{}</ul>".format(
                "".join(items)))


def steps_table(rows: list) -> str:
    """Every planned step with its status and reason."""
    cells = []
    for r in rows:
        note = r["reason"] or r["why"] or ""
        human = " <span title='Reserved for a person' style='color:#e65100;'>&#9995;</span>" \
            if r["requires_human"] else ""
        cells.append(
            "<tr style='border-top:1px solid #eee;'>"
            "<td style='padding:5px 10px 5px 0;opacity:.7;'>{}</td>"
            "<td style='padding:5px 10px 5px 0;white-space:nowrap;'>{}{}</td>"
            "<td style='padding:5px 10px 5px 0;'>{}</td>"
            "<td style='padding:5px 10px 5px 0;'>{}</td>"
            "<td style='padding:5px 0;opacity:.75;'>{}</td></tr>".format(
                esc(r["phase"].title()), esc(r["action"]), human, esc(r["target"]), badge(r["status"]), esc(note)))
    header = "".join("<th style='text-align:left;padding:4px 10px 4px 0;opacity:.7;font-weight:600;'>{}</th>".format(h)
                     for h in ("Phase", "Action", "Target", "Status", "Why / reason"))
    return (HEAD.format("Planned steps")
            + "<table style='font-size:13px;border-collapse:collapse;width:100%;'><tr>{}</tr>{}</table>".format(
                header, "".join(cells)))


def render(ctx: dict) -> str:
    """The section's HTML for this case context."""
    ai, records = read(ctx)
    if not ai:
        return NOT_RUN
    rows = plan_rows(ai, records)
    if not rows:
        return NO_PLAN
    return ("<div style='font-family:-apple-system,Segoe UI,Roboto,sans-serif;'>"
            + ("" if truthy(ai.get("response_recommended")) else
               "<div style='padding:8px 10px;border-left:4px solid #e65100;"
               "background:rgba(230,81,0,0.15);font-size:13px;'>{}</div>".format(NOT_RECOMMENDED))
            + people_block(ai, rows) + steps_table(rows) + "</div>")


def main() -> None:
    """Render the section for the case this layout is showing."""
    return_results({"ContentsFormat": formats["html"], "Type": entryTypes["note"],
                    "Contents": render(demisto.context() or {})})


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()
