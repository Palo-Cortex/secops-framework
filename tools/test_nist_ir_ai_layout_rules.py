"""The NIST IR AI pack's two issue layout rules route every Security issue, in either order.

NIST IR AI: the AI layout for Security issues whose playbook is the AI entry point.
NIST IR Default: the default issue layout for every other Security issue.

The automation rules decide which issues start the AI entry point; the layout rules
only follow that choice. They split on playbookId (EQ / NEQ), so no issue matches both
and the order the tenant lists them in does not change the result. Issues in other
domains match neither rule and keep their own layouts.

Field names and values follow the issue filter language used by Cortex content
(alert_domain DOMAIN_*, severity SEV_0x0_*, alert_source machine names, starred bool,
playbookId as the playbook's id).

Run: python3 -m pytest tools/test_nist_ir_ai_layout_rules.py -v
"""
import itertools
import json
from pathlib import Path

PACK = Path(__file__).resolve().parent.parent / "Packs" / "soc-framework-nist-ir-ai"
AI_RULE = PACK / "LayoutRules" / "layoutrule-NIST_IR_AI.json"
DEFAULT_RULE = PACK / "LayoutRules" / "layoutrule-NIST_IR_Default.json"
AI_LAYOUT = "SOCFramework NIST IR AI Layout"
DEFAULT_LAYOUT = "NIST IR Default Issue Layout"
AI_ENTRY_POINT = "EP_IR_NIST - AI"

DOMAINS = ["DOMAIN_SECURITY", "DOMAIN_POSTURE", "DOMAIN_HEALTH", "DOMAIN_IT", "DOMAIN_HUNTING"]
SEVERITIES = ["SEV_010_INFO", "SEV_020_LOW", "SEV_030_MEDIUM", "SEV_040_HIGH", "SEV_050_CRITICAL"]
SOURCES = ["MAGNIFIER", "ANALYTICS_BIOC", "BIOC", "IOC", "CORRELATION", "FW", "TRAPS"]
PLAYBOOKS = [AI_ENTRY_POINT, "EP_IR_NIST (800-61)_V3", "Some Other Playbook", None]


def matches(node: dict, issue: dict) -> bool:
    """Evaluate a layout-rule filter node against an issue."""
    if "AND" in node:
        return all(matches(n, issue) for n in node["AND"])
    if "OR" in node:
        return any(matches(n, issue) for n in node["OR"])
    value = issue.get(node["SEARCH_FIELD"])
    if node["SEARCH_TYPE"] == "EQ":
        return value == node["SEARCH_VALUE"]
    if node["SEARCH_TYPE"] == "NEQ":
        return value != node["SEARCH_VALUE"]
    raise AssertionError("unsupported SEARCH_TYPE {}".format(node["SEARCH_TYPE"]))


def rule(path: Path) -> dict:
    """The rule file."""
    return json.loads(path.read_text())


def issues():
    """Every combination of the fields an issue could be routed on, playbook included."""
    for domain, starred, severity, source, playbook in itertools.product(
            DOMAINS, [True, False], SEVERITIES, SOURCES, PLAYBOOKS):
        yield {"alert_domain": domain, "starred": starred, "severity": severity,
               "alert_source": source, "playbookId": playbook}


def layout_for(issue: dict, order: tuple) -> str | None:
    """The layout the tenant serves with the rules in this order: first match wins."""
    for path in order:
        r = rule(path)
        if matches(r["alerts_filter"]["filter"], issue):
            return r["layout_id"]
    return None


def intended(issue: dict) -> str | None:
    """The intended routing."""
    if issue["alert_domain"] != "DOMAIN_SECURITY":
        return None
    return AI_LAYOUT if issue["playbookId"] == AI_ENTRY_POINT else DEFAULT_LAYOUT


def test_ai_rule_takes_security_issues_on_the_ai_entry_point() -> None:
    """Exactly those, whatever their severity, source or starring."""
    flt = rule(AI_RULE)["alerts_filter"]["filter"]
    wrong = [i for i in issues() if matches(flt, i) != (intended(i) == AI_LAYOUT)]
    assert not wrong, wrong[:3]


def test_default_rule_takes_every_other_security_issue() -> None:
    """Security issues not on the AI entry point, including ones with no playbook."""
    flt = rule(DEFAULT_RULE)["alerts_filter"]["filter"]
    wrong = [i for i in issues() if matches(flt, i) != (intended(i) == DEFAULT_LAYOUT)]
    assert not wrong, wrong[:3]


def test_no_issue_matches_both_rules() -> None:
    """The rules partition the Security domain, so neither can shadow the other."""
    ai, default = (rule(p)["alerts_filter"]["filter"] for p in (AI_RULE, DEFAULT_RULE))
    both = [i for i in issues() if matches(ai, i) and matches(default, i)]
    assert not both, both[:3]


def test_either_order_routes_every_issue_as_intended() -> None:
    """The tenant may list the pack's rules in either order after an install."""
    for order in ((AI_RULE, DEFAULT_RULE), (DEFAULT_RULE, AI_RULE)):
        wrong = [i for i in issues() if layout_for(i, order) != intended(i)]
        assert not wrong, (order, wrong[:3])


def test_each_rule_serves_a_layout_this_pack_ships() -> None:
    """Both layouts are in the pack under the names the rules use."""
    layouts = {json.loads(p.read_text())["name"] for p in (PACK / "Layouts").glob("layoutscontainer-*.json")}
    assert {AI_LAYOUT, DEFAULT_LAYOUT} <= layouts
