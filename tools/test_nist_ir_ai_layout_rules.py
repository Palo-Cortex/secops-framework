"""The NIST IR AI pack's two issue layout rules, checked in order, route every Security issue.

Rule 1, NIST IR AI: the AI layout for Security issues that are starred, Medium or
higher, or from an XDR detection method (Analytics, Analytics BIOC, BIOC, IOC).
Rule 2, NIST IR Default: the default issue layout for any Security issue. It is only
right below rule 1, since the tenant uses the first rule that matches.

Issues in other domains match neither rule and keep their own layouts.

Field names and values follow the issue filter language used by Cortex content
(alert_domain DOMAIN_*, severity SEV_0x0_*, alert_source machine names, starred bool).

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

DOMAINS = ["DOMAIN_SECURITY", "DOMAIN_POSTURE", "DOMAIN_HEALTH", "DOMAIN_IT", "DOMAIN_HUNTING"]
SEVERITIES = ["SEV_010_INFO", "SEV_020_LOW", "SEV_030_MEDIUM", "SEV_040_HIGH", "SEV_050_CRITICAL"]
SOURCES = ["MAGNIFIER", "ANALYTICS_BIOC", "BIOC", "IOC", "CORRELATION", "FW", "TRAPS"]
XDR_SOURCES = {"MAGNIFIER", "ANALYTICS_BIOC", "BIOC", "IOC"}
MEDIUM_OR_HIGHER = {"SEV_030_MEDIUM", "SEV_040_HIGH", "SEV_050_CRITICAL"}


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
    """Every combination of the fields the rules read."""
    for domain, starred, severity, source in itertools.product(DOMAINS, [True, False], SEVERITIES, SOURCES):
        yield {"alert_domain": domain, "starred": starred, "severity": severity, "alert_source": source}


def layout_for(issue: dict) -> str | None:
    """The layout the tenant serves with rule 1 above rule 2: first match wins."""
    for path in (AI_RULE, DEFAULT_RULE):
        r = rule(path)
        if matches(r["alerts_filter"]["filter"], issue):
            return r["layout_id"]
    return None


def intended(issue: dict) -> str | None:
    """The intended routing."""
    if issue["alert_domain"] != "DOMAIN_SECURITY":
        return None
    if issue["starred"] or issue["severity"] in MEDIUM_OR_HIGHER or issue["alert_source"] in XDR_SOURCES:
        return AI_LAYOUT
    return DEFAULT_LAYOUT


def test_rule_1_takes_starred_medium_and_higher_and_xdr_security_issues() -> None:
    """Exactly those Security issues, nothing else."""
    flt = rule(AI_RULE)["alerts_filter"]["filter"]
    wrong = [i for i in issues() if matches(flt, i) != (intended(i) == AI_LAYOUT)]
    assert not wrong, wrong[:3]


def test_rule_2_takes_any_security_issue() -> None:
    """Security domain, and nothing outside it."""
    flt = rule(DEFAULT_RULE)["alerts_filter"]["filter"]
    wrong = [i for i in issues() if matches(flt, i) != (i["alert_domain"] == "DOMAIN_SECURITY")]
    assert not wrong, wrong[:3]


def test_in_order_every_issue_gets_its_intended_layout() -> None:
    """Rule 1 above rule 2 routes every combination as intended."""
    wrong = [i for i in issues() if layout_for(i) != intended(i)]
    assert not wrong, wrong[:3]


def test_rule_1_sorts_before_rule_2() -> None:
    """Rule 1 comes first by name and by id."""
    ai, default = rule(AI_RULE), rule(DEFAULT_RULE)
    assert ai["rule_name"] == "NIST IR AI" and default["rule_name"] == "NIST IR Default"
    assert ai["rule_name"] < default["rule_name"] and ai["rule_id"] < default["rule_id"]


def test_each_rule_serves_a_layout_this_pack_ships() -> None:
    """Both layouts are in the pack under the names the rules use."""
    layouts = {json.loads(p.read_text())["name"] for p in (PACK / "Layouts").glob("layoutscontainer-*.json")}
    assert {AI_LAYOUT, DEFAULT_LAYOUT} <= layouts
