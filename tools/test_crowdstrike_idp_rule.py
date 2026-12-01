"""SOC CrowdStrike Falcon - IDP All Alerts raises no Informational detections.

Falcon Identity Protection sends most of its detections as Informational: on a
production tenant, 305,683 of 312,770 in 30 days, about 10,000 a day. XSIAM
disables a correlation rule that reaches 5,000 hits in 24 hours, so the rule
has to drop them before it raises anything. A detection with no severity is
kept: absent is not Informational.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-crowdstrike-idp", "CorrelationRules",
                    "SOC CrowdStrike Falcon - IDP All Alerts.yml")
CONTRACT = os.path.join(ROOT, "schemas", "vendors", "crowdstrike-idp", "crowdstrike-idp.yaml")

INFORMATIONAL_FILTER = re.compile(
    r'\|\s*filter\s+severity_name\s*=\s*null\s+or\s+lowercase\(severity_name\)\s*!=\s*"informational"')


def live_xql() -> str:
    """The shipped rule's query with comments and the commented-out CIE block removed."""
    with open(RULE) as f:
        xql = yaml.safe_load(f)["xql_query"]
    xql = re.sub(r"/\*.*?\*/", "", xql, flags=re.S)
    return "\n".join(line for line in xql.splitlines() if not line.strip().startswith("//"))


def test_informational_detections_are_dropped() -> None:
    """The rule filters out Informational and keeps detections with no severity."""
    assert INFORMATIONAL_FILTER.search(live_xql()), "the rule raises Informational detections"


def test_the_filter_comes_right_after_the_product_filter() -> None:
    """Informational rows are dropped before the rule does any work on them."""
    xql = live_xql()
    product = xql.index('filter product = "idp"')
    informational = INFORMATIONAL_FILTER.search(xql).start()
    assert product < informational
    assert "| alter" not in xql[product:informational], "work is done on rows the rule then drops"


def test_the_contract_carries_the_filter() -> None:
    """The filter lives in the contract, so the next emit keeps it."""
    with open(CONTRACT) as f:
        rules = yaml.safe_load(f)["correlation_rules"]
    assert all(INFORMATIONAL_FILTER.search(r["pre_alter"]) for r in rules)


# --- In-scope Low raised to Medium ------------------------------------------------
#
# A Low issue joins no case and starts no playbook. A Low IDP detection whose
# tactic is Execution, Command and Control, Credential Access, Lateral Movement
# or Discovery (Kerberoasting is Credential Access) is raised to Medium, and its
# description says so. Informational is still dropped first (volume); Medium and
# above keep their severity. These tests evaluate the shipped expressions.

def stage(prefix: str) -> str:
    """Return the one-line stage of the live query that starts with prefix, without it."""
    lines = [line.strip() for line in live_xql().splitlines() if line.strip().startswith(prefix)]
    assert len(lines) == 1, (prefix, lines)
    return lines[0][len(prefix):]


def _if(cond: object, then: object, other: object) -> object:
    """XQL if()."""
    return then if cond else other


def _concat(*parts: object) -> str:
    """XQL concat()."""
    return "".join("" if p is None else str(p) for p in parts)


def evaluate(expr: str, row: dict) -> object:
    """Evaluate a simple XQL expression (if, concat, in, and, or, =, !=, null) on row."""
    py = re.sub(r"(?<![!<>=])=(?!=)", "==", expr)
    py = re.sub(r"\bnull\b", "None", py)
    for fn in ("if", "concat"):
        py = re.sub(r"\b%s\(" % fn, "_%s(" % fn, py)
    return eval(py, {"_if": _if, "_concat": _concat}, dict(row))  # noqa: S307 - the rule's own text


def raise_severity(row: dict) -> dict:
    """Return the detection after the rule's severity step."""
    r = dict(row)
    r["socfw_promote"] = evaluate(stage("| alter socfw_promote = "), r)
    r["socfw_original_severity"] = evaluate(stage("| alter socfw_original_severity = "), r)
    r["severity_name"] = evaluate(stage("| alter severity_name = "), r)
    r["severity_note"] = evaluate(stage("| alter severity_note = "), r)
    return r


def test_in_scope_low_becomes_medium() -> None:
    """Each in-scope tactic raises Low to Medium and the note names the original severity."""
    for tactic in ("Execution", "Command and Control", "Credential Access", "Lateral Movement", "Discovery"):
        out = raise_severity({"severity_name": "Low", "tactic": tactic})
        assert out["severity_name"] == "Medium", tactic
        assert out["severity_note"] == " | Original severity: Low (severity raised by SOCFW)"


def test_out_of_scope_low_and_medium_and_above_are_unchanged() -> None:
    """Low outside the scope stays Low; Medium and above keep their severity."""
    assert raise_severity({"severity_name": "Low", "tactic": "Initial Access"})["severity_name"] == "Low"
    assert raise_severity({"severity_name": "Low", "tactic": "Privilege Escalation"})["severity_note"] == ""
    for severity in ("Medium", "High", "Critical"):
        out = raise_severity({"severity_name": severity, "tactic": "Credential Access"})
        assert out["severity_name"] == severity and out["socfw_promote"] == "no"


def test_informational_is_dropped_before_anything_is_raised() -> None:
    """Informational is filtered out first, so it is never raised."""
    xql = live_xql()
    assert INFORMATIONAL_FILTER.search(xql).start() < xql.index("| alter socfw_promote")
    assert raise_severity({"severity_name": "Informational", "tactic": "Discovery"})["severity_name"] == "Informational"


def test_the_raise_comes_after_the_tactic_mapping_and_reaches_the_description() -> None:
    """Malware is mapped to Execution first, and the description carries the note."""
    xql = live_xql()
    assert xql.index('tactic                 = if(tactic = "Malware"') < xql.index("| alter socfw_promote")
    start = xql.index("| alter alert_description = concat(")
    assert 'coalesce(severity_note, "")' in xql[start:start + 400]


def _coalesce(*parts: object) -> object:
    """XQL coalesce(): the first value that is not null."""
    return next((p for p in parts if p is not None), None)


def issue_name(row: dict) -> str:
    """Evaluate the live alert_name concat on row."""
    xql = live_xql()
    start = xql.index("| alter alert_name = concat(") + len("| alter alert_name = ")
    end = re.compile(r"\n\s*\)").search(xql, start).end()
    expr = " ".join(xql[start:end].split())
    py = re.sub(r"(?<![!<>=])=(?!=)", "==", expr)
    py = re.sub(r"\bnull\b", "None", py)
    for fn in ("if", "concat", "coalesce"):
        py = re.sub(r"\b%s\(" % fn, "_%s(" % fn, py)
    return eval(py, {"_if": _if, "_concat": _concat, "_coalesce": _coalesce}, dict(row))  # noqa: S307


def test_issue_name_falls_back_when_tactic_and_technique_are_empty() -> None:
    """IDP sends some detections with an empty tactic and technique; the name must not read 'user1 - : '."""
    row = {"actor_effective_username": "user1", "display_name": None, "hostname": None,
           "tactic": "", "technique": "", "name": "IDP Detection ID: x"}
    assert issue_name(row) == "[Identity] user1 - Detection: IDP Detection ID: x"
    row.update(tactic="Credential Access", technique="Kerberoasting")
    assert issue_name(row) == "[Identity] user1 - Credential Access: Kerberoasting"
    row.update(tactic=None, technique=None)
    assert issue_name(row) == "[Identity] user1 - Detection: IDP Detection ID: x"


def test_issue_description_is_built_from_the_rules_alert_description() -> None:
    """The issue shows the rule's own description (severity note, IDP context), not the raw one."""
    with open(RULE) as f:
        template = yaml.safe_load(f)["alert_description"].strip("'")
    assert template.startswith("$alert_description | "), template[:40]
