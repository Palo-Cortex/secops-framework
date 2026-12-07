"""The SOC Microsoft Graph Defender EndPoint rule ships real time and takes MITRE from each alert.

Microsoft Graph sends the ATT&CK tactic in `category`, camelCase
("InitialAccess"). The rule must turn it into the ATT&CK name and ID for all
14 tactics, run REAL_TIME, and keep the CIE join commented out (a join
cannot run in real time) with the schedule to set when it is turned on.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "SocFrameworkMicrosoftDefender", "CorrelationRules",
                    "SOC Microsoft Graph Defender EndPoint.yml")

TACTICS = {
    "reconnaissance": ("Reconnaissance", "TA0043"),
    "resourcedevelopment": ("Resource Development", "TA0042"),
    "initialaccess": ("Initial Access", "TA0001"),
    "execution": ("Execution", "TA0002"),
    "persistence": ("Persistence", "TA0003"),
    "privilegeescalation": ("Privilege Escalation", "TA0004"),
    "defenseevasion": ("Defense Evasion", "TA0005"),
    "credentialaccess": ("Credential Access", "TA0006"),
    "discovery": ("Discovery", "TA0007"),
    "lateralmovement": ("Lateral Movement", "TA0008"),
    "collection": ("Collection", "TA0009"),
    "commandandcontrol": ("Command and Control", "TA0011"),
    "exfiltration": ("Exfiltration", "TA0010"),
    "impact": ("Impact", "TA0040"),
}


def rule() -> dict:
    """The shipped correlation rule."""
    with open(RULE) as f:
        return yaml.safe_load(f)


def live_xql() -> str:
    """The rule's query with the commented-out CIE block removed."""
    return re.sub(r"/\*.*?\*/", "", rule()["xql_query"], flags=re.S)


def test_runs_real_time_with_no_schedule() -> None:
    """The rule is REAL_TIME, so it carries no schedule."""
    r = rule()
    assert r["execution_mode"] == "REAL_TIME"
    assert r["crontab"] is None
    assert r["search_window"] is None
    assert r["simple_schedule"] is None


def test_cie_join_is_commented_out_with_the_schedule_to_set() -> None:
    """The CIE join stays commented out, with the steps to turn it on."""
    xql = rule()["xql_query"]
    assert not re.search(r"\|\s*join\b", live_xql()), "a live join cannot run in real time"
    assert "socfw_identity_map" in xql, "the CIE block is missing"
    assert "execution mode = SCHEDULED" in xql


def test_every_attack_tactic_gets_its_name_and_id() -> None:
    """Each camelCase category becomes the ATT&CK tactic name and its ID."""
    xql = live_xql()
    for key, (name, tid) in TACTICS.items():
        assert re.search(r'cat_norm = "%s",\s*"%s"' % (key, name), xql), "no name for " + key
        assert re.search(r'mitre_tactic = "%s",\s*"%s"' % (name, tid), xql), "no ID for " + name


def test_the_tactic_name_is_not_the_raw_camelcase_category() -> None:
    """The tactic name isn't the raw category; the issue category falls back to it."""
    xql = live_xql()
    assert not re.search(r"\bmitre_tactic\s*=\s*category\b", xql)
    assert re.search(r"\btactic = coalesce\(mitre_tactic, category\)", xql)


IDENTITY = r'is_identity_alert = if\(productName = "Microsoft Defender XDR" and deviceEvidence = null'
IDENTITY_PRODUCT = (r'product_name = if\(is_identity_alert = "yes", '
                    r'"Microsoft Defender XDR - Identity", product_name\)')
IDENTITY_PREFIX = r'alert_prefix = if\(is_identity_alert = "yes", "\[Identity\] ", "\[Endpoint\] "\)'


def test_xdr_alerts_with_no_device_are_identity_issues() -> None:
    """Defender XDR alerts with no device are titled and routed as Identity.

    16 of the 18 alerts this rule took on a production tenant were Defender
    XDR sign-in and session alerts with no device in their evidence.
    """
    xql = live_xql()
    assert re.search(IDENTITY, xql)
    assert re.search(IDENTITY_PRODUCT, xql)
    assert re.search(IDENTITY_PREFIX, xql)
    # The issue's product, which SOCProductCategoryMap_V3's product_map reads.
    assert rule()["alert_fields"]["product"] == "product"
    assert re.search(r"\bproduct\s*= product_name,", xql)


# ---- Low and Informational alerts ----
# A Low or Informational issue from a correlation rule joins no case and starts
# no playbook. Informational alerts are dropped. A Low alert whose ATT&CK tactic
# is one a hands-on attacker shows early is raised to Medium, and its
# description says so. Graph severities arrive lowercase and this rule passes
# them through as they come.

RAISED = ("Execution", "Command and Control", "Credential Access", "Lateral Movement", "Discovery", "Persistence")
NOT_RAISED = ("Reconnaissance", "Resource Development", "Initial Access", "Privilege Escalation",
              "Defense Evasion", "Collection", "Exfiltration", "Impact", None)
NOTE = " | Original severity: Low (severity raised by SOCFW)"
POLICY_STAGES = ("| alter severity_norm = ", "| filter severity_norm", "| alter socfw_raise_tactic = ",
                 "| alter socfw_promote = ", "| alter severity = if(socfw_promote",
                 "| alter severity_note = ", "| alter description = concat(description")


def stage(prefix: str) -> str:
    """The one-line stage of the live query that starts with prefix, without the prefix."""
    lines = [line.strip() for line in live_xql().splitlines() if line.strip().startswith(prefix)]
    assert len(lines) == 1, (prefix, lines)
    return lines[0][len(prefix):]


def _if(*args: object) -> object:
    """XQL if(): condition, value pairs, then the default."""
    for cond, value in zip(args[:-1:2], args[1:-1:2], strict=True):
        if cond:
            return value
    return args[-1]


def evaluate(expr: str, row: dict) -> object:
    """Evaluate a simple XQL expression (if, concat, coalesce, lowercase, =, !=, null) on row."""
    py = re.sub(r"(?<![!<>=])=(?!=)", "==", expr)
    py = re.sub(r"\bnull\b", "None", py)
    for fn in ("if", "concat", "coalesce", "lowercase"):
        py = re.sub(r"\b%s\(" % fn, "_%s(" % fn, py)
    env = {
        "_if": _if,
        "_concat": lambda *p: "".join("" if x is None else str(x) for x in p),
        "_coalesce": lambda *v: next((x for x in v if x is not None), None),
        "_lowercase": lambda s: None if s is None else str(s).lower(),
    }
    return eval(py, env, dict(row))  # noqa: S307 - the expression is the rule's own text


def run(severity: object, tactic: object, description: str = "An alert.") -> dict | None:
    """The alert as the rule raises it, or None when the rule drops it."""
    r = {"severity": severity, "mitre_tactic": tactic, "description": description}
    r["severity_norm"] = evaluate(stage("| alter severity_norm = "), r)
    if not evaluate("severity_norm" + stage("| filter severity_norm"), r):
        return None
    r["socfw_raise_tactic"] = evaluate(stage("| alter socfw_raise_tactic = "), r)
    r["socfw_promote"] = evaluate(stage("| alter socfw_promote = "), r)
    r["severity"] = evaluate("if(socfw_promote" + stage("| alter severity = if(socfw_promote"), r)
    r["severity_note"] = evaluate(stage("| alter severity_note = "), r)
    r["description"] = evaluate("concat(description" + stage("| alter description = concat(description"), r)
    return r


def test_informational_alerts_are_dropped() -> None:
    """An Informational alert raises no issue, whatever its tactic."""
    for tactic in RAISED + NOT_RAISED:
        assert run("informational", tactic) is None, tactic
        assert run("Informational", tactic) is None, tactic


def test_low_alerts_in_a_raised_tactic_become_medium() -> None:
    """A Low alert in a raised tactic is Medium and its description ends with the original severity."""
    for tactic in RAISED:
        out = run("low", tactic)
        assert out and out["severity"] == "medium", tactic
        assert out["description"] == "An alert." + NOTE, tactic


def test_other_low_alerts_stay_low() -> None:
    """A Low alert in any other tactic, or in none, keeps its severity and its description."""
    for tactic in NOT_RAISED:
        out = run("low", tactic)
        assert out and out["severity"] == "low", tactic
        assert out["description"] == "An alert.", tactic


def test_medium_and_above_are_unchanged() -> None:
    """Medium and High alerts keep the severity and description they came with."""
    for severity in ("medium", "high"):
        for tactic in RAISED + NOT_RAISED:
            out = run(severity, tactic)
            assert out and out["severity"] == severity, (severity, tactic)
            assert out["description"] == "An alert.", (severity, tactic)


def test_an_alert_with_no_severity_is_kept() -> None:
    """An alert with no severity is neither dropped nor raised."""
    out = run(None, "Execution")
    assert out and out["severity"] is None and out["severity_note"] == ""


def test_the_severity_steps_are_in_order() -> None:
    """The drop sits with the filters; the raise follows the tactic and precedes the description mapping."""
    xql = live_xql()
    assert xql.index('| filter status != "resolved"') < xql.index("| filter severity_norm")
    assert xql.index("| filter severity_norm") < xql.index("| alter tactic = coalesce(mitre_tactic, category)")
    assert xql.index("| alter tactic = coalesce(mitre_tactic, category)") < xql.index("| alter socfw_raise_tactic")
    mapped = xql.index("alert_description                   = description")
    assert xql.index("| alter description = concat(description") < mapped


def test_the_severity_steps_use_only_functions_the_rule_already_runs() -> None:
    """A real-time rule can go silent on a new function, so these steps use only ones it already runs."""
    for prefix in POLICY_STAGES:
        text = re.sub(r'"[^"]*"', '""', stage(prefix))
        assert set(re.findall(r"\b([a-z_]+)\(", text)) <= {"if", "lowercase", "coalesce", "concat"}, prefix
        assert not re.search(r"\b(in|or|and|contains)\b|~=", text), prefix


def test_the_issue_name_is_unchanged() -> None:
    """The issue name is built as before: analysts' filters and starring are built on it."""
    name = re.search(r"alert_name  = concat\((.*?)\n\s*\)\n", live_xql(), flags=re.S).group(1)
    assert [part.strip() for part in name.split(",\n")] == [
        "alert_prefix", "alert_subject", '" | "', 'coalesce(tactic, "Detection")', '" | "',
        'coalesce(arrayindex(mitreTechniques -> [], 0), arraystring(mitreTechniques -> [], ","), title)',
    ]


# ---- File path ----
# An issue exclusion matches issue fields only, so a scanner or other
# environment-specific file path can be tuned out only if the rule puts the
# path on the issue. Defender's file evidence carries it in fileDetails.filePath.


def test_the_file_path_comes_from_the_file_evidence() -> None:
    """action_file_path is the file evidence's path, not empty."""
    xql = live_xql()
    assert re.search(r"\bevidence_file_path\s*= fileEvidence -> fileDetails\.filePath\b", xql)
    assert re.search(r"\baction_file_path\s*= evidence_file_path,", xql)
    assert not re.search(r"\baction_file_path\s*= null\b", xql)


def test_the_file_path_reaches_the_issue() -> None:
    """Both issue fields that carry the file path are mapped from action_file_path."""
    fields = rule()["alert_fields"]
    assert fields["action_file_path"] == "action_file_path"
    assert fields["filepath"] == "action_file_path"
