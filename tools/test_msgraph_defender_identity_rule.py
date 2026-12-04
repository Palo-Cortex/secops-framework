"""The SOC Microsoft Graph Defender for Identity rule ships real time and takes MITRE from each alert.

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
                    "SOC Microsoft Graph Defender for Identity.yml")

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


SCOPE = r'filter serviceSource = "microsoftDefenderForIdentity"'


def test_takes_only_this_products_open_alerts() -> None:
    """The rule takes Defender for Identity alerts that aren't resolved."""
    xql = live_xql()
    assert re.search(SCOPE, xql)
    assert re.search(r'filter status != "resolved"', xql)


def test_is_an_identity_issue_named_by_its_user() -> None:
    """The user comes from the user evidence, lowercased, and names the issue."""
    xql = live_xql()
    assert re.search(r"userEvidence -> userAccount\.userPrincipalName", xql)
    assert re.search(r"actor_effective_username = acting_user", xql)
    assert re.search(r'"\[Identity\] ",\s*coalesce\(acting_user', xql)


def test_groups_with_the_other_graph_alerts_of_its_microsoft_incident() -> None:
    """Alerts of one Microsoft incident share the synthetic causality id."""
    xql = live_xql()
    synth = (r'causality_synth = if\(incidentId != null, '
             r'concat\("msgraph-incident-", to_string\(incidentId\)\), null\)')
    assert re.search(synth, xql)
    assert rule()["alert_fields"]["causality_actor_causality_id"] == "causality_synth"


def test_the_issue_product_is_the_graph_product_name() -> None:
    """SOCProductCategoryMap_V3's product_map routes on the issue's product."""
    assert rule()["alert_fields"]["product"] == "product"
    assert re.search(r"\bproduct\s*= product_name,", live_xql())


def test_evidence_is_picked_only_by_type() -> None:
    """Evidence is picked by its @odata.type, the form proven in real time.

    Picking by a field ("@element" -> sessionId != null) runs in XQL Search
    but kept these rules from alerting in real time.
    """
    xql = live_xql()
    picks = re.findall(r"arrayfilter\(evidence -> \[\], (.*?)\), 0\)", xql)
    assert picks, "no evidence picks found"
    for p in picks:
        assert re.fullmatch(r'"@element" -> \["@odata\.type"\] contains "\w+"', p), p


def test_the_technique_has_no_json_quotes() -> None:
    """The first technique is a plain string in the issue name."""
    plain = r'mitre_technique_first = replace\(arrayindex\(mitreTechniques -> \[\], 0\), "\\"", ""\)'
    assert re.search(plain, live_xql())


def test_reads_no_recommended_actions() -> None:
    """The rule leaves recommendedActions out.

    Reading it kept this rule from alerting in real time on deathstar (30 Nov
    2026) while the same query ran in XQL Search, and no real-time rule reads
    it. Microsoft's alert page, linked from the issue, carries it.
    """
    assert "recommendedActions" not in live_xql()


# ---- Low and Informational alerts ----
# A Low or Informational issue from a correlation rule joins no case and starts
# no playbook. Informational alerts are dropped. A Low alert whose ATT&CK tactic
# is one a hands-on attacker shows early (a honeytoken queried over LDAP is
# Discovery) is raised to Medium, and its description says so.

RAISED = ("Execution", "Command and Control", "Credential Access", "Lateral Movement", "Discovery", "Persistence")
NOT_RAISED = ("Reconnaissance", "Resource Development", "Initial Access", "Privilege Escalation",
              "Defense Evasion", "Collection", "Exfiltration", "Impact", None)
NOTE = "\nOriginal severity: Low (severity raised by SOCFW)"
POLICY_STAGES = ("| filter severity", "| alter socfw_raise_tactic = ", "| alter socfw_promote = ",
                 "| alter severity = if(socfw_promote", "| alter severity_note = ",
                 "| alter alert_description = concat(alert_description")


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


def normalised(severity: object) -> object:
    """The severity as the rule's first severity step names it (Graph sends lowercase)."""
    block = re.search(r"\| alter severity = if\(\n(.*?)\n\s*\)\n", live_xql(), flags=re.S).group(1)
    return evaluate("if(" + " ".join(block.split()) + ")", {"severity": severity})


def run(severity: object, tactic: object, description: str = "An alert.") -> dict | None:
    """The alert as the rule raises it, or None when the rule drops it."""
    r = {"severity": normalised(severity), "mitre_tactic": tactic, "alert_description": description}
    if not evaluate("severity" + stage("| filter severity"), r):
        return None
    r["socfw_raise_tactic"] = evaluate(stage("| alter socfw_raise_tactic = "), r)
    r["socfw_promote"] = evaluate(stage("| alter socfw_promote = "), r)
    r["severity"] = evaluate("if(socfw_promote" + stage("| alter severity = if(socfw_promote"), r)
    r["severity_note"] = evaluate(stage("| alter severity_note = "), r)
    r["alert_description"] = evaluate(
        "concat(alert_description" + stage("| alter alert_description = concat(alert_description"), r)
    return r


def test_informational_alerts_are_dropped() -> None:
    """An Informational alert raises no issue, whatever its tactic."""
    for tactic in RAISED + NOT_RAISED:
        assert run("informational", tactic) is None, tactic


def test_low_alerts_in_a_raised_tactic_become_medium() -> None:
    """A Low alert in a raised tactic is Medium and its description ends with the original severity."""
    for tactic in RAISED:
        out = run("low", tactic)
        assert out and out["severity"] == "Medium", tactic
        assert out["alert_description"] == "An alert." + NOTE, tactic


def test_other_low_alerts_stay_low() -> None:
    """A Low alert in any other tactic, or in none, keeps its severity and its description."""
    for tactic in NOT_RAISED:
        out = run("low", tactic)
        assert out and out["severity"] == "Low", tactic
        assert out["alert_description"] == "An alert.", tactic


def test_medium_and_above_are_unchanged() -> None:
    """Medium and High alerts keep their severity and description."""
    for severity, name in (("medium", "Medium"), ("high", "High")):
        for tactic in RAISED + NOT_RAISED:
            out = run(severity, tactic)
            assert out and out["severity"] == name, (severity, tactic)
            assert out["alert_description"] == "An alert.", (severity, tactic)


def test_the_severity_steps_are_in_order() -> None:
    """The drop sits with the filters; the raise follows the tactic and precedes the description mapping."""
    xql = live_xql()
    assert xql.index('lowercase(severity) = "informational", "Informational"') < xql.index("| filter severity")
    assert xql.index("| filter severity") < xql.index("| alter tactic = coalesce(mitre_tactic, category)")
    assert xql.index("| alter tactic = coalesce(mitre_tactic, category)") < xql.index("| alter socfw_raise_tactic")
    note = xql.index("| alter alert_description = concat(alert_description")
    assert xql.index("| alter alert_description = concat(\n") < note < xql.index("originalalertid ")


def test_the_severity_steps_use_only_functions_the_rule_already_runs() -> None:
    """A real-time rule can go silent on a new function: these steps use if and concat only."""
    for prefix in POLICY_STAGES:
        text = re.sub(r'"[^"]*"', '""', stage(prefix))
        assert set(re.findall(r"\b([a-z_]+)\(", text)) <= {"if", "concat"}, prefix
        assert not re.search(r"\b(in|or|and|contains)\b|~=", text), prefix


def test_the_issue_name_is_unchanged() -> None:
    """The issue name is built as before: analysts' filters and starring are built on it."""
    name = re.search(r"\| alter alert_name = concat\((.*?)\n\s*\)\n", live_xql(), flags=re.S).group(1)
    assert [part.strip() for part in name.split(",\n")] == [
        '"[Identity] "', 'coalesce(acting_user, identity_app_name, "Unknown User")', '" | "',
        'coalesce(tactic, "Detection")', '" | "', "coalesce(mitre_technique_first, title)",
    ]
