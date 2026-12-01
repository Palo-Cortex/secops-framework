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
