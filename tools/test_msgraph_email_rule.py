"""The SOC MDO365 - Email Threat Detected rule ships real time and takes MITRE from each alert.

Microsoft Graph sends the ATT&CK tactic in `category`, camelCase
("InitialAccess"). The rule must turn it into the ATT&CK name and ID for all
14 tactics, run REAL_TIME, and keep the CIE join commented out (a join
cannot run in real time) with the schedule to set when it is turned on.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "SocFrameworkMicrosoftEmail", "CorrelationRules", "SOC MDO365 - Email Threat Detected.yml")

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


def rule():
    with open(RULE) as f:
        return yaml.safe_load(f)


def live_xql():
    """The query with the commented-out CIE block removed."""
    return re.sub(r"/\*.*?\*/", "", rule()["xql_query"], flags=re.S)


def test_runs_real_time_with_no_schedule():
    r = rule()
    assert r["execution_mode"] == "REAL_TIME"
    assert r["crontab"] is None and r["search_window"] is None and r["simple_schedule"] is None


def test_cie_join_is_commented_out_with_the_schedule_to_set():
    xql = rule()["xql_query"]
    assert not re.search(r"\|\s*join\b", live_xql()), "a live join can not run in real time"
    assert "socfw_identity_map" in xql, "the CIE block is missing"
    assert "execution mode = SCHEDULED" in xql


def test_every_attack_tactic_gets_its_name_and_id():
    xql = live_xql()
    for key, (name, tid) in TACTICS.items():
        assert re.search(r'cat_norm = "%s",\s*"%s"' % (key, name), xql), "no name for %s" % key
        assert re.search(r'mitre_tactic = "%s",\s*"%s"' % (name, tid), xql), "no ID for %s" % name


def test_the_tactic_name_is_not_the_raw_camelcase_category():
    xql = live_xql()
    assert not re.search(r"\bmitre_tactic\s*=\s*category\b", xql)
    # The issue category falls back to Microsoft's value when it isn't a tactic.
    assert re.search(r"\btactic = coalesce\(mitre_tactic, category\)", xql)
