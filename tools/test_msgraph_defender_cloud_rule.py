"""The SOC Microsoft Defender for Cloud - Alert rule.

Defender for Cloud alerts reach `msft_graph_security_alerts_raw` with
`serviceSource = unknownFutureValue`, so the rule scopes on `productName`. It
runs REAL_TIME, takes MITRE from each alert, applies the Graph Low and
Informational policy, puts the resource and the file on the issue (issue
exclusions match issue fields only, so the file path must reach one), and says
in the description when an agentless disk scan found the file, so it is not
read as executed.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-microsoft-defender-cloud", "CorrelationRules",
                    "SOC Microsoft Defender for Cloud - Alert.yml")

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


def test_scope_is_defender_for_cloud_alerts_not_resolved() -> None:
    """Defender for Cloud arrives as serviceSource unknownFutureValue, so the rule scopes on productName."""
    xql = live_xql()
    assert '| filter productName = "Microsoft Defender for Cloud"' in xql
    assert '| filter status != "resolved"' in xql
    assert "serviceSource =" not in xql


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


# ---- Entities ----

def test_the_file_comes_from_the_file_evidence() -> None:
    """File name, path and SHA256 come from the first fileEvidence's fileDetails."""
    xql = live_xql()
    assert '"@element" -> ["@odata.type"] contains "fileEvidence"' in xql
    for key in ("fileName", "filePath", "sha256"):
        assert "fileEvidence -> fileDetails.%s" % key in xql, key


def test_the_file_path_reaches_an_issue_field() -> None:
    """Issue exclusions match issue fields only, so the file path must be on the issue."""
    xql = live_xql()
    assert re.search(r"action_file_path\s+= cloud_file_path", xql)
    fields = rule()["alert_fields"]
    assert fields["action_file_path"] == "action_file_path"
    assert fields["filepath"] == "action_file_path"


def test_the_resource_comes_from_device_or_azure_resource_evidence() -> None:
    """The host is the device evidence's name, else the Azure resource's name."""
    xql = live_xql()
    assert '"@element" -> ["@odata.type"] contains "deviceEvidence"' in xql
    assert '"@element" -> ["@odata.type"] contains "azureResourceEvidence"' in xql
    assert re.search(r"cloud_host\s*= coalesce\(device_host, device_dns, azure_resource_name\)", xql)
    assert rule()["alert_fields"]["agent_hostname"] == "agent_hostname"


def test_a_disk_scan_finding_says_it_was_not_executed() -> None:
    """An (Agentless) alert is a file found on a disk snapshot; the description says so."""
    xql = live_xql()
    assert re.search(r'scan_note = if\(title contains "\(Agentless\)",', xql)
    assert xql.index("| alter scan_note = ") < xql.index("| alter alert_description = concat(\n")


# ---- Low and Informational alerts (same policy as the other Graph rules) ----

RAISED = ("Execution", "Command and Control", "Credential Access", "Lateral Movement", "Discovery", "Persistence")
NOT_RAISED = ("Reconnaissance", "Resource Development", "Initial Access", "Privilege Escalation",
              "Defense Evasion", "Collection", "Exfiltration", "Impact", None)
NOTE = " | Original severity: Low (severity raised by SOCFW)"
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
    """A Low alert in any other tactic, or in none (the scan-cap notice), keeps its severity."""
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


def test_the_severity_steps_use_only_functions_the_rule_already_runs() -> None:
    """A real-time rule can go silent on a new function, so these steps use only if and concat."""
    for prefix in POLICY_STAGES:
        text = re.sub(r'"[^"]*"', '""', stage(prefix))
        assert set(re.findall(r"\b([a-z_]+)\(", text)) <= {"if", "concat"}, prefix
        assert not re.search(r"\b(in|or|and|contains)\b|~=", text), prefix


def test_the_issue_name() -> None:
    """[Cloud] {resource} - {tactic or category}: {title}."""
    name = re.search(r"\| alter alert_name = concat\((.*?)\n\s*\)\n", live_xql(), flags=re.S).group(1)
    assert [part.strip() for part in name.split(",\n")] == [
        '"[Cloud] "', 'coalesce(cloud_host, "Unknown Resource")', '" - "',
        'coalesce(tactic, "Alert")', '": "', 'coalesce(title, "Defender for Cloud alert")',
    ]


def test_no_dead_or_restricted_issue_fields() -> None:
    """tags writes nothing on XSIAM; hostos and other platform fields must never be written."""
    for field in ("tags", "hostos", "action", "sourcebrand"):
        assert field not in rule()["alert_fields"], field
