"""SOC CrowdStrike Falcon - Endpoint All Alerts raises in-scope Low and Informational detections to Medium.

A Low or Informational issue joins no case and starts no playbook. A pen
test (PowerShell starting ssh.exe as a reverse shell on port 9999,
ADExplorer64 recon, C2) was caught by Falcon at those severities and
produced nothing anyone saw in XSIAM. So the rule raises an Informational
or Low detection to Medium when its tactic is Execution, Command and
Control, Credential Access, Lateral Movement or Discovery, or when
CrowdStrike's own triage says true_positive, unless that triage says
false_positive (production: only true_positive, false_positive and
inconclusive occur; inconclusive is no verdict). The remaining
Informational detections are dropped (9,745 of 19,949 endpoint detections
in 30 days on a production tenant); everything else keeps its severity.

The rule runs in real time, so these steps use only if, concat and
coalesce, which it already runs. The tests evaluate the shipped
expressions on sample detections.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-crowdstrike-falcon", "CorrelationRules",
                    "SOC CrowdStrike Falcon - Endpoint All Alerts.yml")
CONTRACT = os.path.join(ROOT, "schemas", "vendors", "crowdstrike-falcon", "falcon-detections.yaml")


def rule() -> dict:
    """Return the shipped correlation rule."""
    with open(RULE) as f:
        return yaml.safe_load(f)


def live_xql() -> str:
    """Return the shipped rule's query without comments or the commented-out CIE block."""
    xql = re.sub(r"/\*.*?\*/", "", rule()["xql_query"], flags=re.S)
    return "\n".join(line for line in xql.splitlines() if not line.strip().startswith("//"))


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


def _coalesce(*values: object) -> object:
    """XQL coalesce()."""
    return next((v for v in values if v is not None), None)


def evaluate(expr: str, row: dict) -> object:
    """Evaluate a simple XQL expression (if, concat, coalesce, in, and, or, =, !=, null) on row."""
    py = re.sub(r"(?<![!<>=])=(?!=)", "==", expr)
    py = re.sub(r"\bnull\b", "None", py)
    for fn in ("if", "concat", "coalesce"):
        py = re.sub(r"\b%s\(" % fn, "_%s(" % fn, py)
    env = {"_if": _if, "_concat": _concat, "_coalesce": _coalesce}
    return eval(py, env, dict(row))  # noqa: S307 - the expression is the rule's own text


def run(row: dict) -> dict | None:
    """Return the detection as the rule raises it, or None when the rule drops it."""
    r = {"cs_triage_outcome": None, **row}
    r["socfw_promote"] = evaluate(stage("| alter socfw_promote = "), r)
    r["socfw_original_severity"] = evaluate(stage("| alter socfw_original_severity = "), r)
    r["severity_name"] = evaluate(stage("| alter severity_name = "), r)
    r["severity_note"] = evaluate(stage("| alter severity_note = "), r)
    return r if evaluate("severity_name" + stage("| filter severity_name"), r) else None


def test_still_real_time() -> None:
    """The change does not change how the rule runs."""
    assert rule()["execution_mode"] == "REAL_TIME"


def test_in_scope_informational_and_low_become_medium() -> None:
    """Each in-scope tactic raises Informational and Low to Medium."""
    for tactic in ("Execution", "Command and Control", "Credential Access", "Lateral Movement", "Discovery"):
        for severity in ("Informational", "Low"):
            out = run({"severity_name": severity, "tactic": tactic})
            assert out and out["severity_name"] == "Medium", (severity, tactic)
            assert out["socfw_original_severity"] == severity


def test_a_true_positive_triage_raises_an_out_of_scope_tactic() -> None:
    """CrowdStrike's own true_positive verdict raises a detection outside the tactic scope."""
    for severity in ("Informational", "Low"):
        out = run({"severity_name": severity, "tactic": "Machine Learning", "cs_triage_outcome": "true_positive"})
        assert out and out["severity_name"] == "Medium", severity


def test_an_inconclusive_triage_raises_nothing_by_itself() -> None:
    """Inconclusive is not a verdict: an out-of-scope detection keeps its severity (Informational is dropped)."""
    assert run({"severity_name": "Informational", "tactic": "Application Control",
                "cs_triage_outcome": "inconclusive"}) is None
    out = run({"severity_name": "Low", "tactic": "Machine Learning", "cs_triage_outcome": "inconclusive"})
    assert out and out["severity_name"] == "Low"
    out = run({"severity_name": "Low", "tactic": "Execution", "cs_triage_outcome": "inconclusive"})
    assert out and out["severity_name"] == "Medium"


def test_a_false_positive_triage_is_never_raised() -> None:
    """CrowdStrike's false_positive verdict wins over the tactic scope."""
    assert run({"severity_name": "Informational", "tactic": "Execution", "cs_triage_outcome": "false_positive"}) is None
    out = run({"severity_name": "Low", "tactic": "Discovery", "cs_triage_outcome": "false_positive"})
    assert out and out["severity_name"] == "Low" and out["severity_note"] == ""


def test_out_of_scope_informational_is_dropped() -> None:
    """An Informational detection outside the scope, with no triage, raises nothing."""
    assert run({"severity_name": "Informational", "tactic": "Machine Learning"}) is None
    assert run({"severity_name": "Informational", "tactic": "Persistence"}) is None


def test_out_of_scope_low_keeps_its_severity() -> None:
    """A Low detection outside the scope stays Low."""
    out = run({"severity_name": "Low", "tactic": "Machine Learning"})
    assert out and out["severity_name"] == "Low" and out["socfw_promote"] == "no"


def test_medium_and_above_are_unchanged() -> None:
    """Medium, High and Critical keep their severity, in scope or not."""
    for severity in ("Medium", "High", "Critical"):
        for tactic in ("Execution", "Persistence"):
            out = run({"severity_name": severity, "tactic": tactic, "cs_triage_outcome": "true_positive"})
            assert out and out["severity_name"] == severity and out["socfw_promote"] == "no"


def test_a_detection_with_no_severity_is_kept() -> None:
    """Absent is not Informational."""
    out = run({"severity_name": None, "tactic": "Persistence"})
    assert out and out["severity_name"] is None


def test_the_description_says_when_severity_was_raised() -> None:
    """A raised detection's description names its original severity; others say nothing."""
    assert run({"severity_name": "Low", "tactic": "Discovery"})["severity_note"] == \
        " | Original severity: Low (severity raised by SOCFW)"
    assert run({"severity_name": "High", "tactic": "Discovery"})["severity_note"] == ""
    start = live_xql().index("| alter alert_description = concat(")
    assert 'coalesce(severity_note, "")' in live_xql()[start:start + 600]


def test_promotion_comes_after_the_tactic_mapping_and_before_any_drop() -> None:
    """Malware is mapped to Execution first; nothing is dropped before the promotion."""
    xql = live_xql()
    assert xql.index('tactic                 = if(tactic = "Malware"') < xql.index("| alter socfw_promote")
    assert xql.index("| alter socfw_promote") < xql.index("| filter severity_name")


def test_only_real_time_functions_are_used() -> None:
    """The new stages use only if, concat and coalesce."""
    for prefix in ("| alter socfw_promote = ", "| alter socfw_original_severity = ", "| alter severity_name = ",
                   "| alter severity_note = ", "| filter severity_name"):
        used = set(re.findall(r"\b([a-z_]+)\(", stage(prefix)))
        assert used <= {"if", "concat", "coalesce"}, (prefix, used)


def test_the_triage_outcome_is_read_from_raw_json() -> None:
    """The outcome comes from rawJSON, like the rule's other optional keys."""
    assert 'json_extract_scalar(originalrawlog, "$.automated_triage.triage_outcome")' in live_xql()


def test_the_contract_carries_the_change() -> None:
    """The promotion lives in the contract, so the next emit keeps it."""
    with open(CONTRACT) as f:
        rules = yaml.safe_load(f)["correlation_rules"]
    assert all("| alter socfw_promote = " in r["pre_alter"] for r in rules)


# --- CrowdStrike's own triage in the description -------------------------------
#
# CrowdStrike triages some detections itself: automated_triage was on 20% of
# endpoint detections over 30 days on a production tenant. Its outcome and
# recommendation are evidence for the analyst and the AI assessment. The rule
# runs in real time, so it reads them with functions it already runs there
# (json_extract_scalar on rawJSON, if, concat, coalesce), and adds nothing when
# the detection carries no triage.


def test_triage_outcome_and_recommendation_are_read_from_raw_json() -> None:
    """The outcome and recommendation come from rawJSON, like the rule's other optional keys."""
    xql = live_xql()
    for key in ("triage_outcome", "triage_recommendation"):
        assert 'json_extract_scalar(originalrawlog, "$.automated_triage.%s")' % key in xql, key


def test_the_description_adds_the_triage_only_when_there_is_one() -> None:
    """A triaged detection's description ends with CrowdStrike's triage; others are unchanged."""
    xql = live_xql()
    assert re.search(r'triage_summary = if\(cs_triage_outcome != null,\s*concat\(" \| CrowdStrike triage: ", '
                     r'cs_triage_outcome, " \(", coalesce\(cs_triage_recommendation, "no recommendation"\), "\)"\),'
                     r'\s*""\)', xql)
    start = xql.index("| alter alert_description = concat(")
    assert 'coalesce(triage_summary, "")' in xql[start:xql.index(")\n", start + 40) + 200]


def test_the_triage_uses_only_functions_the_rule_already_runs() -> None:
    """No function new to this real-time rule is introduced for the triage."""
    xql = live_xql()
    start = xql.index("triage_summary = ")
    expr = xql[start:xql.index("\n", start)]
    used = set(re.findall(r"\b([a-z_]+)\(", expr))
    assert used <= {"if", "concat", "coalesce"}, used
