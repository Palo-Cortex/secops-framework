"""The case layout's response section: the plan joined to what the driver did.

test_data_case_context.json is a lab case's context as the platform stores it:
plans and step records are JSON strings, and the driver's step numbers do not
match the plan's.

Run: pytest Scripts/SOCFWDisplayCaseResponse/SOCFWDisplayCaseResponse_test.py -v
"""
import json
import os
import sys
import types

HERE = os.path.dirname(__file__)

demisto = types.ModuleType("demistomock")
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.formats = {"html": "html"}
csp.entryTypes = {"note": 1}
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWDisplayCaseResponse as dcr  # noqa: E402,N813

def load_json(path):
    """A JSON file's contents."""
    with open(path) as f:
        return json.load(f)


CASE = load_json(os.path.join(HERE, "test_data_case_context.json"))


def ai(**changes):
    """Ai."""
    node = dict(json.loads(json.dumps(CASE["SOCFramework"]["Analysis"]["AI"])), **changes)
    return {"SOCFramework": {"Analysis": {"AI": node}}}


def test_a_case_never_analysed_says_so():
    """A case never analysed says so."""
    assert dcr.render({}) == dcr.NOT_RUN


def test_an_analysis_with_no_steps_says_no_response_was_planned():
    """An analysis with no steps says no response was planned."""
    assert dcr.render(ai(containment_plan="[]", eradication_plan="[]", recovery_plan="[]")) == dcr.NO_PLAN


def test_every_planned_step_is_listed_with_its_target_by_name():
    """Every planned step is listed with its target by name."""
    rows = dcr.plan_rows(*dcr.read(CASE))
    assert [(r["phase"], r["action"]) for r in rows][:5] == [
        ("containment", "soc-block-network-indicator"), ("containment", "soc-clear-sessions"),
        ("containment", "soc-revoke-tokens"), ("containment", "soc-disable-user"),
        ("containment", "soc-quarantine-files")]
    assert rows[0]["target"] == "203.0.113.45" and rows[3]["target"] == "dana.lee@example.com"


def test_steps_join_the_driver_record_on_action_and_target_not_step_number():
    """Steps join the driver record on action and target not step number."""
    rows = {(r["phase"], r["action"]): r for r in dcr.plan_rows(*dcr.read(CASE))}
    assert rows[("containment", "soc-block-network-indicator")]["status"] == "contract_gap"
    assert rows[("containment", "soc-disable-user")]["status"] == "skipped"
    assert rows[("recovery", "soc-enable-user")]["status"] == "not_needed"


def test_a_step_the_driver_never_reached_reads_not_run_yet():
    """A step the driver never reached reads not run yet."""
    html = dcr.render(CASE)
    rows = {r["action"]: r for r in dcr.plan_rows(*dcr.read(CASE))}
    assert rows["soc-quarantine-files"]["status"] is None
    assert "Not run yet" in html


def test_human_steps_and_checks_lead_the_section():
    """Human steps and checks lead the section."""
    html = dcr.render(CASE)
    assert html.index("Needs a person") < html.index("Planned steps")
    assert "<b>Recovery</b> soc-enable-user on dana.lee@example.com" in html
    assert "Inspect container runtime logs" in html


def test_statuses_read_as_words_not_codes():
    """Statuses read as words not codes."""
    html = dcr.render(CASE)
    assert "Can&#x27;t run" in html or "Can't run" in html
    assert "Skipped" in html and "Not needed" in html and "contract_gap<" not in html


def test_attacker_text_is_escaped():
    """Attacker text is escaped."""
    html = dcr.render(ai(verify_by_human=json.dumps(["<script>x</script>"])))
    assert "&lt;script&gt;" in html and "<script>" not in html


def test_appended_records_read_the_latest():
    """Appended records read the latest."""
    case = json.loads(json.dumps(CASE))
    rec = case["SOCFramework"]["Containment"]["Execution"]
    case["SOCFramework"]["Containment"]["Execution"] = ['{"by_step": []}', rec]
    rows = {r["action"]: r for r in dcr.plan_rows(*dcr.read(case))}
    assert rows["soc-disable-user"]["status"] == "skipped"


def test_a_context_node_written_more_than_once_reads_the_newest():
    """The platform turns a key written twice into a list, at any level of the tree."""
    for level in ("SOCFramework", "Analysis", "Containment"):
        case = json.loads(json.dumps(CASE))
        root = case["SOCFramework"]
        if level == "SOCFramework":
            case["SOCFramework"] = [{"Other": {}}, root]
        else:
            root[level] = [{"stale": True}, root[level]]
        rows = {r["action"]: r for r in dcr.plan_rows(*dcr.read(case))}
        assert rows["soc-disable-user"]["status"] == "skipped", level


APPENDED = load_json(os.path.join(HERE, "test_data_case_context_appended.json"))


def test_an_appended_tree_reads_the_newest_analysis_not_the_last_entry():
    """The platform does not keep appended entries in time order; the newest analysis is the first one here."""
    rows = dcr.plan_rows(*dcr.read(APPENDED))
    assert [(r["action"], r["why"]) for r in rows] == [("soc-disable-user", "newest plan")]


def test_an_appended_tree_reads_the_newest_step_record():
    """An appended tree reads the newest step record."""
    rows = dcr.plan_rows(*dcr.read(APPENDED))
    assert rows[0]["status"] == "policy_blocked" and rows[0]["reason"] == "newest record"


def test_a_plan_the_analysis_did_not_recommend_says_so_before_the_steps():
    """The model can write steps and still say no response; the button will not act on them."""
    html = dcr.render(ai(response_recommended="false"))
    assert dcr.NOT_RECOMMENDED in html and html.index(dcr.NOT_RECOMMENDED) < html.index("Planned steps")


def test_a_recommended_plan_carries_no_such_note():
    """A recommended plan carries no such note."""
    assert dcr.NOT_RECOMMENDED not in dcr.render(ai(response_recommended="true"))
