"""
SOCFWPromoteAssessment_test.py

Characterization tests: how the AI assessment reply becomes Assessment.* and an
ai_reasoning row. The close, elevate and emergency decisions all read what this
script writes, so a reply it misreads is a decision made on the wrong verdict.

Run: pytest Scripts/SOCFWPromoteAssessment/SOCFWPromoteAssessment_test.py -v
"""
import json
import os
import sys
import types

import pytest

HERE = os.path.dirname(__file__)


class Stop(Exception):
    """return_error ends the script on the tenant; here it raises."""


def _get(obj, path):
    for part in path.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


demisto = types.ModuleType("demistomock")
demisto.get = _get
demisto.debug = lambda *a, **k: None
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.CommandResults = lambda **k: k
csp.argToBoolean = lambda v: str(v).lower() == "true"


def _return_error(msg):
    raise Stop(msg)


csp.return_error = _return_error
csp.return_results = lambda *a, **k: None
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWPromoteAssessment as pa  # noqa: E402

GOOD = {"verdict": "benign", "confidence": "high", "exposure": "none",
        "closure_recommended": True, "closure_confidence": "high",
        "story": ["WHAT FIRED: x", "VERDICT: benign"], "closure_blockers": []}


@pytest.fixture(autouse=True)
def fresh():
    pa._ESCAPES_REPAIRED = False


# ── reading the reply ─────────────────────────────────────────────────────────

def test_an_object_or_a_list_of_one_is_taken_as_is():
    assert pa._load(GOOD) is GOOD
    assert pa._load([GOOD]) is GOOD
    assert pa._load(None) is None and pa._load("   ") is None


def test_a_fenced_reply_or_one_with_a_preamble_is_read():
    text = json.dumps(GOOD)
    assert pa._load("```json\n" + text + "\n```") == GOOD
    assert pa._load("Here is my assessment:\n" + text) == GOOD


def test_raw_newlines_inside_a_string_are_tolerated():
    assert pa._load('{"verdict": "benign", "closure_reason": "line one\nline two"}')["verdict"] == "benign"


def test_an_unescaped_windows_path_is_repaired_and_flagged():
    obj = pa._load('{"verdict": "malicious", "closure_reason": "ran C:\\Users\\x\\y.exe"}')
    assert obj["verdict"] == "malicious" and obj["closure_reason"] == "ran C:\\Users\\x\\y.exe"
    assert pa._ESCAPES_REPAIRED is True


@pytest.mark.parametrize("path", [
    "C:\\Users\\bob\\x.exe", "C:\\temp\\new\\run.ps1", "D:\\reports\\final\\a.txt", "c:\\f\\b\\t\\n\\r"])
def test_a_path_segment_that_looks_like_an_escape_survives_the_repair(path):
    # The reply also carries an invalid escape (\U or \x), so it reaches the repair.
    obj = pa._load('{"verdict": "malicious", "closure_reason": "ran ' + path + ' via \\Users"}')
    assert obj["closure_reason"] == "ran " + path + " via \\Users"


def test_a_partly_escaped_path_comes_out_whole():
    obj = pa._load('{"verdict": "malicious", "closure_reason": "C:\\\\Users\\bob", "x": "\\q"}')
    assert obj["closure_reason"] == "C:\\Users\\bob"


def test_a_newline_escape_after_a_path_and_a_space_is_still_a_newline():
    obj = pa._load('{"verdict": "malicious", "story": "ran C:\\Users\\bob\\x.exe then\\nnext"}')
    assert obj["story"] == "ran C:\\Users\\bob\\x.exe then\nnext"


def test_valid_escapes_are_left_alone_by_the_repair():
    assert pa._repair('a\\nb \\" \\u0041 \\\\') == 'a\\nb \\" \\u0041 \\\\'
    assert pa._repair("C:\\Users") == "C:\\\\Users"


def test_a_reply_cut_off_mid_story_keeps_the_verdict_and_is_marked_truncated():
    cut = '{"verdict": "suspicious", "confidence": "medium", "story": ["WHAT FIRED: a long'
    obj = pa._load(cut)
    assert obj == {"verdict": "suspicious", "confidence": "medium", "truncated": True}


def test_a_reply_with_nothing_recoverable_raises():
    with pytest.raises(ValueError):
        pa._load("I could not assess this issue.")


def test_story_and_blockers_are_flattened_to_one_string_each():
    assert pa.reasoning({"story": ["a ", "", "b"], "closure_blockers": ["x", " y "]}) == \
        {"story": "a | b", "closure_blockers": "x; y"}
    assert pa.reasoning({"story": [], "closure_blockers": []}) == {}
    assert pa.reasoning("not a dict") == {}


# ── what main writes ──────────────────────────────────────────────────────────

# The rows of the last run, for a run that stops on return_error before it returns.
LAST = {}


def run(raw, args=None, endpoint=None):
    """Run main on a reply, optionally with SOCFramework.Endpoint context; return context writes, rows, results."""
    ctx = {"Assessment": {"AI": raw}, "SOCFramework": {"Product": {"category": "email"}}}
    if endpoint is not None:
        ctx["SOCFramework"]["Endpoint"] = endpoint
    set_calls, rows, results = [], [], []
    LAST["rows"] = rows
    demisto.args = lambda: dict(args or {})
    demisto.context = lambda: ctx
    demisto.incident = lambda: {"id": "1101", "name": "phish"}
    demisto.setContext = lambda k, v: set_calls.append((k, v))
    demisto.executeCommand = lambda cmd, a: rows.append(json.loads(a["JSON"])) or [{"Type": 1}]
    pa.return_results = results.append
    pa.main()
    return set_calls, rows, results


def test_a_reply_is_parsed_in_place_and_its_fields_promoted_without_empties():
    set_calls, rows, results = run(json.dumps(GOOD))
    assert set_calls[0] == ("Assessment.AI", GOOD)
    promoted = dict(set_calls[1:])
    assert promoted["Assessment.verdict"] == "benign" and "Assessment.closure_blockers" not in promoted
    (row,) = rows
    assert row["reasoning_status"] == "promoted" and row["alert_category"] == "email"
    assert row["story"] == "WHAT FIRED: x | VERDICT: benign" and "closure_blockers" not in row
    assert "Promoted **benign** / high confidence" in results[0]["readable_output"]


def test_promote_false_writes_the_row_but_not_the_context():
    set_calls, rows, _ = run(json.dumps(GOOD), {"promote": "false"})
    assert set_calls == [] and rows[0]["reasoning_status"] == "promoted"


def test_no_reply_writes_a_no_output_row():
    set_calls, rows, results = run(None)
    assert set_calls == [] and rows[0]["reasoning_status"] == "no_output"
    assert "No assessment" in results[0]["readable_output"]


def test_an_unreadable_reply_writes_a_parse_error_row_with_its_start_then_stops():
    with pytest.raises(Stop, match="not valid JSON"):
        run("I could not assess this issue.")


def test_a_truncated_reply_says_so_on_the_issue():
    _, rows, results = run('{"verdict": "suspicious", "confidence": "medium", "story": ["cut')
    assert rows[0]["truncated"] is True
    assert "truncated" in results[0]["readable_output"]


# ── the vendor's own disposition, beside the AI's claim ───────────────────────

BLOCKED = "Prevention, process was blocked from execution."


def test_the_vendor_disposition_rides_on_the_row_beside_already_contained() -> None:
    """The AI's claim and the product's own disposition sit on one row, so they can be compared."""
    reply = dict(GOOD, already_contained=True)
    _, rows, _ = run(json.dumps(reply), endpoint={"alert_action": BLOCKED})
    (row,) = rows
    assert row["already_contained"] is True and row["alert_action"] == BLOCKED


def test_the_vendor_disposition_is_a_fact_not_a_verdict_field() -> None:
    """The disposition is input the AI was given: not promoted into Assessment.*, not counted."""
    set_calls, rows, _ = run(json.dumps(GOOD), endpoint={"alert_action": BLOCKED})
    assert rows[0]["verdict_field_count"] == run(json.dumps(GOOD))[1][0]["verdict_field_count"]
    assert all(not k.endswith("alert_action") for k, _ in set_calls)


def test_no_disposition_leaves_the_column_off_rather_than_blank() -> None:
    """No disposition reads as null in XQL, never as an empty string."""
    for endpoint in (None, {}, {"alert_action": ""}, {"alert_action": "  "}, {"alert_action": []}):
        _, rows, _ = run(json.dumps(GOOD), endpoint=endpoint)
        assert "alert_action" not in rows[0], endpoint


def test_the_disposition_is_kept_when_the_ai_returned_nothing_or_garbage() -> None:
    """What the vendor reported does not depend on the AI answering."""
    _, rows, _ = run(None, endpoint={"alert_action": BLOCKED})
    assert rows[0]["reasoning_status"] == "no_output" and rows[0]["alert_action"] == BLOCKED
    with pytest.raises(Stop):
        run("I could not assess this issue.", endpoint={"alert_action": BLOCKED})
    (row,) = LAST["rows"]
    assert row["reasoning_status"] == "parse_error" and row["alert_action"] == BLOCKED
