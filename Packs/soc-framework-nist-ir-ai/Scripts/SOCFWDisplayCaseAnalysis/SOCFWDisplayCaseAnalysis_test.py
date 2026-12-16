"""
SOCFWDisplayCaseAnalysis_test.py

Characterization tests: the case layout's analysis section. It reads the same
SOCFramework.Analysis.AI contract containment acts on, tells "not run" apart
from "ran, no verdict", and escapes every contract value before it reaches the
layout.

Run: pytest Scripts/SOCFWDisplayCaseAnalysis/SOCFWDisplayCaseAnalysis_test.py -v
"""
import json
import os
import sys
import types

import pytest

HERE = os.path.dirname(__file__)

demisto = types.ModuleType("demistomock")
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.formats = {"html": "html"}
csp.entryTypes = {"note": 1}
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWDisplayCaseAnalysis as dca  # noqa: E402,N813

def load_json(path):
    """A JSON file's contents."""
    with open(path) as f:
        return json.load(f)



def render(monkeypatch, ai=None):
    """Render."""
    out = []
    ctx = {} if ai is None else {"SOCFramework": {"Analysis": {"AI": ai}}}
    monkeypatch.setattr(demisto, "context", lambda: ctx, raising=False)
    monkeypatch.setattr(dca, "return_results", out.append, raising=False)
    dca.main()
    assert out[-1]["ContentsFormat"] == "html"
    return out[-1]["Contents"]


AI = {"verdict": "malicious", "confidence": "high", "compromise_level": "host", "spread_level": "single",
      "primary_entity_name": "host-1", "primary_entity_type": "endpoint", "mitre_tactic": "Execution",
      "mitre_tactic_id": "TA0002", "mitre_technique": "User Execution", "mitre_technique_id": "T1204",
      "response_recommended": "true", "story": ["one", "two"], "closure_blockers": ["host online"],
      "analysed_at": "2026-11-20T19:00:00Z"}


def test_a_case_never_analysed_says_so(monkeypatch):
    """A case never analysed says so."""
    assert render(monkeypatch) == dca.NOT_RUN


@pytest.mark.parametrize("ai", ["not json", 7])
def test_an_unreadable_contract_reads_as_not_run(monkeypatch, ai):
    """An unreadable contract reads as not run."""
    assert render(monkeypatch, ai) == dca.NOT_RUN


def test_a_contract_with_no_verdict_says_analysis_produced_none(monkeypatch):
    """A contract with no verdict says analysis produced none."""
    assert render(monkeypatch, {"verdict": "  ", "story": []}) == dca.NO_VERDICT


@pytest.mark.parametrize("ai", [AI, json.dumps(AI), [{"verdict": "old"}, AI]])
def test_the_latest_contract_renders_whatever_its_shape(monkeypatch, ai):
    """The latest contract renders whatever its shape."""
    html = render(monkeypatch, ai)
    assert ">malicious</span>" in html and "●●● high confidence" in html
    assert "Execution TA0002 / User Execution T1204" in html
    assert "host-1 (endpoint)" in html and ">yes</td>" in html
    assert "<li style='margin:0 0 7px 0;line-height:1.45;'>one</li>" in html
    assert "host online" in html


def test_empty_facts_are_left_out(monkeypatch):
    """Empty facts are left out."""
    html = render(monkeypatch, {"verdict": "benign"})
    assert "Compromise" not in html and "MITRE" not in html
    # Characterised as is: the entity row always shows, even when unknown.
    assert "unknown (?)" in html


def test_story_and_blockers_arrive_as_json_strings_too(monkeypatch):
    """Story and blockers arrive as json strings too."""
    html = render(monkeypatch, dict(AI, story='["s1","s2"]', closure_blockers='["b1"]'))
    assert ">s1</li>" in html and ">s2</li>" in html and ">b1</li>" in html


@pytest.mark.parametrize("recommended,text", [(True, "No outstanding checks recorded."),
                                              ("false", "None recorded.")])
def test_an_empty_blocker_list_is_still_shown(monkeypatch, recommended, text):
    """An empty blocker list is still shown."""
    html = render(monkeypatch, dict(AI, closure_blockers=[], closure_recommended=recommended))
    assert "Before closing" in html and text in html


def test_attacker_text_in_the_contract_is_escaped(monkeypatch):
    """Attacker text in the contract is escaped."""
    html = render(monkeypatch, dict(AI, story=["ran <script>x</script> & left"],
                                    primary_entity_name="<b>host</b>"))
    assert "ran &lt;script&gt;x&lt;/script&gt; &amp; left" in html
    assert "&lt;b&gt;host&lt;/b&gt;" in html and "<script>" not in html


def test_a_context_node_written_more_than_once_reads_the_newest(monkeypatch):
    """The platform turns a key written twice into a list, at any level of the tree."""
    for ctx in ({"SOCFramework": [{"Other": {}}, {"Analysis": {"AI": AI}}]},
                {"SOCFramework": {"Analysis": [{"stale": True}, {"AI": AI}]}}):
        out = []
        monkeypatch.setattr(demisto, "context", lambda c=ctx: c, raising=False)
        monkeypatch.setattr(dca, "return_results", out.append, raising=False)
        dca.main()
        assert "host-1" in out[-1]["Contents"]


def test_an_appended_tree_shows_the_newest_verdict(monkeypatch):
    """An appended tree shows the newest verdict."""
    appended = load_json(os.path.join(HERE, "..", "SOCFWDisplayCaseResponse",
                                           "test_data_case_context_appended.json"))
    out = []
    monkeypatch.setattr(demisto, "context", lambda: appended, raising=False)
    monkeypatch.setattr(dca, "return_results", out.append, raising=False)
    dca.main()
    assert ">suspicious</span>" in out[-1]["Contents"]


def _case_entries(monkeypatch, entries, investigation="INCIDENT-52900"):
    """Case entries."""
    reply = {"response": {"entries": entries}}
    monkeypatch.setattr(demisto, "investigation", lambda: {"id": investigation}, raising=False)
    monkeypatch.setattr(demisto, "executeCommand",
                        lambda name, args: [{"Type": 1, "Contents": json.dumps(reply)}], raising=False)
    csp.formats["markdown"] = "markdown"
    out = []
    monkeypatch.setattr(demisto, "context", lambda: {}, raising=False)
    monkeypatch.setattr(dca, "return_results", out.append, raising=False)
    dca.main()
    return out[-1]


def test_a_single_issue_case_shows_that_issue_assessment(monkeypatch):
    """Case analysis does not run on one issue; the issue's assessment note stands for the case."""
    out = _case_entries(monkeypatch, [
        {"tags": ["socfw-case-issue-assessment", "socfw-superseded"], "contents": "old note"},
        {"tags": ["socfw-case-issue-assessment"], "contents": "**Assessment** of issue 11"},
        {"tags": [], "contents": "chat"}])
    assert out["ContentsFormat"] == "markdown" and out["Contents"] == "**Assessment** of issue 11"


def test_no_analysis_and_no_issue_note_still_says_not_run(monkeypatch):
    """No analysis and no issue note still says not run."""
    assert _case_entries(monkeypatch, [{"tags": [], "contents": "chat"}])["Contents"] == dca.NOT_RUN


def test_outside_a_case_no_war_room_is_read(monkeypatch):
    """Outside a case no war room is read."""
    assert _case_entries(monkeypatch, [], investigation="1518580")["Contents"] == dca.NOT_RUN
