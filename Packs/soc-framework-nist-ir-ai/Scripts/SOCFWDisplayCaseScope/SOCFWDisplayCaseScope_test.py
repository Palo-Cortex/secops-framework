"""The case layout's scope section.

Run: pytest Scripts/SOCFWDisplayCaseScope/SOCFWDisplayCaseScope_test.py -v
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
import SOCFWDisplayCaseScope as dcs  # noqa: E402,N813

def load_json(path):
    """A JSON file's contents."""
    with open(path) as f:
        return json.load(f)


SCOPE = [{"id": "f1", "type": "file", "name": "/opt/payload/x", "role": "artifact", "evidence_refs": ["3"]},
         {"id": "u1", "type": "identity", "name": "dana.lee@example.com", "role": "victim",
          "evidence_refs": ["1", "2"]},
         {"id": "h1", "type": "host", "name": "ws-01", "role": "origin", "evidence_refs": ["1"]}]


def ctx(scope, as_string=True):
    """Ctx."""
    return {"SOCFramework": {"Analysis": {"AI": {"verdict": "malicious",
                                                 "scope": json.dumps(scope) if as_string else scope}}}}


def test_a_case_never_analysed_says_so():
    """A case never analysed says so."""
    assert dcs.render({}) == dcs.NOT_RUN


def test_an_empty_scope_says_so():
    """An empty scope says so."""
    assert dcs.render(ctx([])) == dcs.NO_SCOPE


def test_entities_read_origin_first_and_artifacts_last():
    """Entities read origin first and artifacts last."""
    html = dcs.render(ctx(SCOPE))
    assert html.index("ws-01") < html.index("dana.lee@example.com") < html.index("/opt/payload/x")


def test_each_entity_shows_the_issues_that_show_it():
    """Each entity shows the issues that show it."""
    assert ">1, 2</td>" in dcs.render(ctx(SCOPE, as_string=False))


def test_entity_names_are_escaped():
    """Entity names are escaped."""
    html = dcs.render(ctx([{"name": "<b>x</b>", "type": "file", "role": "artifact"}]))
    assert "&lt;b&gt;x&lt;/b&gt;" in html and "<b>x</b>" not in html


def test_a_context_node_written_more_than_once_reads_the_newest():
    """The platform turns a key written twice into a list, at any level of the tree."""
    one = ctx(SCOPE)
    assert "ws-01" in dcs.render({"SOCFramework": [{"Other": {}}, one["SOCFramework"]]})
    assert "ws-01" in dcs.render({"SOCFramework": {"Analysis": [{"stale": True}, one["SOCFramework"]["Analysis"]]}})


def test_an_appended_tree_reads_the_newest_analysis():
    """An appended tree reads the newest analysis."""
    appended = load_json(os.path.join(HERE, "..", "SOCFWDisplayCaseResponse",
                                           "test_data_case_context_appended.json"))
    assert "sam.rivers@example.com" in dcs.render(appended)
