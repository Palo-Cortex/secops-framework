"""
SOCFWCaseVerdictReport_test.py

Characterization tests: what the case verdict report does with one AI answer.
It writes the case contract (seeded from the phase contract, barrier last),
posts the War Room entry to the case, marks the title, stars the case when a
person must own it, and posts the execution row. A run with no answer writes
the entry and the row, and leaves the contract alone.

Run: pytest Scripts/SOCFWCaseVerdictReport/SOCFWCaseVerdictReport_test.py -v
"""
import datetime as _dt
import json
import os
import sys
import types

import pytest

HERE = os.path.dirname(__file__)


class DemistoException(Exception):
    pass


demisto = types.ModuleType("demistomock")
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.entryTypes = {"error": 4, "note": 1}
csp.DemistoException = DemistoException
csp.CommandResults = lambda **k: k
csp.datetime = _dt.datetime
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWCaseVerdictReport as vr  # noqa: E402


def _get(obj, path):
    for part in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


PHASE_CONTRACT = {"writes_by_phase": {"analysis": [
    {"target": "Analysis.verdict", "init": ""},
    {"target": "Analysis.confidence", "init": ""},
    {"target": "Analysis.case_score", "init": 0},
    {"target": "Analysis.case_host_count", "init": 0},
    {"target": "Analysis.containment_plan", "init": []},
]}}


class Tenant:
    """What the script reaches through executeCommand, recorded."""

    def __init__(self):
        """Start with a tenant that answers every call with success."""
        self.calls = []        # (command, uri or None, body or args)
        self.entries = []      # investigation entries the reads return
        self.title = "Phishing along with 3 other issues"
        self.contract_reply = "34 leaves written"
        self.fail = set()      # uris that answer with an error entry
        self.row_reply = "Posted 1 event(s) to the HTTP Collector."
        self.row_type = 1      # 4 when the dataset writer answers with an error entry
        self.search = {"data": [{"id": "9001"}]}
        self.context = {}
        self.results = []

    def execute(self, cmd, args):
        """Answer one executeCommand call the way the tenant does, and record it."""
        if cmd == "getList":
            self.calls.append((cmd, None, args))
            return [{"Type": 1, "Contents": json.dumps(PHASE_CONTRACT)}]
        if cmd == "socfw-post-to-dataset":
            self.calls.append((cmd, None, json.loads(args["JSON"])))
            return [{"Type": self.row_type, "Contents": self.row_reply}]
        uri, body = args["uri"], json.loads(args["body"])
        self.calls.append((cmd, uri, body))
        if uri in self.fail:
            return [{"Type": 4, "Contents": "boom"}]
        if uri.startswith("/xsoar/public/v1/investigation/"):
            return [{"Type": 1, "Contents": {"response": {"entries": self.entries}}}]
        if uri == "/xsoar/public/v1/incidents/search":
            return [{"Type": 1, "Contents": json.dumps(self.search)}]
        if uri == "/public_api/v1/incidents/get_incidents/":
            return [{"Type": 1, "Contents": json.dumps(
                {"reply": {"incidents": [{"description": self.title}]}})}]
        if uri == "/xsoar/public/v1/entry/execute/sync" and "SOCFWCaseContractWrite" in body["data"]:
            return [{"Type": 1, "Contents": self.contract_reply}]
        if uri == "/xsoar/public/v1/entry":
            # As deathstar answers: the new entry, its id carrying the investigation.
            return [{"Type": 1, "Contents": {"response": {
                "id": f"new1@{body['investigationId']}", "contents": body["data"], "tags": None}}}]
        return [{"Type": 1, "Contents": "ok"}]

    def sent(self, uri, contains=""):
        return [b for c, u, b in self.calls
                if u == uri and contains in json.dumps(b)]


@pytest.fixture
def t(monkeypatch):
    tn = Tenant()
    monkeypatch.setattr(demisto, "executeCommand", tn.execute, raising=False)
    monkeypatch.setattr(demisto, "get", _get, raising=False)
    monkeypatch.setattr(demisto, "debug", lambda *a: None, raising=False)
    monkeypatch.setattr(demisto, "context", lambda: tn.context, raising=False)
    monkeypatch.setattr(demisto, "investigation", lambda: {"id": "job-1"}, raising=False)
    monkeypatch.setattr(demisto, "setContext", lambda k, v: tn.context.__setitem__(k, v), raising=False)
    monkeypatch.setattr(vr, "return_results", tn.results.append, raising=False)
    return tn


EXEC = "/xsoar/public/v1/entry/execute/sync"
ANSWER = {"verdict": "malicious", "confidence": "high", "story": ["WHAT FIRED: a macro"],
          "needs_analyst": "false", "containment_plan": [{"step": 1, "action": "isolate", "target": "h1"}]}
PAYLOAD = json.dumps({"shapes": [{"contract_from": "7001"}], "hosts": ["h1", "h2"],
                      "predicted_score": 80, "user_count": 1})


# -- small pieces -------------------------------------------------------------

@pytest.mark.parametrize("ai,expected", [
    ({"needs_analyst": "True"}, True),
    ({"needs_analyst": True}, True),
    ({"recovery_plan": [{"requires_human": "true"}]}, True),
    ({"containment_plan": [{"requires_human": False}], "needs_analyst": "false"}, False),
    ({}, False),
])
def test_a_person_is_needed_when_the_verdict_or_any_plan_step_says_so(ai, expected):
    assert vr.needs_person(ai) is expected


@pytest.mark.parametrize("value,expected", [
    ('{"verdict": "benign"}', {"verdict": "benign"}),
    ([{"verdict": "old"}, {"verdict": "new"}], {"verdict": "new"}),
    ("not json", {}),
    ([], {}),
    (None, {}),
])
def test_a_context_value_becomes_this_iterations_dict(value, expected):
    assert vr.as_obj(value) == expected


def test_only_a_model_call_failure_is_reported_as_one():
    raw = "Error from Scripts: x\nAI Gateway failed to generate content:\n  400   Bad Request"
    assert vr.ai_error_text(raw) == "AI Gateway failed to generate content: 400 Bad Request"
    assert vr.ai_error_text("Error from Scripts: KeyError") == ""


# -- superseding earlier verdicts ---------------------------------------------

def test_earlier_verdicts_are_read_from_the_case_investigation_and_tagged_once(t):
    """
    Given a tagged verdict, an already superseded one and an unrelated entry
    When earlier verdicts are superseded
    Then INCIDENT-<id> is read, where the case War Room's entries are (deathstar, 23 Nov),
    and only the live verdict is tagged superseded
    """
    t.entries = [
        {"id": "e1", "tags": [vr.VERDICT_TAG]},
        {"id": "e2", "tags": [vr.VERDICT_TAG, vr.SUPERSEDED_TAG]},
        {"id": "e3", "tags": ["other"]},
    ]
    assert vr.supersede_prior("42") == 1
    assert t.sent("/xsoar/public/v1/investigation/INCIDENT-42")
    tagged = t.sent("/xsoar/public/v1/entry/tags")
    assert [b["id"] for b in tagged] == ["e1"]
    assert tagged[0]["tags"] == [vr.VERDICT_TAG, vr.SUPERSEDED_TAG]


def test_the_superseded_tag_is_written_to_the_case_investigation(t):
    t.entries = [{"id": "e1", "tags": [vr.VERDICT_TAG]}]
    vr.supersede_prior("42")
    assert t.sent("/xsoar/public/v1/entry/tags")[0]["investigationId"] == "INCIDENT-42"


def test_the_read_asks_for_every_entry(t):
    """page is ignored and pageSize caps the read silently, so no paging arguments."""
    vr.supersede_prior("42")
    assert t.sent("/xsoar/public/v1/investigation/INCIDENT-42") == [{}]


def test_a_prefixed_case_id_is_not_prefixed_twice(t):
    """
    Given a case id with the INCIDENT- prefix
    When earlier verdicts are superseded
    Then the investigation read and the tag both use INCIDENT-42
    """
    t.entries = [{"id": "e1", "tags": [vr.VERDICT_TAG]}]
    assert vr.supersede_prior("INCIDENT-42") == 1
    assert t.sent("/xsoar/public/v1/investigation/INCIDENT-42")
    assert t.sent("/xsoar/public/v1/entry/tags")[0]["investigationId"] == "INCIDENT-42"


def test_only_tags_that_landed_are_counted(t, monkeypatch):
    """
    Given two earlier verdicts and a tag write that fails for one
    When earlier verdicts are superseded
    Then only the tag that landed is counted
    """
    t.entries = [{"id": "e1", "tags": [vr.VERDICT_TAG]}, {"id": "e2", "tags": [vr.VERDICT_TAG]}]
    real = t.execute

    def first_tag_fails(cmd, args):
        if args.get("uri") == "/xsoar/public/v1/entry/tags" and json.loads(args["body"])["id"] == "e1":
            t.calls.append((cmd, args["uri"], json.loads(args["body"])))
            return [{"Type": 4, "Contents": "denied"}]
        return real(cmd, args)
    monkeypatch.setattr(demisto, "executeCommand", first_tag_fails, raising=False)
    assert vr.supersede_prior("42") == 1
    assert [b["id"] for b in t.sent("/xsoar/public/v1/entry/tags")] == ["e1", "e2"]


def test_a_failed_read_supersedes_nothing_and_never_raises(t):
    """
    Given a case whose War Room read fails
    When earlier verdicts are superseded
    Then nothing is superseded and nothing raises
    """
    t.fail.add("/xsoar/public/v1/investigation/INCIDENT-42")
    assert vr.supersede_prior("42") == 0


def test_an_untagged_verdict_written_before_tagging_is_superseded(t):
    """
    Given two verdict entries written before verdicts were tagged (case 52251, 23 Nov), and other entries
    When earlier verdicts are superseded
    Then both verdicts are tagged as verdicts and superseded, and nothing else is touched
    """
    t.entries = [
        {"id": "v1", "tags": None, "contents": "🔴 **CASE 42** — MALICIOUS ●●● high"},
        {"id": "v2", "tags": None, "contents": "🟠 **CASE 42** — SUSPICIOUS"},
        {"id": "d1", "tags": None, "contents": "!DeleteContext key=SOCFramework.Analysis.AI"},
        {"id": "o1", "tags": None, "contents": "**CASE 420** — another case quoted in a note"},
    ]
    verdicts = ["v1", "v2"]
    assert vr.supersede_prior("42") == len(verdicts)
    tagged = t.sent("/xsoar/public/v1/entry/tags")
    assert [b["id"] for b in tagged] == verdicts
    assert all(b["tags"] == [vr.VERDICT_TAG, vr.SUPERSEDED_TAG] for b in tagged)


# -- the case contract --------------------------------------------------------

def test_the_contract_is_seeded_from_the_phase_contract_and_the_barrier_is_last(t):
    case = {"IssueCount": 4, "ContractCoverage": {"covered_issues": 3, "total_issues": 4}}
    ok, note = vr.write_case_contract("42", ANSWER, case, json.loads(PAYLOAD))
    assert ok, note
    assert note == "5/5 targets populated, 10 leaves written, barrier set"
    writes = t.sent(EXEC, "SOCFWCaseContractWrite")
    assert len(writes) == 1 and writes[0]["investigationId"] == "7001"
    blob = writes[0]["data"].split("contract=`", 1)[1].rstrip("`")
    contract = json.loads(blob)
    assert contract["verdict"] == "malicious"
    assert contract["case_score"] == 80 and contract["case_host_count"] == 2
    assert contract["containment_plan"] == ANSWER["containment_plan"]
    assert contract["analysed_by"] == "ai" and contract["analysed_covered_issues"] == 3
    assert list(contract)[-1] == vr.BARRIER_LEAF


def test_the_case_subtree_is_cleared_before_the_write(t):
    vr.write_case_contract("42", ANSWER, {"IssueCount": 1}, json.loads(PAYLOAD))
    order = [b["data"] for c, u, b in t.calls if u == EXEC]
    assert order[0] == f"!DeleteContext key={vr.CONTRACT_ROOT}"
    assert t.sent(EXEC, "DeleteContext")[0]["investigationId"] == "INCIDENT-42"
    assert "SOCFWCaseContractWrite" in order[1]


def test_a_failed_clear_stops_the_write_rather_than_append(t):
    t.fail.add(EXEC)
    ok, note = vr.write_case_contract("42", ANSWER, {"IssueCount": 1}, json.loads(PAYLOAD))
    assert not ok and note.startswith("clear failed, write skipped")
    assert not t.sent(EXEC, "SOCFWCaseContractWrite")


def test_without_the_phase_contract_nothing_is_written(t, monkeypatch):
    monkeypatch.setattr(vr, "load_analysis_contract", lambda: [])
    assert vr.write_case_contract("42", ANSWER, {}, {}) == (False, "phase contract unavailable")
    assert not t.sent(EXEC)


@pytest.mark.parametrize("reply,ok", [
    ("34 leaves written", True),
    ("2 leaves written, 1 failed: x", False),
    ("", False),
])
def test_a_contract_write_counts_only_when_the_writer_says_so(t, reply, ok):
    t.contract_reply = reply
    assert vr.write_contract("7001", {"a": 1})[0] is ok


def test_a_backtick_cannot_end_the_contract_argument_early(t):
    vr.write_contract("7001", {"story": "ran `whoami`"})
    data = t.sent(EXEC, "SOCFWCaseContractWrite")[0]["data"]
    assert data.count("`") == 2 and "'whoami'" in data


# -- member issue, War Room, title, star --------------------------------------

def test_the_member_issue_comes_from_the_payload_before_any_search(t):
    assert vr.member_issue("42", {"shapes": [{"sample_alert_id": "7002"}]}) == "7002"
    assert not t.sent("/xsoar/public/v1/incidents/search")


@pytest.mark.parametrize("search", [{"data": [{"id": "9001"}]}, {"response": {"data": [{"id": "9001"}]}}])
def test_without_shapes_the_member_issue_is_searched_for(t, search):
    t.search = search
    assert vr.member_issue("42", {}) == "9001"


def test_the_entry_goes_to_the_case_war_room_as_markdown(t):
    assert vr.post_to_case("42", "## verdict") == (True, "")
    sent = t.sent("/xsoar/public/v1/entry")[0]
    assert sent == {"investigationId": "INCIDENT-42", "data": "## verdict", "markdown": True}


def test_the_new_verdict_entry_is_tagged_as_the_verdict(t):
    """
    Given a verdict entry written to the case
    When the write returns the new entry
    Then that entry is tagged socfw-case-verdict, since /entry ignores tags (deathstar, 23 Nov)
    """
    assert vr.post_to_case("42", "## verdict") == (True, "")
    assert t.sent("/xsoar/public/v1/entry/tags") == [
        {"id": "new1@INCIDENT-42", "investigationId": "INCIDENT-42", "tags": [vr.VERDICT_TAG]}]


def test_a_verdict_entry_that_could_not_be_tagged_is_written_but_says_so(t):
    """
    Given a verdict entry that lands but whose tag write fails
    When the entry is written
    Then it counts as written, and the note says it went untagged
    """
    t.fail.add("/xsoar/public/v1/entry/tags")
    ok, note = vr.post_to_case("42", "## verdict")
    assert ok and "not tagged" in note and "boom" in note


def test_a_failed_entry_write_is_reported_not_raised(t):
    t.fail.add("/xsoar/public/v1/entry")
    ok, err = vr.post_to_case("42", "x")
    assert not ok and "boom" in err


def test_the_title_is_marked_once(t):
    assert vr.mark_case_title("42", "7001") == (True, "marked")
    data = t.sent(EXEC, "setParentIncidentFields")[0]["data"]
    assert data == f'!setParentIncidentFields description="{vr.AI_MARK} Phishing along with 3 other issues"'
    t.title = f"{vr.AI_MARK} already"
    assert vr.mark_case_title("42", "7001") == (True, "already marked")


def test_a_double_quote_in_the_title_cannot_end_the_argument(t):
    t.title = 'Login from "admin"'
    vr.mark_case_title("42", "7001")
    assert "Login from 'admin'" in t.sent(EXEC, "setParentIncidentFields")[0]["data"]


def test_the_star_goes_through_the_universal_command_as_the_ai(t):
    assert vr.star_case("7001") == (True, "star requested")
    assert t.sent(EXEC, "soc-star-case")[0]["data"] == \
        "!SOCCommandWrapper action=soc-star-case Phase=analysis Action_Actor=ai"


# -- reading the answer -------------------------------------------------------

def test_the_answer_is_read_from_this_cases_ai_task_entry(t):
    t.entries = [
        {"parentContent": '!SOCFWCaseAnalysis case_id="41"', "contents": 'p\nAnswer:\n{"verdict":"benign"}'},
        {"parentContent": '!SOCFWCaseAnalysis case_id="42"', "contents": 'prompt\nAnswer:\nok {"verdict":"malicious"} done'},
    ]
    assert vr.ai_from_task_entry("42") == {"verdict": "malicious"}
    assert vr.ai_from_task_entry("43") == {}


EMPTY_PROMPT = ("rules\n<evidence>\nCASE\n  id: 42\n  issues: \n\nCOLLAPSED CASE (JSON)\n\n"
                "</evidence>\nmore rules {\"verdict\": \"\"}")
FULL_PROMPT = EMPTY_PROMPT.replace("(JSON)\n\n", "(JSON)\n" + json.dumps(
    {"case_id": "42", "issue_count": 14, "shapes": [{"n": 14}], "sibling_cases": ["41"]},
    separators=(",", ":")) + "\n")
OTHER_CASE_PROMPT = FULL_PROMPT.replace('"case_id":"42"', '"case_id":"41"')
NO_DATA_ANSWER = dict(ANSWER, verdict="inconclusive", story=["No evidence was provided."])
EMPTY_ANSWER_BYTES = len("{}")  # a discarded answer is reported as an empty object


def _entry(prompt: str, answer: dict) -> dict:
    """An aiTask War Room entry for case 42: the rendered prompt, then the answer."""
    return {"parentContent": '!SOCFWCaseAnalysis case_id="42"',
            "contents": prompt + "\nAnswer:\n" + json.dumps(answer)}


@pytest.mark.parametrize("prompt,problem", [
    (EMPTY_PROMPT, "empty"),
    (OTHER_CASE_PROMPT, "case 41"),
    (FULL_PROMPT, ""),
    (FULL_PROMPT.replace('"case_id":"42",', ""), ""),
    ("a prompt laid out without an evidence block", ""),
    ("", ""),
])
def test_a_prompt_must_carry_this_cases_evidence(prompt: str, problem: str) -> None:
    """An empty evidence block or another case's payload is named; anything else is not judged."""
    assert vr.evidence_problem(prompt + "\nAnswer:\n{}", "42") == problem


@pytest.mark.parametrize("entry_type,reply,posted,says", [
    (1, "Posted 1 event(s) to the HTTP Collector.", True, "fields"),
    (1, "", True, "no confirmation"),
    (4, "Failed to execute socfw-post-to-dataset", False, "Failed to execute"),
])
def test_only_an_error_from_the_writer_counts_as_a_row_not_written(t, entry_type, reply, posted, says) -> None:  # noqa: ANN001
    """
    Given the dataset writer's reply: its confirmation, nothing at all, or an error entry
    When the row is posted
    Then only the error counts as not written. On a production tenant the writer
    answered with empty contents while the row landed, and the report raised a
    false "LEDGER ROW NOT WRITTEN".
    """
    t.row_type, t.row_reply = entry_type, reply
    ok, note = vr.post_execution_row({"case_id": "42"})
    assert ok is posted and says in note


# -- main ---------------------------------------------------------------------

def run_main(t, monkeypatch, **args):  # noqa: ANN001, ANN003, ANN201
    """Run main() for case 42 and return its execution row and War Room text."""
    base = {"case_id": "42", "issue_count": 4, "payload": PAYLOAD}
    # An answer reaches the report only through this case's aiTask entry.
    answer = args.pop("ai_output", None)
    if answer is not None:
        t.entries = [_entry(FULL_PROMPT, json.loads(answer))]
    base.update(args)
    monkeypatch.setattr(demisto, "args", lambda: base, raising=False)
    vr.main()
    rows = [b for c, u, b in t.calls if c == "socfw-post-to-dataset"]
    return rows[-1], t.results[-1]["readable_output"]


def test_a_verdict_writes_the_contract_the_entry_the_title_and_the_row(t, monkeypatch):
    row, out = run_main(t, monkeypatch, ai_output=json.dumps(ANSWER))
    assert row["verdict"] == "malicious" and row["reasoning_status"] == "promoted"
    assert row["case_contract_written"] and row["case_warroom_written"] and row["case_title_marked"]
    assert not row["case_star_requested"]
    assert "**CASE 42** — MALICIOUS" in out and "ledger row:" in out


def test_an_untagged_verdict_entry_is_named_on_the_row_and_in_the_war_room(t, monkeypatch):
    """
    Given a verdict whose War Room entry lands but cannot be tagged
    When the case verdict is reported
    Then the row and the run's own output say the entry went untagged
    """
    t.fail.add("/xsoar/public/v1/entry/tags")
    row, out = run_main(t, monkeypatch, ai_output=json.dumps(ANSWER))
    assert row["case_warroom_written"] and "not tagged" in row["case_warroom_note"]
    assert "not tagged" in out


def test_a_tagged_verdict_entry_leaves_no_note(t, monkeypatch):
    """
    Given a verdict whose War Room entry lands and is tagged
    When the case verdict is reported
    Then the row carries no War Room note
    """
    row, _ = run_main(t, monkeypatch, ai_output=json.dumps(ANSWER))
    assert row["case_warroom_note"] is None


def test_a_verdict_that_needs_a_person_stars_the_case(t, monkeypatch):
    row, _ = run_main(t, monkeypatch, ai_output=json.dumps(dict(ANSWER, needs_analyst="true")))
    assert row["case_star_requested"] and t.sent(EXEC, "soc-star-case")


def test_no_answer_leaves_the_contract_alone_but_still_reports(t, monkeypatch):
    row, out = run_main(t, monkeypatch)
    assert row["reasoning_status"] == "no_output" and row["verdict"] == "inconclusive"
    assert not t.sent(EXEC, "SOCFWCaseContractWrite") and not t.sent(EXEC, "DeleteContext")
    assert row["case_warroom_written"]
    assert "NO VERDICT" in out and "case contract untouched" in out


def test_a_failed_model_call_is_named_as_the_cause(t, monkeypatch):
    row, out = run_main(t, monkeypatch, ai_error="AI Gateway failed to generate content: 400 Bad Request")
    assert row["reasoning_status"] == "call_failed"
    assert row["ai_error"].startswith("AI Gateway failed")
    assert "The model call failed" in out


def test_a_dropped_row_is_said_out_loud(t, monkeypatch):
    """A row the writer refused is named in the JOB War Room entry."""
    t.row_type, t.row_reply = 4, "Failed to execute socfw-post-to-dataset"
    _, out = run_main(t, monkeypatch, ai_output=json.dumps(ANSWER))
    assert "LEDGER ROW NOT WRITTEN" in out


def test_the_story_is_cut_to_the_line_budget(t, monkeypatch):  # noqa: ANN001
    """A story longer than the line budget is cut, and the cut is said."""
    long = dict(ANSWER, story=[f"step {i}" for i in range(20)])
    _, out = run_main(t, monkeypatch, ai_output=json.dumps(long))
    assert f"  {vr.MAX_STORY_LINES}. step {vr.MAX_STORY_LINES - 1}" in out
    assert f"{20 - vr.MAX_STORY_LINES} further step(s) omitted" in out


def test_an_answer_to_an_empty_prompt_is_not_promoted(t, monkeypatch):
    """
    Given a model that answered a prompt whose evidence block was empty
    When the case verdict is reported
    Then the answer is dropped: no verdict, no contract, no star, and the row says why
    """
    t.entries = [_entry(EMPTY_PROMPT, dict(NO_DATA_ANSWER, needs_analyst="true"))]
    row, out = run_main(t, monkeypatch)
    assert row["reasoning_status"] == "empty_evidence"
    assert row["prompt_output_bytes"] == EMPTY_ANSWER_BYTES
    assert not t.sent(EXEC, "SOCFWCaseContractWrite") and not t.sent(EXEC, "soc-star-case")
    assert "no case evidence" in out and "case contract untouched" in out


def test_an_answer_about_another_case_is_not_written_to_this_one(t, monkeypatch):
    """
    Given a model that answered a prompt carrying another case's evidence
    When the case verdict is reported
    Then the answer is dropped and the row names the case the evidence came from
    """
    t.entries = [_entry(OTHER_CASE_PROMPT, dict(ANSWER, response_recommended=True))]
    row, out = run_main(t, monkeypatch)
    assert row["reasoning_status"] == "wrong_case_evidence"
    assert row["verdict"] == "inconclusive" and row["prompt_output_bytes"] == EMPTY_ANSWER_BYTES
    assert "case 41" in row["ai_error"]
    assert not t.sent(EXEC, "SOCFWCaseContractWrite") and not t.sent(EXEC, "soc-star-case")
    assert "discarded" in out


def test_an_answer_to_this_cases_prompt_is_promoted_from_the_entry(t, monkeypatch):  # noqa: ANN001
    """An answer to a prompt carrying this case's evidence is promoted."""
    t.entries = [_entry(FULL_PROMPT, ANSWER)]
    row, _ = run_main(t, monkeypatch)
    assert row["reasoning_status"] == "promoted" and row["verdict"] == "malicious"


def test_a_stale_answer_in_context_or_the_argument_is_never_used(t, monkeypatch):
    """
    Given this case's AI call failed, while context and the task argument still
    hold an earlier case's answer
    When the case verdict is reported
    Then no verdict is written: the earlier answer is not this case's
    """
    t.context["Analysis"] = {"AI": ANSWER}
    monkeypatch.setattr(demisto, "args", lambda: {
        "case_id": "42", "payload": PAYLOAD, "ai_output": json.dumps(ANSWER),
        "ai_error": "failed to execute LLM: empty response from model"}, raising=False)
    vr.main()
    row = [b for c, u, b in t.calls if c == "socfw-post-to-dataset"][-1]
    assert row["reasoning_status"] == "call_failed" and row["verdict"] == "inconclusive"
    assert not t.sent(EXEC, "SOCFWCaseContractWrite")


# ── what reaches the script, and whose error it reports ─────────────────────

def test_every_argument_the_script_reads_is_declared() -> None:
    """
    The platform drops a task argument the script's yml does not declare, so an
    undeclared argument always reads as empty however the playbook binds it.
    """
    import re
    import yaml
    with open(os.path.join(HERE, "SOCFWCaseVerdictReport.py")) as f:
        code = f.read()
    read = set(re.findall(r"args\.get\('(\w+)'", code))
    with open(os.path.join(HERE, "SOCFWCaseVerdictReport.yml")) as f:
        declared = {a["name"] for a in yaml.safe_load(f)["args"]}
    assert read - declared == set()


LLM_ERROR = "failed to execute LLM: empty response from model"
EARLIER_REPORT = {"parentContent": '!SOCFWCaseVerdictReport case_id="41"',
                  "contents": "⚪ **CASE 41** — NO VERDICT — model returned nothing\n"
                              "  ⚫ The model call failed. This is not an empty payload — the prompt never ran.\n"
                              f"     {LLM_ERROR}"}


def test_an_earlier_cases_report_is_not_read_as_this_cases_error(t):
    """
    Given the JOB War Room holds the report written for case 41, which quotes its model error
    When case 42's report looks for a model error of its own
    Then it finds none: the quoted text belongs to case 41
    """
    t.entries = [EARLIER_REPORT]
    assert vr.recent_ai_error("42") == ""


def test_this_cases_own_ai_task_error_is_read(t):  # noqa: ANN001
    """This case's own aiTask error entry is still found behind an earlier case's report."""
    t.entries = [EARLIER_REPORT, {"type": 4, "parentContent": '!SOCFWCaseAnalysis case_id="42"', "contents": LLM_ERROR}]
    assert vr.recent_ai_error("42") == LLM_ERROR


def test_a_case_with_no_answer_after_an_earlier_failure_reads_as_no_output(t, monkeypatch):
    """
    Given case 41 failed earlier in the run and case 42 returned nothing without an error
    When case 42 is reported
    Then its row says no_output with no ai_error, not case 41's call_failed
    """
    t.entries = [EARLIER_REPORT]
    row, _ = run_main(t, monkeypatch)
    assert row["reasoning_status"] == "no_output"
    assert row["ai_error"] is None


def test_the_verdict_entry_is_marked_as_a_note(t, monkeypatch) -> None:  # noqa: ANN001
    """The case War Room's Notes filter shows the AI verdicts, so the verdict entry is marked as a note."""
    run_main(t, monkeypatch, ai_output=json.dumps(ANSWER))
    marked = t.sent("/xsoar/public/v1/entry/note")
    assert marked and marked[0]["data"] == "true" and marked[0]["investigationId"] == "INCIDENT-42"


def test_a_refused_note_mark_is_reported_on_the_row(t, monkeypatch) -> None:  # noqa: ANN001
    """A verdict that lands but cannot be marked as a note is still written, and the row says why."""
    t.fail.add("/xsoar/public/v1/entry/note")
    row, _ = run_main(t, monkeypatch, ai_output=json.dumps(ANSWER))
    assert row["case_warroom_written"] and "not marked as a note" in row["case_warroom_note"]


def test_the_single_issue_note_is_superseded_by_the_case_verdict() -> None:
    """The note posted while the case held one issue is superseded when the first case verdict lands."""
    assert vr.is_verdict({"tags": [vr.ISSUE_NOTE_TAG], "contents": "issue note"}, "42")


# ── entity risk in the verdict ──────────────────────────────────────────────

RISK = [{"type": "user", "id": "gunter@skt.local", "status": "found", "risk_level": "HIGH", "norm_risk_score": 765},
        {"type": "host", "id": "hobgoblin", "status": "found", "risk_level": "HIGH", "norm_risk_score": 990},
        {"type": "user", "id": "frieda@skt.local", "status": "not_found"},
        {"type": "host", "id": "bannik", "status": "unavailable", "why": "Forbidden"}]


def test_the_risk_line_names_each_entity_with_its_level() -> None:
    """Found shows level and score; no history and unknown say so in words."""
    assert vr.risk_line(RISK) == ("gunter@skt.local HIGH 765 · hobgoblin HIGH 990 · "
                                  "frieda@skt.local no history · bannik unknown")


def test_no_lookups_means_no_risk_line() -> None:
    """A case whose payload carries no entity_risk gets no line, not an empty one."""
    assert vr.risk_line(None) is None and vr.risk_line([]) is None


def test_a_tenant_without_the_risk_score_says_so_once() -> None:
    """Every lookup unavailable reads as one line with the reason, not a list of unknowns."""
    every = [dict(r, status="unavailable", why="Forbidden. Access was denied") for r in RISK]
    assert vr.risk_line(every) == "unavailable on this tenant (Forbidden. Access was denied)"


def test_the_verdict_and_row_carry_entity_risk(t, monkeypatch) -> None:  # noqa: ANN001
    """
    Given a case payload with entity risk
    When the case verdict is reported
    Then the War Room entry shows the risk line, and the row counts what was found, high and unknown
    """
    payload = json.dumps(dict(json.loads(PAYLOAD), entity_risk=RISK))
    row, out = run_main(t, monkeypatch, ai_output=json.dumps(ANSWER), payload=payload)
    assert "risk          gunter@skt.local HIGH 765" in out
    assert (row["entity_risk_found"], row["entity_risk_high"], row["entity_risk_unknown"]) == (2, 2, 1)


def test_a_payload_without_entity_risk_leaves_the_row_empty(t, monkeypatch) -> None:  # noqa: ANN001
    """No lookups is not zero risk: the counts stay empty rather than reading 0."""
    row, out = run_main(t, monkeypatch, ai_output=json.dumps(ANSWER))
    assert row["entity_risk_found"] is None and "risk  " not in out


# -- the War Room entry stays under the row limit ------------------------------

def _plan(action: str, n: int) -> list:
    return [{"step": i, "action": action, "target": f"h{i}", "why": "because"} for i in range(1, n + 1)]


BIG = dict(ANSWER, story=[f"step {i}" for i in range(6)], needs_analyst="true",
           compromise_level="host", spread_level="lateral", persistence_type="unknown",
           primary_entity_name="h1", mitre_tactic="Lateral Movement",
           containment_plan=_plan("soc-isolate-endpoint", 9),
           eradication_plan=_plan("soc-delete-file", 6),
           recovery_plan=_plan("soc-deisolate-endpoint", 6))
ENTRY = "/xsoar/public/v1/entry"


def test_the_response_plans_go_in_their_own_entry_after_the_verdict(t, monkeypatch) -> None:  # noqa: ANN001
    """
    Given a verdict with containment, eradication and recovery plans
    When it is written to the case War Room
    Then the verdict entry holds the analysis and a second entry holds the plans,
    so the case War Room does not cut the entry off part way through the plans
    """
    run_main(t, monkeypatch, ai_output=json.dumps(BIG), siblings="41")
    verdict, plans = [b["data"] for b in t.sent(ENTRY)]
    assert "**ANALYSIS**" in verdict and "needs an analyst" in verdict and "**CONTAIN**" not in verdict
    assert plans.splitlines()[0].startswith("\U0001F534 **CASE 42 · RESPONSE PLAN**")
    assert all(label in plans for label in ("**CONTAIN**", "**ERADICATE**", "**RECOVER**"))
    assert "6. soc-deisolate-endpoint → h6" in plans


def test_no_entry_is_longer_than_the_war_room_shows(t, monkeypatch) -> None:  # noqa: ANN001
    """A long story and long plans are spread over entries, none over the row limit."""
    huge = dict(BIG, story=[f"step {i}" for i in range(12)], containment_plan=_plan("soc-isolate-endpoint", 20))
    run_main(t, monkeypatch, ai_output=json.dumps(huge), siblings="41")
    verdict, first_plans, more_plans = [b["data"] for b in t.sent(ENTRY)]
    assert all(len(e.splitlines()) <= vr.ENTRY_LINE_BUDGET for e in (verdict, first_plans, more_plans))
    assert "20. soc-isolate-endpoint" in first_plans and "**RECOVER**" in more_plans


def test_a_verdict_without_plans_is_one_entry(t, monkeypatch) -> None:  # noqa: ANN001
    """No plan, no plan entry."""
    run_main(t, monkeypatch, ai_output=json.dumps(dict(ANSWER, containment_plan=[])))
    assert len(t.sent(ENTRY)) == 1


def test_the_plan_entry_is_tagged_and_marked_as_a_note(t, monkeypatch) -> None:  # noqa: ANN001
    """The plan entry carries its own tag and shows under the Notes filter beside the verdict."""
    run_main(t, monkeypatch, ai_output=json.dumps(BIG))
    tags = [b["tags"] for b in t.sent("/xsoar/public/v1/entry/tags")]
    assert tags == [[vr.VERDICT_TAG], [vr.PLAN_TAG]]
    assert [b["data"] for b in t.sent("/xsoar/public/v1/entry/note")] == ["true", "true"]


def test_an_earlier_plan_entry_is_superseded_with_its_verdict_and_counted_once(t) -> None:  # noqa: ANN001
    """
    Given an earlier verdict with a plan entry, and a plan entry whose tag never landed
    When a new verdict supersedes them
    Then all three are marked superseded, the plans keep their own tag, and one verdict is counted
    """
    t.entries = [{"id": "a@INCIDENT-42", "tags": [vr.VERDICT_TAG], "contents": "\U0001F534 **CASE 42** — MALICIOUS"},
                 {"id": "b@INCIDENT-42", "tags": [vr.PLAN_TAG], "contents": "plans"},
                 {"id": "c@INCIDENT-42", "tags": None, "contents": "\U0001F534 **CASE 42 · RESPONSE PLAN** — x"}]
    assert vr.supersede_prior("42") == 1
    retagged = {b["id"]: b["tags"] for b in t.sent("/xsoar/public/v1/entry/tags")}
    assert set(retagged) == {"a@INCIDENT-42", "b@INCIDENT-42", "c@INCIDENT-42"}
    assert vr.SUPERSEDED_TAG in retagged["b@INCIDENT-42"] and vr.PLAN_TAG in retagged["b@INCIDENT-42"]
    assert vr.VERDICT_TAG not in retagged["b@INCIDENT-42"] and vr.VERDICT_TAG not in retagged["c@INCIDENT-42"]


def test_the_job_war_room_still_gets_the_whole_report(t, monkeypatch) -> None:  # noqa: ANN001
    """The JOB's own entry is for debugging a run, so it keeps everything in one place."""
    _, out = run_main(t, monkeypatch, ai_output=json.dumps(BIG))
    assert "**ANALYSIS**" in out and "**RECOVER**" in out and "RESPONSE PLAN" not in out
