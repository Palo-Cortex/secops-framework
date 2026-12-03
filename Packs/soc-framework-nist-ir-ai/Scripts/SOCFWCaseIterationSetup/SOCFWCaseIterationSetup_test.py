"""
SOCFWCaseIterationSetup_test.py

Characterization tests: how one forEach iteration's case is pinned to scalar
context keys before the AI task. Every field becomes a string or scalar under
CaseIter, objects as compact JSON; the payload gains the action catalogue;
siblings travel comma-joined; the previous verdict rides along for reference;
Analysis.AI is cleared so each case reasons from scratch.

Run: pytest Scripts/SOCFWCaseIterationSetup/SOCFWCaseIterationSetup_test.py -v
"""
import json
import os
import sys
import types

import pytest

HERE = os.path.dirname(__file__)


class Stop(Exception):
    """return_error ends the script on the tenant; here it raises."""


demisto = types.ModuleType("demistomock")
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.CommandResults = lambda **k: k
csp.tableToMarkdown = lambda title, rows: json.dumps(rows)
csp.entryTypes = {"error": 4, "note": 1}


def _return_error(msg):
    raise Stop(msg)


csp.return_error = _return_error
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWCaseIterationSetup as cis  # noqa: E402


def _get(obj, path):
    for part in path.split("."):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(part)
    return obj


demisto.get = _get


ACTIONS = {
    "soc-isolate-endpoint": {"phase": "containment", "entity_scope": "endpoint", "reversed_by": "soc-release-endpoint"},
    "soc-delete-file": {"phase": "eradication", "entity_scope": "file", "destroys_evidence": True},
    "soc-enrich-ip": {"phase": "enrichment", "entity_scope": "ip"},
    "soc-reset-password": {"phase": "recovery"},
    "broken": "not a row",
}


class Tenant:
    def __init__(self):
        self.context = {}
        self.calls = []
        self.prior = {"verdict": "suspicious", "confidence": "low", "story": ["long"], "issue_count": 3}
        self.results = []

    def execute(self, cmd: str, args: dict) -> list:
        """Answer one command: the action list, a risk lookup, or the prior verdict read."""
        self.calls.append((cmd, args))
        if cmd == "getList":
            return [{"Type": 1, "Contents": json.dumps(ACTIONS)}]
        if cmd == "core-api-post" and args.get("uri") == "/public_api/v1/get_risk_score":
            entity = json.loads(args["body"])["request_data"]["id"]
            return [{"Type": 1, "Contents": {"response": {"reply": {
                "type": "user", "id": entity, "risk_level": "HIGH", "norm_risk_score": 765, "reasons": []}}}}]
        if cmd == "core-api-post":
            return [{"Type": 1, "Contents": {"response": self.prior}}]
        return [{"Type": 1, "Contents": "ok"}]


@pytest.fixture
def t(monkeypatch):
    tn = Tenant()
    monkeypatch.setattr(demisto, "executeCommand", tn.execute, raising=False)
    monkeypatch.setattr(demisto, "get", _get, raising=False)
    monkeypatch.setattr(demisto, "debug", lambda *a: None, raising=False)
    monkeypatch.setattr(demisto, "setContext", lambda k, v: tn.context.__setitem__(k, v), raising=False)
    monkeypatch.setattr(cis, "return_results", tn.results.append, raising=False)
    return tn


CASE = {"ID": "42", "IssueCount": 4, "Categories": ["Email", "Endpoint"], "Window": "2026-11-20",
        "ShapeCoverage": {"kept": 2, "total": 3}, "Payload": json.dumps({"shapes": [{}, {}]}),
        "Siblings": ["43", 44]}


def run(t, monkeypatch, case):
    monkeypatch.setattr(demisto, "args", lambda: {"case": case}, raising=False)
    cis.main()
    return t.context


@pytest.mark.parametrize("raw,expected", [
    ({"ID": "1"}, {"ID": "1"}),
    ('{"ID": "1"}', {"ID": "1"}),
    ([{"ID": "1"}, {"ID": "2"}], {"ID": "2"}),
    ("not json", {}),
    ([], {}),
    (None, {}),
])
def test_this_iteration_is_the_last_case_in_an_accumulated_input(raw, expected):
    assert cis.current_case(raw) == expected


def test_every_field_is_pinned_to_a_scalar(t, monkeypatch):
    ctx = run(t, monkeypatch, CASE)
    assert ctx["CaseIter.ID"] == "42" and ctx["CaseIter.IssueCount"] == 4
    assert ctx["CaseIter.Categories"] == '["Email","Endpoint"]'
    assert ctx["CaseIter.ShapeCoverage"] == '{"kept":2,"total":3}'
    assert ctx["CaseIter.ContractCoverage"] == "" and ctx["CaseIter.ShapeContracts"] == ""
    for k, v in ctx.items():
        assert not isinstance(v, (dict, list)), k


def test_siblings_travel_comma_joined(t, monkeypatch):
    assert run(t, monkeypatch, CASE)["CaseIter.Siblings"] == "43,44"
    t.context.clear()
    assert run(t, monkeypatch, dict(CASE, Siblings="45"))["CaseIter.Siblings"] == "45"


def test_the_payload_carries_the_plan_phase_actions_only(t, monkeypatch):
    payload = json.loads(run(t, monkeypatch, CASE)["CaseIter.Payload"])
    assert payload["shapes"] == [{}, {}]
    assert payload["available_actions"] == [
        {"action": "soc-isolate-endpoint", "phase": "containment", "entity_scope": "endpoint",
         "reversed_by": "soc-release-endpoint"},
        {"action": "soc-delete-file", "phase": "eradication", "entity_scope": "file", "destroys_evidence": True},
        {"action": "soc-reset-password", "phase": "recovery", "entity_scope": ""},
    ]


def test_a_payload_that_is_not_an_object_is_left_as_it_came(t):
    assert cis.with_catalogue("[1,2]") == "[1,2]"
    assert cis.with_catalogue("not json") == "not json"


def test_the_prior_verdict_rides_along_without_its_story(t, monkeypatch):
    prior = json.loads(run(t, monkeypatch, CASE)["CaseIter.PriorVerdict"])
    assert prior == {"verdict": "suspicious", "confidence": "low", "issue_count": 3}
    uri = [a for c, a in t.calls if c == "core-api-post"][0]["uri"]
    assert uri == "/xsoar/public/v1/investigation/INCIDENT-42/context"


def test_the_prior_verdict_read_never_sends_a_raw_dollar_brace(t, monkeypatch):
    """
    Given a case to pin
    When its prior verdict is read
    Then the body carries no ${ for the platform to resolve against the JOB's own context,
    and still decodes to the context query
    """
    run(t, monkeypatch, CASE)
    body = [a for c, a in t.calls if c == "core-api-post"][0]["body"]
    assert "${" not in body
    assert json.loads(body) == {"query": "${SOCFramework.Analysis.AI}"}


@pytest.mark.parametrize("prior", [{}, {"confidence": "high"}, [{"verdict": ""}]])
def test_no_verdict_on_the_case_means_no_prior(t, monkeypatch, prior):
    t.prior = prior
    assert run(t, monkeypatch, CASE)["CaseIter.PriorVerdict"] == ""


def test_the_previous_answer_is_cleared_every_iteration(t, monkeypatch):
    run(t, monkeypatch, CASE)
    assert ("DeleteContext", {"key": "Analysis.AI"}) in t.calls


def test_no_case_stops_rather_than_run_the_ai_on_nothing(t, monkeypatch):
    with pytest.raises(Stop, match="no case resolved"):
        run(t, monkeypatch, [])
    assert not t.context


def test_the_summary_counts_the_shapes(t, monkeypatch):
    run(t, monkeypatch, CASE)
    assert json.loads(t.results[-1]["readable_output"])[0]["shapes"] == 2


def test_the_summary_counts_the_shapes_of_a_payload_object(t, monkeypatch):
    run(t, monkeypatch, dict(CASE, Payload={"shapes": [{}, {}]}))
    assert json.loads(t.results[-1]["readable_output"])[0]["shapes"] == 2


FULL_PAYLOAD = {"case_id": "42", "issue_count": 4, "users": ["gunter@skt.local", "bannik$"],
                "hosts": [{"host_name": "hobgoblin", "n": 3}], "shapes": [{"alert_name": "a", "n": 3}],
                "sibling_cases": ["43"], "sibling_note": "split intrusion"}


def test_the_payload_keeps_every_field_it_arrived_with(t, monkeypatch) -> None:  # noqa: ANN001
    """Additions to the payload only add keys: everything SOCFWBuildCasePayload wrote arrives unchanged."""
    payload = json.loads(run(t, monkeypatch, dict(CASE, Payload=json.dumps(FULL_PAYLOAD)))["CaseIter.Payload"])
    assert {k: v for k, v in payload.items() if k in FULL_PAYLOAD} == FULL_PAYLOAD


# ── entity risk: who to look up ─────────────────────────────────────────────

def test_users_and_hosts_are_looked_up_as_the_case_holds_them() -> None:
    """Users go as the case carries them (UPN); hosts by name, most issues first."""
    payload = {"users": ["gunter@skt.local", "frieda@skt.local"],
               "hosts": [{"host_name": "bannik", "n": 2}, {"host_name": "hobgoblin", "n": 9}]}
    assert cis.risk_entities(payload) == [("user", "gunter@skt.local"), ("user", "frieda@skt.local"),
                                          ("host", "hobgoblin"), ("host", "bannik")]


def test_machine_accounts_are_left_to_their_host() -> None:
    """bannik$ and hobgoblin$@skt.local are hosts acting as users; the host's own score covers them."""
    payload = {"users": ["bannik$", "hobgoblin$@skt.local", "gunter@skt.local"]}
    assert cis.risk_entities(payload) == [("user", "gunter@skt.local")]


def test_the_same_entity_is_looked_up_once() -> None:
    """Case differs between sources; the risk API ignores it, so one lookup each."""
    payload = {"users": ["gunter@skt.local", "Gunter@SKT.LOCAL"],
               "hosts": [{"host_name": "hobgoblin", "n": 2}, {"host_name": "HOBGOBLIN", "n": 1}]}
    assert cis.risk_entities(payload) == [("user", "gunter@skt.local"), ("host", "hobgoblin")]


def test_at_most_five_users_and_five_hosts() -> None:
    """A case of a hundred hosts costs ten lookups, not a hundred."""
    payload = {"users": [f"u{i}@skt.local" for i in range(8)],
               "hosts": [{"host_name": f"h{i}", "n": i} for i in range(8)]}
    entities = cis.risk_entities(payload)
    assert [e for e in entities if e[0] == "user"] == [("user", f"u{i}@skt.local") for i in range(5)]
    assert [e[1] for e in entities if e[0] == "host"] == ["h7", "h6", "h5", "h4", "h3"]


@pytest.mark.parametrize("payload", [{}, {"users": None, "hosts": None}, {"users": "x", "hosts": [None, {"n": 1}]},
                                     {"users": ["", None], "hosts": [{"host_name": "", "n": 3}]}])
def test_odd_payloads_give_nothing_to_look_up(payload: dict) -> None:
    """A payload missing users or hosts, or holding odd values, means no lookups, never an error."""
    assert cis.risk_entities(payload) == []


# ── entity risk: one lookup, three outcomes ─────────────────────────────────

# The reply deathstar gave for SKT\gunter (2 Dec 2026), reasons cut to two.
GUNTER = {"reply": {"type": "user", "id": "gunter@skt.local", "score": 135, "norm_risk_score": 765,
                    "risk_level": "HIGH", "reasons": [
                        {"date created": "2026-12-03", "points": 45, "severity": "SEV_030_MEDIUM",
                         "status": "STATUS_010_NEW",
                         "description": "✱ '[Email] gunter@skt.local - Initial Access: URL Protect Hold' "
                                        "along with 1 other issue"},
                        {"date created": "2026-12-02", "points": 90, "severity": "SEV_040_HIGH",
                         "status": "STATUS_025_RESOLVED",
                         "description": "✱ '[Email] Gunter@SKT.LOCAL - Initial Access: Malicious Link Clicked' "
                                        "along with 52 other issues"}]}}
# The body deathstar answered with for an id it does not know.
NOT_FOUND = ('{"reply": {"err_code": 500, "err_msg": "An error occurred while processing XDR public API", '
             '"err_extra": "id \'gunter\' was not found"}}')


def api_reply(answer: object) -> object:
    """What core-api-post hands back: the reply under response, an error entry for text, or a raise."""
    if isinstance(answer, Exception):
        raise answer
    if isinstance(answer, str):
        return [{"Type": 4, "Contents": f"Error in API call [500] - Internal Server Error\n{answer}"}]
    return [{"Type": 1, "Contents": {"response": answer}}]


class RiskApi:
    """core-api-post answering get_risk_score per id; anything else is refused."""

    def __init__(self, answers: dict) -> None:
        """answers maps an id to a reply dict, an error body, or an exception."""
        self.answers, self.asked = answers, []

    def __call__(self, command: str, args: dict) -> object:
        """Answer one call."""
        body = json.loads(args["body"])
        assert command == "core-api-post" and args["uri"] == "/public_api/v1/get_risk_score"
        entity = body["request_data"]["id"]
        self.asked.append(entity)
        return api_reply(self.answers.get(entity, RuntimeError("no answer")))


def test_a_found_entity_keeps_its_level_score_and_reasons() -> None:
    """The level, the normalised score and each reason's case, points, severity and status."""
    risk = cis.lookup_risk("user", "gunter@skt.local", RiskApi({"gunter@skt.local": GUNTER}))
    assert risk["status"] == "found" and risk["risk_level"] == "HIGH"
    assert risk["norm_risk_score"] == GUNTER["reply"]["norm_risk_score"]
    assert risk["reasons"][1] == {"date": "2026-12-02", "points": 90, "severity": "SEV_040_HIGH",
                                  "status": "STATUS_025_RESOLVED",
                                  "case": "'[Email] Gunter@SKT.LOCAL - Initial Access: Malicious Link Clicked' "
                                          "along with 52 other issues"}


def test_an_id_the_tenant_does_not_know_is_not_found() -> None:
    """The 500 'id ... was not found' means no history for this entity, not a broken call."""
    assert cis.lookup_risk("user", "gunter", RiskApi({"gunter": NOT_FOUND}))["status"] == "not_found"


@pytest.mark.parametrize("answer", [
    "Forbidden. Access was denied to this resource. Insufficient permissions for the user",
    '{"reply": {"err_code": 402, "err_msg": "license required"}}',
    RuntimeError("timeout"),
    {"reply": "not an object"},
])
def test_anything_else_is_unavailable_never_low(answer: object) -> None:
    """No licence, no permission, a failure or an odd reply: the risk is unknown, and says why."""
    risk = cis.lookup_risk("host", "hobgoblin", RiskApi({"hobgoblin": answer}))
    assert risk["status"] == "unavailable" and risk["why"] and "risk_level" not in risk


def test_at_most_five_reasons_travel() -> None:
    """A user in thirty cases does not fill the payload with them."""
    many = {"reply": dict(GUNTER["reply"], reasons=GUNTER["reply"]["reasons"] * 4)}
    assert len(cis.lookup_risk("user", "g", RiskApi({"g": many}))["reasons"]) == cis.MAX_RISK_REASONS


def test_lookups_stop_at_the_first_unavailable_in_a_case() -> None:
    """On a tenant without the licence a case costs one failed call, not ten."""
    api = RiskApi({"a@x": "Forbidden", "b@x": GUNTER})
    risks = cis.case_risk([("user", "a@x"), ("user", "b@x"), ("host", "h")], api)
    assert api.asked == ["a@x"]
    assert [r["status"] for r in risks] == ["unavailable", "unavailable", "unavailable"]
    assert [r["id"] for r in risks] == ["a@x", "b@x", "h"]


def test_a_not_found_entity_does_not_stop_the_others() -> None:
    """One unknown identity says nothing about the rest."""
    api = RiskApi({"a@x": NOT_FOUND, "b@x": GUNTER})
    assert [r["status"] for r in cis.case_risk([("user", "a@x"), ("user", "b@x")], api)] == ["not_found", "found"]


# ── entity risk in the payload ──────────────────────────────────────────────

def test_the_payload_carries_entity_risk_and_how_to_weigh_it(t, monkeypatch) -> None:  # noqa: ANN001
    """
    Given a case with a user and a host
    When the case is pinned for analysis
    Then the payload carries each one's risk, and a note that the score includes this case's own
    alerts, that reasons from other cases are what it adds, and that a missing score is unknown, not low
    """
    payload = json.loads(run(t, monkeypatch, dict(CASE, Payload=json.dumps(FULL_PAYLOAD)))["CaseIter.Payload"])
    assert [(r["type"], r["id"], r["status"]) for r in payload["entity_risk"]] == [
        ("user", "gunter@skt.local", "found"), ("host", "hobgoblin", "found")]
    note = payload["entity_risk_note"].lower()
    assert "this case" in note and "other cases" in note and "unknown" in note and "not low" in note


def test_a_case_with_no_users_or_hosts_makes_no_lookups(t, monkeypatch) -> None:  # noqa: ANN001
    """Nothing to look up: no calls, and no empty block the prompt might read meaning into."""
    payload = json.loads(run(t, monkeypatch, CASE)["CaseIter.Payload"])
    assert "entity_risk" not in payload and "entity_risk_note" not in payload
    assert not [a for c, a in t.calls if c == "core-api-post" and a.get("uri") == "/public_api/v1/get_risk_score"]


def test_a_risk_step_that_fails_leaves_the_payload_as_it_came(t, monkeypatch) -> None:  # noqa: ANN001
    """Risk is context; a failure in it never costs the case its analysis."""
    def boom(*a: object) -> None:
        raise RuntimeError("bad")

    monkeypatch.setattr(cis, "case_risk", boom)
    raw = json.dumps(FULL_PAYLOAD, separators=(",", ":"))
    assert cis.with_entity_risk(raw) == raw
