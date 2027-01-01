"""What the case response driver records per phase, with the executor stubbed.

The executor's own decisions are tested in SOCFWPhaseExecutor_test; here the
driver is held to what it does with them: which issue a step runs in, what
counts as done, what holds the next phase, and the declared contract it writes.
"""
import json
import os
import sys
import types

import pytest
def load_json(path):
    """A JSON file's contents."""
    with open(path) as f:
        return json.load(f)


HERE = os.path.dirname(__file__)
LISTS = os.path.join(HERE, "..", "..", "Lists")
CONTRACT = load_json(os.path.join(LISTS, "SOCFrameworkPhaseContract_V3",
                                       "SOCFrameworkPhaseContract_V3_data.json"))
DECLARED = CONTRACT["writes_by_phase"]

demisto = types.ModuleType("demistomock")
demisto.debug = lambda *a: None
demisto.get = lambda obj, path: None
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.entryTypes = {"error": 4, "note": 1}
csp.DemistoException = Exception
csp.CommandResults = lambda **k: k
csp.return_results = lambda *a, **k: None
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWCaseResponse as cr  # noqa: E402,N813

REAL_RUN_STEP = cr.run_step
REAL_READ_CONTRACT = cr.read_contract
REAL_ROUTING = cr.routing

POLICY = {"phases": {"containment": {"enabled": True, "mode": "execute"},
                     "eradication": {"enabled": True, "mode": "directions_only"},
                     "recovery": {"enabled": True, "mode": "directions_only"}}}
ACTIONS = {"soc-isolate-endpoint": {"responses": {"X": {"inline_args": {"id": "${SOCFramework.Artifacts.EndPointID}"}}}},
           "soc-disable-user": {"responses": {"X": {"inline_args": {"u": "${SOCFramework.Artifacts.User}"}}}},
           "soc-deisolate-endpoint": {"responses": {"X": {"inline_args": {"id": "${SOCFramework.Artifacts.EndPointID}"}}}}}
SCOPE = [{"id": "h1", "type": "host", "name": "ws-01", "evidence_refs": ["11", "12"]},
         {"id": "u1", "type": "identity", "name": "bob", "evidence_refs": ["12"]}]
# Issue 11 names the host but not its agent id; issue 12 carries the agent id
# and the user; issue 13 is another host and another user in the same case.
CONTEXTS = {"11": {"SOCFramework": {"Artifacts": {"Endpoint": {"Hostname": "ws-01"}}}},
            "12": {"SOCFramework": {"Artifacts": {"EndPointID": "a1", "Endpoint": {"Hostname": "WS-01"},
                                                  "User": "SKT\\bob"}}},
            "13": {"SOCFramework": {"Artifacts": {"EndPointID": "a9", "Endpoint": {"Hostname": "dc-01"},
                                                  "Identity": {"User": {"UPN": "svc$@skt.local"}}}}}}


def contract(verdict: str = "malicious", confidence: str = "high", **plans: list) -> dict:
    """A case Analysis contract with the given verdict, confidence and phase plans."""
    c = {"scope": SCOPE, "verify_by_human": [], "recorded": {}, "verdict": verdict, "confidence": confidence}
    for p in cr.PHASES:
        c[p] = plans.get(p, [])
    return c


def step(n, action, target, refs=("11",), requires_human=False):
    """Step."""
    return {"step": n, "action": action, "target": target, "why": "w",
            "evidence_refs": list(refs), "requires_human": requires_human}


posted = []
marked = []


def run(phase, plan, decisions, ledger=(set(), set()), prior=0, finished=None, last=None,
        policy=POLICY, actions=ACTIONS, done_before=None, verdict="malicious", confidence="high",
        retry=False):
    """Run one phase; decisions maps action -> the executor's answer. Returns (rows, outstanding, sent)."""
    sent = []
    marked.clear()

    def fake_run_step(s, entity, ph, case_id, issue):
        sent.append((s["action"], issue))
        marked.append(bool(s.get("shadow_only")))
        return dict(decisions[s["action"]])

    cr.run_step = fake_run_step
    cr.get_context = lambda inv: CONTEXTS.get(str(inv), {})
    cr.post_row = lambda payload: None
    done, no_instance = set(ledger[0]), set(ledger[1])
    c = contract(verdict=verdict, confidence=confidence, **{phase: plan})
    c["finished"] = {phase: dict(finished or {})}
    c["last"] = {phase: dict(last or {})}
    posted.clear()
    cr.post_row = lambda payload: posted.append(payload)
    rows, outstanding = cr.run_phase(phase, c, "500", (done, no_instance),
                                     policy, actions, None, ["11", "12", "13"], {}, prior, done_before=done_before,
                                     retry=retry)
    return rows, outstanding, sent


SHADOW = {"status": "shadow", "shadow": True, "vendor": "X"}


def test_a_step_runs_in_the_issue_whose_contract_fills_the_binding():
    """A step runs in the issue whose contract fills the binding."""
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1", refs=("11",))],
                        {"soc-isolate-endpoint": SHADOW})
    assert sent == [("soc-isolate-endpoint", "12")]
    assert rows[0]["issue"] == "12" and rows[0]["shadow"] is True


def test_shadowed_steps_never_hold_the_next_phase():
    """Shadowed steps never hold the next phase."""
    _, outstanding, _ = run("containment", [step(1, "soc-isolate-endpoint", "h1", requires_human=True)],
                            {"soc-isolate-endpoint": SHADOW})
    assert outstanding == 0


def test_requires_human_is_handed_to_the_executor_not_decided_here():
    """Requires human is handed to the executor not decided here."""
    captured = {}

    def fake(s, entity, ph, case_id, issue):
        captured.update(s)
        return dict(SHADOW)

    cr.run_step = fake
    cr.get_context = lambda inv: CONTEXTS.get(str(inv), {})
    cr.post_row = lambda p: None
    cr.run_phase("containment", contract(containment=[step(1, "soc-isolate-endpoint", "h1", requires_human=True)]),
                 "500", (set(), set()), POLICY, ACTIONS, None, ["11", "12"], {}, 0)
    assert captured["requires_human"] is True


def test_a_live_step_awaiting_approval_holds_the_next_phase():
    """A live step awaiting approval holds the next phase."""
    _, outstanding, _ = run("containment", [step(1, "soc-isolate-endpoint", "h1")],
                            {"soc-isolate-endpoint": {"status": "awaiting_approval", "reason": "approve"}})
    assert outstanding == 1


def test_a_gap_is_reported_and_does_not_hold_the_next_phase():
    """A gap is reported and does not hold the next phase."""
    _, outstanding, _ = run("containment", [step(1, "soc-isolate-endpoint", "h1")],
                            {"soc-isolate-endpoint": {"status": "contract_gap", "reason": "x"}})
    assert outstanding == 0


def test_an_execute_phase_waits_while_the_one_before_awaits_a_person():
    """An execute phase waits while the one before awaits a person."""
    rows, outstanding, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1")],
                                  {"soc-isolate-endpoint": SHADOW}, prior=1)
    assert rows[0]["status"] == "waiting" and sent == []


def test_another_target_isolated_in_the_case_does_not_mark_this_one_done():
    """Another target isolated in the case does not mark this one done."""
    # The ledger shows an isolate in issue 12 - of some host. This step's host
    # has not been isolated, so it is sent; the wrapper decides if it repeats.
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1", refs=("11",))],
                        {"soc-isolate-endpoint": SHADOW},
                        ledger=({("12", "soc-isolate-endpoint")}, set()))
    assert sent == [("soc-isolate-endpoint", "12")] and rows[0]["status"] == "shadow"


def test_a_step_finished_last_pass_for_its_own_target_is_not_sent_again():
    """A step finished last pass for its own target is not sent again."""
    # "dispatched" is how contracts written before 3.31.8 record a finished step.
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1")],
                        {"soc-isolate-endpoint": SHADOW},
                        finished={("soc-isolate-endpoint", "ws-01", "12"): {"status": "dispatched"}})
    assert rows[0]["status"] == "done" and sent == []


def test_finished_for_a_different_target_does_not_count():
    """Finished for a different target does not count."""
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1")],
                        {"soc-isolate-endpoint": SHADOW},
                        finished={("soc-isolate-endpoint", "dc-01", "13"): {"status": "dispatched"}})
    assert sent and rows[0]["status"] == "shadow"


def test_finished_in_another_issue_does_not_count_for_this_one():
    """Finished in another issue does not count for this one."""
    # Two files on one host live in two issues; the first one done is not the second.
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1")],
                        {"soc-isolate-endpoint": SHADOW},
                        finished={("soc-isolate-endpoint", "ws-01", "11"): {"status": "dispatched"}})
    assert sent == [("soc-isolate-endpoint", "12")]


def test_a_step_never_runs_in_an_issue_about_someone_else():
    """A step never runs in an issue about someone else."""
    # bob's only evidence ref is issue 13, whose user is svc$: running there would
    # disable svc$. Issue 12 names bob, so it runs there instead.
    rows, _, sent = run("containment", [step(1, "soc-disable-user", "u1", refs=("13",))],
                        {"soc-disable-user": SHADOW})
    assert sent == [("soc-disable-user", "12")]


def test_no_issue_carrying_the_target_is_a_gap_not_a_run_elsewhere():
    """No issue carrying the target is a gap not a run elsewhere."""
    scope = list(SCOPE)
    SCOPE.append({"id": "u2", "type": "identity", "name": "frieda@skt.local", "evidence_refs": ["13"]})
    try:
        rows, _, sent = run("containment", [step(1, "soc-disable-user", "u2", refs=("13",))],
                            {"soc-disable-user": SHADOW})
    finally:
        SCOPE[:] = scope
    assert sent == [] and rows[0]["status"] == "contract_gap"
    assert rows[0]["reason"] == "no issue in the case carries identity frieda@skt.local"


def test_a_skip_from_the_last_pass_is_reported_not_sent_or_posted_again():
    """A skip from the last pass is reported not sent or posted again."""
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1")],
                        {"soc-isolate-endpoint": SHADOW},
                        finished={("soc-isolate-endpoint", "ws-01", "12"):
                                  {"status": "skipped", "reason": "no implementation for source vendor"}})
    assert sent == [] and posted == []
    assert rows[0]["status"] == "skipped" and rows[0]["reason"] == "no implementation for source vendor"


def test_name_forms_match_short_and_qualified_names():
    """Name forms match short and qualified names."""
    assert cr.name_forms("frieda@skt.local") & cr.name_forms("SKT\\frieda")
    assert cr.name_forms("bannik.skt.local") & cr.name_forms("BANNIK")
    assert not cr.name_forms("frieda@skt.local") & cr.name_forms("bannik$@skt.local")
    assert cr.name_forms("10.20.10.9") == {"10.20.10.9"}


def test_a_duplicate_from_the_executor_counts_as_done(monkeypatch):
    """A duplicate from the executor counts as done."""
    decision = {"action": "soc-isolate-endpoint", "entity_value": "ws-01", "status": "duplicate",
                "reason": "already simulated by issue_emergency", "shadow": True}
    monkeypatch.setattr(cr, "api", lambda path, body: [{"type": 1, "contents": "ok"}])
    monkeypatch.setattr(cr, "get_context", lambda inv: {"plan": [decision]})
    monkeypatch.setattr(cr.demisto, "get", lambda obj, path: obj.get("plan"), raising=False)
    d = REAL_RUN_STEP({"action": "soc-isolate-endpoint"}, {"type": "host", "name": "ws-01"},
                      "containment", "500", "12")
    assert d["status"] == "done" and d["reason"] == "already simulated by issue_emergency"
    assert "shadow" not in d


def test_no_instance_is_reported_once_and_not_sent_again():
    """No instance is reported once and not sent again."""
    rows, _, sent = run("recovery", [step(1, "soc-deisolate-endpoint", "h1")],
                        {"soc-deisolate-endpoint": SHADOW},
                        ledger=(set(), {("12", "soc-deisolate-endpoint")}))
    assert rows[0]["status"] == "integration_unavailable" and sent == []


def test_containment_writes_exactly_the_declared_targets():
    """Containment writes exactly the declared targets."""
    rows, out, _ = run("containment", [step(1, "soc-isolate-endpoint", "h1"),
                                       step(2, "soc-disable-user", "u1", refs=("12",))],
                       {"soc-isolate-endpoint": SHADOW, "soc-disable-user": SHADOW})
    values = cr.phase_targets("containment", rows, cr.phase_state(rows, out), contract(),
                              DECLARED["containment"])
    declared = {w["target"].split(".", 1)[1] for w in DECLARED["containment"]}
    assert set(values) == declared
    assert values["isolated_hosts"] == ["ws-01"] and values["disabled_users"] == ["bob"]
    assert values["status"] == "complete" and values["required"] is True
    assert all("simulated" in line for line in values["story"])


def test_eradication_and_recovery_write_their_declared_targets():
    """Eradication and recovery write their declared targets."""
    for phase in ("eradication", "recovery"):
        declared = {w["target"].split(".", 1)[1] for w in DECLARED[phase]}
        values = cr.phase_targets(phase, [], "nothing_to_do", contract(), DECLARED[phase])
        assert set(values) == declared, phase


def test_report_lists_what_was_eradicated_and_what_to_monitor():
    """Report lists what was eradicated and what to monitor."""
    c = contract()
    rows = [{"step": 1, "action": "soc-isolate-endpoint", "target": "ws-01", "status": "shadow", "shadow": True},
            {"step": 2, "action": "soc-disable-user", "target": "bob", "status": "contract_gap",
             "reason": "unresolved arguments: X"}]
    eradicated, monitor, tel = cr.artifact_report(c, rows, "Endpoint: CrowdStrike Falcon (EDR)")
    assert eradicated == [{"type": "host", "value": "ws-01", "action": "soc-isolate-endpoint",
                           "status": "simulated"}]
    # The gap comes first with its reason; the rest of scope follows; nothing twice.
    assert monitor[0] == {"type": "identity", "value": "bob", "why": "not eradicated: unresolved arguments: X"}
    assert [m["value"] for m in monitor] == ["bob", "ws-01"]
    assert monitor[1]["why"].startswith("in scope")


def test_eradication_and_recovery_carry_the_report_in_their_declared_targets():
    """Eradication and recovery carry the report in their declared targets."""
    report = ([{"type": "host", "value": "ws-01", "action": "a", "status": "simulated"}],
              [{"type": "identity", "value": "bob", "why": "in scope (victim)"}],
              "Endpoint: CrowdStrike Falcon (EDR)")
    e = cr.phase_targets("eradication", [], "nothing_to_do", contract(), DECLARED["eradication"], report)
    r = cr.phase_targets("recovery", [], "nothing_to_do", contract(), DECLARED["recovery"], report)
    assert e["artifacts"] == report[0]
    assert r["monitor"] == report[1] and r["telemetry"] == report[2]
    assert r["monitoring_required"] is True and r["monitoring_scope"] == "identity bob"


def test_telemetry_names_each_source_once():
    """Telemetry names each source once."""
    ctxs = {"1": {"SOCFramework": {"Product": {"category": "Endpoint", "response": "CrowdStrike Falcon", "type": "EDR"}}},
            "2": {"SOCFramework": {"Product": {"category": "Endpoint", "response": "CrowdStrike Falcon", "type": "EDR"}}},
            "3": {"SOCFramework": {"Product": {"category": "Email", "response": "Proofpoint TAP"}}},
            "4": {}}
    cr.demisto.get = lambda obj, path: (((obj or {}).get("SOCFramework") or {}).get("Product"))
    assert cr.case_telemetry(["1", "2", "3", "4"], ctxs) == \
        "Endpoint: CrowdStrike Falcon (EDR); Email: Proofpoint TAP"
    assert cr.case_telemetry(["4"], ctxs).startswith("unknown")
    cr.demisto.get = lambda obj, path: None


def test_dataset_flattening_is_one_readable_string():
    """Dataset flattening is one readable string."""
    assert cr.flat([{"type": "file", "value": "abc", "action": "soc-delete-file", "status": "simulated"}],
                   ("action", "status")) == "file:abc (soc-delete-file, simulated)"


def test_ledger_splits_done_from_no_instance():
    """Ledger splits done from no instance."""
    done, no_instance = cr.ledger_index([
        {"incident_id": "1", "universal_command": "a", "action_status": "shadow"},
        {"incident_id": "2", "universal_command": "b", "action_status": "no_instance"},
        {"incident_id": "3", "universal_command": "c", "action_status": "failed"}])
    assert done == {("1", "a")} and no_instance == {("2", "b")}


def test_a_later_analysis_pass_is_the_one_read():
    """A later analysis pass is the one read."""
    assert cr.as_obj(['[{"step": 1}]', '[{"step": 2}]']) == [{"step": 2}]


def test_the_story_says_simulated_only_for_steps_that_ran():
    """The story says simulated only for steps that ran."""
    story = cr.phase_story([
        {"step": 1, "action": "a", "target": "t", "status": "shadow", "shadow": True},
        {"step": 2, "action": "b", "target": "t", "status": "contract_gap", "shadow": True,
         "reason": "unresolved arguments: X"}])
    assert story[0].endswith("(simulated - shadow mode)")
    assert story[1].endswith("(unresolved arguments: X)")


def test_resolved_cases_get_no_response():
    """Resolved cases get no response."""
    cr.api = lambda uri, body: {"reply": {"incidents": [
        {"incident_id": "1", "status": "new"}, {"incident_id": "2", "status": "resolved_other"},
        {"incident_id": "3", "status": "under_investigation"}]}}
    cr.demisto.get = lambda obj, path: obj["reply"]["incidents"]
    assert cr.open_cases(["1", "2", "3"]) == ["1", "3"]
    cr.demisto.get = lambda obj, path: None


def test_an_unreadable_status_keeps_every_case():
    """An unreadable status keeps every case."""
    def boom(uri, body):
        raise Exception("500")
    cr.api = boom
    assert cr.open_cases(["1", "2"]) == ["1", "2"]


def test_a_pass_that_ran_and_the_next_that_finds_it_done_read_the_same():
    """A pass that ran and the next that finds it done read the same."""
    first = [{"action": "a", "target": "t", "status": "executed", "issue": "12"}]
    second = [{"action": "a", "target": "t", "status": "done", "issue": "12"}]
    assert cr.step_signature(first) == cr.step_signature(second)


def test_a_missing_or_stale_step_record_counts_as_a_change():
    """A missing or stale step record counts as a change."""
    # The story can match while the record under it is missing: that phase
    # must be rewritten, or the next pass has nothing to know its steps by.
    rows = [{"action": "a", "target": "t", "status": "executed", "issue": "12"}]
    assert cr.step_signature(rows) != cr.step_signature([])
    assert cr.step_signature(rows) != cr.step_signature([dict(rows[0], issue=None)])


SENT = []


def _respond_once(recorded_story, recorded_steps, finished=None, recorded_routing="", routing_now=""):
    """Respond once."""
    writes = []
    contract_ = {"verdict": "tp", "response_recommended": "true", "scope": SCOPE, "verify_by_human": [],
                 "recorded": {"containment": recorded_story}, "recorded_steps": {"containment": recorded_steps},
                 "finished": finished or {}, "routing": {"containment": recorded_routing},
                 "containment": [step(1, "soc-isolate-endpoint", "h1", refs=("12",))],
                 "eradication": [], "recovery": []}
    cr.read_contract = lambda case_id: (contract_, None)
    cr.member_issues = lambda case_id: ["11", "12", "13"]
    cr.case_telemetry = lambda members, contexts: "EDR"
    cr.get_context = lambda inv: CONTEXTS.get(str(inv), {})
    cr.run_step = lambda s, e, ph, c, i: SENT.append(s["action"]) or dict(SHADOW)
    cr.post_row = lambda payload: None
    cr.post_to_case = lambda case_id, md: None
    cr.write_phase = lambda case_id, issue, phase, values: writes.append((phase, values)) or True
    SENT.clear()
    cr.routing = lambda: routing_now
    out = cr.respond("500", [], POLICY, ACTIONS, DECLARED, None)
    return [w[0] for w in writes], out, writes


def test_same_story_with_no_step_record_is_still_written():
    """Same story with no step record is still written."""
    story = ["✅ 1. soc-isolate-endpoint -> ws-01 (simulated - shadow mode)"]
    writes, out, _ = _respond_once(story, [])
    assert writes == ["containment"]


def test_same_story_and_same_steps_write_nothing():
    """Same story and same steps write nothing."""
    story = cr.phase_story([{"step": 1, "action": "soc-isolate-endpoint", "target": "ws-01",
                             "status": "shadow", "shadow": True, "why": "w"}])
    steps = [("soc-isolate-endpoint", "ws-01", "ran", "12")]
    writes, out, _ = _respond_once(story, steps)
    assert writes == [] and out.get("note") == "unchanged"


# ── Which issue carries a step's target ──────────────────────────────────────

def _normalized_paths():
    """Every Artifacts.* target the NIST IR normalize map writes, without the prefix."""
    with open(os.path.join(LISTS, "SOCFrameworkNormalizeMap_NIST_IR",
                           "SOCFrameworkNormalizeMap_NIST_IR_data.json")) as fh:
        doc = json.load(fh)
    found = set()

    def walk(node):
        if isinstance(node, dict):
            target = node.get("target")
            if isinstance(target, str) and target.startswith("Artifacts."):
                found.add(target[len("Artifacts."):])
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(doc)
    return found


@pytest.mark.parametrize("entity_type", sorted(cr.AIM_FIELDS))
def test_every_aim_field_is_a_path_the_normalize_map_writes(entity_type):
    """Every aim field is a path the normalize map writes."""
    written = _normalized_paths()
    for field in cr.AIM_FIELDS[entity_type]:
        assert field in written, \
            "{} never matches: the NIST IR normalize map does not write Artifacts.{}".format(entity_type, field)


def _artifacts(**paths):
    """Artifacts."""
    root = {}
    for path, value in paths.items():
        node = root
        parts = path.split("__")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value
    return {"SOCFramework": {"Artifacts": root}}


@pytest.mark.parametrize("entity,ctx", [
    ({"type": "email", "name": "noreply@sktlocal.it"}, _artifacts(Email__From="noreply@sktlocal.it")),
    ({"type": "domain", "name": "zamstats.me"}, _artifacts(Network__DNS__Query=["zamstats.me"])),
    ({"type": "domain", "name": "cdn.attacker.example"},
     _artifacts(Network__Destination__Hostname="cdn.attacker.example")),
    ({"type": "host", "name": "192.168.1.101"}, _artifacts(Endpoint__IPAddress="192.168.1.101")),
    ({"type": "identity", "name": "adalwolfa"}, _artifacts(Identity__User__SAM="SKT\\adalwolfa")),
    ({"type": "file", "name": "0ea7e9ce5fcca464"}, _artifacts(Process__SHA256="0ea7e9ce5fcca464")),
])
def test_a_target_is_found_where_the_normalize_map_puts_it(entity, ctx):
    """A target is found where the normalize map puts it."""
    assert cr.aims_at(entity, ctx)


def test_an_issue_about_someone_else_still_does_not_match():
    """An issue about someone else still does not match."""
    assert not cr.aims_at({"type": "identity", "name": "adalwolfa"},
                          _artifacts(Identity__User__SAM="SKT\\greta"))


# --- a step that has not moved since the last pass is not posted again ----------

GAP_REASON = "no issue in the case carries identity frieda@skt.local"


def _gap_run(last):
    """Gap run."""
    scope = list(SCOPE)
    SCOPE.append({"id": "u2", "type": "identity", "name": "frieda@skt.local", "evidence_refs": ["13"]})
    try:
        return run("containment", [step(1, "soc-disable-user", "u2", refs=("13",))],
                   {"soc-disable-user": SHADOW}, last=last)
    finally:
        SCOPE[:] = scope


def test_a_new_gap_is_posted_once():
    """A new gap is posted once."""
    rows, _, _ = _gap_run(last=None)
    assert rows[0]["status"] == "contract_gap"
    assert [p["action_status"] for p in posted] == ["contract_gap"]


def test_the_same_gap_on_the_next_pass_is_reported_but_not_posted_again():
    """The same gap on the next pass is reported but not posted again."""
    rows, _, _ = _gap_run(last={("soc-disable-user", "frieda@skt.local"): ("contract_gap", GAP_REASON)})
    assert rows[0]["status"] == "contract_gap" and rows[0]["reason"] == GAP_REASON
    assert posted == []


def test_a_gap_whose_reason_changed_is_posted():
    """A gap whose reason changed is posted."""
    _gap_run(last={("soc-disable-user", "frieda@skt.local"): ("contract_gap", "an older reason")})
    assert len(posted) == 1


def test_a_step_that_moved_from_a_gap_to_a_run_is_not_quieted():
    """A step that moved from a gap to a run is not quieted."""
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1")],
                        {"soc-isolate-endpoint": {"status": "failed", "reason": "401"}},
                        last={("soc-isolate-endpoint", "ws-01"): ("contract_gap", "x")})
    assert sent and rows[0]["status"] == "failed" and len(posted) == 1


def test_last_reported_reads_every_step_of_the_record():
    """Last reported reads every step of the record."""
    got = cr.last_reported([
        {"action": "soc-disable-user", "target": "frieda", "status": "contract_gap", "reason": "r"},
        {"action": "soc-isolate-endpoint", "target": "ws-01", "status": "shadow", "issue": "12"},
        "not a row"])
    assert got == {("soc-disable-user", "frieda"): ("contract_gap", "r"),
                   ("soc-isolate-endpoint", "ws-01"): ("shadow", None)}


def _result_set(name, rows):
    """Result set."""
    return {"execution_id": name, "query_name": name, "status": "SUCCESS", "results": rows}


def _ledger_rows(n):
    """Ledger rows."""
    return [{"_id": str(i), "_raw_log": "{}", "_time": i, "_vendor": "v", "_product": "p", "_tag": [],
             "_insert_time": i, "incident_id": str(i), "case_id": "9", "phase": "containment",
             "universal_command": "soc-isolate-endpoint", "action_status": "shadow",
             "execution_mode": "shadow", "action_actor": "automation"} for i in range(n)]


LARGE_LEDGER = 5000


def test_candidates_are_found_behind_a_large_ledger() -> None:
    """The ledger grows with every pass; a few hundred rows once hid every candidate."""
    ctx = {"PaloAltoNetworksXQL": {"GenericQuery": [
        _result_set("socfw_response_candidates", [{"case_id": "1"}, {"case_id": "2"}]),
        _result_set("socfw_response_ledger", _ledger_rows(LARGE_LEDGER))]}}
    assert cr.query_results(ctx, "socfw_response_candidates") == [{"case_id": "1"}, {"case_id": "2"}]
    assert len(cr.query_results(ctx, "socfw_response_ledger")) == LARGE_LEDGER


def _main(monkeypatch, candidates, still_open, ledger=(), investigation="1518580", args=None):
    """Main."""
    ctx = {"PaloAltoNetworksXQL": {"GenericQuery": [
        _result_set("socfw_response_candidates", [{"case_id": c} for c in candidates]),
        _result_set("socfw_response_ledger", list(ledger))]}}
    returned = []
    monkeypatch.setattr(cr.demisto, "args", lambda: dict(args or {}), raising=False)
    monkeypatch.setattr(cr.demisto, "investigation", lambda: {"id": investigation}, raising=False)
    monkeypatch.setattr(cr.demisto, "context", lambda: ctx, raising=False)
    monkeypatch.setattr(cr, "get_list", lambda name: {})
    monkeypatch.setattr(cr, "active_brands", lambda: None)
    monkeypatch.setattr(cr, "open_cases", lambda ids: [c for c in ids if c in still_open])
    monkeypatch.setattr(cr, "respond", lambda cid, *a: {"case_id": cid, "note": "unchanged", "phases": {}})
    monkeypatch.setattr(cr, "return_results", lambda r: returned.append(r))
    cr.main()
    return returned[0]


def test_a_run_says_what_it_read_and_what_it_worked(monkeypatch: pytest.MonkeyPatch) -> None:
    """The entry names the candidates, the ledger, what is open, what was worked and what waits."""
    out = _main(monkeypatch, ["1", "2", "3", "4", "5"], {"2", "3", "4", "5"}, _ledger_rows(7))
    text = out["readable_output"]
    assert "5 candidate case(s)" in text and "7 ledger row(s)" in text
    assert "4 still open" in text and "worked 3" in text and "1 left for the next pass" in text


def test_a_run_with_no_candidates_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run that read nothing says so instead of an empty list."""
    text = _main(monkeypatch, [], set())["readable_output"]
    assert "no candidate cases" in text.lower()


def test_run_from_a_case_works_that_case(monkeypatch: pytest.MonkeyPatch) -> None:
    """The case layout button runs the driver in the case itself, with no candidate query behind it."""
    out = _main(monkeypatch, [], {"52945"}, investigation="INCIDENT-52945")
    assert [r["case_id"] for r in out["outputs"]] == ["52945"]
    assert "1 candidate case(s)" in out["readable_output"]


def test_a_case_run_with_candidates_given_works_those(monkeypatch: pytest.MonkeyPatch) -> None:
    """Candidates read from context still win, so the JOB is unchanged wherever it runs."""
    out = _main(monkeypatch, ["7"], {"7", "52945"}, investigation="INCIDENT-52945")
    assert [r["case_id"] for r in out["outputs"]] == ["7"]

RECOVERY = {"phases": {**POLICY["phases"],
                       "recovery": {"enabled": True, "mode": "directions_only",
                                    "reverse_only_live_actions": True, "require_verification": True}}}
REVERSIBLE = {**ACTIONS,
              "soc-isolate-endpoint": {**ACTIONS["soc-isolate-endpoint"],
                                       "reversed_by": "soc-deisolate-endpoint"}}
DEISOLATE = [step(1, "soc-deisolate-endpoint", "h1", refs=("12",))]
ISOLATED_IN_SHADOW = {"containment": [{"action": "soc-isolate-endpoint", "target": "ws-01", "status": "shadow"}]}


def recover(done_before: dict, policy: dict = RECOVERY) -> tuple:
    """Run the deisolate recovery step after the given containment and eradication results."""
    before = {"contained": cr.contained(done_before.get("containment"), {}),
              "eradication": done_before.get("eradication") or []}
    return run("recovery", DEISOLATE, {"soc-deisolate-endpoint": SHADOW},
               policy=policy, actions=REVERSIBLE, done_before=before)


def test_recovery_simulates_undoing_a_simulated_containment() -> None:
    """In a shadow run the whole lifecycle is shown: the simulated isolation is simulated undone."""
    _, _, sent = recover(ISOLATED_IN_SHADOW)
    assert sent == [("soc-deisolate-endpoint", "12")]
    assert marked == [True]


def test_recovery_of_a_live_containment_is_not_held_to_shadow() -> None:
    """A host isolated for real is the one recovery may bring back for real."""
    _, _, sent = recover({"containment": [{"action": "soc-isolate-endpoint", "target": "ws-01",
                                           "status": "executed"}]})
    assert sent and marked == [False]


def test_recovery_of_something_never_contained_is_not_needed() -> None:
    """Nothing isolated this host, so there is nothing to bring back."""
    rows, _, sent = recover({"containment": [{"action": "soc-isolate-endpoint", "target": "dc-01",
                                              "status": "shadow"}]})
    assert sent == []
    assert rows[0]["status"] == "not_needed" and "ws-01" in rows[0]["reason"]


def test_recovery_waits_until_eradication_on_the_same_target_is_done() -> None:
    """A host comes back only once it is clean; a gap in its eradication holds it and says why."""
    rows, outstanding, sent = recover({**ISOLATED_IN_SHADOW, "eradication": [
        {"action": "soc-delete-file", "target": "ws-01", "status": "contract_gap"}]})
    assert sent == []
    assert rows[0]["status"] == "waiting" and "soc-delete-file" in rows[0]["reason"]
    assert outstanding == 1


def test_an_eradication_gap_on_another_target_does_not_hold_recovery() -> None:
    """Only this target's eradication holds this target's recovery."""
    _, _, sent = recover({**ISOLATED_IN_SHADOW, "eradication": [
        {"action": "soc-delete-file", "target": "dc-01", "status": "contract_gap"},
        {"action": "soc-delete-file", "target": "ws-01", "status": "shadow"}]})
    assert sent


def test_without_the_policy_settings_recovery_runs_as_before() -> None:
    """Tenants whose policy sets neither flag keep today's behaviour."""
    _, _, sent = recover({"eradication": [{"action": "soc-delete-file", "target": "ws-01",
                                           "status": "contract_gap"}]}, policy=POLICY)
    assert sent and marked == [False]


def test_a_recovery_step_that_reverses_nothing_is_not_held() -> None:
    """Restoring from backup undoes no containment action, so neither flag applies to it."""
    _, _, sent = run("recovery", [step(1, "soc-restore-file", "h1", refs=("12",))],
                     {"soc-restore-file": SHADOW}, policy=RECOVERY, actions=REVERSIBLE, done_before={})
    assert sent


def test_contained_records_whether_each_action_ran_live_or_only_in_shadow() -> None:
    """Executed is live; shadow, a wrapper duplicate and a legacy dispatch only show it happened; gaps do not count."""
    results = [{"action": "soc-isolate-endpoint", "target": "ws-01", "status": "executed"},
               {"action": "soc-isolate-endpoint", "target": "dc-01", "status": "shadow"},
               {"action": "soc-disable-user", "target": "bob", "status": "done"},
               {"action": "soc-disable-user", "target": "eve", "status": "contract_gap"}]
    finished = {("soc-disable-user", "frieda", "12"): {"status": "executed"},
                ("soc-isolate-endpoint", "kh-01", "13"): {"status": "dispatched"}}
    assert cr.contained(results, finished) == {("soc-isolate-endpoint", "ws-01"): "live",
                                               ("soc-isolate-endpoint", "dc-01"): "shadow",
                                               ("soc-disable-user", "bob"): "shadow",
                                               ("soc-disable-user", "frieda"): "live",
                                               ("soc-isolate-endpoint", "kh-01"): "shadow"}


FLOOR = {"phases": {**POLICY["phases"],
                    "containment": {**POLICY["phases"]["containment"], "min_verdict": "malicious",
                                    "min_confidence": "medium", "max_actions_per_case": 2}}}
ISOLATE = [step(1, "soc-isolate-endpoint", "h1", refs=("12",))]


@pytest.mark.parametrize(("verdict", "confidence", "why"), [
    ("suspicious", "high", "verdict suspicious"),
    ("benign", "high", "verdict benign"),
    ("", "high", "verdict missing"),
    ("malicious", "low", "confidence low"),
    ("malicious", "", "confidence missing"),
])
def test_containment_below_the_policy_floor_is_never_sent(verdict: str, confidence: str, why: str) -> None:
    """A case the analysis did not call malicious at medium confidence or better contains nothing."""
    rows, _, sent = run("containment", ISOLATE, {"soc-isolate-endpoint": SHADOW},
                        policy=FLOOR, verdict=verdict, confidence=confidence)
    assert sent == []
    assert rows[0]["status"] == "policy_blocked" and why in rows[0]["reason"]
    assert [p["action_status"] for p in posted] == ["policy_blocked"]


def test_containment_at_the_floor_is_sent() -> None:
    """Malicious at medium confidence clears a malicious / medium floor."""
    _, _, sent = run("containment", ISOLATE, {"soc-isolate-endpoint": SHADOW},
                     policy=FLOOR, verdict="Malicious", confidence="medium")
    assert sent == [("soc-isolate-endpoint", "12")]


def test_containment_past_the_per_case_cap_is_not_sent() -> None:
    """Only the first max_actions_per_case steps, in plan order, are sent; the rest are reported."""
    plan = [step(1, "soc-isolate-endpoint", "h1", refs=("12",)),
            step(2, "soc-disable-user", "u1", refs=("12",)),
            step(3, "soc-isolate-endpoint", "h1", refs=("11",))]
    rows, _, sent = run("containment", plan, {"soc-isolate-endpoint": SHADOW, "soc-disable-user": SHADOW},
                        policy=FLOOR)
    assert [a for a, _ in sent] == ["soc-isolate-endpoint", "soc-disable-user"]
    assert rows[2]["status"] == "policy_blocked" and "cap of 2" in rows[2]["reason"]


def test_the_floor_holds_containment_only() -> None:
    """Eradication and recovery are directions; the containment floor does not block them."""
    _, _, sent = run("eradication", [step(1, "soc-isolate-endpoint", "h1", refs=("12",))],
                     {"soc-isolate-endpoint": SHADOW}, policy=FLOOR, verdict="suspicious")
    assert sent


def test_a_policy_without_a_floor_contains_as_before() -> None:
    """Tenants whose policy sets no floor or cap keep today's behaviour."""
    _, _, sent = run("containment", ISOLATE, {"soc-isolate-endpoint": SHADOW}, verdict="suspicious")
    assert sent


def test_an_unknown_floor_value_fails_closed() -> None:
    """A floor the code cannot read blocks containment rather than letting everything through."""
    odd = {"phases": {**POLICY["phases"],
                      "containment": {**POLICY["phases"]["containment"], "min_verdict": "very_bad"}}}
    rows, _, sent = run("containment", ISOLATE, {"soc-isolate-endpoint": SHADOW}, policy=odd)
    assert sent == [] and "very_bad" in rows[0]["reason"]


def test_a_step_reached_after_the_time_budget_waits_for_the_next_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    """Out of time, a step is not sent; it is held, not reported done, so the phase stays in progress."""
    monkeypatch.setattr(cr, "out_of_time", lambda: True)
    rows, outstanding, sent = run("containment", ISOLATE, {"soc-isolate-endpoint": SHADOW})
    assert sent == []
    assert rows[0]["status"] == "waiting" and "time budget" in rows[0]["reason"]
    assert outstanding == 1
    assert cr.phase_state(rows, outstanding) == "in_progress"


def test_no_new_case_is_started_after_the_time_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """The run stops starting cases once its time is used up and says how many wait for the next pass."""
    clock = iter([False, True, True, True])
    monkeypatch.setattr(cr, "out_of_time", lambda: next(clock))
    out = _main(monkeypatch, ["1", "2", "3"], {"1", "2", "3"})
    text = out["readable_output"]
    assert "worked 1" in text and "2 left for the next pass" in text
    assert "time budget" in text


def test_the_time_budget_starts_when_the_run_starts(monkeypatch: pytest.MonkeyPatch) -> None:
    """A fresh run has its whole budget; one past its deadline is out of time."""
    cr.start_clock(240)
    assert not cr.out_of_time()
    cr.start_clock(0)
    assert cr.out_of_time()
    cr.start_clock(cr.TIME_BUDGET_SECONDS)


APPENDED = load_json(os.path.join(HERE, "..", "SOCFWDisplayCaseResponse", "test_data_case_context_appended.json"))


def test_run_in_the_case_reads_its_own_context(monkeypatch: pytest.MonkeyPatch) -> None:
    """getContext called from inside the case returns nothing parseable; the case's own context is right there."""
    monkeypatch.setattr(cr.demisto, "investigation", lambda: {"id": "INCIDENT-52870"}, raising=False)
    monkeypatch.setattr(cr.demisto, "context", lambda: APPENDED, raising=False)
    monkeypatch.setattr(cr, "get_context", lambda inv: (_ for _ in ()).throw(ValueError("Expecting value")))
    contract, err = REAL_READ_CONTRACT("52870")
    assert err is None
    assert [s["why"] for s in contract["containment"]] == ["newest plan"]
    assert contract["verify_by_human"] == ["newest check"]


def test_an_appended_tree_reads_the_newest_phase_record(monkeypatch: pytest.MonkeyPatch) -> None:
    """An appended tree reads the newest phase record."""
    monkeypatch.setattr(cr.demisto, "investigation", lambda: {"id": "1"}, raising=False)
    monkeypatch.setattr(cr, "get_context", lambda inv: APPENDED)
    contract, err = REAL_READ_CONTRACT("52870")
    assert contract["recorded"]["containment"] == ["middle story"]
    assert contract["last"]["containment"][("soc-disable-user", "sam.rivers@example.com")][0] == "policy_blocked"


def test_a_phase_clear_inside_the_case_leaves_no_war_room_entry(monkeypatch: pytest.MonkeyPatch) -> None:
    """From the case button the driver is already in the case; a posted !DeleteContext shows in its War Room."""
    posted, called = [], []
    monkeypatch.setattr(cr.demisto, "investigation", lambda: {"id": "INCIDENT-52949"}, raising=False)
    monkeypatch.setattr(cr.demisto, "executeCommand", lambda name, args: called.append((name, args)) or [{}],
                        raising=False)
    monkeypatch.setattr(cr, "api", lambda uri, body: posted.append(body))
    cr.clear_phase("52949", "containment")
    assert posted == [] and called == [("DeleteContext", {"key": "SOCFramework.Containment"})]


def test_a_phase_clear_from_the_job_still_runs_in_the_case(monkeypatch: pytest.MonkeyPatch) -> None:
    """A phase clear from the job still runs in the case."""
    posted = []
    monkeypatch.setattr(cr.demisto, "investigation", lambda: {"id": "1518580"}, raising=False)
    monkeypatch.setattr(cr, "api", lambda uri, body: posted.append(body))
    cr.clear_phase("52949", "containment")
    assert posted == [{"investigationId": "INCIDENT-52949", "data": "!DeleteContext key=SOCFramework.Containment"}]


def test_a_contract_gap_from_the_last_pass_is_reported_not_sent_or_posted_again():
    """An argument the issue could not fill last pass is not sent again: each send wrote the row again."""
    reason = "unresolved arguments: SOCFramework.Artifacts.FilePath"
    rows, _, sent = run("eradication", [step(1, "soc-delete-file", "h1")], {"soc-delete-file": SHADOW},
                        finished={("soc-delete-file", "ws-01", "11"): {"status": "contract_gap", "reason": reason}},
                        last={("soc-delete-file", "ws-01"): ("contract_gap", reason)})
    assert sent == [] and posted == []
    assert rows[0]["status"] == "contract_gap" and rows[0]["reason"] == reason


def test_no_integration_from_the_last_pass_is_reported_not_sent_again():
    """A capability with no enabled integration last pass is not sent again."""
    reason = "no enabled integration for this capability"
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1")], {"soc-isolate-endpoint": SHADOW},
                        finished={("soc-isolate-endpoint", "ws-01", "12"):
                                  {"status": "integration_unavailable", "reason": reason}})
    assert sent == [] and rows[0]["status"] == "integration_unavailable"


def test_retry_sends_a_reported_step_again():
    """With retry (respond_with changed, or the case button) a reported step goes to the executor again."""
    rows, _, sent = run("containment", [step(1, "soc-isolate-endpoint", "h1")], {"soc-isolate-endpoint": SHADOW},
                        finished={("soc-isolate-endpoint", "ws-01", "12"):
                                  {"status": "skipped", "reason": "no implementation for source vendor"}},
                        retry=True)
    assert sent == [("soc-isolate-endpoint", "12")] and rows[0]["status"] == "shadow"


def test_a_changed_respond_with_sends_reported_steps_again_and_records_the_routing():
    """Naming a product can make a skipped step runnable, so the change re-sends it once and is recorded."""
    finished = {"containment": {("soc-isolate-endpoint", "ws-01", "12"):
                                {"status": "skipped", "reason": "no implementation for source vendor"}}}
    routing = '{"endpoint": {"default": "Cortex Core - IR"}}'
    writes, _, raw = _respond_once([], [], finished=finished, routing_now=routing)
    assert SENT == ["soc-isolate-endpoint"] and writes == ["containment"]
    assert raw[0][1]["Execution"]["routing"] == routing


def test_an_unchanged_respond_with_leaves_reported_steps_alone():
    """The same routing as the record: the skip is carried forward and nothing is sent."""
    finished = {"containment": {("soc-isolate-endpoint", "ws-01", "12"):
                                {"status": "skipped", "reason": "no implementation for source vendor"}}}
    routing = '{"endpoint": {"default": "Cortex Core - IR"}}'
    _respond_once([], [], finished=finished, recorded_routing=routing, routing_now=routing)
    assert SENT == []


def test_routing_reads_the_respond_with_section(monkeypatch):
    """The routing text is the respond_with section; nothing named reads as an empty string."""
    lists = {"SOCFWTenantConfig": {"respond_with": {"identity": "Active Directory Query v2"}}}
    monkeypatch.setattr(cr, "get_list", lambda name: lists.get(name, {}))
    monkeypatch.setattr(cr, "routing", REAL_ROUTING)
    assert cr.routing() == '{"identity": "Active Directory Query v2"}'
    lists["SOCFWTenantConfig"] = {"respond_with": {}}
    assert cr.routing() == ""
    lists.pop("SOCFWTenantConfig")
    assert cr.routing() == ""


def test_one_case_given_as_the_argument_is_worked(monkeypatch):
    """cases=52950 parses as a number; it is one case, not a crash."""
    out = _main(monkeypatch, [], {"52950"}, args={"cases": "52950"})
    assert "case 52950" in out["readable_output"] and "worked 1" in out["readable_output"]
