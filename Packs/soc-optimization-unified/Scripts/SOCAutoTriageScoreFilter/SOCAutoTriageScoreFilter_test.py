"""
SOCAutoTriageScoreFilter_test.py

Where the score threshold and age window come from (the JOB's argument or the
tenant's SOCFWTenantConfig 'triage' override), and that a whole run honours
them: a tenant threshold beats the JOB's, 'off' drops the score gate but never
the starred, status or age guards, and an unusable value closes nothing.

Run: pytest Scripts/SOCAutoTriageScoreFilter/SOCAutoTriageScoreFilter_test.py -v
"""

import importlib
import json
import os
import sys
import time
import types

import pytest

HERE = os.path.dirname(__file__)
HOUR_MS = 3600 * 1000


class Results:
    def __init__(self, readable_output=None, outputs_prefix=None, outputs=None, **kw):
        self.readable_output, self.outputs_prefix, self.outputs = readable_output, outputs_prefix, outputs


class Fake:
    """getList for SOCFWTenantConfig, one get_incidents page, closes and dataset rows."""

    def __init__(self, tenant_config=None, cases=(), ai_flagged=(), xql_status="SUCCESS",  # noqa: ANN001
                 time_map=None, failing_closes=()):
        """A tenant with an optional SOCFWTenantConfig and time map, one page of cases and the AI verdicts."""
        self.tenant_config = tenant_config
        self.time_map, self.failing_closes = time_map, set(failing_closes)
        self.cases = list(cases)
        self.ai_flagged, self.xql_status = list(ai_flagged), xql_status
        self.closed, self.rows = [], []

    def raw(self, command, args):  # noqa: ANN001, ANN201
        """Answer demisto.executeCommand: getList for the tenant config or the time map."""
        if command == "getList":
            name = args["listName"]
            held = self.time_map if name == "SOCActionTimeMap_V3" else self.tenant_config
            if held is None:
                return [{"Type": 4, "Contents": f" - Item not found (8) on list [{name}] (2609)"}]
            return [{"Type": 1, "Contents": held if isinstance(held, str) else json.dumps(held)}]
        raise AssertionError(f"unexpected demisto.executeCommand {command}")

    def execute(self, command, args):  # noqa: ANN001, ANN201
        """Answer execute_command: get_incidents, the verdict XQL, closes and dataset rows."""
        if command == "core-api-post":
            body = json.loads(args["body"])["request_data"]
            if args["uri"].endswith("get_incidents"):
                page = self.cases[body["search_from"]:body["search_to"]]
                return [{"response": {"reply": {"incidents": page}}}]
            if args["uri"].endswith("start_xql_query"):
                assert "case_analysis" in body["query"]
                return [{"response": {"reply": "q1"}}]
            if args["uri"].endswith("get_query_results"):
                return [{"response": {"reply": {"status": self.xql_status,
                                                "results": {"data": self.ai_flagged}}}}]
            if body["incident_id"] in self.failing_closes:
                raise RuntimeError("update_incident refused")
            self.closed.append(body["incident_id"])
            return [{"response": {"reply": True}}]
        if command == "socfw-post-to-dataset":
            self.rows += json.loads(args["JSON"])
            return [{"Contents": "ok"}]
        raise AssertionError(f"unexpected execute_command {command}")


def load(fake, args):
    out, errors = [], []

    def get(obj, path):
        for part in path.split("."):
            obj = obj.get(part) if isinstance(obj, dict) else None
        return obj

    demisto = types.ModuleType("demistomock")
    demisto.args = lambda: args
    demisto.executeCommand = fake.raw
    demisto.debug = lambda *a, **k: None
    demisto.get = get
    csp = types.ModuleType("CommonServerPython")
    csp.CommandResults = Results
    csp.return_results = out.append

    def return_error(msg):
        errors.append(msg)
        raise SystemExit(msg)

    csp.return_error = return_error
    csp.execute_command = lambda c, a: fake.execute(c, a)[0]
    sys.modules["demistomock"], sys.modules["CommonServerPython"] = demisto, csp
    sys.path.insert(0, HERE)
    module = importlib.import_module("SOCAutoTriageScoreFilter")
    importlib.reload(module)
    return module, out, errors


def case(cid, score, age_hours=24, starred=False, status="new"):
    return {"incident_id": cid, "aggregated_score": score, "starred": starred, "status": status,
            "manual_score": None, "incident_domain": "DOMAIN_SECURITY",
            "creation_time": int(time.time() * 1000) - int(age_hours * HOUR_MS)}


def run(fake, **args):
    module, out, errors = load(fake, args)
    try:
        module.main()
    except SystemExit:
        pass
    return (out[0] if out else None), errors


# ── where the settings come from ────────────────────────────────────────────

def resolve(args, overrides):
    module, _, _ = load(Fake(), {})
    return module.resolve_settings(args, overrides)


def test_job_arguments_are_used_when_the_tenant_sets_nothing():
    assert resolve({"score_threshold": "40", "window_hours": "6"}, {}) == (
        40.0, 6.0, {"score_threshold": "argument", "window_hours": "argument"})


def test_defaults_when_nothing_is_passed():
    threshold, window, _ = resolve({}, {})
    assert (threshold, window) == (40.0, 6.0)


def test_tenant_values_win_over_the_job_arguments():
    threshold, window, sources = resolve({"score_threshold": "40", "window_hours": "6"},
                                         {"score_threshold": 100, "window_hours": 12})
    assert (threshold, window) == (100.0, 12.0)
    assert sources == {"score_threshold": "SOCFWTenantConfig", "window_hours": "SOCFWTenantConfig"}


def test_one_tenant_value_leaves_the_other_to_the_job():
    threshold, window, sources = resolve({"score_threshold": "40", "window_hours": "6"}, {"window_hours": 2})
    assert (threshold, window) == (40.0, 2.0)
    assert sources["score_threshold"] == "argument"


def test_off_means_no_score_gate():
    threshold, _, _ = resolve({"score_threshold": "40"}, {"score_threshold": "off"})
    assert threshold is None


@pytest.mark.parametrize("args, overrides", [
    ({}, {"score_threshold": "high"}),
    ({}, {"window_hours": 0}),
    ({"window_hours": "-1"}, {}),
    ({"score_threshold": "abc"}, {}),
])
def test_unusable_values_are_refused(args, overrides):
    with pytest.raises(ValueError):
        resolve(args, overrides)


@pytest.mark.parametrize("config", [None, "not json", {"triage": "100"}, {"Zscaler": {"using": "z"}}])
def test_missing_or_unusable_tenant_list_means_no_overrides(config):
    module, _, _ = load(Fake(tenant_config=config), {})
    assert module.tenant_triage() == {}


def test_tenant_list_triage_section_is_read():
    module, _, _ = load(Fake(tenant_config={"triage": {"score_threshold": 100}}), {})
    assert module.tenant_triage() == {"score_threshold": 100}


# ── a whole run ──────────────────────────────────────────────────────────────

CASES = [case("1", 20), case("2", 80), case("3", 100), case("4", 10, starred=True),
         case("5", 10, status="under_investigation"), case("6", 10, age_hours=2), case("7", None)]


def test_job_threshold_closes_only_low_scores():
    f = Fake(cases=CASES)
    r, errors = run(f, score_threshold="40", window_hours="6")
    assert not errors and f.closed == ["1"]
    assert r.outputs["settings_from"]["score_threshold"] == "argument"


def test_tenant_threshold_100_beats_the_job_40():
    f = Fake(tenant_config={"triage": {"score_threshold": 100}}, cases=CASES)
    r, _ = run(f, score_threshold="40", window_hours="6")
    assert f.closed == ["1", "2", "3"]
    assert r.outputs["score_threshold"] == 100.0
    assert "threshold: 100.0 (SOCFWTenantConfig)" in r.readable_output


def test_off_closes_any_score_but_keeps_starred_status_and_age_guards():
    f = Fake(tenant_config={"triage": {"score_threshold": "off"}}, cases=CASES)
    r, _ = run(f, score_threshold="40", window_hours="6")
    assert f.closed == ["1", "2", "3", "7"]       # 7 has no score: closable only with the score off
    assert r.outputs["score_threshold"] == "off"
    reasons = {s["incident_id"]: s["reason"] for s in r.outputs["skipped_incidents"]}
    assert reasons["4"].startswith("starred guard") and reasons["5"].startswith("status guard")
    assert "6" not in f.closed


def test_tenant_window_lets_younger_cases_close():
    f = Fake(tenant_config={"triage": {"window_hours": 1}}, cases=CASES)
    r, _ = run(f, score_threshold="40", window_hours="6")
    assert sorted(f.closed) == ["1", "6"]
    assert "window: 1.0h (SOCFWTenantConfig)" in r.readable_output


def test_dry_run_with_tenant_values_closes_nothing():
    f = Fake(tenant_config={"triage": {"score_threshold": 100}}, cases=CASES)
    r, _ = run(f, score_threshold="40", window_hours="6", dry_run="true")
    assert f.closed == [] and r.outputs["would_close_count"] == 3
    assert all(row["execution_mode"] == "shadow" for row in f.rows)


def test_unusable_tenant_value_closes_nothing() -> None:
    """A tenant threshold that is not a number closes nothing and names the list."""
    f = Fake(tenant_config={"triage": {"score_threshold": "lots"}}, cases=CASES)
    r, errors = run(f, score_threshold="40", window_hours="6")
    assert r is None and f.closed == []
    assert "SOCFWTenantConfig" in errors[0]


# ── the NIST IR case verdict ────────────────────────────────────────────────

FLAGGED = [{"case_id": "2", "flags": 1, "verdicts": ["suspicious"]}]
CLOSABLE_AT_100 = 3  # cases 1, 2 and 3: new, unstarred, old enough, scored


def test_a_case_the_ai_flagged_is_never_closed_at_any_threshold() -> None:
    """A flagged case is skipped with its reason even when the score would close it."""
    f = Fake(tenant_config={"triage": {"score_threshold": 100}}, cases=CASES, ai_flagged=FLAGGED)
    r, errors = run(f, score_threshold="40", window_hours="6")
    assert not errors and f.closed == ["1", "3"]
    reasons = {s["incident_id"]: s["reason"] for s in r.outputs["skipped_incidents"]}
    assert reasons["2"].startswith("AI verdict") and "suspicious" in reasons["2"]
    assert r.outputs["kept_open_for_ai_verdict"] == 1
    assert "1 kept open on an AI case verdict" in r.readable_output


def test_a_live_run_that_cannot_read_the_verdicts_closes_nothing() -> None:
    """Unreadable verdicts stop a live run before any close."""
    f = Fake(tenant_config={"triage": {"score_threshold": 100}}, cases=CASES, xql_status="FAIL")
    r, errors = run(f, score_threshold="40", window_hours="6")
    assert r is None and f.closed == []
    assert "closed nothing" in errors[0] and "FAIL" in errors[0]


def test_a_dry_run_that_cannot_read_the_verdicts_still_reports_and_says_so() -> None:
    """A dry run with unreadable verdicts still reports what would close, with a warning."""
    f = Fake(tenant_config={"triage": {"score_threshold": 100}}, cases=CASES, xql_status="FAIL")
    r, errors = run(f, score_threshold="40", window_hours="6", dry_run="true")
    assert not errors and f.closed == [] and r.outputs["would_close_count"] == CLOSABLE_AT_100
    assert "AI verdicts not checked" in r.readable_output


def test_no_flagged_cases_leaves_triage_as_it_was() -> None:
    """With no flagged cases the run closes exactly what it closed before the guard."""
    f = Fake(cases=CASES)
    run(f, score_threshold="40", window_hours="6")
    assert f.closed == ["1"]


# ── the analyst time a close is credited with ───────────────────────────────

TIME_MAP = {"id": "SOCActionTimeMap_V3", "soc-auto-triage-close": {"time_minutes": 10, "action_category": "triage"}}


def test_a_close_row_carries_the_time_map_value() -> None:
    """
    Given: a time map that values an auto-triage close at 10 minutes, category triage
    When: a live run closes a case
    Then: the case's row carries those minutes and that category, and names the command that closed it
    """
    f = Fake(cases=CASES, time_map=TIME_MAP)
    run(f, score_threshold="40", window_hours="6")
    row = f.rows[0]
    assert (row["action_time_minutes"], row["action_time_category"]) == (10, "triage")
    assert (row["vendor"], row["vendor_command"]) == ("Core REST API", "core-api-post")


def test_a_dry_run_row_carries_the_value_it_would_have_earned() -> None:
    """
    Given: the same time map
    When: a dry run reports the cases it would close
    Then: every row carries the minutes and category, as a Shadow Mode command row does
    """
    f = Fake(tenant_config={"triage": {"score_threshold": 100}}, cases=CASES, time_map=TIME_MAP)
    run(f, score_threshold="40", window_hours="6", dry_run="true")
    assert len(f.rows) == CLOSABLE_AT_100
    assert {(r["action_time_minutes"], r["action_time_category"]) for r in f.rows} == {(10, "triage")}


def test_a_tenant_value_wins_over_the_time_map() -> None:
    """
    Given: a tenant value of 4 minutes for the close, set with setValueTags, and no tenant category
    When: a live run closes a case
    Then: the row carries the tenant's minutes and the time map's category
    """
    tenant = {"value": {"soc-auto-triage-close": {"time_minutes": 4}}}
    f = Fake(tenant_config=tenant, cases=CASES, time_map=TIME_MAP)
    run(f, score_threshold="40", window_hours="6")
    assert (f.rows[0]["action_time_minutes"], f.rows[0]["action_time_category"]) == (4, "triage")


@pytest.mark.parametrize("time_map", [None, "not json", {"soc-auto-triage-close": {"time_minutes": "lots"}}])
def test_no_usable_value_records_zero_and_still_closes(time_map: object) -> None:
    """
    Given: a time map that is missing, unreadable, or holds minutes that are not a number
    When: a live run closes a case
    Then: the case is still closed and its row records 0 minutes
    """
    f = Fake(cases=CASES, time_map=time_map)
    run(f, score_threshold="40", window_hours="6")
    assert f.closed == ["1"] and f.rows[0]["action_time_minutes"] == 0


def test_a_close_that_failed_earns_no_time() -> None:
    """
    Given: a case the platform refuses to close
    When: a live run tries to close it
    Then: its row is an error and records 0 minutes
    """
    f = Fake(cases=CASES, time_map=TIME_MAP, failing_closes={"1"})
    run(f, score_threshold="40", window_hours="6")
    assert f.rows[0]["has_error"] is True and f.rows[0]["action_time_minutes"] == 0


def test_two_dry_runs_report_a_case_under_one_key() -> None:
    """
    Given: a dry run that reports the same open case every time it runs
    When: it runs twice
    Then: both rows share incident, run id and command, so the dashboards count the case once
    """
    keys = set()
    for _ in range(2):
        f = Fake(cases=CASES, time_map=TIME_MAP)
        run(f, score_threshold="40", window_hours="6", dry_run="true")
        keys.add((f.rows[0]["incident_id"], f.rows[0]["run_id"], f.rows[0]["vendor_command"]))
    assert len(keys) == 1 and all(part for part in next(iter(keys)))
