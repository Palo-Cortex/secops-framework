"""SOCFWAssessmentDecisions runs the five post-assessment scripts the AI entry
playbook used to run as separate tasks: same order, same arguments, every entry
posted again, and a failure in one step does not stop the next.

Run: pytest Scripts/SOCFWAssessmentDecisions/SOCFWAssessmentDecisions_test.py -v
"""
import sys
import types

sys.modules.setdefault("demistomock", types.ModuleType("demistomock"))
if "CommonServerPython" not in sys.modules or not hasattr(sys.modules["CommonServerPython"], "formats"):
    csp = types.ModuleType("CommonServerPython")
    csp.entryTypes = {"note": 1, "error": 4}
    csp.formats = {"text": "text", "markdown": "markdown"}
    csp.return_results = lambda *a, **k: None
    sys.modules["CommonServerPython"] = csp
_csp = sys.modules["CommonServerPython"]
if not hasattr(_csp, "DemistoException"):
    _csp.DemistoException = type("DemistoException", (Exception,), {})

import SOCFWAssessmentDecisions as m  # noqa: E402

ORDER = ["SOCFWPromoteAssessment", "SOCFWRenderAssessment", "SOCFWEmergencyResponse",
         "SOCFWElevateCase", "SOCFWCloseDecision"]


def note(text, ctx=None):
    e = {"Type": 1, "ContentsFormat": "markdown", "Contents": text, "HumanReadable": text}
    if ctx:
        e["EntryContext"] = ctx
    return e


def test_runs_the_five_scripts_in_the_old_task_order_with_the_old_arguments():
    calls = []
    m.run_steps(lambda s, a: calls.append((s, a)) or [note(s)])
    assert [s for s, _ in calls] == ORDER
    args = dict(calls)
    assert args["SOCFWPromoteAssessment"] == {"phase": "Assessment", "promote": "true",
                                              "source_key": "Assessment.AI", "target_namespace": "Assessment"}
    assert args["SOCFWRenderAssessment"] == {"source_key": "Assessment.AI"}
    assert args["SOCFWEmergencyResponse"] == {"source_key": "Assessment.AI"}
    assert args["SOCFWElevateCase"] == {"actor": "automation", "source_key": "Assessment.AI"}
    assert args["SOCFWCloseDecision"] == {}


def test_every_entry_but_promotes_is_posted_in_order_without_its_context():
    entries, failed = m.run_steps(lambda s, a: [note(s + " one", {"X": 1}), note(s + " two")])
    assert [e["Contents"] for e in entries] == [f"{s} {n}" for s in ORDER[1:] for n in ("one", "two")]
    assert not any("EntryContext" in e for e in entries)
    assert failed == []


def test_an_error_entry_is_posted_and_the_rest_still_run():
    def execute(script, args):
        if script == "SOCFWEmergencyResponse":
            return [{"Type": 4, "ContentsFormat": "text", "Contents": "list unreadable"}]
        return [note(script)]
    entries, failed = m.run_steps(execute)
    assert failed == ["SOCFWEmergencyResponse"]
    assert [e["Contents"] for e in entries][-2:] == ["SOCFWElevateCase", "SOCFWCloseDecision"]
    assert any(e["Type"] == 4 and e["Contents"] == "list unreadable" for e in entries)


def test_an_exception_becomes_an_error_entry_and_the_rest_still_run():
    def execute(script, args):
        if script == "SOCFWPromoteAssessment":
            raise RuntimeError("boom")
        return [note(script)]
    entries, failed = m.run_steps(execute)
    assert failed == ["SOCFWPromoteAssessment"]
    assert entries[0]["Type"] == 4 and "boom" in entries[0]["Contents"]
    assert [e["Contents"] for e in entries[1:]] == ORDER[1:]


def test_promote_stays_quiet_unless_it_fails():
    def execute(script, args):
        if script == "SOCFWPromoteAssessment":
            return [note("promoted"), {"Type": 4, "ContentsFormat": "text", "Contents": "bad json"}]
        return [note(script)]
    entries, failed = m.run_steps(execute)
    assert "promoted" not in [e["Contents"] for e in entries]
    assert entries[0]["Contents"] == "bad json" and failed == ["SOCFWPromoteAssessment"]


def test_a_step_with_no_entries_is_fine():
    entries, failed = m.run_steps(lambda s, a: None)
    assert entries == [] and failed == []



# ── single-issue case note ───────────────────────────────────────────────────

def _get(obj: object, path: str) -> object:
    """demisto.get: walk a dotted path through dicts."""
    for part in path.split("."):
        obj = obj.get(part) if isinstance(obj, dict) else None
    return obj


m.demisto.get = _get


class Tenant:
    """The core-api-post calls the case note makes, answered as a tenant does."""

    def __init__(self, issues: int = 1, entries: tuple = (), fail: tuple = ()) -> None:
        """A case of `issues` issues whose War Room holds `entries`; uris in `fail` answer with an error."""
        self.issues, self.entries, self.fail = issues, list(entries), set(fail)
        self.calls = []

    def __call__(self, command: str, args: dict) -> list:
        """Answer one core-api-post call."""
        import json as _json
        uri, body = args["uri"], _json.loads(args["body"])
        self.calls.append((uri, body))
        if any(uri.endswith(f) for f in self.fail):
            return [{"Type": 4, "Contents": "refused"}]
        if uri.endswith("get_incidents/"):
            return [{"Type": 1, "Contents": {"response": {"reply": {"incidents": [{"alert_count": self.issues}]}}}}]
        if "/investigation/" in uri:
            return [{"Type": 1, "Contents": {"response": {"entries": self.entries}}}]
        if uri.endswith("/entry"):
            return [{"Type": 1, "Contents": {"response": {"id": "e1@INCIDENT-77"}}}]
        return [{"Type": 1, "Contents": {"response": {}}}]

    def sent(self, suffix: str) -> list:
        """The bodies sent to uris ending in suffix."""
        return [b for u, b in self.calls if u.endswith(suffix)]


ISSUE = {"id": "9001", "parentXDRIncident": "INCIDENT-77"}


def test_a_single_issue_case_gets_the_assessment_as_a_tagged_note() -> None:
    """A case holding only this issue gets the rendered assessment, the tag and the note mark, and no link."""
    t = Tenant(issues=1)
    out = m.case_note("🟠 ISSUE 9001 — SUSPICIOUS", ISSUE, execute=t)
    assert out == "case note on case 77"
    entry = t.sent("/entry")[0]
    assert entry["investigationId"] == "INCIDENT-77" and entry["markdown"] is True
    assert "issue 9001 " in entry["data"] and "🟠 ISSUE 9001" in entry["data"]
    # demistoUrls() gives a case page carrying the issue id, not the issue, so no link is posted.
    assert "](" not in entry["data"]
    assert t.sent("/entry/tags")[0]["tags"] == [m.CASE_NOTE_TAG]
    assert t.sent("/entry/note")[0] == {"id": "e1@INCIDENT-77", "investigationId": "INCIDENT-77", "data": "true"}


def test_a_case_with_more_issues_is_left_to_case_analysis() -> None:
    """Case analysis covers a case of several issues, so nothing is posted."""
    t = Tenant(issues=3)
    assert "has 3 issues" in m.case_note("x", ISSUE, execute=t)
    assert not t.sent("/entry")


def test_an_issue_without_a_case_posts_nothing() -> None:
    """An issue not yet grouped into a case makes no calls."""
    t = Tenant()
    assert "no case yet" in m.case_note("x", {"id": "9001"}, execute=t)
    assert t.calls == []


def test_a_rerun_does_not_post_twice() -> None:
    """The tag and the issue id already on the case mean a rerun posts nothing."""
    t = Tenant(entries=[{"tags": [m.CASE_NOTE_TAG], "contents": "📋 the assessment of issue 9001 stands"}])
    assert "already on case 77" in m.case_note("x", ISSUE, execute=t)
    assert not t.sent("/entry")


def test_a_refused_note_mark_is_reported_not_raised() -> None:
    """The entry is written; a refused note mark is reported in the outcome line."""
    t = Tenant(fail=("/entry/note",))
    out = m.case_note("x", ISSUE, execute=t)
    assert out.startswith("case note on case 77: written, but not marked as a note")


def test_a_failed_case_read_never_fails_the_playbook() -> None:
    """A failed case read becomes an outcome line, never an exception."""
    t = Tenant(fail=("get_incidents/",))
    assert "not written to case 77" in m.case_note("x", ISSUE, execute=t)


def test_the_render_steps_markdown_is_kept_for_the_case_note() -> None:
    """Only the render step's markdown is kept for the case note."""
    rendered = []
    m.run_steps(lambda s, a: [note(s + " text")], rendered)
    assert rendered == ["SOCFWRenderAssessment text"]


def test_a_render_returned_as_command_results_is_kept_for_the_case_note() -> None:
    """
    Given the render step's entry as the tenant returns it: readable_output in HumanReadable, no text in Contents
    When the steps run
    Then the markdown is still kept for the case note (on deathstar it was lost and the note skipped)
    """
    rendered = []
    entry = {"Type": 1, "ContentsFormat": "markdown", "Contents": None,
             "HumanReadable": "🔴 **ASSESSMENT** — MALICIOUS"}
    m.run_steps(lambda s, a: [entry] if s == "SOCFWRenderAssessment" else [], rendered)
    assert rendered == ["🔴 **ASSESSMENT** — MALICIOUS"]


def test_the_note_main_posts_carries_the_assessment_and_no_link(monkeypatch) -> None:  # noqa: ANN001
    """
    Given demistoUrls() answering with a case page that carries the issue id, as it does on the tenant
    When the playbook step runs on a single-issue case
    Then the case note holds the rendered assessment and no link
    """
    tenant = Tenant(issues=1)

    def execute(command: str, args: dict) -> list:
        if command == "core-api-post":
            return tenant(command, args)
        if command == "SOCFWRenderAssessment":
            return [{"Type": 1, "Contents": None, "HumanReadable": "🔴 **ASSESSMENT** — MALICIOUS"}]
        return []

    monkeypatch.setattr(m.demisto, "executeCommand", execute, raising=False)
    monkeypatch.setattr(m.demisto, "incident", lambda: ISSUE, raising=False)
    monkeypatch.setattr(m.demisto, "demistoUrls",
                        lambda: {"investigation": "https://t/case/alerts_and_insights?caseId=9001"}, raising=False)
    monkeypatch.setattr(m.demisto, "error", lambda *a: None, raising=False)
    monkeypatch.setattr(m, "return_results", lambda *a: None, raising=False)
    m.main()
    data = tenant.sent("/entry")[0]["data"]
    assert "🔴 **ASSESSMENT** — MALICIOUS" in data
    assert "caseId=9001" not in data and "](" not in data
