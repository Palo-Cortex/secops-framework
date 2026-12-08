"""
SOCFWRunLifecycle_test.py

The Run lifecycle button starts the tenant's lifecycle entry playbook on the
issue it is clicked on. Which playbook is configuration, not code: the
"Lifecycle" section of SOCOptimizationConfig_V3 names it, and a tenant whose
list predates that section gets the shipped entry point.

Run: pytest Scripts/SOCFWRunLifecycle/SOCFWRunLifecycle_test.py -v
"""
import json
import os
import sys
import types

import pytest

HERE = os.path.dirname(__file__)

demisto = types.ModuleType("demistomock")
demisto.debug = lambda *a, **k: None
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.CommandResults = lambda **k: k


class ScriptError(Exception):
    """Stands in for return_error, which ends the script on the tenant."""


def _return_error(message: str, *_a: object, **_k: object) -> None:
    raise ScriptError(message)


csp.return_error = _return_error
csp.return_results = lambda *a, **k: None
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWRunLifecycle as rl  # noqa: E402, N813

ERROR_ENTRY = 4
NOT_FOUND = [{"Type": ERROR_ENTRY, "Contents": "Item not found (8)"}]


def run(config: object = None, issue_playbook: str = "", set_result: list | None = None) -> dict:
    """Click the button once; return the commands it ran and what it printed."""
    calls, printed = [], []

    def execute(command: str, args: dict) -> list:
        calls.append((command, args))
        if command == "getList":
            if config is None:
                return NOT_FOUND
            return [{"Type": 1, "Contents": json.dumps(config)}]
        if command == "setPlaybook":
            return set_result if set_result is not None else [{"Type": 1, "Contents": "done"}]
        raise AssertionError("unexpected command " + command)

    demisto.executeCommand = execute
    demisto.incident = lambda: {"id": "1", "playbookId": issue_playbook}
    rl.return_results = printed.append
    rl.main()
    return {"calls": calls, "printed": printed}


def started(result: dict) -> list:
    """The playbook names setPlaybook was called with."""
    return [a["name"] for c, a in result["calls"] if c == "setPlaybook"]


# ── which playbook ────────────────────────────────────────────────────────────

def test_the_configured_lifecycle_playbook_is_started() -> None:
    """A tenant on another lifecycle changes the config value, not the button."""
    out = run({"Lifecycle": {"playbook": "EP_Fred_IR"}})
    assert started(out) == ["EP_Fred_IR"]


def test_a_config_list_without_a_lifecycle_section_starts_the_shipped_entry_point() -> None:
    """Existing tenants need no list change for the button to work."""
    assert started(run({"ShadowMode": {"enabled": True}})) == ["EP_IR_NIST - AI"]


def test_a_missing_config_list_starts_the_shipped_entry_point() -> None:
    """The list not existing at all is not a reason to do nothing."""
    assert started(run(None)) == ["EP_IR_NIST - AI"]


def test_a_blank_playbook_value_starts_the_shipped_entry_point() -> None:
    """An emptied value reads as unset, never as a playbook named ''."""
    assert started(run({"Lifecycle": {"playbook": "  "}})) == ["EP_IR_NIST - AI"]


# ── what the analyst sees ─────────────────────────────────────────────────────

def test_the_analyst_is_told_what_started_and_to_refresh() -> None:
    """The layout only changes on refresh, so say so."""
    text = run({"Lifecycle": {"playbook": "EP_Fred_IR"}})["printed"][0]["readable_output"]
    assert "EP_Fred_IR" in text and "refresh" in text.lower()


def test_an_issue_already_on_the_lifecycle_is_not_restarted() -> None:
    """A second click must not run every enrichment and AI call again."""
    out = run({"Lifecycle": {"playbook": "EP_IR_NIST - AI"}}, issue_playbook="EP_IR_NIST - AI")
    assert started(out) == []
    assert "already" in out["printed"][0]["readable_output"]


def test_a_playbook_the_tenant_does_not_have_is_an_error_that_names_it() -> None:
    """A wrong config value must not look like success."""
    failed = [{"Type": ERROR_ENTRY, "Contents": "playbook not found"}]
    with pytest.raises(ScriptError, match="EP_Fred_IR"):
        run({"Lifecycle": {"playbook": "EP_Fred_IR"}}, set_result=failed)
