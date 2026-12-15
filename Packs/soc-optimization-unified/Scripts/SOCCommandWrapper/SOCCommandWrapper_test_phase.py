"""
SOCCommandWrapper_test_phase.py

Every command row says which phase its action belongs to.

A playbook names the phase when it calls the wrapper. The analyst's button
names none, so its rows had an empty phase and every query that counts
containment, eradication or recovery by phase left them out.

  caller names no phase, action has one  -> the action's own phase  (the fix)
  caller names a phase                   -> the caller's phase      (unchanged)
  neither names one                      -> no phase                (unchanged)

Run: pytest Scripts/SOCCommandWrapper/SOCCommandWrapper_test_phase.py -v
"""

import json

from SOCCommandWrapper_test import load_script
from SOCCommandWrapper_test_dispatch import BLOCK_DOMAIN_TWO_VENDORS, _args, _ctx
from SOCCommandWrapper_test_no_instance import _dataset_rows, _lists


def _rows(action_phase: str | None, caller_phase: str | None) -> list:
    """The dataset rows from one shadowed run of soc-block-domain."""
    action_map = json.loads(json.dumps(BLOCK_DOMAIN_TWO_VENDORS))
    action_map["soc-block-domain"]["shadow_mode"] = True
    if action_phase:
        action_map["soc-block-domain"]["phase"] = action_phase
    script, demisto = load_script()
    demisto._args = _args()
    if caller_phase:
        demisto._args["Phase"] = caller_phase
    demisto._context = _ctx("evil.example")
    demisto._command_responses = {
        "getList": _lists(action_map),
        "getIssues": [{"Contents": {"data": [{"id": "100"}]}}],
        "socfw-post-to-dataset": [{"Type": 1, "Contents": "ok"}],
    }
    script.main()
    rows = _dataset_rows(demisto)
    assert len(rows) == len(action_map["soc-block-domain"]["responses"]), "one row per vendor"
    return rows


def test_a_row_takes_the_actions_own_phase_when_the_caller_names_none() -> None:
    """The analyst's button names no phase; its rows say the action's."""
    assert [row.get("phase") for row in _rows("containment", None)] == ["containment", "containment"]


def test_the_callers_phase_still_wins() -> None:
    """A playbook that names the phase keeps the row it had before."""
    assert [row.get("phase") for row in _rows("containment", "Eradication")] == ["Eradication", "Eradication"]


def test_no_phase_anywhere_leaves_the_row_without_one() -> None:
    """An action with no phase in the actions list is not given one."""
    assert all(row.get("phase") in (None, "") for row in _rows(None, None))
