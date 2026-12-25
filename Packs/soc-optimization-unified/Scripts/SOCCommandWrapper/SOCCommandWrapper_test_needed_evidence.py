"""
SOCCommandWrapper_test_needed_evidence.py

Stop process on the Cortex agent, against the lists as they ship.

The command takes the host and the name of the process. The host alone is not
enough to act on: with no process named there is nothing to stop, and the
action must skip and say so rather than send a command with an empty name.

Run: pytest Scripts/SOCCommandWrapper/SOCCommandWrapper_test_needed_evidence.py -v
"""

import copy
import json
import os

from SOCCommandWrapper_test import load_script

_LISTS = os.path.join(os.path.dirname(__file__), "..", "..", "Lists")


def _list(name: str) -> dict:
    """A shipped list's data, as the tenant would hold it."""
    with open(os.path.join(_LISTS, name, name + "_data.json")) as handle:
        return json.load(handle)


ACTIONS = _list("SOCFrameworkActions_V3")
PRODUCT_MAP = _list("SOCProductCategoryMap_V3")
CLASS_MAP = _list("SOCActionClassMap_V3")

ACTION = "soc-kill-process"
COMMAND = "core-run-script-kill-process"
SOURCE = "ds_panw_xdr_agent"
AGENT = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
LIVE = {"shadow": {ACTION: {"analyst": False}}}


def run(process: dict, tenant: dict | None = None):
    """Run the shipped stop-process row as the analyst on an agent issue that names this process."""
    product = PRODUCT_MAP[SOURCE]
    script, demisto = load_script()
    demisto._args = {"action": ACTION, "list_name": "SOCFrameworkActions_V3",
                     "output_key": "UCTest.Executions", "Action_Actor": "analyst"}
    demisto._context = {"SOCFramework": {
        "Product": {"key": SOURCE, "category": product["category"],
                    "response": product.get("response"), "responses": product.get("responses")},
        "Artifacts": {"EndPointID": AGENT, "Endpoint": {"AgentID": AGENT}, "Process": process},
        "RunID": "run-1"}}

    def lists(args: dict) -> list:
        name = (args or {}).get("listName")
        if name == "SOCFrameworkActions_V3":
            return [{"Contents": json.dumps({ACTION: copy.deepcopy(ACTIONS[ACTION])})}]
        if name == "SOCActionClassMap_V3":
            return [{"Contents": json.dumps(CLASS_MAP)}]
        if name == "SOCFWTenantConfig" and tenant is not None:
            return [{"Contents": json.dumps(tenant)}]
        return [{"Type": 4, "Contents": f" - Item not found (8) on list [{name}] (2609)"}]

    demisto._command_responses = {
        "getList": lists,
        "getIssues": [{"Contents": {"data": [{"id": "100"}]}}],
        COMMAND: [{"Type": 1, "Contents": "ok"}],
        "socfw-post-to-dataset": [{"Type": 1, "Contents": "ok"}],
    }
    script.main()
    return demisto


def sent(demisto) -> list:
    """The arguments of each stop-process command that reached the agent."""
    return [args for command, args in demisto._commands if command == COMMAND]


def said(demisto) -> str:
    """Everything the run returned to the War Room, as one text."""
    return " ".join(str(result) for result in demisto._results)


def test_a_named_process_is_stopped_when_the_analyst_is_live():
    """
    Given an issue that names the host and the process, and the analyst taken out of shadow
    When the analyst runs stop process
    Then one command reaches the agent with that host and that process name
    """
    demisto = run({"Name": "installer.exe"}, tenant=LIVE)
    assert sent(demisto) == [{"endpoint_ids": AGENT, "process_name": "installer.exe"}]


def test_with_no_process_named_nothing_is_sent_even_when_live():
    """
    Given an issue that names the host but no process, and the analyst taken out of shadow
    When the analyst runs stop process
    Then no command reaches the agent, and the run says it skipped for want of a process name
    """
    demisto = run({}, tenant=LIVE)
    assert sent(demisto) == []
    assert "skipped" in said(demisto)
    assert "process_name" in said(demisto)


def test_with_no_process_named_the_simulation_skips_too():
    """
    Given an issue that names the host but no process, with the action in shadow as shipped
    When the analyst runs stop process
    Then the run is a skip, not a simulated command with an empty process name
    """
    demisto = run({})
    assert "skipped" in said(demisto)
    assert "SHADOW MODE (Command Not Executed)" not in said(demisto)


def test_each_named_process_is_stopped_once_and_blanks_are_dropped():
    """
    Given an issue that names two processes, one of them twice, and a blank
    When the live analyst runs stop process
    Then each process is stopped once, on that host, and nothing is sent for the blank
    """
    demisto = run({"Name": ["installer.exe", "", "helper.exe", "installer.exe"]}, tenant=LIVE)
    assert sent(demisto) == [{"endpoint_ids": AGENT, "process_name": "installer.exe"},
                             {"endpoint_ids": AGENT, "process_name": "helper.exe"}]
