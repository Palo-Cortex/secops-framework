"""Start the lifecycle on an issue that never got a playbook.

Behind the Run lifecycle button on the default issue layout. Low and
Informational issues never start a playbook, so they carry no framework
context and the action buttons have nothing to act on. One click runs the
lifecycle entry playbook on the issue; when it runs, the lifecycle's own
layout rule takes over the issue's layout.

Which entry playbook is configuration: the "Lifecycle" section of
SOCOptimizationConfig_V3. A tenant whose list predates that section gets the
shipped entry point, so no list change is needed for the button to work.
"""
import json

import demistomock as demisto  # noqa: F401
from CommonServerPython import *  # noqa: F401,F403

CONFIG_LIST = "SOCOptimizationConfig_V3"
DEFAULT_PLAYBOOK = "EP_IR_NIST - AI"
ERROR_ENTRY = 4


def configured_playbook() -> str:
    """The configured entry playbook, or the shipped one when it is unset or unreadable."""
    try:
        res = demisto.executeCommand("getList", {"listName": CONFIG_LIST})
        entry = res[0] if res else {}
        contents = entry.get("Contents")
        if entry.get("Type") == ERROR_ENTRY or not contents:
            return DEFAULT_PLAYBOOK
        cfg = json.loads(contents) if isinstance(contents, str) else contents
        name = str((cfg.get("Lifecycle") or {}).get("playbook") or "").strip()
        return name or DEFAULT_PLAYBOOK
    except Exception as e:
        demisto.debug(f"SOCFWRunLifecycle: {CONFIG_LIST} unreadable, using {DEFAULT_PLAYBOOK}: {e}")
        return DEFAULT_PLAYBOOK


def main() -> None:
    """Start the configured lifecycle on this issue, once."""
    playbook = configured_playbook()

    # A second click would rerun every enrichment and AI call.
    if (demisto.incident() or {}).get("playbookId") == playbook:
        return_results(CommandResults(
            readable_output=f"{playbook} is already the playbook on this issue."))
        return

    res = demisto.executeCommand("setPlaybook", {"name": playbook})
    if not res or any(isinstance(e, dict) and e.get("Type") == ERROR_ENTRY for e in res):
        detail = res[0].get("Contents") if res and isinstance(res[0], dict) else "no response"
        return_error(f"Could not start {playbook} on this issue: {detail}. "
                     f"Check the Lifecycle playbook in {CONFIG_LIST}.")
        return

    return_results(CommandResults(
        readable_output=f"Started {playbook} on this issue. Refresh the page when it has run "
                        "to see the assessment."))


if __name__ in ("__builtin__", "builtins", "__main__"):
    main()
