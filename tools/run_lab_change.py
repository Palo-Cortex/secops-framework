#!/usr/bin/env python3
"""Run one SOC Framework command that changes a lab tenant, and print what it returns.

For testing on a lab tenant when its owner has said the tester may apply changes
there. run_readonly.py stays the tool for looking; this one runs the two commands
a test needs to change something, and nothing else:

  SOCFWConfig        with or without apply=yes (modes, shadow switches, JOBs, values)
  SOCCommandWrapper  one Universal Command, as a named actor, as a layout button runs it

A vendor command, a built-in that writes (setList, closeInvestigation) and any
other script are refused before any call is made. povkit exec refuses a
production tenant, so this never runs there.

    povkit exec <lab tenant> -- python3 tools/run_lab_change.py '!SOCFWConfig command=mode mode=pov apply=yes'
    povkit exec <lab tenant> -- python3 tools/run_lab_change.py --issue 12345 \\
        '!SOCCommandWrapper action=soc-isolate-endpoint Action_Actor=analyst'

Without --issue the command runs on the newest issue that has no playbook
attached. The call is made once: a timed-out call may still be running on the
tenant, and a retry would run it twice. Exit 1 when the command is refused or
returns an error entry.
"""

from __future__ import annotations

import argparse
import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_readonly import ERROR_ENTRY, RefusedError, call, entry_text, pick_spare_issue  # noqa: E402

LAB_CHANGE_COMMANDS = ("SOCFWConfig", "SOCCommandWrapper")


def check_lab_change(command: str) -> None:
    """Refuse anything but one SOCFWConfig or SOCCommandWrapper command.

    A wrapper call must name its action and its actor."""
    if "\n" in command or "\r" in command:
        raise RefusedError("one command per run; it holds more than one line")
    if not command.startswith("!"):
        raise RefusedError("a command starts with !, e.g. !SOCFWConfig command=status")
    try:
        name, *arguments = shlex.split(command[1:])
    except ValueError as e:
        raise RefusedError(f"could not read the command's arguments: {e}") from None
    if name not in LAB_CHANGE_COMMANDS:
        raise RefusedError(f"{name} is not one of the commands this tool runs ({', '.join(LAB_CHANGE_COMMANDS)})")
    if name == "SOCCommandWrapper":
        given = {argument.partition("=")[0].strip() for argument in arguments}
        for needed in ("action", "Action_Actor"):
            if needed not in given:
                raise RefusedError(f"SOCCommandWrapper needs {needed}=, so the run records what was asked and by whom")


def main() -> int:
    """Check the command, pick the issue, run the command once and print each entry it returns."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("command", help="one command, e.g. '!SOCFWConfig command=mode mode=pov apply=yes'")
    parser.add_argument("--issue", help="the issue to run it on (default: newest with no playbook)")
    args = parser.parse_args()

    try:
        check_lab_change(args.command)
    except RefusedError as e:
        print(f"REFUSED  {e}", file=sys.stderr)
        return 1

    from tenant_env import tenant_credentials
    creds = tenant_credentials()

    try:
        issue = args.issue or pick_spare_issue(
            (call(creds, "/public/v1/incidents/search",
                  {"filter": {"page": 0, "size": 100, "sort": [{"field": "id", "asc": False}]}}) or {})
            .get("data") or [])
        entries = call(creds, "/public/v1/entry/execute/sync", {"investigationId": issue, "data": args.command})
    except RefusedError as e:
        print(f"REFUSED  {e}", file=sys.stderr)
        return 1
    print(f"issue {issue}: {args.command}\n")
    failed = False
    for entry in entries or []:
        failed = failed or entry.get("type", entry.get("Type")) == ERROR_ENTRY
        print(entry_text(entry))
        print()
    if not entries:
        print("(no entries returned)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
