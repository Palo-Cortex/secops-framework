#!/usr/bin/env python3
"""Print a case or issue War Room from a lab tenant, one entry per line.

For checking what a script wrote to a War Room (notes, tags, who wrote it)
without a person opening it in the UI. Read-only: one investigation read,
nothing written.

    povkit exec deathstar -- python3 tools/read_warroom.py --case 52382
    povkit exec deathstar -- python3 tools/read_warroom.py --issue 1470356 --notes

A case War Room is the INCIDENT-<id> investigation. An issue is read by its bare
id: an INCIDENT- or ISSUE- prefix on an issue returns an empty investigation and
creates one. The read takes no paging arguments, because page is ignored and
pageSize only caps the reply.
"""

from __future__ import annotations

import argparse
import json
import sys

from run_readonly import RefusedError, call
from tenant_env import tenant_credentials

TEXT_CHARS = 200


def investigation_path(case: str | None = None, issue: str | None = None) -> str:
    """The investigation read for one case or one issue, refusing anything but one numeric id."""
    if bool(case) == bool(issue):
        raise RefusedError("give one of --case or --issue")
    value = str(case or issue)
    if not value.isdigit():
        raise RefusedError(f"{value} is not a numeric id")
    return f"/public/v1/investigation/INCIDENT-{value}" if case else f"/public/v1/investigation/{value}"


def entries_of(reply: object) -> list:
    """The entries in a reply, oldest first; the API does not promise an order."""
    if not isinstance(reply, dict):
        return []
    entries = reply.get("entries")
    if entries is None and isinstance(reply.get("response"), dict):
        entries = reply["response"].get("entries")
    return sorted(entries or [], key=lambda e: str(e.get("created") or ""))


def entry_line(entry: dict, full: bool = False) -> str:
    """One entry as one line: time, type, note flag, user, tags and its text (the start only, unless full)."""
    contents = entry.get("contents")
    if not isinstance(contents, str):
        contents = entry.get("readableContents") or json.dumps(contents)
    text = " ".join(str(contents).split())
    if not full:
        text = text[:TEXT_CHARS]
    tags = ",".join(entry.get("tags") or []) or "-"
    return (f"{entry.get('created')} id={entry.get('id')} type={entry.get('type')} note={entry.get('note')} "
            f"user={entry.get('user') or '-'} tags={tags} | {text}")


def main() -> int:
    """Read the investigation once and print its entries, or only those marked as notes."""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--case")
    parser.add_argument("--issue")
    parser.add_argument("--notes", action="store_true", help="only entries marked as notes")
    parser.add_argument("--full", action="store_true", help="print each entry's whole text")
    args = parser.parse_args()
    try:
        path = investigation_path(args.case, args.issue)
    except RefusedError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    entries = entries_of(call(tenant_credentials(), path, {}))
    shown = [e for e in entries if e.get("note")] if args.notes else entries
    print(f"{path}: {len(entries)} entries, {len(shown)} shown")
    for entry in shown:
        print(entry_line(entry, args.full))
    return 0


if __name__ == "__main__":
    sys.exit(main())
