"""Act on the issue assessment in one playbook step.

EP_IR_NIST - AI used to run five tasks after the AI assessment, one after
another: promote the output, render it, then the emergency, elevate and close
decisions. Each task is its own engine step, and on a busy tenant every step
waits in the queue. This runs the same five scripts, in the same order, with
the same arguments, inside one step.

Each script still writes its own context and decision row. Their War Room
entries are posted again from here so the issue shows what it showed before.
A step that fails does not stop the next one, the same as continue-on-error on
the old tasks; the failure is posted as an error entry.

When the issue's case holds only this issue, the rendered assessment is also
posted to the case War Room as a note. Case Analysis skips single-issue cases,
so without it the case shows nothing; once a second issue joins, the case
verdict supersedes it.
"""
import json

import demistomock as demisto
from CommonServerPython import *

SOURCE_KEY = "Assessment.AI"

# (script, args, quiet). Promote ran as a quiet task before the merge, so its
# entries stay out of the War Room unless it fails; the rest posted normally.
STEPS = [
    ("SOCFWPromoteAssessment", {"phase": "Assessment", "promote": "true",
                                "source_key": SOURCE_KEY, "target_namespace": "Assessment"}, True),
    ("SOCFWRenderAssessment", {"source_key": SOURCE_KEY}, False),
    ("SOCFWEmergencyResponse", {"source_key": SOURCE_KEY}, False),
    ("SOCFWElevateCase", {"actor": "automation", "source_key": SOURCE_KEY}, False),
    ("SOCFWCloseDecision", {}, False),
]


def repost(entry: dict) -> dict:
    """A child entry as this script's own. EntryContext is dropped: the steps
    write context themselves, and posting it again would write it twice."""
    return {k: v for k, v in entry.items() if k != "EntryContext"}


def run_steps(execute: object = None, rendered: list | None = None) -> tuple[list, list]:
    """Run the steps; the render step's markdown goes into rendered[0] when a list is passed."""
    execute = execute or demisto.executeCommand
    entries, failed = [], []
    for script, args, quiet in STEPS:
        try:
            result = execute(script, args) or []
        except Exception as e:  # noqa: BLE001 — one failed step must not stop the rest
            failed.append(script)
            entries.append({"Type": entryTypes["error"], "ContentsFormat": formats["text"],
                            "Contents": f"{script} failed: {type(e).__name__}: {e}"})
            continue
        for entry in result if isinstance(result, list) else [result]:
            if not isinstance(entry, dict):
                continue
            is_error = entry.get("Type") == entryTypes["error"]
            if is_error:
                failed.append(script)
            if is_error or not quiet:
                entries.append(repost(entry))
            if rendered is not None and script == "SOCFWRenderAssessment" and not is_error:
                # The render returns CommandResults(readable_output=...), so the
                # markdown comes back in HumanReadable with no text in Contents.
                text = entry.get("HumanReadable") or entry.get("Contents")
                if isinstance(text, str) and text:
                    rendered.append(text)
    return entries, failed


# ── single-issue case: the issue assessment stands for the case ─────────────

CASE_NOTE_TAG = "socfw-case-issue-assessment"
ABSENT = (None, "", [], {})


def api(uri: str, body: dict, execute: object = None) -> dict:
    """core-api-post with the payload unwrapped. Raises on an error entry."""
    execute = execute or demisto.executeCommand
    res = execute("core-api-post", {"uri": uri, "body": json.dumps(body)})
    entry = res[0] if isinstance(res, list) and res else res
    if isinstance(entry, dict) and entry.get("Type") == entryTypes["error"]:
        raise DemistoException(str(entry.get("Contents"))[:200])
    contents = entry.get("Contents") if isinstance(entry, dict) and "Contents" in entry else entry
    if isinstance(contents, str):
        try:
            contents = json.loads(contents)
        except ValueError:
            return {}
    if isinstance(contents, dict) and isinstance(contents.get("response"), dict):
        return contents["response"]
    return contents if isinstance(contents, dict) else {}


def case_id_of(incident: dict) -> str | None:
    """The issue's case, bare numeric, or None. Same sources as SOCFWElevateCase."""
    for value in (incident.get("parentXDRIncident"), incident.get("parent_xdr_incident"),
                  (incident.get("CustomFields") or {}).get("parentxdrincident")):
        if value not in ABSENT:
            cid = str(value).strip()
            if cid.upper().startswith("INCIDENT-"):
                cid = cid.split("-", 1)[1].strip()
            return cid if cid.isdigit() else None
    return None


def case_issue_count(case_id: str, execute: object = None) -> int | None:
    """How many issues the case holds, or None when the case cannot be read."""
    reply = api("/public_api/v1/incidents/get_incidents/", {"request_data": {"filters": [
        {"field": "incident_id_list", "operator": "in", "value": [str(case_id)]}]}}, execute)
    rows = demisto.get(reply, "reply.incidents") or []
    return int(rows[0].get("alert_count") or 0) if rows else None


def already_posted(case_id: str, issue_id: str, execute: object = None) -> bool:
    """True when this issue's note is already on the case, so a rerun posts nothing."""
    body = api(f"/xsoar/public/v1/investigation/INCIDENT-{case_id}", {}, execute)
    for e in body.get("entries") or []:
        if CASE_NOTE_TAG in (e.get("tags") or []) and f"issue {issue_id} " in str(e.get("contents") or ""):
            return True
    return False


def post_case_note(case_id: str, issue_id: str, rendered: str, link: str | None,
                   execute: object = None) -> str:
    """Write the note to the case War Room, tag it, and mark it as a note. '' or why not."""
    head = (f"📋 **Single-issue case** — the assessment of issue {issue_id} stands for this case. "
            "Case analysis takes over if another issue joins.")
    if link:
        head += f"  [Open the issue]({link})"
    inv = f"INCIDENT-{case_id}"
    written = api("/xsoar/public/v1/entry", {"investigationId": inv,
                                             "data": head + "\n\n" + rendered, "markdown": True}, execute)
    entry_id = written.get("id")
    if not entry_id:
        return "written, but no entry id came back, so it is untagged and not a note"
    problems = []
    try:
        api("/xsoar/public/v1/entry/tags", {"id": entry_id, "investigationId": inv,
                                            "tags": [CASE_NOTE_TAG]}, execute)
    except Exception as e:  # noqa: BLE001 — the entry is written; report, do not fail
        problems.append(f"not tagged ({str(e)[:80]})")
    try:
        api("/xsoar/public/v1/entry/note", {"id": entry_id, "investigationId": inv,
                                            "data": "true"}, execute)
    except Exception as e:  # noqa: BLE001
        problems.append(f"not marked as a note ({str(e)[:80]})")
    return "written, but " + " and ".join(problems) if problems else ""


def case_note(rendered: str, incident: dict | None = None, link: str | None = None,
              execute: object = None) -> str:
    """Post the rendered assessment to a single-issue case. Returns a one-line outcome."""
    incident = incident if incident is not None else (demisto.incident() or {})
    issue_id = str(incident.get("id") or "")
    if not rendered:
        return "case note skipped: no rendered assessment"
    case_id = case_id_of(incident)
    if not case_id:
        return "case note skipped: the issue has no case yet"
    try:
        count = case_issue_count(case_id, execute)
        if count != 1:
            return (f"case note skipped: case {case_id} has {count} issues; case analysis covers it"
                    if count else f"case note skipped: case {case_id} could not be read")
        if already_posted(case_id, issue_id, execute):
            return f"case note already on case {case_id}"
        problem = post_case_note(case_id, issue_id, rendered, link, execute)
    except Exception as e:  # noqa: BLE001 — never fail the issue playbook over the case note
        return f"case note not written to case {case_id}: {str(e)[:160]}"
    return f"case note on case {case_id}" + (f": {problem}" if problem else "")


def main() -> None:
    """Run the assessment steps, post the single-issue case note, and post every entry."""
    rendered = []
    entries, failed = run_steps(rendered=rendered)
    try:
        link = (demisto.demistoUrls() or {}).get("investigation")
    except Exception:  # noqa: BLE001
        link = None
    entries.append({"Type": entryTypes["note"], "ContentsFormat": formats["markdown"],
                    "Contents": "↳ " + case_note(rendered[0] if rendered else "", link=link)})
    if failed:
        demisto.error(f"SOCFWAssessmentDecisions: failed steps: {', '.join(failed)}")
    return_results(entries)


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
