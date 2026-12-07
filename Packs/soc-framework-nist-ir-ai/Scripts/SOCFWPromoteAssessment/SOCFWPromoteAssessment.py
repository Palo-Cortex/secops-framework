"""Parse the assessment and promote it into the Assessment namespace.

The aiTask returns its answer as a JSON string. This turns it into a navigable
object, promotes the flat fields, and writes an ai_reasoning row to the execution
dataset so the verdict is queryable.

Lives in this pack deliberately: a script the AI playbook needs from another
pack makes the playbook fail whenever that pack's content is absent, because a
missing script marks itself and everything downstream WillNotBeExecuted rather
than skipping.
"""
import json
import re
from datetime import datetime, timezone

import demistomock as demisto
from CommonServerPython import *

# Structured verdict fields, plus the reasoning that explains them. The story
# and the blockers are flattened to one string each (see reasoning()) so a
# review list can show why the AI decided what it did without opening the issue.
VERDICT_FIELDS = (
    "verdict",
    "confidence",
    "exposure",
    "already_contained",
    "escalate_recommended",
    "closure_recommended",
    "closure_reason",
    "closure_confidence",
    "primary_entity_name",
    "primary_entity_type",
    "mitre_tactic",
    "mitre_technique_id",
    "truncated",
    "story",
    "closure_blockers",
)

# Written by reasoning(), not copied verbatim: they are lists in the contract.
REASONING_FIELDS = ("story", "closure_blockers")


def reasoning(assessment):
    """The assessment's own reasoning, flattened for the dataset.

    story is the four labelled lines the analyst reads (WHAT FIRED, EXPOSURE,
    VERDICT, NEXT CHECK); closure_blockers is what a human still has to verify.
    Both arrive as lists and are written as one string each, so every decision
    row can carry the why alongside the what.
    """
    out = {}
    if not isinstance(assessment, dict):
        return out
    story = assessment.get("story")
    if isinstance(story, list):
        lines = [str(s).strip() for s in story if str(s).strip()]
        if lines:
            out["story"] = " | ".join(lines)
    blockers = assessment.get("closure_blockers")
    if isinstance(blockers, list):
        items = [str(b).strip() for b in blockers if str(b).strip()]
        if items:
            out["closure_blockers"] = "; ".join(items)
    return out


# What the vendor itself reported, read from normalized context and written
# beside the AI's claim on every row, whatever the AI returned. A row that says
# already_contained can then be checked against the product's own disposition
# without reopening the issue. Row column -> context path. These are facts the
# AI was given, not verdict fields: they are not promoted and not counted.
VENDOR_FIELDS = {
    "alert_action": "SOCFramework.Endpoint.alert_action",
}


def vendor_facts(context: dict) -> dict:
    """The vendor's disposition for the row; a field with no value is left off.

    Leaving it off rather than writing "" means a missing disposition reads as
    null on the row, so isnull() is the one test for "the vendor reported
    none". The normalize map writes these keys flat, as one string.
    """
    out = {}
    for column, path in VENDOR_FIELDS.items():
        value = demisto.get(context, path)
        text = str(value).strip() if value not in (None, [], {}) else ""
        if text:
            out[column] = text
    return out


# Set when a reply only parsed after repairing invalid escapes, so the war-room
# note can say so. Query-side nothing changes: the row still reads "promoted".
_ESCAPES_REPAIRED = False

_VALID_ESCAPE = re.compile(r'\\u[0-9a-fA-F]{4}|\\["\\/bfnrt]')

# A drive-letter path, up to whitespace or a quote: C:\Users\bob\x.exe
_WINDOWS_PATH = re.compile(r'(?<![A-Za-z0-9])[A-Za-z]:(?:\\+[^\\\s"]*)+')


def _escape_path(match):
    """Every separator in a Windows path is a literal backslash, written as \\\\.

    Inside a path, \\bob or \\temp is a folder, not a backspace or a tab, so the
    separators are rewritten before the escape check below can mistake them.
    A run of backslashes counts as one separator, which also repairs a path the
    model escaped only partly.
    """
    return "\\\\".join(re.split(r"\\+", match.group()))


def _repair(text):
    """Escape backslashes that do not begin a valid JSON escape.

    Models quote Windows paths and URLs verbatim — "C:\\Users\\x", "\\\\share" —
    and a lone backslash before the wrong character is invalid JSON that
    strict=False does not forgive. Windows paths are rewritten first, so a
    segment that happens to look like an escape (\\bob, \\temp, \\new) stays a
    folder name. Elsewhere only the offending backslashes are doubled; valid
    escapes (\\n, \\", \\u0041, \\\\) pass through untouched. The function only
    runs after a strict parse has already failed, so well-formed replies are
    never rewritten.
    """
    text = _WINDOWS_PATH.sub(_escape_path, text)
    out, i, n = [], 0, len(text)
    while i < n:
        if text[i] == "\\":
            m = _VALID_ESCAPE.match(text, i)
            if m:
                out.append(m.group())
                i = m.end()
            else:
                out.append("\\\\")
                i += 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _salvage(text):
    """Recover the decision from a reply cut off by the output token limit.

    The verdict fields are emitted before the long story text, so a truncated
    object still carries what matters. Trim back to the last complete pair and
    close the object rather than losing the whole assessment.
    """
    cut = text.rfind('",')
    while cut > 0:
        try:
            obj = json.loads(text[:cut + 1] + "}", strict=False)
            obj["truncated"] = True
            return obj
        except (ValueError, TypeError):
            nxt = text.rfind('",', 0, cut)
            if nxt == -1 or nxt == cut:
                return None
            cut = nxt
    return None


def _load(raw):
    """Coerce the aiTask output into a dict.

    A model may fence its answer, open with prose, or be cut off by the token
    limit. Trim to the outermost braces, then salvage, so a recoverable reply is
    not thrown away.
    """
    if isinstance(raw, list):
        raw = raw[0] if raw else None
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        text = raw
        start, end = text.find("{"), text.rfind("}")
        if start != -1:
            # A reply cut off by the token limit opens the object and never
            # closes it. Trimming only when both braces are present hands the
            # model's preamble to the parser, and to _salvage after it, which
            # then has narration to recover from instead of the object.
            text = text[start:end + 1] if end > start else text[start:]
        try:
            # strict=False tolerates raw newlines and tabs inside string values.
            # Models emit them; the verdict is still readable.
            return json.loads(text, strict=False)
        except (ValueError, TypeError):
            repaired = _repair(text)
            if repaired != text:
                try:
                    obj = json.loads(repaired, strict=False)
                except (ValueError, TypeError):
                    obj = _salvage(repaired)
                if obj is not None:
                    global _ESCAPES_REPAIRED
                    _ESCAPES_REPAIRED = True
                    return obj
            obj = _salvage(text)
            if obj is None:
                raise
            return obj
    return None


def _emit_reasoning_row(status: str, obj: object, source_key: str, phase: str,
                        error: str | None = None, raw_prefix: str | None = None) -> None:
    """Write one ai_reasoning row. Telemetry must never fail the phase."""
    payload = {
        "event_type": "ai_reasoning",
        "phase": phase,
        "lifecycle": "NIST_IR",
        "source_key": source_key,
        "reasoning_status": status,
        "incident_id": str((demisto.incident() or {}).get("id") or ""),
        "alert_name": (demisto.incident() or {}).get("name") or "",
        "alert_category": demisto.get(demisto.context(), "SOCFramework.Product.category") or "",
        "emitted_at": datetime.now(timezone.utc).isoformat(),
    }
    for f in VERDICT_FIELDS:
        if f in REASONING_FIELDS:
            continue
        if isinstance(obj, dict) and obj.get(f) not in (None, "", [], {}):
            payload[f] = obj[f]
    payload.update(reasoning(obj))
    payload["verdict_field_count"] = sum(1 for f in VERDICT_FIELDS if f in payload)
    payload.update(vendor_facts(demisto.context()))
    # A failed parse carries no fields, so the reason is the only thing that makes
    # the row useful; the prefix distinguishes a fence from a preamble.
    if error:
        payload["reasoning_error"] = error
    if raw_prefix:
        payload["reasoning_raw_prefix"] = raw_prefix
    try:
        demisto.executeCommand(
            "socfw-post-to-dataset",
            {"using": "socfw_ir_execution_writer", "JSON": json.dumps(payload, default=str)},
        )
    except Exception as e:  # noqa: BLE001
        demisto.debug(f"SOCFWPromoteAssessment: ai_reasoning row not written: {e}")


def main():
    args = demisto.args() or {}
    source_key = args.get("source_key") or "Assessment.AI"
    target = args.get("target_namespace") or "Assessment"
    phase = args.get("phase") or "Assessment"
    promote = argToBoolean(args.get("promote", "true"))

    raw = demisto.get(demisto.context(), source_key)
    if raw in (None, "", [], {}):
        _emit_reasoning_row("no_output", None, source_key, phase)
        return_results(CommandResults(readable_output=f"No assessment at `{source_key}`."))
        return

    try:
        obj = _load(raw)
    except (ValueError, TypeError) as e:
        _emit_reasoning_row("parse_error", None, source_key, phase,
                            error=str(e), raw_prefix=str(raw)[:200])
        return_error(f"SOCFWPromoteAssessment: {source_key} is not valid JSON: {e}")
        return

    if not isinstance(obj, dict):
        _emit_reasoning_row("parse_error", None, source_key, phase,
                            error=f"expected an object, got {type(raw).__name__}",
                            raw_prefix=str(raw)[:200])
        return_error(f"SOCFWPromoteAssessment: expected an object at {source_key}")
        return

    if promote:
        # Replace the string with the parsed object, then promote the flat fields
        # so downstream tasks can read either shape.
        demisto.setContext(source_key, obj)
        for k, v in obj.items():
            if v not in (None, "", [], {}):
                demisto.setContext(f"{target}.{k}", v)

    _emit_reasoning_row("promoted", obj, source_key, phase)
    fields = sum(1 for f in VERDICT_FIELDS if obj.get(f) not in (None, "", [], {}))
    note = "  Reply was truncated; this is the part that survived." if obj.get("truncated") else ""
    if _ESCAPES_REPAIRED:
        note += "  Unescaped backslashes in the reply were repaired before parsing."
    return_results(CommandResults(readable_output=(
        f"Promoted **{obj.get('verdict') or 'no verdict'}** "
        f"/ {obj.get('confidence') or 'unknown'} confidence into `{target}.*` "
        f"({fields} fields).{note}"
    )))


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
