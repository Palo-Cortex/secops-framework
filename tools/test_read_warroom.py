"""Tests for read_warroom: which investigation it reads, and how it prints an entry."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from read_warroom import entries_of, entry_line, investigation_path  # noqa: E402
from run_readonly import RefusedError  # noqa: E402


def test_a_case_is_read_from_its_incident_investigation() -> None:
    """The case War Room is INCIDENT-<id>; the bare id is a different, empty investigation."""
    assert investigation_path(case="52382") == "/public/v1/investigation/INCIDENT-52382"


def test_an_issue_is_read_by_its_bare_id() -> None:
    """INCIDENT- or ISSUE- on an issue returns an empty shell and creates one."""
    assert investigation_path(issue="1470356") == "/public/v1/investigation/1470356"


@pytest.mark.parametrize("kwargs", [{}, {"case": "1", "issue": "2"}, {"case": "INCIDENT-1"}, {"issue": "12a"}])
def test_anything_but_one_numeric_id_is_refused(kwargs: dict) -> None:
    """One case or one issue, digits only, so the path cannot be steered to another endpoint."""
    with pytest.raises(RefusedError):
        investigation_path(**kwargs)


def test_entries_are_found_in_either_reply_shape_and_sorted_by_time() -> None:
    """Raw HTTP puts entries at the top level; some replies wrap them under response."""
    a, b = {"created": "2026-12-02T10:00:00Z"}, {"created": "2026-12-02T09:00:00Z"}
    assert entries_of({"entries": [a, b]}) == [b, a]
    assert entries_of({"response": {"entries": [a]}}) == [a]
    assert entries_of(None) == []


def test_an_entry_line_shows_what_the_note_checks_need() -> None:
    """Time, type, note flag, user, tags and the start of the text, on one line."""
    entry = {"created": "2026-12-02T10:00:00Z", "type": 1, "note": True, "user": "analyst1",
             "tags": ["socfw-case-verdict"], "contents": "🔴 **CASE 7** — MALICIOUS\nmore"}
    line = entry_line(entry)
    for part in ("2026-12-02T10:00:00Z", "type=1", "note=True", "user=analyst1",
                 "tags=socfw-case-verdict", "🔴 **CASE 7** — MALICIOUS"):
        assert part in line
    assert "\n" not in line


def test_an_entry_with_no_user_or_note_says_so() -> None:
    """Absent is printed as absent, so an empty user is not mistaken for a missing field."""
    line = entry_line({"created": "t", "type": 1, "contents": {"x": 1}})
    assert "note=None" in line and "user=-" in line and '{"x": 1}' in line


def test_full_prints_the_whole_text() -> None:
    """--full keeps every character, so a link at the end of a long entry can be checked."""
    entry = {"created": "t", "type": 1, "contents": "x" * 300 + " https://t/issue/9"}
    assert entry_line(entry).endswith("x" * 10) and "https://t/issue/9" in entry_line(entry, full=True)
