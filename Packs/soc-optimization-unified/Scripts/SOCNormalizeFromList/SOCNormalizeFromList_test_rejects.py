"""Tests for a mapping row's rejects: values the contract says must never be written to that target."""
import builtins
import os
import sys
from collections import defaultdict

import pytest


class _Demisto:
    def debug(self, *a, **kw):
        pass

    def error(self, *a, **kw):
        pass


builtins.demisto = _Demisto()
builtins.return_error = lambda m: (_ for _ in ()).throw(RuntimeError(m))
builtins.return_results = lambda x: None
builtins.CommandResults = lambda **kw: kw
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from SOCNormalizeFromList import apply_mappings  # noqa: E402

PLACEHOLDER = r"n/a"
ADDRESS = r"\d{1,3}(\.\d{1,3}){3}"


def mapped(row: dict, fields: dict) -> tuple[dict, dict]:
    """What one mapping row writes for these issue fields, and what it skipped."""
    writes, skipped = {}, defaultdict(list)
    apply_mappings({"mappings": [dict({"target": "T", "issue_field": "f"}, **row)]}, fields, writes, skipped)
    return writes, skipped


def test_a_rejected_value_is_not_written_and_is_reported():
    """
    Given a row that rejects a placeholder
    When the issue carries that placeholder
    Then nothing is written, and the skip is recorded with the target and source
    """
    writes, skipped = mapped({"rejects": [PLACEHOLDER]}, {"f": "n/a"})
    assert writes == {}
    assert skipped["rejected"] == [{"target": "T", "source": "f"}]


def test_any_other_value_is_written():
    """
    Given a row that rejects a placeholder
    When the issue carries a real value
    Then it is written unchanged
    """
    assert mapped({"rejects": [PLACEHOLDER]}, {"f": "gunter"})[0] == {"T": "gunter"}


def test_the_whole_value_must_match_in_any_letter_case():
    """
    Given a row that rejects a placeholder
    When the value is the placeholder in capitals, or only contains it
    Then the first is rejected and the second is written
    """
    assert mapped({"rejects": [PLACEHOLDER]}, {"f": "N/A"})[0] == {}
    assert mapped({"rejects": [PLACEHOLDER]}, {"f": "n/a-team"})[0] == {"T": "n/a-team"}


def test_any_one_pattern_rejects():
    """
    Given a row with two patterns
    When the value matches the second
    Then it is rejected
    """
    assert mapped({"rejects": [PLACEHOLDER, ADDRESS]}, {"f": "10.20.10.9"})[0] == {}


def test_a_list_keeps_the_values_that_are_not_rejected():
    """
    Given a row that rejects a placeholder
    When the issue carries a list holding the placeholder and a real value
    Then only the real value is written
    """
    assert mapped({"rejects": [PLACEHOLDER]}, {"f": ["N/A", "gunter"]})[0] == {"T": ["gunter"]}


def test_a_list_of_only_rejected_values_is_not_written():
    """
    Given a row that rejects a placeholder
    When every value in the issue's list is the placeholder
    Then nothing is written
    """
    writes, skipped = mapped({"rejects": [PLACEHOLDER]}, {"f": ["N/A"]})
    assert writes == {}
    assert skipped["rejected"] == [{"target": "T", "source": "f"}]


def test_a_rejected_row_leaves_an_earlier_row_s_value():
    """
    Given two rows for one target
    When the second row's value is rejected
    Then the first row's value stays
    """
    writes, skipped = {}, defaultdict(list)
    apply_mappings({"mappings": [{"target": "T", "issue_field": "a"},
                                 {"target": "T", "issue_field": "b", "rejects": [PLACEHOLDER]}]},
                   {"a": "gunter", "b": "n/a"}, writes, skipped)
    assert writes == {"T": "gunter"}


@pytest.mark.parametrize("value", [7576, True, {"k": "n/a"}])
def test_a_value_that_is_not_text_is_written(value):
    """
    Given a row with rejects
    When the value is a number, a flag or an object
    Then it is written, because a pattern only reads text
    """
    assert mapped({"rejects": [PLACEHOLDER]}, {"f": value})[0] == {"T": value}


def test_a_row_without_rejects_writes_as_before():
    """
    Given a row with no rejects
    When the issue carries a placeholder
    Then it is written, as it always was
    """
    assert mapped({}, {"f": "n/a"})[0] == {"T": "n/a"}


def run_with(monkeypatch, patterns: list) -> tuple[dict, list]:
    """Run the script on an issue whose account is a placeholder, with one row that rejects these patterns."""
    import json

    import SOCNormalizeFromList as script  # noqa: N813

    contract = {"lifecycle": "nist_ir", "categories": {"endpoint": {"mappings": [
        {"target": "Artifacts.Identity.User.Name", "issue_field": "username.[0]", "rejects": patterns}]}}}
    written, results = {}, []

    class _Run(_Demisto):
        def args(self):
            return {"category": "endpoint"}

        def incident(self):
            return {"CustomFields": {"username": ["N/A"]}}

        def executeCommand(self, *a, **kw):  # noqa: N802
            return [{"Type": 1, "Contents": json.dumps(contract)}]

        def setContext(self, key, value):  # noqa: N802
            written[key] = value

    monkeypatch.setattr(script, "demisto", _Run(), raising=False)
    monkeypatch.setattr(script, "return_results", results.append, raising=False)
    monkeypatch.setattr(script, "CommandResults", lambda **kw: kw, raising=False)
    script.main()
    return written, results


def test_a_run_counts_what_it_rejected(monkeypatch):
    """
    Given a contract with one row that rejects a placeholder, and an issue that carries it
    When the script runs
    Then the run ends ok, writes nothing for that target, and reports one rejected row
    """
    written, results = run_with(monkeypatch, [PLACEHOLDER])
    summary = results[-1]["outputs"]
    assert summary["status"] == "ok"
    assert summary["skipped_rejected_count"] == 1
    assert summary["skipped_rejected"] == [{"target": "Artifacts.Identity.User.Name", "source": "username.[0]"}]
    assert "SOCFramework.Artifacts.Identity.User.Name" not in written
    assert "skipped (rejected by the contract): 1" in results[-1]["readable_output"]


def test_a_pattern_that_cannot_be_read_writes_nothing(monkeypatch):
    """
    Given a contract row whose pattern is not a valid pattern
    When the script runs
    Then the value it could not check is not written
    """
    written, _ = run_with(monkeypatch, ["("])
    assert "SOCFramework.Artifacts.Identity.User.Name" not in written
