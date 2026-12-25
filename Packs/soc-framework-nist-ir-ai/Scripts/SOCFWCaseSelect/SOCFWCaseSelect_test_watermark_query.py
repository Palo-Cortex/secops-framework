"""The watermark query (JOB - SOC Case Analysis, task 105) feeds SOCFWCaseSelect.

The selector skips a case as unchanged when the watermark's issue and coverage
counts match the case. If a failed pass (call_failed, no_output) supplies those
counts, a case that never got a verdict reads as analysed and is never retried,
so the counts come from passes that produced an answer only. Attempts count the
framework row written each time a case is picked, so a case whose analysis never
reports back still reaches the attempt cap.
"""
import os
import re

import yaml

PLAYBOOK = os.path.join(os.path.dirname(__file__), "..", "..", "Playbooks", "JOB_-_SOC_Case_Analysis.yml")
COUNTS = {"analysed_issue_count": "issue_count",
          "analysed_covered_issues": "contract_covered_issues",
          "analysed_total_issues": "contract_total_issues"}


def watermark_query() -> str:
    """Task 105's query, whitespace collapsed."""
    with open(PLAYBOOK) as playbook:
        tasks = yaml.safe_load(playbook)["tasks"]
    task = next(t for t in tasks.values()
                if (t.get("scriptarguments") or {}).get("query_name", {}).get("simple") == "socfw_case_watermark")
    return " ".join(task["scriptarguments"]["query"]["simple"].split())


def source_of(query, aggregate, output):
    """The column whose aggregate becomes this output column in the comp stage."""
    m = re.search(aggregate + r"\((\w+)\) as " + output + r"\b", query)
    assert m, f"{output} is not a {aggregate}() in the comp stage"
    return m.group(1)


def test_a_case_whose_passes_all_failed_reads_as_never_analysed() -> None:
    """Issue and coverage counts are taken from produced passes only."""
    query = watermark_query()
    assert 'produced = if(action_actor = "ai" and prompt_output_bytes > 100, 1, 0)' in query
    for output, raw in COUNTS.items():
        column = source_of(query, "max", output)
        assert re.search(r"\b" + column + r" = if\(produced = 1, " + raw + r", 0\)", query), \
            f"{output} takes {column}, which is not {raw} gated on produced = 1"


def test_attempts_count_each_time_a_case_is_picked() -> None:
    """Attempts are the framework rows; analyses are the produced passes."""
    query = watermark_query()
    assert 'action_actor in ("ai", "framework")' in query
    column = source_of(query, "sum", "attempts")
    assert re.search(r"\b" + column + r' = if\(action_actor = "framework", 1, 0\)', query)
    assert source_of(query, "sum", "analyses") == "produced"


def test_the_watermark_carries_when_each_produced_pass_ran() -> None:
    """The selector counts analyses inside its rate window, so it needs the time of each produced pass, not only their total."""
    query = watermark_query()
    m = re.search(r"\b(\w+) = if\(produced = 1, _time, null\)", query)
    assert m, "no column holds the time of a produced pass"
    assert source_of(query, "values", "analysis_times") == m.group(1)
