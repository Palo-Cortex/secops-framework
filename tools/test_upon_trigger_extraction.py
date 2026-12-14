"""Foundation - Upon Trigger V3 extracts indicators from the issue, so TIM links them to the issue and case.

The extraction runs as one direct task between product classification and normalization,
and the chain still ends in Done.
"""
import os

import yaml

PLAYBOOK = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..",
    "Packs", "soc-optimization-unified", "Playbooks", "Foundation_-_Upon_Trigger_V3.yml")


def _tasks():
    with open(PLAYBOOK) as fh:
        pb = yaml.safe_load(fh)
    return pb, pb["tasks"]


def _by_script(tasks, script):
    found = [k for k, t in tasks.items() if t["task"].get("script") == script]
    assert len(found) == 1, f"expected one {script} task, found {found}"
    return found[0]


def _next(task):
    return [n for branch in (task.get("nexttasks") or {}).values() for n in branch]


def test_extraction_task_runs_extract_indicators_on_the_issue():
    _, tasks = _tasks()
    task = tasks[_by_script(tasks, "Builtin|||extractIndicators")]
    assert task["type"] == "regular"
    assert task["task"]["iscommand"] is True
    assert task["task"]["brand"] == "Builtin"
    assert task["scriptarguments"]["text"] == {"simple": "${issue}"}
    assert task.get("continueonerror") is True


def test_extraction_sits_between_classify_and_normalize():
    _, tasks = _tasks()
    extract = _by_script(tasks, "Builtin|||extractIndicators")
    classify = _by_script(tasks, "SOCFWClassifyProduct")
    normalize = _by_script(tasks, "SOCNormalizeFromList")
    assert _next(tasks[classify]) == [extract]
    assert _next(tasks[extract]) == [normalize]


def test_chain_has_no_sub_playbooks_and_ends_in_done():
    pb, tasks = _tasks()
    assert not [k for k, t in tasks.items() if t["type"] == "playbook"]
    titles = [k for k, t in tasks.items() if t["type"] == "title"]
    assert [tasks[k]["task"]["name"] for k in titles] == ["Done"]

    # Walk from start: one straight line that visits every task and stops at Done.
    order, current = [], pb["starttaskid"]
    while current is not None:
        assert current not in order, f"loop at task {current}"
        order.append(current)
        nxt = _next(tasks[current])
        assert len(nxt) <= 1, f"task {current} branches to {nxt}"
        current = nxt[0] if nxt else None
    assert tasks[order[-1]]["task"]["name"] == "Done"
    assert sorted(order) == sorted(tasks)
