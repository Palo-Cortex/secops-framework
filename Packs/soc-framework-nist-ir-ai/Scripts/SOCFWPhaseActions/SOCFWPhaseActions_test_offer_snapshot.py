"""
SOCFWPhaseActions_test_offer_snapshot.py

Characterisation snapshot of what the Contain and Undo Containment buttons
print, from the lists exactly as they ship. It is the safety net for changing
what the buttons list: a change meant to preserve behaviour must leave the
snapshot identical, and a change meant to alter behaviour must alter only the
rows it intends to.

Captured for every data source in SOCProductCategoryMap_V3 and both phases:
  full  - every artifact an action reads is present
  none  - the framework ran but the issue carries no artifacts
Each row holds the links offered, in order, and the "Not available" lines.

Compared with test_data/offer_snapshot.json. After an intended change,
regenerate and review the diff before committing it:
  SOCFW_UPDATE_SNAPSHOT=1 pytest Scripts/SOCFWPhaseActions/SOCFWPhaseActions_test_offer_snapshot.py

Run: pytest Scripts/SOCFWPhaseActions/SOCFWPhaseActions_test_offer_snapshot.py -v
"""
import copy
import json
import os
import re
import sys
import types

HERE = os.path.dirname(__file__)
LISTS = os.path.join(HERE, "..", "..", "..", "soc-optimization-unified", "Lists")
SNAPSHOT = os.path.join(HERE, "test_data", "offer_snapshot.json")

demisto = types.ModuleType("demistomock")
demisto.debug = lambda *a, **k: None
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.CommandResults = lambda **k: k
csp.return_results = lambda *a, **k: None
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWPhaseActions  # noqa: E402

TEMPLATE = re.compile(r"\$\{([^}]+)\}")
PHASES = ("containment", "recovery")
SECTIONS = ("full", "none")


def _list(name: str) -> dict:
    """A shipped list's data, as the tenant would hold it."""
    with open(os.path.join(LISTS, name, name + "_data.json")) as handle:
        return json.load(handle)


ACTIONS = _list("SOCFrameworkActions_V3")
CLASS_MAP = _list("SOCActionClassMap_V3")
SOURCES = {k: v for k, v in _list("SOCProductCategoryMap_V3").items()
           if isinstance(v, dict) and "category" in v}


def _artifact_context() -> dict:
    """Every context path an action reads, each holding a value naming its path."""
    paths: set = set()
    for row in ACTIONS.values():
        if isinstance(row, dict):
            paths |= set(TEMPLATE.findall(json.dumps(row.get("responses"))))
    ctx: dict = {}
    for path in sorted(paths):
        node = ctx
        parts = path.split(".")
        for part in parts[:-1]:
            nxt = node.get(part)
            if not isinstance(nxt, dict):
                nxt = node[part] = {}
            node = nxt
        if not isinstance(node.get(parts[-1]), dict):
            node[parts[-1]] = "v:" + path
    return ctx


FULL = _artifact_context()


def _context(source_key: str, section: str) -> dict:
    """The issue context for one data source, with every artifact or with none."""
    ctx = copy.deepcopy(FULL) if section == "full" else {}
    framework = ctx.setdefault("SOCFramework", {})
    framework.setdefault("Artifacts", {})
    src = SOURCES[source_key]
    framework["Product"] = {"key": source_key, "category": src.get("category"),
                            "response": src.get("response"), "responses": src.get("responses")}
    return ctx


def _printed(source_key: str, phase: str, section: str) -> dict:
    """What one button press prints: the links in order and the Not available lines."""
    results: list = []
    lists = {"SOCFrameworkActions_V3": ACTIONS, "SOCActionClassMap_V3": CLASS_MAP}
    demisto.args = lambda: {"phase": phase}
    demisto.context = lambda: _context(source_key, section)
    demisto.getModules = lambda: {}
    demisto.executeCommand = lambda cmd, a: [{"Contents": json.dumps(lists[a["listName"]])}]
    SOCFWPhaseActions.return_results = results.append
    SOCFWPhaseActions.main()
    lines = results[0]["readable_output"].split("\n")
    links = [json.loads(line[3:-3]) for line in lines if line.startswith("%%%")]
    return {"offered": [[b["params"]["action"], b["message"]] for b in links],
            "not_available": [line[2:] for line in lines if line.startswith("- ")]}


def build_snapshot() -> dict:
    """Every data source x phase, with every artifact and with none."""
    return {section: {"{} | {}".format(source, phase): _printed(source, phase, section)
                      for source in sorted(SOURCES) for phase in PHASES}
            for section in SECTIONS}


def test_what_the_buttons_print_matches_the_snapshot() -> None:
    """The buttons print today what the committed snapshot says, row for row."""
    current = build_snapshot()
    if os.environ.get("SOCFW_UPDATE_SNAPSHOT"):
        os.makedirs(os.path.dirname(SNAPSHOT), exist_ok=True)
        with open(SNAPSHOT, "w") as handle:
            json.dump(current, handle, indent=4, sort_keys=True)
            handle.write("\n")
    with open(SNAPSHOT) as handle:
        committed = json.load(handle)
    moved = sorted("{}: {}".format(section, row) for section in SECTIONS
                   for row in set(current[section]) | set(committed.get(section, {}))
                   if current[section].get(row) != committed.get(section, {}).get(row))
    assert not moved, "rows that changed:\n" + "\n".join(moved)


def test_the_snapshot_covers_every_source_and_both_phases() -> None:
    """A source added to the category map shows up here, not silently outside the net."""
    with open(SNAPSHOT) as handle:
        committed = json.load(handle)
    expected = {"{} | {}".format(source, phase) for source in SOURCES for phase in PHASES}
    for section in SECTIONS:
        assert set(committed[section]) == expected
