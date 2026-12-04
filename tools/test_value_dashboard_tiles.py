"""A single-number tile on a value dashboard always has a number to show.

A tile whose query ends in a null shows "Could not Visualize". That happens when
the last step averages or sums rows and the time frame holds none: a new tenant,
a short time frame, or a mode the tenant does not run in. Counts are safe (no
rows counts as 0); an average, a sum or arithmetic on one has to fall back to 0.
"""
import json
import re
from pathlib import Path

import pytest

DASHBOARDS = Path(__file__).resolve().parent.parent / "Packs" / "soc-framework-nist-ir-ai" / "XSIAMDashboards"
FILES = (
    "NIST_IR_AI_Value_Driver_Metrics.json",
    "NIST_IR_AI_Value_Metrics.json",
    "NIST_IR_AI_Value_Metrics_Shadow.json",
)
FULL_WIDTH = 100  # widths are a percentage of the row
NEVER_NULL = re.compile(r"comp\s+count(_distinct)?\(|=\s*coalesce\(|=\s*if\(")


def single_number_tiles() -> list:
    """(dashboard file, tile title, value column, query) for every single-number tile."""
    tiles = []
    for name in FILES:
        for widget in json.loads((DASHBOARDS / name).read_text())["widgets_data"]:
            options = widget["data"]["viewOptions"]
            if options.get("type") != "single":
                continue
            column = next(c["command"]["value"] for c in options["commands"] if c["command"]["name"] == "yaxis")
            tiles.append((name, widget["title"], column, widget["data"]["phrase"].split("| view")[0]))
    return tiles


def stage_that_sets(column: str, query: str) -> str:
    """The last query stage that gives the column its value."""
    sets_column = re.compile(rf"\b{re.escape(column)}\s*=|\bas\s+{re.escape(column)}\b")
    setters = [stage for stage in query.split("\n|") if sets_column.search(stage)]
    return setters[-1] if setters else ""


@pytest.mark.parametrize(("dashboard", "title", "column", "query"), single_number_tiles())
def test_a_single_number_tile_never_ends_in_a_null(dashboard: str, title: str, column: str, query: str) -> None:
    stage = stage_that_sets(column, query)
    problem = f"{dashboard} / {title}: {column} can be null when no rows match: {stage.strip()!r}"
    assert NEVER_NULL.search(stage), problem


PHASES = ("containment", "eradication", "recovery")
LIVE = ("Issues Contained", "Issues Eradicated", "Issues Recovered")
SHADOW = ("Issues XSIAM Would Contain", "Issues XSIAM Would Eradicate", "Issues XSIAM Would Recover")
PHASE_COUNTERS = {
    "NIST_IR_AI_Value_Metrics.json": {"production": LIVE},
    "NIST_IR_AI_Value_Metrics_Shadow.json": {"shadow": SHADOW},
    "NIST_IR_AI_Value_Driver_Metrics.json": {"production": LIVE, "shadow": SHADOW},
}


def phase_counter_queries(dashboard: str, titles: tuple) -> list:
    """The three counters' queries with the phase name and the output column taken out."""
    by_title = {title: (column, query) for name, title, column, query in single_number_tiles() if name == dashboard}
    stripped = []
    for title, phase in zip(titles, PHASES, strict=True):
        assert title in by_title, f"{dashboard} has no tile {title!r}"
        column, query = by_title[title]
        assert f'lowercase(phase) = "{phase}"' in query, f"{dashboard} / {title} does not count the {phase} phase"
        stripped.append(query.replace(phase, "PHASE").replace(column, "COLUMN"))
    return stripped


@pytest.mark.parametrize(("dashboard", "mode", "titles"),
                         [(d, mode, titles) for d, modes in PHASE_COUNTERS.items() for mode, titles in modes.items()])
def test_contained_eradicated_and_recovered_count_the_same_way(dashboard: str, mode: str, titles: tuple) -> None:
    """
    Recovery follows eradication follows containment, so the three counters on a
    dashboard must count the same rows in the same mode. Counting recovery in
    every mode beside containment that ran live showed issues recovered that were
    never contained.
    """
    queries = phase_counter_queries(dashboard, titles)
    assert len(set(queries)) == 1, f"{dashboard}: the {mode} counters differ in more than the phase"
    assert f'execution_mode = "{mode}"' in queries[0] and 'event_type = "command"' in queries[0]


@pytest.mark.parametrize("name", FILES)
def test_every_tile_is_placed_once_and_every_placed_tile_exists(name: str) -> None:
    """A tile the layout leaves out never shows; a layout key with no tile shows as "Widget Deleted"."""
    dashboard = json.loads((DASHBOARDS / name).read_text())
    placed = [cell["key"] for row in dashboard["dashboards_data"][0]["layout"] for cell in row["data"]]
    defined = [widget["widget_key"] for widget in dashboard["widgets_data"]]
    assert sorted(placed) == sorted(defined) and len(set(placed)) == len(placed)


@pytest.mark.parametrize("name", FILES)
def test_a_row_of_tiles_fills_the_width_exactly(name: str) -> None:
    dashboard = json.loads((DASHBOARDS / name).read_text())
    for row in dashboard["dashboards_data"][0]["layout"]:
        assert sum(cell["data"]["width"] for cell in row["data"]) == FULL_WIDTH, row["id"]


@pytest.mark.parametrize("name", FILES)
def test_a_dashboard_carries_its_id_where_the_platform_reads_it(name: str) -> None:
    """
    The platform's dashboard schema requires `id` inside `dashboards_data` and calls
    `global_id` deprecated. A dashboard with only `global_id` kept its first name and
    layout on a tenant through every later upload.
    """
    document = json.loads((DASHBOARDS / name).read_text())
    dashboard = document["dashboards_data"][0]
    assert dashboard.get("id"), f"{name}: dashboards_data has no id"
    assert dashboard["id"] == dashboard.get("global_id") == document.get("id")
