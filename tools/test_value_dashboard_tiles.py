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
