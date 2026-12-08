"""The NIST IR default issue layout carries the AI layout's Assessment and Context tabs.

A Low issue never moves to the AI layout, so after Run lifecycle its assessment has
to be readable where it already is. The two tabs are copied from the AI layout as
they are, so the two layouts show an assessment the same way. The XDR utility tab
(Investigation Tools) is dropped; the Response buttons stay on Alert Overview.

Run: python3 -m pytest tools/test_nist_ir_default_issue_layout.py -v
"""
import json
from pathlib import Path

LAYOUTS = Path(__file__).resolve().parent.parent / "Packs" / "soc-framework-nist-ir-ai" / "Layouts"
DEFAULT = LAYOUTS / "layoutscontainer-NIST_IR_Default_Issue_Layout.json"
AI = LAYOUTS / "layoutscontainer-SOCFramework_NIST_IR_AI_Layout.json"


def tabs(path: Path) -> list[dict]:
    """The layout's issue tabs."""
    return json.loads(path.read_text())["detailsV2"]["tabs"]


def tab(path: Path, name: str) -> dict:
    """One tab by name."""
    (found,) = [t for t in tabs(path) if t.get("name") == name]
    return found


def test_assessment_and_context_are_the_ai_layouts_tabs_unchanged() -> None:
    """Same sections, same scripts, same buttons."""
    for name in ("Assessment", "Context"):
        assert tab(DEFAULT, name) == tab(AI, name)


def test_alert_overview_comes_first_then_assessment_and_context() -> None:
    """An issue that never ran opens on Alert Overview, where Run lifecycle is."""
    names = [t["name"] for t in tabs(DEFAULT) if t.get("type") != "summary"]
    assert names[:3] == ["Alert Overview", "Assessment", "Context"]


def test_investigation_tools_is_gone() -> None:
    """The XDR utility tab is not part of this layout."""
    assert "Investigation Tools" not in [t["name"] for t in tabs(DEFAULT)]


def test_run_lifecycle_contain_and_undo_stay_on_alert_overview() -> None:
    """The Response section keeps its three buttons."""
    (response,) = [s for s in tab(DEFAULT, "Alert Overview")["sections"] if s.get("name") == "Response"]
    assert [i["name"] for i in response["items"]] == ["Run lifecycle", "Contain", "Undo Containment"]


def test_every_tab_id_is_unique() -> None:
    """Copied tabs must not collide with the layout's own."""
    ids = [t["id"] for t in tabs(DEFAULT)]
    assert len(ids) == len(set(ids))
