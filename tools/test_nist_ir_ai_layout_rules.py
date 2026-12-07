"""The NIST IR AI pack's two issue layout rules split issues between them with no overlap.

Pack layout rules install at the top of the tenant's list in an order the pack
cannot set, so neither rule may depend on running before the other. The AI rule
takes issues on an AI entry point; the default rule takes every other issue.
Adding an entry point to one rule and not the other would send its issues to
the wrong layout, which is what these tests catch.

Run: python3 -m pytest tools/test_nist_ir_ai_layout_rules.py -v
"""
import json
from pathlib import Path

RULES = Path(__file__).resolve().parent.parent / "Packs" / "soc-framework-nist-ir-ai" / "LayoutRules"
AI_RULE = RULES / "layoutrule-SOCFramework_NIST_IR_AI.json"
DEFAULT_RULE = RULES / "layoutrule-SOCFramework_Default.json"


def conditions(path: Path) -> tuple[str, list[dict]]:
    """The rule's join (AND or OR) and its conditions."""
    flt = json.loads(path.read_text())["alerts_filter"]["filter"]
    (join, terms), = flt.items()
    return join, terms


def playbooks(terms: list[dict], search_type: str) -> set[str]:
    """The playbookId values the conditions compare with search_type."""
    return {t["SEARCH_VALUE"] for t in terms
            if t["SEARCH_FIELD"] == "playbookId" and t["SEARCH_TYPE"] == search_type}


def test_the_ai_rule_takes_issues_on_any_ai_entry_point() -> None:
    """An OR of playbookId equals, one per AI entry point."""
    join, terms = conditions(AI_RULE)
    assert join == "OR"
    assert playbooks(terms, "EQ") and len(playbooks(terms, "EQ")) == len(terms)


def test_the_default_rule_takes_every_issue_the_ai_rule_does_not() -> None:
    """An AND of playbookId not-equals over exactly the AI rule's entry points."""
    join, terms = conditions(DEFAULT_RULE)
    assert join == "AND"
    assert len(playbooks(terms, "NEQ")) == len(terms)
    assert playbooks(terms, "NEQ") == playbooks(conditions(AI_RULE)[1], "EQ")


def test_the_default_rule_serves_the_default_layout() -> None:
    """The rule points at the layout this pack ships for issues the lifecycle has not run on."""
    rule = json.loads(DEFAULT_RULE.read_text())
    assert rule["layout_id"] == "SOCFramework Default Issue Layout"
    assert (RULES.parent / "Layouts" / "layoutscontainer-SOCFramework_Default_Issue_Layout.json").exists()
