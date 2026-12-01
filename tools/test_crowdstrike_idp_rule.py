"""SOC CrowdStrike Falcon - IDP All Alerts raises no Informational detections.

Falcon Identity Protection sends most of its detections as Informational: on a
production tenant, 305,683 of 312,770 in 30 days, about 10,000 a day. XSIAM
disables a correlation rule that reaches 5,000 hits in 24 hours, so the rule
has to drop them before it raises anything. A detection with no severity is
kept: absent is not Informational.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-crowdstrike-idp", "CorrelationRules",
                    "SOC CrowdStrike Falcon - IDP All Alerts.yml")
CONTRACT = os.path.join(ROOT, "schemas", "vendors", "crowdstrike-idp", "crowdstrike-idp.yaml")

INFORMATIONAL_FILTER = re.compile(
    r'\|\s*filter\s+severity_name\s*=\s*null\s+or\s+lowercase\(severity_name\)\s*!=\s*"informational"')


def live_xql() -> str:
    """The shipped rule's query with comments and the commented-out CIE block removed."""
    with open(RULE) as f:
        xql = yaml.safe_load(f)["xql_query"]
    xql = re.sub(r"/\*.*?\*/", "", xql, flags=re.S)
    return "\n".join(line for line in xql.splitlines() if not line.strip().startswith("//"))


def test_informational_detections_are_dropped() -> None:
    """The rule filters out Informational and keeps detections with no severity."""
    assert INFORMATIONAL_FILTER.search(live_xql()), "the rule raises Informational detections"


def test_the_filter_comes_right_after_the_product_filter() -> None:
    """Informational rows are dropped before the rule does any work on them."""
    xql = live_xql()
    product = xql.index('filter product = "idp"')
    informational = INFORMATIONAL_FILTER.search(xql).start()
    assert product < informational
    assert "| alter" not in xql[product:informational], "work is done on rows the rule then drops"


def test_the_contract_carries_the_filter() -> None:
    """The filter lives in the contract, so the next emit keeps it."""
    with open(CONTRACT) as f:
        rules = yaml.safe_load(f)["correlation_rules"]
    assert all(INFORMATIONAL_FILTER.search(r["pre_alter"]) for r in rules)
