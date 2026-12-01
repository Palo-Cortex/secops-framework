"""SOC CrowdStrike Falcon - Endpoint All Alerts raises no Informational detections.

Half of what Falcon sends for endpoints is Informational: on a production
tenant, 9,745 of 19,949 detections in 30 days. An Informational issue joins no
case and starts no playbook, so it only adds rows to the issues table. The
rule drops them as soon as it has read the severity. A detection with no
severity is kept: absent is not Informational.

The rule runs in real time, so the filter may use only functions it already
runs in real time.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-crowdstrike-falcon", "CorrelationRules",
                    "SOC CrowdStrike Falcon - Endpoint All Alerts.yml")
CONTRACT = os.path.join(ROOT, "schemas", "vendors", "crowdstrike-falcon", "falcon-detections.yaml")

INFORMATIONAL_FILTER = re.compile(
    r'\|\s*filter\s+severity_name\s*=\s*null\s+or\s+lowercase\(severity_name\)\s*!=\s*"informational"')


def rule() -> dict:
    """Return the shipped correlation rule."""
    with open(RULE) as f:
        return yaml.safe_load(f)


def live_xql() -> str:
    """Return the shipped rule's query without comments or the commented-out CIE block."""
    xql = re.sub(r"/\*.*?\*/", "", rule()["xql_query"], flags=re.S)
    return "\n".join(line for line in xql.splitlines() if not line.strip().startswith("//"))


def test_still_real_time() -> None:
    """The fix does not change how the rule runs."""
    assert rule()["execution_mode"] == "REAL_TIME"


def test_informational_detections_are_dropped() -> None:
    """The rule filters out Informational and keeps detections with no severity."""
    assert INFORMATIONAL_FILTER.search(live_xql()), "the rule raises Informational detections"


def test_the_filter_comes_as_soon_as_the_severity_is_read() -> None:
    """The severity is read from rawJSON; the filter follows it, before any other work."""
    xql = live_xql()
    read = xql.index('severity_name                   = json_extract_scalar(originalrawlog, "$.severity_name")')
    informational = INFORMATIONAL_FILTER.search(xql).start()
    next_step = xql.index("| alter severity_int_raw")
    assert read < informational < next_step


def test_the_contract_carries_the_filter() -> None:
    """The filter lives in the contract, so the next emit keeps it."""
    with open(CONTRACT) as f:
        rules = yaml.safe_load(f)["correlation_rules"]
    assert all(INFORMATIONAL_FILTER.search(r["pre_alter"]) for r in rules)
