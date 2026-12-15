"""The SOC Check Point NDR rule: what it reads, what it writes, and how it names issues.

checkpointndr_generic_alert_raw carries Behavioral insights from the Check Point
NDR integration. The rule turns each into one issue: severity from the
SEV_0X0_* ladder in _alert_data, addresses and ports for grouping, and the
alert fields Foundation reads.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-checkpoint-ndr", "CorrelationRules",
                    "SOC CheckPoint NDR - Behavioral Alerts.yml")


def rule() -> dict:
    """The shipped correlation rule."""
    with open(RULE) as f:
        return yaml.safe_load(f)


def live_xql() -> str:
    """The rule's query without comments."""
    x = re.sub(r"/\*.*?\*/", " ", rule()["xql_query"], flags=re.S)
    return re.sub(r"//[^\n]*", " ", x)


def stages() -> list[str]:
    """The query's stages in order, whitespace collapsed."""
    return [" ".join(s.split()) for s in live_xql().split("|")]


def test_reads_behavioral_insights_only() -> None:
    """The dataset and the raw type filter decide which rows become issues."""
    s = stages()
    assert s[0] == "dataset = checkpointndr_generic_alert_raw"
    assert 'filter type = "Behavioral"' in s


def test_filters_before_any_alter() -> None:
    """The raw filter runs first, so nothing is computed for rows it drops."""
    s = stages()
    assert s[1] == 'filter type = "Behavioral"'


def test_severity_follows_the_vendor_ladder() -> None:
    """Each SEV_0X0_* value maps to its XSIAM severity; anything else is Low."""
    xql = " ".join(live_xql().split())
    for raw, sev in (("SEV_050_CRITICAL", "Critical"), ("SEV_040_HIGH", "High"),
                     ("SEV_030_MEDIUM", "Medium"), ("SEV_020_LOW", "Low"),
                     ("SEV_010_INFO", "Informational")):
        assert f'severity_raw = "{raw}", "{sev}"' in xql, raw
    assert re.search(r'severity_raw = "SEV_010_INFO", "Informational", "Low" \)', xql)
    assert 'severity_raw = json_extract_scalar(_alert_data, "$.severity")' in xql
    assert rule()["user_defined_severity"] == "severity"


def test_issue_name_is_unchanged() -> None:
    """Analysts and starring are built on the issue name."""
    r = rule()
    assert r["alert_name"] == "SOC CheckPoint NDR - $alert_name"
    assert r["alert_description"] == "$alert_description"
    assert '| alter alert_name = concat( "[Network] "' in " ".join(live_xql().split())


def test_alert_field_names_are_unchanged() -> None:
    """Foundation, layouts and grouping read these issue fields."""
    fields = set(rule()["alert_fields"])
    assert fields >= {
        "vendor", "product", "originalalertid", "originalalertname", "originalalertsource",
        "externallink", "alert_description", "severity", "mitretacticid", "mitretacticname",
        "mitretechniqueid", "mitretechniquename", "action_local_ip", "action_remote_ip",
        "action_remote_port", "externalconfidence", "checkpoint_protection",
        "checkpoint_subcategory", "checkpoint_bytes_sent",
    }


def test_suppresses_repeats_of_one_alert() -> None:
    """The same NDR alert seen again within the hour raises no second issue."""
    r = rule()
    assert r["suppression_enabled"] is True
    assert r["suppression_duration"] == "1 hours"
    assert r["suppression_fields"] == ["originalalertid"]
    assert "originalalertid = cp_id" in " ".join(live_xql().split())
