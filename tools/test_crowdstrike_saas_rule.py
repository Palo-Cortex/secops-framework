"""SOC CrowdStrike Falcon - SaaS All Alerts raises no Informational detections.

Falcon SaaS Security sends most of its detections as Informational: on a
production tenant, 243,678 of 285,398 in 30 days, about 8,100 a day. XSIAM
disables a correlation rule that reaches 5,000 hits in 24 hours, so the rule
has to drop them before it raises anything. A detection with no severity is
kept: absent is not Informational.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-crowdstrike-saas", "CorrelationRules",
                    "SOC CrowdStrike Falcon - SaaS All Alerts.yml")
CONTRACT = os.path.join(ROOT, "schemas", "vendors", "crowdstrike-saas", "crowdstrike-saas.yaml")

INFORMATIONAL_FILTER = re.compile(
    r'\|\s*filter\s+severity_name\s*=\s*null\s+or\s+lowercase\(severity_name\)\s*!=\s*"informational"')


def live_xql() -> str:
    """Return the shipped rule's query without comments or the commented-out CIE block."""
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
    product = xql.index('filter product = "saas-security"')
    informational = INFORMATIONAL_FILTER.search(xql).start()
    assert product < informational
    assert "| alter" not in xql[product:informational], "work is done on rows the rule then drops"


def test_the_contract_carries_the_filter() -> None:
    """The filter lives in the contract, so the next emit keeps it."""
    with open(CONTRACT) as f:
        rules = yaml.safe_load(f)["correlation_rules"]
    assert all(INFORMATIONAL_FILTER.search(r["pre_alter"]) for r in rules)


# --- Which SaaS app, and why the login looked risky ---------------------------
#
# On a production tenant every SaaS detection names its app (saas_name, 100%)
# and carries the risk flags behind it (is_new_country, is_new_asn, ...), and
# the login IP is source_ip (99.97%). These may be missing on a tenant that has
# never ingested them, so the rule reads them from rawJSON: a column the tenant
# lacks fails the pack install.

RAW = 'json_extract_scalar(to_json_string(rawJSON), "$.%s")'


def rule_yaml() -> dict:
    """Return the shipped correlation rule."""
    with open(RULE) as f:
        return yaml.safe_load(f)


def test_app_result_and_flags_are_read_from_raw_json() -> None:
    """saas_name, the integration, result, source_ip and each risk flag come from rawJSON."""
    xql = live_xql()
    for key in ("saas_name", "account_integration_title", "result", "source_ip", "is_new_country",
                "is_new_asn", "is_new_os", "is_suspicious_asn", "is_vpn", "is_proxy"):
        assert RAW % key in xql, key + " is not read from rawJSON"


def test_the_title_names_the_app() -> None:
    """[SaaS] user - app | tactic: detection, in the query and in the CIE overlay."""
    title = re.compile(r'"\[SaaS\] ",\s*coalesce\(actor_effective_username, user_name, "Unknown"\),\s*'
                       r'" - ",\s*coalesce\(saas_name, "SaaS"\),\s*" \| ",\s*'
                       r'coalesce\(mitre_tactic, category, "SaaS Activity"\)')
    assert title.search(live_xql())
    with open(CONTRACT) as f:
        overlay = yaml.safe_load(f)["correlation_rules"][0]["cie_overlay"]
    assert title.search(overlay), "the CIE overlay keeps the old title"


def test_the_title_ends_with_the_detection_not_the_user() -> None:
    """display_name is reused for the user's identity earlier in the query, so the title reads the
    detection's own name from crowdstrike_original_display_name ("Login from a new country")."""
    detection = re.compile(r'": ",\s*coalesce\(crowdstrike_original_display_name, name, "Detection"\)')
    xql = live_xql()
    assert detection.search(xql)
    assert xql.index("| alter crowdstrike_original_display_name = display_name") < \
        xql.index("| alter display_name   = coalesce(idr_display_name")
    with open(CONTRACT) as f:
        overlay = yaml.safe_load(f)["correlation_rules"][0]["cie_overlay"]
    assert detection.search(overlay), "the CIE overlay keeps the old title"


def test_the_description_says_app_result_and_risk() -> None:
    """The description names the app and integration, the result and the risk flags."""
    d = rule_yaml()["alert_description"]
    for part in ("App: $saas_name ($account_integration_title)", "Result: $result", "Risk: $risk_flags"):
        assert part in d, part


def test_risk_flags_say_none_when_nothing_is_flagged() -> None:
    """Each flag set to true adds its name; none set reads 'none flagged', never empty."""
    xql = live_xql()
    assert re.search(r'if\(cs_is_new_country = "true", "new country, ", ""\)', xql)
    assert re.search(r'risk_flags = if\(risk_flags_raw = "", "none flagged", rtrim\(risk_flags_raw, ", "\)\)', xql)


def test_the_login_ip_is_source_ip_before_the_summary_text() -> None:
    """local_ip is the detection's source_ip; the regex on the summary is the fallback."""
    assert re.search(r"alter local_ip = coalesce\(cs_source_ip, arrayindex\(regextract\(", live_xql())


def test_the_new_fields_reach_the_issue() -> None:
    """The fields the description names are in the rule's output."""
    with open(CONTRACT) as f:
        projection = yaml.safe_load(f)["correlation_rules"][0]["final_projection"]
    for f in ("saas_name", "account_integration_title", "result", "risk_flags"):
        assert f in projection, f
