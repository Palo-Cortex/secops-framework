"""The SOC Check Point NDR rule: what it reads, what it writes, and how it names issues.

checkpointndr_generic_alert_raw carries Behavioral insights from the Check Point
NDR integration. The rule turns each into one issue in real time: severity from
probability, addresses, protection, application, file hash and bytes from
data.statistics, and the port and service or the country parsed from insight.
It reads no _-prefixed field: those are written only by the integration, and a
rule that reads one fails to install on a tenant whose dataset lacks it.

A 30-day production profile found two insight shapes only:
Behavioral.Port.<port>.<service> and Behavioral.Geo.<country>. The service can
contain dots and slashes, the country spaces and commas.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-checkpoint-ndr", "CorrelationRules",
                    "SOC CheckPoint NDR - Behavioral Alerts.yml")
MODEL = os.path.join(ROOT, "Packs", "soc-checkpoint-ndr", "ModelingRules",
                     "SOCCheckPointNDRModelingRules", "SOCCheckPointNDRModelingRules.xif")

# Functions already proven in real-time SOCFW rules. A function the engine won't
# run in real time stops the rule without an error.
PROVEN_REAL_TIME = {
    "regextract", "json_extract_scalar", "json_extract_array", "to_json_string", "arrayindex",
    "to_integer", "to_string", "concat", "coalesce", "if", "lowercase",
}

# Stages and operators that are followed by "(" but are not function calls.
XQL_KEYWORDS = {"filter", "in", "and", "or", "not"}

# Real-time rules accept only these stages.
REAL_TIME_STAGES = {"dataset", "filter", "alter", "fields", "config"}

# Check Point's probability thresholds for Low and Medium.
LOW_BELOW = 60
MEDIUM_BELOW = 80


def rule() -> dict:
    """The shipped correlation rule."""
    with open(RULE) as f:
        return yaml.safe_load(f)


def live_xql() -> str:
    """The rule's query without comments."""
    x = re.sub(r"/\*.*?\*/", " ", rule()["xql_query"], flags=re.S)
    return re.sub(r"//[^\n]*", " ", x)


def stages() -> list[str]:
    """The query's stages in order, whitespace collapsed. A stage starts with a pipe on a new line."""
    return [" ".join(s.split()) for s in re.split(r"\n\s*\|", live_xql()) if s.strip()]


def test_reads_behavioral_insights_only() -> None:
    """The dataset and the raw type filter decide which rows become issues."""
    s = stages()
    assert s[0] == "dataset = checkpointndr_generic_alert_raw"
    assert 'filter type = "Behavioral"' in s


def test_filters_before_any_alter() -> None:
    """The raw filter runs first, so nothing is computed for rows it drops."""
    s = stages()
    assert s[1] == 'filter type = "Behavioral"'


def _severity(probability: int | None) -> str:
    """Check Point's own thresholds: below 60 Low, below 80 Medium, otherwise High."""
    p = probability or 0
    return "Low" if p < LOW_BELOW else "Medium" if p < MEDIUM_BELOW else "High"


def test_severity_follows_probability() -> None:
    """Severity comes from probability on Check Point's thresholds; none is Low."""
    xql = " ".join(live_xql().split())
    assert ('severity = if( coalesce(cp_probability, 0) < 60, "Low", '
            'cp_probability < 80, "Medium", "High" )') in xql
    assert "cp_probability = to_integer(to_string(probability))" in xql
    assert "SEV_0" not in xql and "severity_raw" not in xql
    assert [_severity(p) for p in (None, 10, 34, 59, 60, 64, 79, 80, 100)] == [
        "Low", "Low", "Low", "Low", "Medium", "Medium", "Medium", "High", "High"]
    assert rule()["user_defined_severity"] == "severity"


def test_probability_is_read_through_to_string() -> None:
    """to_integer returns null on a numeric probability column, which made every issue Low."""
    xql = " ".join(live_xql().split())
    assert "cp_probability = to_integer(to_string(probability))" in xql
    with open(MODEL) as f:
        model = f.read()
    for text in (xql, model):
        assert "to_integer(probability)" not in text
    assert "coalesce(to_integer(to_string(probability)), 0) < 60" in model


def test_issue_name_template_keeps_the_prefix() -> None:
    """Analysts and starring are built on the SOC CheckPoint NDR prefix."""
    r = rule()
    assert r["alert_name"] == "SOC CheckPoint NDR - $alert_name"
    assert r["alert_description"] == "$alert_description"


def test_runs_real_time_with_explicit_null_schedule() -> None:
    """REAL_TIME needs the four schedule fields present and null."""
    r = rule()
    assert r["execution_mode"] == "REAL_TIME"
    for key in ("crontab", "search_window", "simple_schedule", "timezone"):
        assert key in r and r[key] is None, key


def test_uses_only_real_time_stages() -> None:
    """No comp, dedup, join, sort, limit, union or bin."""
    for stage in stages():
        assert stage.split(" ", 1)[0] in REAL_TIME_STAGES, stage


def test_uses_only_functions_proven_in_real_time() -> None:
    """split and contains are not on the list; insight is parsed with regextract."""
    called = set(re.findall(r"\b([a-z_]+)\s*\(", live_xql())) - XQL_KEYWORDS
    assert called - PROVEN_REAL_TIME == set()


def _pattern(column: str) -> re.Pattern:
    """The regextract pattern the rule assigns to a column."""
    m = re.search(column + r'\s*=\s*arrayindex\(regextract\(cp_insight, "([^"]+)"\), 0\)', live_xql())
    assert m, column
    return re.compile(m.group(1))


def _parse(insight: str) -> dict:
    """What the rule derives from one insight value."""
    def first(col: str):
        m = _pattern(col).search(insight)
        return m.group(1) if m else None
    port, service, country = first("cp_port"), first("cp_service"), first("cp_country")
    category = "Port" if port is not None else "Geo" if country is not None else "Behavioral"
    if category == "Port":
        name = f"[Network] Unusual port {port} ({service})"
    elif category == "Geo":
        name = f"[Network] Traffic with {country}"
    else:
        name = "[Network] " + insight
    return {"category": category, "subcategory": service if service is not None else country,
            "port": port, "name": name}


def test_port_insights_keep_the_whole_service() -> None:
    """A dotted or slashed service survives intact; the port is its own value."""
    assert _parse("Behavioral.Port.138.nbdatagram") == {
        "category": "Port", "subcategory": "nbdatagram", "port": "138",
        "name": "[Network] Unusual port 138 (nbdatagram)"}
    assert _parse("Behavioral.Port.8185.Streaming.Camera.Wireless-IP.Y-cam") == {
        "category": "Port", "subcategory": "Streaming.Camera.Wireless-IP.Y-cam", "port": "8185",
        "name": "[Network] Unusual port 8185 (Streaming.Camera.Wireless-IP.Y-cam)"}
    assert _parse("Behavioral.Port.9997.splunk-indexing/AWS-web")["subcategory"] == "splunk-indexing/AWS-web"


def test_geo_insights_keep_the_whole_country() -> None:
    """A country with spaces or a comma survives intact; there is no port."""
    assert _parse("Behavioral.Geo.Moldova, Republic Of") == {
        "category": "Geo", "subcategory": "Moldova, Republic Of", "port": None,
        "name": "[Network] Traffic with Moldova, Republic Of"}
    assert _parse("Behavioral.Geo.South Africa")["subcategory"] == "South Africa"


def test_other_insights_fall_back_to_behavioral() -> None:
    """An insight of neither shape is named after itself."""
    assert _parse("Behavioral.Volume.Spike") == {
        "category": "Behavioral", "subcategory": None, "port": None,
        "name": "[Network] Behavioral.Volume.Spike"}


def test_issue_name_and_category_follow_the_parsed_insight() -> None:
    """The XQL builds the names and category the parser above models."""
    xql = " ".join(live_xql().split())
    assert ('cp_category = if(cp_port != null, "Port", cp_country != null, "Geo", "Behavioral")'
            in xql)
    assert "cp_subcategory = coalesce(cp_service, cp_country)" in xql
    assert ('cp_kind = if( cp_category = "Port", '
            'concat("Unusual port ", cp_port, " (", cp_service, ")"), '
            'cp_category = "Geo", concat("Traffic with ", cp_country), cp_insight )') in xql
    assert 'alert_name = concat("[Network] ", cp_kind)' in xql
    assert rule()["user_defined_category"] == "cp_category"


def test_remote_port_comes_from_the_insight() -> None:
    """Every Port insight carries its port; top_service is missing on some rows."""
    assert "action_remote_port = to_integer(cp_port)" in " ".join(live_xql().split())


def test_network_values_come_from_data_statistics() -> None:
    """data is read once; addresses, protection, app, hash and bytes come from it."""
    xql = " ".join(live_xql().split())
    assert xql.count("to_json_string(`data`)") == 1
    for col, path in (("src_ip", "top_src[0]"), ("dst_ip", "top_dst[0]"),
                      ("protection_name", "top_protection_name[0]"),
                      ("app_name", "top_appi_name[0]"), ("file_md5", "top_file_md5[0]")):
        assert f'{col} = json_extract_scalar(cp_data, "$.statistics.{path}")' in xql, col
    for col, path in (("bytes_sent", "total_bytes_sent"), ("bytes_received", "total_bytes_received")):
        assert f'{col} = to_integer(json_extract_scalar(cp_data, "$.statistics.{path}"))' in xql
    assert "$.sourceips" not in xql and "$.destinationips" not in xql and "$.dstports" not in xql
    assert "action_remote_ip = src_ip" in xql and "action_local_ip = dst_ip" in xql


def test_description_is_built_from_columns_and_statistics() -> None:
    """Kind, src -> dst, port, protection and app when present, and probability."""
    xql = " ".join(live_xql().split())
    assert ('alert_description = concat( cp_kind, " | ", coalesce(src_ip, "Unknown"), " -> ", '
            'coalesce(dst_ip, "Unknown"), if(cp_port != null, concat(" | Port: ", cp_port), ""), '
            'if(protection_name != null, concat(" | Protection: ", protection_name), ""), '
            'if(app_name != null, concat(" | Application: ", app_name), ""), '
            '" | Probability: ", coalesce(to_string(cp_probability), "Unknown") )') in xql


def test_leaves_the_console_link_unmapped() -> None:
    """The dataset carries no insight id to build the console link from."""
    assert "externallink" not in rule()["alert_fields"]
    assert "externallink" not in live_xql() and "external_link" not in live_xql()


def _identifiers(xql: str) -> set[str]:
    """Names in the XQL outside string literals and comments."""
    xql = re.sub(r"//[^\n]*", "", xql)
    xql = re.sub(r'"(?:[^"\\]|\\.)*"', '""', xql)
    return set(re.findall(r"`?([A-Za-z_][A-Za-z0-9_]*)`?", xql))


def test_reads_no_underscore_field() -> None:
    """A _-prefixed field is integration-only; reading one breaks the install."""
    r = rule()
    names = _identifiers(r["xql_query"]) | set(r["alert_fields"].values())
    assert not {n for n in names if n.startswith("_")}
    with open(MODEL) as f:
        assert not {n for n in _identifiers(f.read()) if n.startswith("_")}


def test_mitre_fields_stay_empty() -> None:
    """Check Point NDR sends no MITRE data."""
    xql = " ".join(live_xql().split())
    for f in ("mitretacticid", "mitretacticname", "mitretechniqueid", "mitretechniquename"):
        assert f"{f} = null" in xql, f


def test_writes_no_tags() -> None:
    """tags never reaches an XSIAM issue; the platform sets the DS: tag."""
    assert "tags" not in rule()["alert_fields"]
    assert "alert_tags" not in live_xql()


def test_alert_field_names_are_unchanged() -> None:
    """Foundation, layouts and grouping read these issue fields."""
    fields = set(rule()["alert_fields"])
    assert fields >= {
        "vendor", "product", "originalalertid", "originalalertname", "originalalertsource",
        "alert_description", "severity", "mitretacticid", "mitretacticname",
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
