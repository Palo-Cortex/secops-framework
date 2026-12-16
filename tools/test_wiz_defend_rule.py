"""The SOC Wiz Defend - Detection rule.

Wiz Defend writes one row per detection to `wizdefend_generic_alert_raw`, and
each detection carries the Wiz issue (case) it belongs to in `issue.id`. The
rule raises one issue per detection, groups every detection of a Wiz issue into
one case through the causality id, and keeps each detection's own severity, so
the case rises when Wiz adds a higher one. Repeats of the same rule at the same
severity inside a Wiz issue are suppressed. CrowdStrike-sourced detections are
left to the CrowdStrike pack.
"""
import os
import re

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = os.path.join(ROOT, "Packs", "soc-wiz-defend", "CorrelationRules", "SOC Wiz Defend - Detection.yml")


def rule() -> dict:
    """The shipped correlation rule."""
    with open(RULE) as f:
        return yaml.safe_load(f)


def xql() -> str:
    """The rule's query without comments."""
    q = re.sub(r"/\*.*?\*/", "", rule()["xql_query"], flags=re.S)
    return re.sub(r"//[^\n]*", "", q)


def stages() -> list:
    """The query's pipeline stages, in order."""
    return [re.sub(r"\s+", " ", s).strip() for s in re.split(r"\n\s*\|", xql()) if s.strip()]


def test_reads_the_defend_dataset_in_real_time() -> None:
    """Vendor rules ship REAL_TIME with no schedule."""
    r = rule()
    assert r["xql_query"].lstrip().startswith("dataset = wizdefend_generic_alert_raw")
    assert r["execution_mode"] == "REAL_TIME"
    assert r["crontab"] is None
    assert r["search_window"] is None
    assert r["simple_schedule"] is None
    assert r["is_enabled"] is True


def test_first_stage_drops_empty_rows() -> None:
    """About 2% of rows carry no fields; the first stage after the dataset drops them."""
    assert stages()[1] == "filter id != null"


def test_crowdstrike_sourced_detections_are_left_to_the_crowdstrike_pack() -> None:
    """Detections Wiz takes from CrowdStrike would duplicate the CrowdStrike pack's issues."""
    filters = [s for s in stages() if s.startswith("filter")]
    assert filters == [
        "filter id != null",
        'filter ruleMatch -> rule.sourceType != "CROWD_STRIKE"',
    ], "scope is non-empty rows minus CrowdStrike, nothing else"


def test_severity_maps_one_to_one() -> None:
    """Each detection keeps its own Wiz severity."""
    q = xql()
    for wiz, xsiam in (("CRITICAL", "Critical"), ("HIGH", "High"), ("MEDIUM", "Medium"), ("LOW", "Low")):
        assert re.search(r'severity = "%s",\s*"%s"' % (wiz, xsiam), q), wiz
    r = rule()
    assert r["severity"] == "User Defined"
    assert r["user_defined_severity"] == "severity"
    assert r["alert_fields"]["severity"] == "severity"


def test_detections_of_one_wiz_issue_share_a_causality_id() -> None:
    """The Wiz issue id becomes the causality id, so its detections group into one case."""
    q = xql()
    assert re.search(r"wiz_issue_id\s*= issue -> id", q)
    assert re.search(r'causality_synth = if\(wiz_issue_id != null, concat\("wiz-issue-", wiz_issue_id\), null\)', q)
    assert rule()["alert_fields"]["causality_actor_causality_id"] == "causality_synth"


def test_repeats_inside_a_wiz_issue_are_suppressed() -> None:
    """Same Wiz issue, same rule, same severity: one issue per window.

    Suppression reads dataset columns, so it names the columns that hold the
    Wiz issue and the rule (ruleMatch carries only the rule), not computed ones.
    """
    r = rule()
    assert r["suppression_enabled"] is True
    assert r["suppression_fields"] == ["issue", "ruleMatch", "severity"]
    assert r["suppression_duration"] == "24 hours"


def test_alert_id_name_description_and_links() -> None:
    """Alert ID is the detection id; the Wiz detection and Wiz issue links both reach the issue."""
    q = xql()
    fields = rule()["alert_fields"]
    assert re.search(r"originalalertid\s+= id\b", q)
    assert re.search(r"wiz_rule_name\s*= ruleMatch -> rule\.name", q)
    assert re.search(r"externallink\s+= url\b", q)
    assert re.search(r"wiz_issue_url\s*= issue -> url", q)
    assert fields["originalalertid"] == "originalalertid"
    assert fields["externallink"] == "externallink"
    assert fields["alert_description"] == "alert_description"
    assert re.search(r"coalesce\(description, wiz_rule_name", q)


def test_user_is_the_primary_actor() -> None:
    """primaryActor holds only an id, so its name comes from the matching actors[] element."""
    q = xql()
    assert re.search(r"primary_actor_id\s*= primaryActor -> id", q)
    assert re.search(r'json_extract_scalar\(actor_1, "\$\.id"\) = primary_actor_id, actor_1, actor_0', q)
    for key in ("externalId", "name"):
        assert 'json_extract_scalar(primary_actor, "$.%s")' % key in q
    assert rule()["alert_fields"]["actor_effective_username"] == "actor_effective_username"


def test_ip_comes_from_the_triggering_event() -> None:
    """The actor IP of the first triggering event is the remote IP."""
    q = xql()
    assert 'json_extract_array(to_json_string(triggeringEvents), "$.nodes")' in q
    assert 'json_extract_scalar(event_0, "$.actorIP")' in q
    assert rule()["alert_fields"]["action_remote_ip"] == "action_remote_ip"


def test_process_hash_is_sha1_and_stays_out_of_sha256_fields() -> None:
    """Wiz sends a SHA1 process hash; no SHA256 field may carry it."""
    q = xql()
    assert '"$.extraDetails.processTree"' in q
    assert re.search(r"actor_process_command_line\s+= process_command", q)
    assert re.search(r"actor_process_image_path\s+= process_path", q)
    assert not re.search(r"sha256\s*= process_sha1", q)
    for target, source in rule()["alert_fields"].items():
        if "sha256" in target:
            assert source != "process_sha1", target


def test_cloud_resource_and_account_reach_the_description() -> None:
    """No issue field holds cloud context yet, so resource, account and cluster go in the description."""
    q = xql()
    for label in ("Resource:", "Account:", "Region:", "Cluster:", "Namespace:", "Wiz issue:"):
        assert label in q, label


def test_no_mitre() -> None:
    """Wiz Defend sends no ATT&CK fields."""
    assert rule()["mitre_defs"] == {}


def test_title_names_the_cloud_resource_and_the_wiz_rule() -> None:
    """[Cloud] {resource} - {Wiz rule}."""
    assert re.search(r'alert_name = concat\(\s*"\[Cloud\] "', xql())

