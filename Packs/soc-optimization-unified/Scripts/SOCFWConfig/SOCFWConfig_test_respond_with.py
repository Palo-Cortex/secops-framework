"""
SOCFWConfig_test_respond_with.py

command=respond_with: a tenant names which product responds for a kind of
action. One product for identity and one for email; for endpoint a product per
data source, with source=default for the rest. Naming a product puts that
kind's changing actions into Shadow Mode and says so; removing a name leaves
the Shadow Mode switches as they are and says so.

Uses the shipped lists and the in-memory tenant from SOCFWConfig_test.py.

Run: pytest Scripts/SOCFWConfig/SOCFWConfig_test_respond_with.py -v
"""
import json
import os
import sys

import pytest

from SOCFWConfig_test import HERE, NEW, Tenant, run

LISTS = os.path.join(HERE, "..", "..", "Lists")


def shipped(name: str) -> dict:
    """The content of a list as the pack ships it."""
    with open(os.path.join(LISTS, name, f"{name}_data.json")) as f:
        return json.load(f)


CLASS_MAP = shipped("SOCActionClassMap_V3")
SOURCES = shipped("SOCProductCategoryMap_V3")

ENTRA = "Microsoft Graph User"
ACTIVE_DIRECTORY = "Active Directory Query v2"
ABNORMAL = "Abnormal Security"
CORTEX = "Cortex Core - IR"
DEFENDER = "Microsoft Defender Advanced Threat Protection"
CROWDSTRIKE = "CrowdStrike Falcon"
GRAPH_ALERTS_SOURCE = "ds_msft_graph_security_alerts"
ANALYST_CAN_DISABLE_USERS = {"shadow": {"soc-disable-user": {"analyst": False},
                                        "soc-clear-sessions": {"analyst": False}}}


def tenant(config: dict | None = None) -> Tenant:
    """A tenant with the shipped class map and data sources, and the given tenant config if any."""
    lists = {"SOCActionClassMap_V3": CLASS_MAP, "SOCProductCategoryMap_V3": SOURCES}
    if config is not None:
        lists[NEW] = config
    return Tenant(**lists)


# ── showing ───────────────────────────────────────────────────────────────────

def test_with_nothing_set_it_shows_each_kind_and_the_products_that_can_be_named() -> None:
    """Given a tenant with no respond_with, when the command runs with no arguments, then it
    shows nothing set, lists the products each kind can name, and writes nothing."""
    t = tenant()
    r = run(t, command="respond_with")
    assert r.outputs["settings"] == {} and r.outputs["dry_run"] and t.writes() == []
    assert ENTRA in r.outputs["products"]["identity"] and ACTIVE_DIRECTORY in r.outputs["products"]["identity"]
    assert ABNORMAL in r.outputs["products"]["email"] and CORTEX in r.outputs["products"]["endpoint"]
    assert "each data source's own answer" in r.readable_output


def test_what_is_set_is_shown() -> None:
    """Given a tenant that names Entra and an endpoint default, when the command runs with no
    arguments, then both are shown."""
    cfg = {"respond_with": {"identity": ENTRA, "endpoint": {"default": CORTEX}}}
    r = run(tenant(cfg), command="respond_with")
    assert r.outputs["settings"] == cfg["respond_with"]
    assert ENTRA in r.readable_output and CORTEX in r.readable_output


# ── naming a product ──────────────────────────────────────────────────────────

def test_naming_a_product_is_a_dry_run_by_default() -> None:
    """Given a tenant with nothing set, when identity is named without apply, then nothing is
    written and the command to write it is given."""
    t = tenant({})
    r = run(t, command="respond_with", identity=ENTRA)
    assert r.outputs["dry_run"] and r.outputs["changed"] and not r.outputs["applied"] and t.writes() == []
    assert r.outputs["apply_command"] == f'!SOCFWConfig command=respond_with identity="{ENTRA}" apply=yes'


def test_apply_writes_the_section_keeps_other_sections_and_records() -> None:
    """Given a tenant with other settings, when identity and email are named with apply, then
    the section is written beside them and each change is recorded without an issue or phase."""
    t = tenant({"triage": {"window_hours": 12}})
    r = run(t, command="respond_with", identity=ENTRA, email=ABNORMAL, apply="yes")
    assert r.outputs["applied"] and r.outputs["recorded"]
    assert t.config() == {"triage": {"window_hours": 12}, "respond_with": {"identity": ENTRA, "email": ABNORMAL}}
    rows = [x for x in t.rows if x["event_type"] == "config_change"]
    assert [x["action_taken"] for x in rows] == [f"identity: (not set) -> {ENTRA}", f"email: (not set) -> {ABNORMAL}"]
    assert all("incident_id" not in x and "phase" not in x for x in rows)


def test_the_first_write_creates_a_json_list() -> None:
    """Given a tenant with no tenant config list, when a product is named with apply, then the
    list is created as JSON."""
    t = tenant()
    run(t, command="respond_with", identity=ENTRA, apply="yes")
    assert t.types[NEW] == "json" and t.config() == {"respond_with": {"identity": ENTRA}}


def test_a_product_is_matched_without_regard_to_case_and_stored_as_the_registry_spells_it() -> None:
    """Given the registry spells the product one way, when it is typed in another case, then
    the registry's spelling is stored, because the wrapper matches it exactly."""
    t = tenant({})
    run(t, command="respond_with", identity="microsoft graph user", apply="yes")
    assert t.config()["respond_with"] == {"identity": ENTRA}


def test_naming_the_same_product_again_changes_nothing() -> None:
    """Given Entra is already named, when it is named again with apply, then nothing is written."""
    t = tenant({"respond_with": {"identity": ENTRA}})
    r = run(t, command="respond_with", identity=ENTRA, apply="yes")
    assert not r.outputs["changed"] and t.writes() == []


# ── what is refused ───────────────────────────────────────────────────────────

def test_a_product_the_registry_does_not_know_is_refused_and_the_valid_ones_are_listed() -> None:
    """Given a name no action has a response for, when it is named, then it is refused, the
    products that can be named are listed, and nothing is written."""
    t = tenant({})
    with pytest.raises(RuntimeError, match="Not A Product is not a product that can respond for identity") as e:
        run(t, command="respond_with", identity="Not A Product", apply="yes")
    assert ENTRA in str(e.value) and t.writes() == []


def test_a_product_of_another_kind_is_refused() -> None:
    """Given CrowdStrike has no identity action, when it is named for identity, then it is refused."""
    with pytest.raises(RuntimeError, match="CrowdStrike Falcon is not a product that can respond for identity"):
        run(tenant({}), command="respond_with", identity=CROWDSTRIKE, apply="yes")


@pytest.mark.parametrize("args", [{"endpoint": CORTEX}, {"source": "default"}])
def test_endpoint_and_source_are_given_together(args: dict) -> None:
    """Given endpoint is set per data source, when only one of endpoint and source is given,
    then it is refused and both forms are shown."""
    t = tenant({})
    with pytest.raises(RuntimeError, match="source=default endpoint=") as e:
        run(t, command="respond_with", apply="yes", **args)
    assert "source=<data source> endpoint=" in str(e.value) and t.writes() == []


def test_a_data_source_the_framework_does_not_know_is_refused() -> None:
    """Given a source key that is not in the data source list, when it is named, then it is
    refused and the command that lists the keys is given."""
    with pytest.raises(RuntimeError, match="ds_not_a_source is not a data source") as e:
        run(tenant({}), command="respond_with", source="ds_not_a_source", endpoint=CORTEX, apply="yes")
    assert "!SOCFWConfig command=respond_with" in str(e.value)


def test_the_arguments_are_refused_on_other_commands() -> None:
    """Given identity belongs to respond_with, when it is passed to another command, then it is refused."""
    with pytest.raises(RuntimeError, match="identity is for command=respond_with"):
        run(tenant({}), command="triage", identity=ENTRA)


@pytest.mark.parametrize("cfg, message", [
    ({"respond_with": ENTRA}, "'respond_with' in SOCFWTenantConfig is not an object"),
    ({"respond_with": {"identity": [ENTRA]}}, "'respond_with.identity' in SOCFWTenantConfig is not a product name"),
    ({"respond_with": {"endpoint": CORTEX}}, "'respond_with.endpoint' in SOCFWTenantConfig is not an object"),
])
def test_a_section_in_the_wrong_shape_is_never_overwritten(cfg: dict, message: str) -> None:
    """Given the section holds something the command did not write, when a product is named,
    then it is refused and the list is left as it was."""
    t = tenant(cfg)
    with pytest.raises(RuntimeError, match=message):
        run(t, command="respond_with", email=ABNORMAL, apply="yes")
    assert t.config() == cfg


def test_when_the_class_map_cannot_be_read_nothing_is_written() -> None:
    """Given the list that says which kind each action is cannot be read, when a product is
    named, then the command stops and writes nothing."""
    t = Tenant(**{NEW: {}})
    with pytest.raises(RuntimeError, match="SOCActionClassMap_V3 is missing or not valid JSON"):
        run(t, command="respond_with", identity=ENTRA, apply="yes")
    assert t.writes() == []


# ── endpoint: per data source, with a default ─────────────────────────────────

def test_source_default_sets_the_endpoint_default() -> None:
    """Given nothing set, when source=default names Cortex, then Cortex is the endpoint default."""
    t = tenant({})
    r = run(t, command="respond_with", source="default", endpoint=CORTEX, apply="yes")
    assert t.config()["respond_with"] == {"endpoint": {"default": CORTEX}}
    assert r.outputs["apply_command"] == (
        f'!SOCFWConfig command=respond_with source=default endpoint="{CORTEX}" apply=yes')


def test_a_data_source_gets_its_own_endpoint_product_beside_the_default() -> None:
    """Given a default of Cortex, when the alerts feed is given Defender, then both entries are kept."""
    t = tenant({"respond_with": {"endpoint": {"default": CORTEX}}})
    run(t, command="respond_with", source=GRAPH_ALERTS_SOURCE.upper(), endpoint=DEFENDER, apply="yes")
    assert t.config()["respond_with"]["endpoint"] == {"default": CORTEX, GRAPH_ALERTS_SOURCE: DEFENDER}


# ── removing a name ───────────────────────────────────────────────────────────

def test_default_removes_one_name_then_the_section() -> None:
    """Given identity and an endpoint entry are set, when each is given default in turn, then
    each is removed and the empty section goes with the last one."""
    t = tenant({"respond_with": {"identity": ENTRA, "endpoint": {GRAPH_ALERTS_SOURCE: DEFENDER}},
                "Zscaler": {"using": "z"}})
    run(t, command="respond_with", identity="default", apply="yes")
    assert t.config()["respond_with"] == {"endpoint": {GRAPH_ALERTS_SOURCE: DEFENDER}}
    run(t, command="respond_with", source=GRAPH_ALERTS_SOURCE, endpoint="default", apply="yes")
    assert t.config() == {"Zscaler": {"using": "z"}}


def test_removing_a_name_leaves_the_shadow_switches_and_says_so() -> None:
    """Given Entra is named and disable user is in Shadow Mode for the analyst, when the name
    is removed, then no Shadow Mode switch moves and the output says they were left."""
    cfg = {"respond_with": {"identity": ENTRA}, "shadow": {"soc-disable-user": {"analyst": True}}}
    t = tenant(cfg)
    r = run(t, command="respond_with", identity="default", apply="yes")
    assert t.config() == {"shadow": cfg["shadow"]} and r.outputs["shadow_changes"] == []
    assert "Shadow Mode switches were left as they are" in r.readable_output
    assert "!SOCFWConfig command=status" in r.readable_output


# ── naming a product puts its changing actions into Shadow Mode ───────────────

def test_naming_a_product_puts_its_live_actions_into_shadow_mode_and_says_how_to_turn_it_off() -> None:
    """Given the analyst can disable users for real, when Entra is named for identity, then
    disable user goes into Shadow Mode for the analyst, an action Entra cannot do is left
    alone, and the output says nothing runs for real until Shadow Mode is turned off."""
    t = tenant(ANALYST_CAN_DISABLE_USERS)
    r = run(t, command="respond_with", identity=ENTRA, apply="yes")
    assert t.config()["shadow"] == {"soc-disable-user": {"analyst": True}, "soc-clear-sessions": {"analyst": False}}
    assert r.outputs["shadow_changes"] == [{"action": "soc-disable-user", "actor": "analyst",
                                            "from": "live", "to": "shadow", "product": ENTRA}]
    assert "Nothing runs for real through Microsoft Graph User until Shadow Mode is turned off" in r.readable_output
    assert "!SOCFWConfig command=shadow action=soc-disable-user actor=analyst value=off apply=yes" in r.readable_output


def test_each_product_lists_only_the_switches_it_moved() -> None:
    """Given the analyst can disable users and isolate hosts for real, when Active Directory is
    named for identity and Cortex for endpoint together, then each product's turn-off list holds
    only its own actions: isolate is not listed under Active Directory."""
    t = tenant({"shadow": {"soc-disable-user": {"analyst": False}, "soc-isolate-endpoint": {"analyst": False}}})
    r = run(t, command="respond_with", identity=ACTIVE_DIRECTORY, source="default", endpoint=CORTEX)
    text = r.readable_output
    ad = text.split(f"through {ACTIVE_DIRECTORY}")[1].split("Nothing runs for real")[0]
    cortex = text.split(f"through {CORTEX}")[1]
    assert "action=soc-disable-user" in ad and "soc-isolate-endpoint" not in ad
    assert "action=soc-isolate-endpoint" in cortex and "soc-disable-user" not in cortex.split("To write it")[0]


def test_the_dry_run_lists_the_shadow_mode_switches_before_anything_is_written() -> None:
    """Given the analyst can disable users for real, when Entra is named without apply, then the
    switch is listed and nothing is written."""
    t = tenant(ANALYST_CAN_DISABLE_USERS)
    r = run(t, command="respond_with", identity=ENTRA)
    assert r.outputs["shadow_changes"][0]["action"] == "soc-disable-user" and t.config() == ANALYST_CAN_DISABLE_USERS
    assert "soc-disable-user" in r.readable_output and "dry run" in r.readable_output


def test_when_nothing_is_live_no_switch_moves_and_the_output_still_says_it_is_in_shadow_mode() -> None:
    """Given every identity action is already in Shadow Mode, when Entra is named, then no
    Shadow Mode setting is written and the output says its actions only record."""
    t = tenant({})
    r = run(t, command="respond_with", identity=ENTRA, apply="yes")
    assert "shadow" not in t.config() and r.outputs["shadow_changes"] == []
    assert "Nothing runs for real through Microsoft Graph User until Shadow Mode is turned off" in r.readable_output


def test_shadow_mode_changes_are_recorded() -> None:
    """Given the analyst can disable users for real, when Entra is named with apply, then the
    Shadow Mode switch is recorded as its own row."""
    t = tenant(ANALYST_CAN_DISABLE_USERS)
    run(t, command="respond_with", identity=ENTRA, apply="yes")
    rows = [x for x in t.rows if x.get("universal_command") == "soc-disable-user"]
    assert len(rows) == 1 and rows[0]["action_actor"] == "analyst" and rows[0]["shadow_mode_state"] == "shadow"


# ── the wrapper and status read what this writes ──────────────────────────────

def test_the_wrapper_reads_what_the_command_writes() -> None:
    """Given the command wrote identity and an endpoint entry, when the wrapper reads the
    tenant config, then it finds the same products for those kinds."""
    t = tenant({})
    run(t, command="respond_with", identity=ENTRA, apply="yes")
    run(t, command="respond_with", source=GRAPH_ALERTS_SOURCE, endpoint=CORTEX, apply="yes")
    sys.path.insert(0, os.path.join(HERE, "..", "SOCCommandWrapper"))
    from SOCCommandWrapper_test import load_script
    wrapper, _ = load_script()
    on_alerts_feed = {"SOCFramework": {"Product": {"key": GRAPH_ALERTS_SOURCE}}}
    assert wrapper._named_product(t.config(), "identity", on_alerts_feed) == ENTRA
    assert wrapper._named_product(t.config(), "endpoint", on_alerts_feed) == CORTEX


def test_status_shows_which_product_responds() -> None:
    """Given Entra is named for identity, when status runs, then it shows Entra for identity
    and the data source's own answer for email."""
    r = run(tenant({"respond_with": {"identity": ENTRA}}), command="status")
    assert r.outputs["respond_with"] == {"identity": ENTRA}
    assert "Which product responds" in r.readable_output and ENTRA in r.readable_output
