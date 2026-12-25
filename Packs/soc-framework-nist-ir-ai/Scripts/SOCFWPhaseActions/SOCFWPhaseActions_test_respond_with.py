"""
SOCFWPhaseActions_test_respond_with.py

The Contain and Undo Containment buttons read the tenant setting respond_with,
the same way SOCCommandWrapper does, so a link is offered for the product the
click will be sent to. One product for identity and one for email; for endpoint
a product per data source, with a default. Nothing set means the data source's
own answer, as before.

The last test compares the two scripts over every shipped action and data
source: the products the buttons consider and the products the wrapper sends to
must be the same, with and without the setting.

Run: pytest Scripts/SOCFWPhaseActions/SOCFWPhaseActions_test_respond_with.py -v
"""
import json
import os
import sys
import types

import pytest

HERE = os.path.dirname(__file__)
WRAPPER = os.path.join(HERE, "..", "..", "..", "soc-optimization-unified", "Scripts", "SOCCommandWrapper")

demisto = types.ModuleType("demistomock")
demisto.debug = lambda *a, **k: None
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.CommandResults = lambda **k: k
csp.return_results = lambda *a, **k: None
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWPhaseActions  # noqa: E402

ACTIVE_DIRECTORY = "Active Directory Query v2"
ENTRA = "Microsoft Graph User"
CORTEX = "Cortex Core - IR"
CROWDSTRIKE = "CrowdStrike Falcon"
FALCON_SOURCE = "ds_crowdstrike_falcon_event"

# Each product reads its own key, so the lines printed show which product was considered.
USER_NAME = {"username": "${SOCFramework.Artifacts.Identity.User.Name}"}
USER_LOGIN = {"user": "${SOCFramework.Artifacts.Identity.User.UPN}"}
CORTEX_HOST = {"endpoint_id": "${SOCFramework.Artifacts.EndPointID}"}
FALCON_HOST = {"ids": "${SOCFramework.Artifacts.Endpoint.AgentID}"}
ACTIONS = {
    "soc-disable-user": {
        "phase": "containment", "sequence_rank": 10, "capability": "Disable account",
        "responses": {ACTIVE_DIRECTORY: {"command": "ad-disable-account", "inline_args": USER_NAME},
                      ENTRA: {"command": "msgraph-user-account-disable", "inline_args": USER_LOGIN}}},
    "soc-reset-password": {
        "phase": "containment", "sequence_rank": 20, "capability": "Reset password",
        "responses": {ACTIVE_DIRECTORY: {"command": "ad-expire-password", "inline_args": USER_NAME}}},
    "soc-isolate-endpoint": {
        "phase": "containment", "sequence_rank": 30, "capability": "Isolate host",
        "responses": {CORTEX: {"command": "core-isolate-endpoint", "inline_args": CORTEX_HOST},
                      CROWDSTRIKE: {"command": "cs-falcon-contain-host", "inline_args": FALCON_HOST}}},
}
CLASSES = {"soc-disable-user": "identity", "soc-reset-password": "identity", "soc-isolate-endpoint": "endpoint"}
EVERY_PRODUCT_ACTIVE = {
    "ad_1": ("active", ["ad-disable-account", "ad-expire-password"]),
    "graph_1": ("active", ["msgraph-user-account-disable"]),
    "core_1": ("active", ["core-isolate-endpoint"]),
    "falcon_1": ("active", ["cs-falcon-contain-host"]),
}
UNREADABLE = object()


def falcon_issue(**artifacts: object) -> dict:
    """An issue from the Falcon data source: endpoint actions to CrowdStrike, identity ones to Active Directory."""
    product = {"key": FALCON_SOURCE, "category": "endpoint", "response": CROWDSTRIKE,
               "responses": {"endpoint": CROWDSTRIKE, "identity": ACTIVE_DIRECTORY}}
    return {"SOCFramework": {"Product": product, "Artifacts": artifacts}}


def press(context: dict, tenant_config: object = None, instances: dict = EVERY_PRODUCT_ACTIVE) -> str:
    """Press Contain on an issue. tenant_config None means the tenant has no config list."""
    results: list = []
    lists = {"SOCFrameworkActions_V3": ACTIONS, "SOCActionClassMap_V3": CLASSES}

    def get_list(_command: str, args: dict) -> list:
        name = args["listName"]
        if name == "SOCFWTenantConfig":
            if tenant_config is UNREADABLE:
                raise ValueError("list cannot be read")
            if tenant_config is None:
                return [{"Type": 4, "Contents": "Item not found (8)"}]
            return [{"Contents": tenant_config if isinstance(tenant_config, str) else json.dumps(tenant_config)}]
        return [{"Contents": json.dumps(lists[name])}]

    demisto.args = lambda: {"phase": "containment"}
    demisto.context = lambda: context
    demisto.getAllSupportedCommands = lambda: {
        name: [{"name": command} for command in commands] for name, (_, commands) in instances.items()}
    demisto.getModules = lambda: {name: {"brand": name, "state": state} for name, (state, _) in instances.items()}
    demisto.executeCommand = get_list
    SOCFWPhaseActions.return_results = results.append
    SOCFWPhaseActions.main()
    return results[0]["readable_output"]


def links(text: str) -> list:
    """The actions offered as links."""
    return [json.loads(line[3:-3])["params"]["action"] for line in text.split("\n") if line.startswith("%%%")]


def not_available(text: str) -> list:
    """The lines listed without a link."""
    return [line[2:] for line in text.split("\n") if line.startswith("- ")]


USER_WITH_LOGIN_ONLY = {"Identity": {"User": {"UPN": "analyst@example.com"}}}
USER_WITH_NAME_ONLY = {"Identity": {"User": {"Name": "analyst"}}}


# ── identity: one product for the tenant ──────────────────────────────────────

def test_with_nothing_set_the_data_sources_own_product_is_considered() -> None:
    """Given no respond_with and an issue carrying only a login, when Contain is pressed,
    then disable account is judged for Active Directory, which reads the account name."""
    for tenant_config in (None, {}, {"respond_with": {}}):
        text = press(falcon_issue(**USER_WITH_LOGIN_ONLY), tenant_config)
        assert "soc-disable-user" not in links(text)
        assert any("Identity.User.Name" in line for line in not_available(text))


def test_the_named_identity_product_is_the_one_a_link_is_offered_for() -> None:
    """Given the tenant names Entra for identity and an issue carrying only a login, when
    Contain is pressed, then disable account is a link, because Entra reads the login."""
    text = press(falcon_issue(**USER_WITH_LOGIN_ONLY), {"respond_with": {"identity": ENTRA}})
    assert "soc-disable-user" in links(text)


def test_the_named_product_is_judged_by_the_keys_it_reads() -> None:
    """Given the tenant names Entra and an issue carrying only an account name, when Contain
    is pressed, then disable account is listed without a link, naming the login key."""
    text = press(falcon_issue(**USER_WITH_NAME_ONLY), {"respond_with": {"identity": ENTRA}})
    assert "soc-disable-user" not in links(text)
    assert any("Disable account" in line and "Identity.User.UPN" in line for line in not_available(text))


def test_an_action_the_named_product_cannot_do_is_listed_with_the_setting_named() -> None:
    """Given the tenant names Entra, which has no reset password, when Contain is pressed on
    an issue Active Directory could act on, then reset password is listed without a link and
    the line names respond_with.identity, because the wrapper would skip the click."""
    text = press(falcon_issue(**USER_WITH_NAME_ONLY), {"respond_with": {"identity": ENTRA}})
    assert "soc-reset-password" not in links(text)
    assert any("Reset password" in line and "respond_with.identity" in line and ENTRA in line
               for line in not_available(text))


def test_a_named_product_with_only_a_switched_off_instance_is_listed_as_such() -> None:
    """Given the tenant names Entra and its only instance is switched off, when Contain is
    pressed, then disable account is listed without a link, saying so."""
    instances = dict(EVERY_PRODUCT_ACTIVE, graph_1=("disabled", ["msgraph-user-account-disable"]))
    text = press(falcon_issue(**USER_WITH_LOGIN_ONLY), {"respond_with": {"identity": ENTRA}}, instances)
    assert "soc-disable-user" not in links(text)
    assert any("Microsoft Graph User has no active instance" in line for line in not_available(text))


def test_a_named_product_the_tenant_has_no_instance_of_is_not_listed() -> None:
    """Given the tenant names Entra and has no Entra instance, when Contain is pressed, then
    disable account is not listed at all, and no other product is offered in its place."""
    instances = {name: value for name, value in EVERY_PRODUCT_ACTIVE.items() if name != "graph_1"}
    issue = falcon_issue(Identity={"User": {"UPN": "analyst@example.com", "Name": "analyst"}})
    text = press(issue, {"respond_with": {"identity": ENTRA}}, instances)
    assert "soc-disable-user" not in links(text)
    assert not any("Disable account" in line for line in not_available(text))


# ── endpoint: per data source, with a default ─────────────────────────────────

def test_the_endpoint_default_answers_a_source_with_no_entry() -> None:
    """Given an endpoint default of Cortex and a Falcon issue carrying the Cortex endpoint id,
    when Contain is pressed, then isolate is a link."""
    issue = falcon_issue(EndPointID="host-01.example")
    assert "soc-isolate-endpoint" not in links(press(issue))
    assert "soc-isolate-endpoint" in links(press(issue, {"respond_with": {"endpoint": {"default": CORTEX}}}))


def test_a_sources_own_endpoint_entry_wins_over_the_default() -> None:
    """Given a default of Cortex and CrowdStrike named for the Falcon source, when Contain is
    pressed on a Falcon issue carrying only the Cortex endpoint id, then isolate is listed
    without a link, naming the key CrowdStrike reads."""
    named = {"respond_with": {"endpoint": {"default": CORTEX, FALCON_SOURCE: CROWDSTRIKE}}}
    text = press(falcon_issue(EndPointID="host-01.example"), named)
    assert "soc-isolate-endpoint" not in links(text)
    assert any("Endpoint.AgentID" in line for line in not_available(text))


def test_an_identity_name_does_not_move_endpoint_actions() -> None:
    """Given the tenant names only an identity product, when Contain is pressed on a Falcon
    issue with an agent id, then isolate is still offered for the data source's product."""
    text = press(falcon_issue(Endpoint={"AgentID": "a1"}), {"respond_with": {"identity": ENTRA}})
    assert "soc-isolate-endpoint" in links(text)


# ── a setting that cannot be used changes nothing ─────────────────────────────

@pytest.mark.parametrize("tenant_config", [
    UNREADABLE, "not json", {"respond_with": ENTRA}, {"respond_with": {"identity": [ENTRA]}},
    {"respond_with": {"identity": "  "}}, {"respond_with": {"endpoint": CORTEX}},
])
def test_a_setting_that_cannot_be_read_leaves_the_data_sources_answer(tenant_config: object) -> None:
    """Given a tenant config that cannot be read or a respond_with in the wrong shape, when
    Contain is pressed, then the data source's own product is considered, as with nothing set."""
    issue = falcon_issue(Identity={"User": {"Name": "analyst"}}, Endpoint={"AgentID": "a1"})
    assert links(press(issue, tenant_config)) == links(press(issue))
    assert not_available(press(issue, tenant_config)) == not_available(press(issue))


# ── the buttons and the wrapper pick the same product ─────────────────────────

SETTINGS = [
    None,
    {"identity": ENTRA},
    {"identity": "Okta v2", "email": "Abnormal Security"},
    {"email": "Mimecast v2", "endpoint": {"default": CORTEX}},
    {"endpoint": {"default": CROWDSTRIKE, "ds_msft_graph_security_alerts": CORTEX}},
    {"identity": ACTIVE_DIRECTORY, "endpoint": {FALCON_SOURCE: "Microsoft Defender Advanced Threat Protection"}},
]


def _wrapper_products(script: types.ModuleType, action: str, entry: dict, ctx: dict, config: dict | None) -> list:
    """The products the wrapper's own planning step picks for the action; none when it skips."""
    call = {"action": action, "ctx": ctx, "output_key": None, "shadow_mode": True, "tags": [],
            "tenant_config": config}
    plan = script._plan(call, entry, script._dispatch_mode(action, entry)) or []
    return sorted(vendor for vendor, binding in plan if binding)


def test_the_buttons_and_the_wrapper_pick_the_same_products() -> None:
    """Given every shipped action and data source, with nothing set and with several settings,
    when the wrapper plans the action and the buttons work out its products, then both name
    the same products. A difference means a link would be offered for one product and the
    click sent to another."""
    sys.path.insert(0, WRAPPER)
    import SOCCommandWrapper_test_effective_config as shipped  # noqa: PLC0415

    # The wrapper is loaded once: loading it per case takes minutes where no bytecode is kept.
    script, tenant = shipped.load_script()
    tenant._command_responses = {"getList": [{"Contents": json.dumps(shipped.CLASS_MAP)}]}
    differences, compared = [], 0
    for respond_with in SETTINGS:
        config = None if respond_with is None else {"respond_with": respond_with}
        for source, product in sorted(shipped.SOURCES.items()):
            ctx = {"SOCFramework": {"RunID": "run-1",
                                    "Product": {"key": source, "response": product.get("response"),
                                                "responses": product.get("responses")}}}
            tenant._context = ctx
            for action, entry in shipped.ACTIONS.items():
                picked = _wrapper_products(script, action, entry, ctx, config)
                routed = SOCFWPhaseActions.routed_vendors(entry, shipped.CLASS_MAP.get(action), ctx, config)
                considered = sorted(vendor for vendor in routed if entry["responses"].get(vendor))
                compared += bool(picked)
                if picked != considered:
                    differences.append((respond_with, source, action, picked, considered))
    assert differences == [], "{} differences, first: {}".format(len(differences), differences[:3])
    assert compared, "the wrapper picked no product at all, so nothing was compared"
