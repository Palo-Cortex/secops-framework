"""
SOCCommandWrapper_test_respond_with.py

The tenant setting respond_with: which product responds for a kind of action.
A tenant says once which product responds for identity and for email, and for
endpoint names the product per data source with a default. The wrapper reads
it before the data source's own answer. Nothing set means today's routing.

Every run uses the shipped lists and has shadow forced on, so no vendor command
is called.

Run: pytest Scripts/SOCCommandWrapper/SOCCommandWrapper_test_respond_with.py -v
"""
import pytest

from SOCCommandWrapper_test_effective_config import ACTIONS, CLASS_MAP, SECTIONS, _load_snapshot, _route, build_snapshot

EMAIL_SOURCE = "ds_proofpoint_tap_v2"
GRAPH_ALERTS_SOURCE = "ds_msft_graph_security_alerts"
FALCON_SOURCE = "ds_crowdstrike_falcon_event"

ACTIVE_DIRECTORY = "Active Directory Query v2"
ENTRA = "Microsoft Graph User"
ABNORMAL = "Abnormal Security"
CROWDSTRIKE = "CrowdStrike Falcon"
DEFENDER = "Microsoft Defender Advanced Threat Protection"
CORTEX = "Cortex Core - IR"


def dispatches(action: str, source: str, respond_with: object = None) -> list:
    """What the wrapper records for one action on one data source, with the setting given."""
    tenant = None if respond_with is None else {"respond_with": respond_with}
    return _route(action, source, tenant)["dispatches"]


def products(action: str, source: str, respond_with: object = None) -> list:
    """The products the action was sent to, skips left out."""
    return [d["vendor"] for d in dispatches(action, source, respond_with) if not d.get("skipped")]


# ── identity and email: one product for the tenant ────────────────────────────

def test_an_email_issue_sends_disable_user_to_the_identity_product_the_tenant_names() -> None:
    """Given a tenant whose identity product is Entra, when disable user runs on an email
    issue, then it is sent to Entra and not to the data source's own answer."""
    assert products("soc-disable-user", EMAIL_SOURCE, {"identity": ENTRA}) == [ENTRA]


def test_with_nothing_set_disable_user_goes_where_the_data_source_says() -> None:
    """Given a tenant with no respond_with, when disable user runs on an email issue,
    then it is sent to the data source's identity product, as before."""
    assert products("soc-disable-user", EMAIL_SOURCE) == [ACTIVE_DIRECTORY]
    assert products("soc-disable-user", EMAIL_SOURCE, {}) == [ACTIVE_DIRECTORY]


def test_the_email_product_the_tenant_names_answers_email_actions() -> None:
    """Given a tenant whose email product is Abnormal, when quarantine email runs on an
    issue from another email source, then it is sent to Abnormal."""
    assert products("soc-quarantine-email", EMAIL_SOURCE) == []
    assert products("soc-quarantine-email", EMAIL_SOURCE, {"email": ABNORMAL}) == [ABNORMAL]


# ── endpoint: each data source names its product, with a default ──────────────

def test_an_endpoint_source_is_answered_by_the_product_named_for_it() -> None:
    """Given the tenant names Cortex for the alerts feed, whose shipped answer is Defender,
    when isolate runs on an alerts-feed issue, then it is sent to Cortex."""
    assert products("soc-isolate-endpoint", GRAPH_ALERTS_SOURCE) == [DEFENDER]
    named = {"endpoint": {GRAPH_ALERTS_SOURCE: CORTEX}}
    assert products("soc-isolate-endpoint", GRAPH_ALERTS_SOURCE, named) == [CORTEX]


def test_a_source_with_no_entry_takes_the_endpoint_default() -> None:
    """Given an endpoint default of Cortex, when isolate runs on an email issue, whose
    source is not listed, then it is sent to Cortex."""
    named = {"endpoint": {GRAPH_ALERTS_SOURCE: DEFENDER, "default": CORTEX}}
    assert products("soc-isolate-endpoint", EMAIL_SOURCE) == [CROWDSTRIKE]
    assert products("soc-isolate-endpoint", EMAIL_SOURCE, named) == [CORTEX]


def test_a_listed_source_wins_over_the_endpoint_default() -> None:
    """Given a default of Cortex and Defender named for the CrowdStrike source, when isolate
    runs on a CrowdStrike issue, then it is sent to Defender, not to the default."""
    named = {"endpoint": {FALCON_SOURCE: DEFENDER, "default": CORTEX}}
    assert products("soc-isolate-endpoint", FALCON_SOURCE, named) == [DEFENDER]


def test_without_a_default_an_unlisted_source_keeps_its_own_answer() -> None:
    """Given only one source is named and there is no default, when isolate runs on another
    source, then it goes where that data source says, as before."""
    named = {"endpoint": {GRAPH_ALERTS_SOURCE: DEFENDER}}
    assert products("soc-isolate-endpoint", EMAIL_SOURCE, named) == products("soc-isolate-endpoint", EMAIL_SOURCE)


# ── the named product cannot do the action: skip, never another product ───────

def test_an_action_the_named_product_cannot_do_is_skipped_and_says_which_setting() -> None:
    """Given a tenant whose identity product is Entra, when reset password runs, which
    Entra has no implementation of, then it is skipped with a reason naming the setting
    and is not sent to Active Directory."""
    sent = dispatches("soc-reset-password", EMAIL_SOURCE, {"identity": ENTRA})
    assert len(sent) == 1
    assert sent[0]["skipped"] is True and sent[0]["vendor"] == ENTRA
    assert "respond_with.identity" in sent[0]["skip_reason"]
    assert "soc-reset-password" in sent[0]["skip_reason"]


# ── what the setting does not touch ───────────────────────────────────────────

@pytest.mark.parametrize("action", ["soc-isolate-endpoint", "soc-block-indicators", "soc-star-case",
                                    "soc-block-domain", "soc-quarantine-email"])
def test_naming_an_identity_product_changes_no_other_kind_of_action(action: str) -> None:
    """Given a tenant that names only its identity product, when an endpoint, indicator,
    platform, network or email action runs, then it is routed as before."""
    assert dispatches(action, EMAIL_SOURCE, {"identity": ENTRA}) == dispatches(action, EMAIL_SOURCE)


@pytest.mark.parametrize("bad", [{"identity": ["Microsoft Graph User"]}, {"identity": 5}, {"identity": ""},
                                 {"identity": {"default": "Microsoft Graph User"}}, "Microsoft Graph User",
                                 ["identity"]])
def test_a_setting_in_the_wrong_shape_is_ignored(bad: object) -> None:
    """Given respond_with holds something that is not a product name, when disable user
    runs, then it is routed as if nothing were set."""
    assert products("soc-disable-user", EMAIL_SOURCE, bad) == [ACTIVE_DIRECTORY]


def test_an_endpoint_setting_that_is_not_per_source_is_ignored() -> None:
    """Given endpoint holds a bare product name and not an entry per source, when isolate
    runs, then it is routed as if nothing were set."""
    before = products("soc-isolate-endpoint", EMAIL_SOURCE)
    assert products("soc-isolate-endpoint", EMAIL_SOURCE, {"endpoint": CORTEX}) == before


def test_naming_an_identity_product_moves_only_identity_actions_in_the_snapshot() -> None:
    """Given the shipped lists, when a tenant names Entra for identity, then the only rows
    of the effective configuration that move are routed identity actions."""
    expected = _load_snapshot()
    named = build_snapshot({"respond_with": {"identity": ENTRA}})
    moved = {key.split(" | ")[0] for section in SECTIONS if section != "shadow"
             for key in expected[section] if expected[section].get(key) != named[section].get(key)}
    identity_actions = {name for name in ACTIONS if CLASS_MAP.get(name) == "identity"}
    assert moved and moved <= identity_actions
    assert named["shadow"] == expected["shadow"]
