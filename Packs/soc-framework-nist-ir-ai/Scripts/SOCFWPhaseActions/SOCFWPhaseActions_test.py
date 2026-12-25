"""
SOCFWPhaseActions_test.py

Which actions the Contain and Undo Containment buttons list on an issue, and
what clicking one sends. An action is a link when the product SOCCommandWrapper
would route it to (SOCFramework.Product.responses, from SOCProductCategoryMap_V3)
is not known to be down and the issue carries its artifacts, whatever the
issue's category. A routed action missing an artifact is listed without a link,
with the empty context key. An action no product on the source answers is not
listed. Every link dispatches SOCCommandWrapper as actor "analyst".

Run: pytest Scripts/SOCFWPhaseActions/SOCFWPhaseActions_test.py -v
"""
import json
import os
import sys
import types

HERE = os.path.dirname(__file__)

demisto = types.ModuleType("demistomock")
demisto.debug = lambda *a, **k: None
sys.modules["demistomock"] = demisto
csp = types.ModuleType("CommonServerPython")
csp.CommandResults = lambda **k: k
csp.return_results = lambda *a, **k: None
sys.modules["CommonServerPython"] = csp
sys.path.insert(0, HERE)
import SOCFWPhaseActions as pa  # noqa: E402

CORE = "Cortex Core - IR"
CS = "CrowdStrike Falcon"
ACTIONS = {
    "soc-isolate-endpoint": {"phase": "containment", "sequence_rank": 20, "capability": "Isolate host — network",
                             "responses": {CORE: {"command": "core-isolate-endpoint",
                                                  "inline_args": {"endpoint_id": "${SOCFramework.Artifacts.EndPointID}"}},
                                           CS: {"command": "cs-falcon-contain-host",
                                                "inline_args": {"ids": "${SOCFramework.Artifacts.EndPointID}"}}}},
    "soc-block-indicators": {"phase": "containment", "sequence_rank": 10, "capability": "Block hash",
                             "responses": {CORE: {"command": "core-blocklist-files",
                                                  "inline_args": {"hash_list": "${SOCFramework.Artifacts.Hash}"}}}},
    "soc-quarantine-email": {"phase": "containment", "sequence_rank": 5, "capability": "Quarantine email",
                             "responses": {"Abnormal Security": {"command": "abnormal-security-manage-threat",
                                                                "inline_args": {"id": "${SOCFramework.Artifacts.Email.MessageID}"}}}},
    "soc-deisolate-endpoint": {"phase": "recovery", "sequence_rank": 1, "capability": "Release host",
                               "responses": {CORE: {"command": "core-unisolate-endpoint",
                                                    "inline_args": {"endpoint_id": "${SOCFramework.Artifacts.EndPointID}"}}}},
}
CLASSES = {"soc-isolate-endpoint": "endpoint", "soc-block-indicators": "indicator",
           "soc-quarantine-email": "email", "soc-deisolate-endpoint": "endpoint"}
# What SOCProductCategoryMap_V3 puts on the issue for two real data sources.
XDR_AGENT = {"response": CORE, "responses": {"endpoint": CORE, "indicator": CORE}}
FALCON = {"response": CS, "responses": {"endpoint": CS, "identity": "Active Directory Query v2", "indicator": CORE}}
ABNORMAL = {"response": "Abnormal Security", "responses": {"email": "Abnormal Security", "indicator": CORE}}
# An email source whose endpoint actions go to CrowdStrike, as the shipped map does.
ABNORMAL_WITH_ENDPOINT = {"response": "Abnormal Security",
                          "responses": {"email": "Abnormal Security", "endpoint": CS, "indicator": CORE}}


def ctx(category="endpoint", product=XDR_AGENT, **artifacts):
    return {"SOCFramework": {"Product": dict(product, category=category), "Artifacts": artifacts}}


CORE_INSTANCE = {"Cortex Core - IR_instance_1": ("active", ["core-isolate-endpoint", "core-unisolate-endpoint",
                                                            "core-blocklist-files"])}


def run(context: dict, phase: str = "containment", instances: dict | None = None) -> str:
    """Press the button on an issue; instances is {instance name: (state, commands)}, None when unreadable."""
    results = []
    lists = {"SOCFrameworkActions_V3": ACTIONS, "SOCActionClassMap_V3": CLASSES}
    demisto.args = lambda: {"phase": phase}
    demisto.context = lambda: context
    demisto.getAllSupportedCommands = lambda: {
        name: [{"name": command} for command in commands] for name, (_, commands) in (instances or {}).items()}
    demisto.getModules = lambda: {
        name: {"brand": name, "state": state} for name, (state, _) in (instances or {}).items()}
    demisto.executeCommand = lambda cmd, a: [{"Contents": json.dumps(lists[a["listName"]])}]
    pa.return_results = results.append
    pa.main()
    return results[0]["readable_output"]


def buttons(text):
    return [json.loads(line[3:-3]) for line in text.split("\n") if line.startswith("%%%")]


def offered(text):
    return [b["params"]["action"] for b in buttons(text)]


def unlinked(text: str) -> list:
    """The actions listed without a link, each with its reason."""
    return [line[2:] for line in text.split("\n") if line.startswith("- ")]


# ── what is listed, and what a click sends ────────────────────────────────────

def test_offered_actions_follow_the_registry_order_and_dispatch_the_wrapper_as_analyst():
    got = buttons(run(ctx(EndPointID="a1", Hash="abc")))
    assert [b["params"]["action"] for b in got] == ["soc-block-indicators", "soc-isolate-endpoint"]
    assert all(b["action"] == "SOCCommandWrapper" and b["params"]["Action_Actor"] == "analyst" for b in got)


def test_button_labels_carry_the_entity_and_stay_plain_ascii():
    label = buttons(run(ctx(EndPointID="a1")))[0]["message"]
    assert label == "Isolate host - network - a1"
    assert all(32 <= ord(c) < 127 for c in label)


def test_an_email_issue_that_carries_a_host_is_offered_endpoint_actions() -> None:
    """The issue's category does not limit the list: a host on an email issue can be isolated."""
    out = run(ctx("email", ABNORMAL_WITH_ENDPOINT, EndPointID="a1", Hash="abc", Email={"MessageID": "<m1>"}))
    assert offered(out) == ["soc-quarantine-email", "soc-block-indicators", "soc-isolate-endpoint"]


def test_an_endpoint_issue_that_carries_a_message_is_offered_email_actions() -> None:
    """The same rule from the other side: a message id on an endpoint issue can be quarantined."""
    product = dict(FALCON, responses=dict(FALCON["responses"], email="Abnormal Security"))
    out = run(ctx("endpoint", product, EndPointID="a1", Email={"MessageID": "<m1>"}))
    assert offered(out) == ["soc-quarantine-email", "soc-isolate-endpoint"]


def test_an_action_no_product_on_the_source_answers_is_not_listed() -> None:
    """This source names no endpoint product, so isolate is neither a link nor a line below."""
    out = run(ctx("email", ABNORMAL, EndPointID="a1", Email={"MessageID": "<m1>"}))
    assert offered(out) == ["soc-quarantine-email"]
    assert "Isolate host" not in out


def test_an_unknown_category_lists_the_same_actions_as_a_known_one() -> None:
    """A category the framework has no name for is not a reason to list more or fewer actions."""
    known = run(ctx("endpoint", FALCON, EndPointID="a1", Hash="abc"))
    assert run(ctx("", FALCON, EndPointID="a1", Hash="abc")) == known
    assert run(ctx("something-new", FALCON, EndPointID="a1", Hash="abc")) == known


def test_the_recovery_button_offers_undo_actions():
    out = run(ctx(EndPointID="a1"), phase="recovery")
    assert out.startswith("### Undo containment") and offered(out) == ["soc-deisolate-endpoint"]


def test_nothing_offered_says_so():
    assert "_Nothing to contain on this issue._" in run(ctx())


# ── no framework context: the lifecycle never ran on this issue ───────────────

def test_an_issue_the_framework_never_ran_on_says_to_run_the_lifecycle_first() -> None:
    """No framework context at all: the analyst is told to run the lifecycle, and offered nothing."""
    out = run({})
    assert "_The framework has not run on this issue yet. Run the lifecycle first._" in out
    assert offered(out) == []


def test_without_context_no_action_is_listed_without_a_link() -> None:
    """Every action would read as missing its artifact - noise that hides the real reason."""
    assert unlinked(run({}, phase="recovery")) == []


def test_context_with_no_artifacts_is_not_mistaken_for_an_empty_result() -> None:
    """Product classification alone is not a normalized issue; absent artifacts are not empty ones."""
    out = run({"SOCFramework": {"Product": dict(XDR_AGENT, category="endpoint")}})
    assert "Run the lifecycle first" in out
    assert "Nothing to contain" not in out


# ── which product: the data source's response integration, as the wrapper routes ──

def test_a_falcon_issue_routes_endpoint_actions_to_crowdstrike_and_indicators_to_core() -> None:
    """Each class goes to the product the data source names for it."""
    c = ctx(product=FALCON, EndPointID="a1", Hash="abc")
    assert pa.availability(ACTIONS["soc-isolate-endpoint"], "endpoint", c, None) == (CS, "")
    assert pa.availability(ACTIONS["soc-block-indicators"], "indicator", c, None) == (CORE, "")


def test_a_product_that_does_not_own_the_alert_is_never_offered() -> None:
    """An action is never borrowed from a product the source does not name."""
    # soc-quarantine-email has only an Abnormal branch; an endpoint source's issue
    # must not borrow it, as the wrapper skips rather than run another product.
    c = ctx(EndPointID="a1", Email={"MessageID": "<m>"})
    assert pa.availability(ACTIONS["soc-quarantine-email"], "email", c, None) == (None, "")


def test_the_legacy_single_response_is_used_when_the_class_has_no_entry() -> None:
    """A source with only the legacy response field still routes."""
    c = ctx(product={"response": CORE}, EndPointID="a1")
    assert pa.availability(ACTIONS["soc-isolate-endpoint"], "endpoint", c, None) == (CORE, "")


def test_a_builtin_only_action_needs_no_routing():
    entry = {"responses": {"Builtin": {"inline_args": {"id": "${incident.id}"}}}}
    assert pa.routed_vendors(entry, None, {}) == ["Builtin"]


def test_an_all_applicable_action_is_offered_when_any_branch_can_run() -> None:
    """An action sent to every product it declares needs one of them to be able to run."""
    entry = {"dispatch": "all_applicable", "responses": {
        "ThreatStopv2": {"inline_args": {"d": "${SOCFramework.Artifacts.Domain}", "list_id": ""}},
        "Zscaler": {"inline_args": {"url": "${SOCFramework.Artifacts.Domain}"}}}}
    assert pa.routed_vendors(entry, "network", ctx()) == ["ThreatStopv2", "Zscaler"]
    assert pa.availability(entry, "network", ctx(Domain="bad.example"), None) == ("ThreatStopv2", "")


# ── listed without a link, and why ────────────────────────────────────────────

def test_an_action_missing_its_artifact_names_the_empty_context_key() -> None:
    """The analyst sees which context key is empty, not only that something is missing."""
    out = run(ctx(Hash="abc"))
    assert offered(out) == ["soc-block-indicators"]
    assert unlinked(out) == ["_Isolate host — network_ — no artifact in the data context "
                             "(`SOCFramework.Artifacts.EndPointID` is empty)"]


def test_a_context_key_two_arguments_read_is_named_once() -> None:
    """One response can bind the same key to two arguments; the line names it once."""
    entry = {"responses": {CORE: {"inline_args": {
        "ip": "${SOCFramework.Artifacts.Network.Destination.IP}",
        "comment": "blocked ${SOCFramework.Artifacts.Network.Destination.IP}"}}}}
    assert pa.availability(entry, None, ctx(product={"response": CORE}), None) == (
        CORE, "no artifact in the data context (`SOCFramework.Artifacts.Network.Destination.IP` is empty)")


def test_two_missing_context_keys_are_both_named() -> None:
    """A response that reads two keys and has neither lists both."""
    entry = {"responses": {CORE: {"inline_args": {
        "endpoint_id": "${SOCFramework.Artifacts.EndPointID}",
        "pid": "${SOCFramework.Artifacts.Process.PID}"}}}}
    assert pa.availability(entry, None, ctx(product={"response": CORE}), None) == (
        CORE, "no artifact in the data context (`SOCFramework.Artifacts.EndPointID`, "
              "`SOCFramework.Artifacts.Process.PID` are empty)")


def test_an_action_listed_without_a_link_cannot_be_clicked() -> None:
    """Nothing to click for an action that would only skip."""
    out = run(ctx())
    assert offered(out) == []
    assert [line.split("_")[1] for line in unlinked(out)] == ["Block hash", "Isolate host — network"]


def test_a_product_with_no_instance_on_the_tenant_is_not_listed() -> None:
    """The source routes isolate to CrowdStrike, the tenant has none: no link that cannot work."""
    out = run(ctx(product=FALCON, EndPointID="a1", Hash="abc"), instances=CORE_INSTANCE)
    assert offered(out) == ["soc-block-indicators"]
    assert "Isolate host" not in out


def test_a_product_is_found_by_the_command_it_serves_not_by_its_brand_label() -> None:
    """Registry labels do not always equal the installed brand; the command name is exact."""
    instances = {"falcon_prod": ("active", ["cs-falcon-contain-host"])}
    out = run(ctx(product=FALCON, EndPointID="a1"), instances=instances)
    assert offered(out) == ["soc-isolate-endpoint"]


def test_a_product_whose_only_instance_is_switched_off_is_not_offered_and_says_why() -> None:
    """The product is on the tenant but off: listed without a link, with that reason."""
    instances = dict(CORE_INSTANCE, falcon_lab=("disabled", ["cs-falcon-contain-host"]))
    out = run(ctx(product=FALCON, EndPointID="a1", Hash="abc"), instances=instances)
    assert offered(out) == ["soc-block-indicators"]
    assert unlinked(out) == ["_Isolate host — network_ — CrowdStrike Falcon has no active instance"]


def test_one_active_instance_is_enough_when_another_is_switched_off() -> None:
    """Two instances of one product, one off: the product can still act."""
    instances = {"falcon_old": ("disabled", ["cs-falcon-contain-host"]),
                 "falcon_prod": ("active", ["cs-falcon-contain-host"])}
    out = run(ctx(product=FALCON, EndPointID="a1"), instances=instances)
    assert offered(out) == ["soc-isolate-endpoint"]


def test_when_the_tenant_cannot_be_read_every_routed_product_counts() -> None:
    """A check that cannot be read must not be the reason a working link disappears."""
    out = run(ctx(product=FALCON, EndPointID="a1", Hash="abc"), instances=None)
    assert offered(out) == ["soc-block-indicators", "soc-isolate-endpoint"]


def test_a_response_that_names_no_command_counts_as_available() -> None:
    """Nothing to look up, so nothing to hide it on."""
    entry = {"responses": {CORE: {"inline_args": {"endpoint_id": "${SOCFramework.Artifacts.EndPointID}"}}}}
    served = ({"some-other-command"}, set())
    assert pa.availability(entry, None, ctx(product={"response": CORE}, EndPointID="a1"), served) == (CORE, "")
