"""
SOCCommandWrapper_test_undo_routes.py

A containment action an analyst may run for real has an undo that can run too.

Read from the lists as they ship:

  an undo is routed like its action   -> both have the same class in SOCActionClassMap_V3
  a product that can run the action   -> can run its undo, except the gaps named below
  revoking tokens                     -> never sends a command that disables the account

NO_UNDO_YET is the list of known gaps. It only shrinks: a product that gains an
undo comes off it, and a new action without one fails here.

Run: pytest Scripts/SOCCommandWrapper/SOCCommandWrapper_test_undo_routes.py -v
"""

import json
import os

LISTS = os.path.join(os.path.dirname(__file__), "..", "..", "Lists")

# (action, product): the product can run the action and has no command wired to undo it.
NO_UNDO_YET = {
    ("soc-disable-user", "Okta IAM"),
}


def _list(name: str) -> dict:
    """One shipped list's data."""
    with open(os.path.join(LISTS, name, name + "_data.json")) as source:
        return json.load(source)


ACTIONS = {name: row for name, row in _list("SOCFrameworkActions_V3").items()
           if isinstance(row, dict) and "responses" in row}
CLASS_MAP = _list("SOCActionClassMap_V3")
UNDONE_BY = {name: row["reversed_by"] for name, row in ACTIONS.items() if row.get("reversed_by")}


def _products(action: str) -> set:
    """The products with a command wired for this action."""
    return {product for product, response in ACTIONS[action]["responses"].items() if isinstance(response, dict)}


def test_an_undo_is_routed_like_its_action() -> None:
    """The wrapper picks the product by the action's class; an undo with no class is never routed."""
    unrouted = {undo: CLASS_MAP.get(undo) for action, undo in UNDONE_BY.items()
                if CLASS_MAP.get(undo) != CLASS_MAP.get(action)}
    assert not unrouted, f"undo actions whose class differs from their action's: {unrouted}"


def test_a_product_that_can_run_an_action_can_run_its_undo() -> None:
    """Every (action, product) with no undo is a known gap, and every known gap is still one."""
    gaps = {(action, product) for action, undo in UNDONE_BY.items()
            for product in _products(action) - _products(undo)}
    assert gaps == NO_UNDO_YET


def test_revoking_tokens_and_clearing_sessions_never_disable_the_account() -> None:
    """Both wear off when the person signs in again. Disabling the account does not."""
    for action in ("soc-revoke-tokens", "soc-clear-sessions"):
        for product, response in ACTIONS[action]["responses"].items():
            assert "disable" not in response["command"], f"{action} on {product} sends {response['command']}"


def test_entra_actions_use_the_name_the_product_map_uses() -> None:
    """The product map routes Entra identity actions to Microsoft Graph User; a branch under another name never runs."""
    for action in ("soc-revoke-tokens", "soc-enable-user"):
        assert "Entra ID Users" not in ACTIONS[action]["responses"]
        assert "Microsoft Graph User" in ACTIONS[action]["responses"], action


def test_rejecting_a_held_mimecast_message_is_not_offered_as_quarantine() -> None:
    """A rejected message cannot be released again, so the command sits with retract email, which has no undo."""
    quarantine = ACTIONS["soc-quarantine-email"]["responses"].values()
    assert not any("reject" in response["command"] for response in quarantine)
    assert ACTIONS["soc-retract-email"]["responses"]["Mimecast v2"]["command"] == "mimecast-reject-held-message"
    assert not ACTIONS["soc-retract-email"].get("reversed_by")
