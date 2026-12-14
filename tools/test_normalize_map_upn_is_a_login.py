"""
The shipped soc-framework-nist-ir-ai NIST IR contract, run through the real
SOCNormalizeFromList functions, on what an issue's username field can hold.

The username field carries whatever the source calls the account: a login
(gunter@skt.local), an on-premises account (skt\\gunter), or a word that is
no account at all. Only a login is a user principal name. Anything else in
Artifacts.Identity.User.UPN is sent to an identity provider as a login and
refused, so it must not be written there. The account is still named in
Artifacts.Identity.User.Name.

Run: python3 -m pytest tools/test_normalize_map_upn_is_a_login.py -q
"""
import builtins
import json
import sys
from collections import defaultdict
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MAP = (ROOT / "Packs/soc-framework-nist-ir-ai/Lists/SOCFrameworkNormalizeMap_NIST_IR"
       / "SOCFrameworkNormalizeMap_NIST_IR_data.json")


class _Demisto:
    def debug(self, *a: object, **kw: object) -> None:
        """Take the script's debug lines and drop them."""


builtins.demisto = _Demisto()
builtins.return_error = lambda m: (_ for _ in ()).throw(RuntimeError(m))
builtins.return_results = lambda x: None
builtins.CommandResults = lambda **kw: kw
sys.path.insert(0, str(ROOT / "Packs/soc-optimization-unified/Scripts/SOCNormalizeFromList"))
from SOCNormalizeFromList import apply_mappings  # noqa: E402

PRINCIPAL = "Artifacts.Identity.User.UPN"
ACCOUNT = "Artifacts.Identity.User.Name"
CATEGORIES = sorted(json.loads(MAP.read_text())["categories"])
NOT_A_LOGIN = ["skt\\gunter", "SKT\\Gunter", "gunter", "unknown"]


def normalize(category: str, fields: dict) -> dict:
    """What this category's section of the shipped contract writes for these issue fields."""
    section = json.loads(MAP.read_text())["categories"][category]
    writes, skipped = {}, defaultdict(list)
    apply_mappings(section, fields, writes, skipped)
    return writes


@pytest.mark.parametrize("category", CATEGORIES)
@pytest.mark.parametrize("username", NOT_A_LOGIN)
def test_a_username_that_is_not_a_login_is_not_a_user_principal_name(category: str, username: str) -> None:
    """
    Given an issue whose username has no "@": an on-premises account or a bare word
    When it is normalized
    Then the contract holds no user principal name, so nothing is sent to an identity provider as a login
    """
    assert PRINCIPAL not in normalize(category, {"username": [username]})
    assert PRINCIPAL not in normalize(category, {"username": username})


@pytest.mark.parametrize("category", CATEGORIES)
def test_a_login_is_the_user_principal_name(category: str) -> None:
    """
    Given an issue whose username is a login
    When it is normalized
    Then the contract holds it as the user principal name, in lower case
    """
    assert normalize(category, {"username": ["Gunter@skt.local"]})[PRINCIPAL] == "gunter@skt.local"
    assert normalize(category, {"username": "Gunter@skt.local"})[PRINCIPAL] == "gunter@skt.local"


@pytest.mark.parametrize("category", CATEGORIES)
def test_an_on_premises_account_is_still_named(category: str) -> None:
    """
    Given an issue whose username is an on-premises account
    When it is normalized
    Then the contract still names the account, which is where the protect settings and the analyst read it
    """
    assert normalize(category, {"username": ["SKT\\Gunter"]})[ACCOUNT] == "skt\\gunter"
