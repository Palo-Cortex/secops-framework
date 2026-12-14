"""
The shipped soc-framework-nist-ir-ai NIST IR contract, run through the real
SOCNormalizeFromList functions, on the shapes an endpoint agent's issues take.

An issue raised for activity started from another machine carries that
machine's address where other issues carry the starting process, and a
placeholder where other issues carry the account. Neither may reach the
contract as a process to stop or an account to disable. The address is kept
as the remote host.

Run: python3 -m pytest tools/test_normalize_map_agent_issue_values.py -q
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
    def debug(self, *a, **kw):
        pass


builtins.demisto = _Demisto()
builtins.return_error = lambda m: (_ for _ in ()).throw(RuntimeError(m))
builtins.return_results = lambda x: None
builtins.CommandResults = lambda **kw: kw
sys.path.insert(0, str(ROOT / "Packs/soc-optimization-unified/Scripts/SOCNormalizeFromList"))
from SOCNormalizeFromList import apply_mappings, apply_mirrors, apply_stamps  # noqa: E402

PROCESS = "Artifacts.Process.Name"
ACCOUNT = "Artifacts.Identity.User.Name"
PRINCIPAL = "Artifacts.Identity.User.UPN"
REMOTE = "Endpoint.remote_ips"

STARTED_BY_A_PROCESS = {
    "agentid": "0a1b2c3d4e5f60718293a4b5c6d7e8f9", "hostname": "hobgoblin",
    "initiatedby": ["installer.exe"], "initiatorpath": ["C:\\Users\\Gunter\\AppData\\Local\\Temp\\installer.exe"],
    "initiatorpid": [7576], "username": ["SKT\\Gunter"],
}
STARTED_FROM_ANOTHER_MACHINE = {
    "agentid": "0a1b2c3d4e5f60718293a4b5c6d7e8f9", "hostname": "hobgoblin",
    "initiatedby": ["10.20.10.9"], "remoteip": ["10.20.10.9"], "username": ["N/A"],
    "filepath": ["C:\\Windows\\System32\\cmd.exe"], "filename": ["cmd.exe"],
}


def normalize(fields: dict) -> dict:
    """What the endpoint section of the shipped contract writes for these issue fields."""
    section = json.loads(MAP.read_text())["categories"]["endpoint"]
    writes, skipped = {}, defaultdict(list)
    apply_mappings(section, fields, writes, skipped)
    apply_stamps(section, None, writes, skipped)
    apply_mirrors(section, writes, skipped)
    return writes


def test_the_starting_process_is_the_process_name():
    """
    Given an issue for activity a local process started
    When it is normalized
    Then the contract names that process
    """
    assert normalize(STARTED_BY_A_PROCESS)[PROCESS] == "installer.exe"


def test_a_machine_address_is_not_a_process_name():
    """
    Given an issue for activity started from another machine, which carries that machine's address as the initiator
    When it is normalized
    Then the contract names no process, so nothing can be asked to stop one called by an address
    """
    assert PROCESS not in normalize(STARTED_FROM_ANOTHER_MACHINE)


@pytest.mark.parametrize("address", ["10.20.10.9", "192.0.2.14", "2001:db8::14"])
def test_no_form_of_address_is_a_process_name(address):
    """
    Given an initiator that is an IPv4 or IPv6 address
    When it is normalized
    Then the contract names no process
    """
    assert PROCESS not in normalize(dict(STARTED_FROM_ANOTHER_MACHINE, initiatedby=[address]))


def test_the_other_machine_is_kept_as_the_remote_host():
    """
    Given an issue for activity started from another machine
    When it is normalized
    Then the contract keeps that machine's address as the remote host
    """
    assert normalize(STARTED_FROM_ANOTHER_MACHINE)[REMOTE] == ["10.20.10.9"]


def test_the_named_account_is_the_account():
    """
    Given an issue that names the account
    When it is normalized
    Then the contract holds it, in lower case
    """
    assert normalize(STARTED_BY_A_PROCESS)[ACCOUNT] == "skt\\gunter"


@pytest.mark.parametrize("placeholder", [
    "N/A", "n/a", "NT AUTHORITY\\SYSTEM", "NT AUTHORITY\\LOCAL SERVICE", "NT AUTHORITY\\NETWORK SERVICE"])
def test_a_placeholder_or_built_in_account_is_not_an_account(placeholder):
    """
    Given an issue whose account is a placeholder or one of the operating system's own accounts
    When it is normalized
    Then the contract names no account, so nothing can be asked to disable it
    """
    written = normalize(dict(STARTED_BY_A_PROCESS, username=[placeholder]))
    assert ACCOUNT not in written
    assert PRINCIPAL not in written
