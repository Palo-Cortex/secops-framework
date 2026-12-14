"""Tests for run_lab_change: it runs one command on a test tenant, and what it refuses before any call."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_lab_change import check_lab_change  # noqa: E402
from run_readonly import RefusedError  # noqa: E402


@pytest.mark.parametrize("command", [
    "!SOCFWConfig command=mode mode=contain_by_analysts apply=yes",
    "!SOCFWConfig command=shadow action=soc-star-case actor=ai value=off apply=yes",
    "!SOCFWConfig command=status",
    "!SOCCommandWrapper action=soc-isolate-endpoint Action_Actor=analyst",
    "!SOCCommandWrapper action=soc-deisolate-endpoint Action_Actor=analyst",
    "!core-action-status-get action_id=30",
    "!core-get-endpoints hostname=labhost",
    "!setList listName=SOCFWTenantConfig listData={}",
])
def test_any_single_command_is_allowed(command):
    """
    Given one War Room command: a SOC Framework command, a vendor command or a built-in
    When it is checked
    Then it is allowed, because the tool only ever runs on a test tenant
    """
    check_lab_change(command)


@pytest.mark.parametrize("command, reason", [
    ("SOCFWConfig command=status", "a command starts with !"),
    ("!SOCFWConfig command=status\n!setList listName=x", "more than one line"),
    ('!SOCFWConfig command="unclosed', "could not read the command's arguments"),
    ("!SOCCommandWrapper action=soc-isolate-endpoint", "Action_Actor"),
    ("!SOCCommandWrapper Action_Actor=analyst", "action="),
])
def test_a_malformed_command_is_refused_with_the_reason(command, reason):
    """
    Given a malformed command, more than one command, or a wrapper call that does not say who acts
    When it is checked
    Then it is refused before any call, and the reason names what is wrong
    """
    with pytest.raises(RefusedError) as refused:
        check_lab_change(command)
    assert reason in str(refused.value)
