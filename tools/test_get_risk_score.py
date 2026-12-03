"""Tests for get_risk_score: the request it sends and what it refuses."""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from get_risk_score import request_body  # noqa: E402
from run_readonly import RefusedError  # noqa: E402


@pytest.mark.parametrize("entity", ["gunter", "SKT\\gunter", "hobgoblin", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"])
def test_one_id_goes_in_request_data(entity: str) -> None:
    """A user (netBIOS/samAccount or bare) or an endpoint agent id is sent as request_data.id."""
    assert request_body(entity) == {"request_data": {"id": entity}}


@pytest.mark.parametrize("entity", ["", "a b", "x" * 300, "gunter\n"])
def test_anything_but_one_plain_id_is_refused(entity: str) -> None:
    """One id per call, no spaces or line breaks, so the body cannot carry anything else."""
    with pytest.raises(RefusedError):
        request_body(entity)
