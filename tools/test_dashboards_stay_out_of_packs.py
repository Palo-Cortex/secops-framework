"""A pack whose dashboards moved out of it does not get one back.

A pack can install an XSIAM dashboard but never update or remove it: on an
upgrade the tiles take a new query while the dashboard keeps its first layout
and tile list, and a version that drops the dashboard leaves it on the tenant.
So the NIST IR AI value dashboards are content of the lifecycle, added and
updated through the dashboards API by povkit. A dashboard put back in the pack
would install once, never change again, and sit beside the ones povkit keeps
current.
"""
from pathlib import Path

import pytest

PACKS = Path(__file__).resolve().parent.parent / "Packs"

# Packs whose dashboards are sent through the API. Add a pack here when its
# dashboards move out.
DASHBOARDS_BY_API = ("soc-framework-nist-ir-ai",)


@pytest.mark.parametrize("pack", DASHBOARDS_BY_API)
def test_a_pack_whose_dashboards_moved_out_ships_none(pack: str) -> None:
    assert (PACKS / pack).is_dir(), f"{pack} is not a pack in this repo"
    shipped = sorted(p.name for p in (PACKS / pack / "XSIAMDashboards").glob("*.json"))
    assert not shipped, f"{pack} ships {shipped}; its dashboards are sent through the API, not installed by the pack"
