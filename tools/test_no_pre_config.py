"""Packs have no pre-install docs: the scaffold doesn't write a pre_config_docs link and the preflight refuses one.

A pre_config_docs stub from the scaffold left six packs linking to a PRE_CONFIG_README.md that never
existed, and the link broke installs. Install steps belong in POST_CONFIG_README.md (post_config_docs).
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import init_pack  # noqa: E402
import preflight_xsoar_config  # noqa: E402


def test_the_scaffold_writes_no_pre_config_docs(tmp_path: Path) -> None:
    """A new pack's xsoar_config.json has post_config_docs and no pre_config_docs."""
    init_pack.write_xsoar_config(tmp_path, "soc-example-vendor", "Palo-Cortex", "secops-framework", dry_run=False)
    cfg = json.loads((tmp_path / "xsoar_config.json").read_text())
    assert "pre_config_docs" not in cfg
    assert cfg["post_config_docs"][0]["url"].endswith("/Packs/soc-example-vendor/POST_CONFIG_README.md")


def test_the_preflight_refuses_pre_config_docs(tmp_path: Path) -> None:
    """Any pre_config_docs entry is an error, whatever its URL."""
    pack = tmp_path / "soc-example-vendor"
    pack.mkdir()
    (pack / "pack_metadata.json").write_text(json.dumps({"name": "soc-example-vendor", "currentVersion": "1.0.0"}))
    url = "https://github.com/Palo-Cortex/secops-framework/releases/download/soc-example-vendor-v1.0.0/soc-example-vendor.zip"
    (pack / "xsoar_config.json").write_text(json.dumps({
        "custom_packs": [{"id": "soc-example-vendor.zip", "url": url, "system": "yes"}],
        "pre_config_docs": [{"name": "x", "url": "https://example.com/PRE_CONFIG_README.md"}],
    }))
    errors = preflight_xsoar_config.validate_pack(pack, no_http=True)
    assert any("pre_config_docs" in e for e in errors), errors


def test_the_preflight_passes_without_pre_config_docs(tmp_path: Path) -> None:
    """The same pack without the entry raises no pre_config_docs error."""
    pack = tmp_path / "soc-example-vendor"
    pack.mkdir()
    (pack / "pack_metadata.json").write_text(json.dumps({"name": "soc-example-vendor", "currentVersion": "1.0.0"}))
    url = "https://github.com/Palo-Cortex/secops-framework/releases/download/soc-example-vendor-v1.0.0/soc-example-vendor.zip"
    (pack / "xsoar_config.json").write_text(json.dumps({
        "custom_packs": [{"id": "soc-example-vendor.zip", "url": url, "system": "yes"}],
    }))
    errors = preflight_xsoar_config.validate_pack(pack, no_http=True)
    assert not any("pre_config_docs" in e for e in errors), errors
