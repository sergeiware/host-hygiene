"""Gravion black-box contract test for host-hygiene."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from host_hygiene.gravion_module import API_VERSION, get_api, get_manifest


def test_gravion_module_api_and_manifest_present() -> None:
    api = get_api()
    assert api.api_version == API_VERSION
    summary = api.status_summary()
    assert summary["name"] == "host-hygiene"
    assert get_manifest().is_file()


def test_passes_gravion_contract_suite() -> None:
    gravion_contracts = pytest.importorskip("gravion.contracts")
    manifest_path = Path(__file__).resolve().parents[1] / "gravion.module.toml"
    report = gravion_contracts.run_module_contract_suite(
        manifest_path,
        module_root=manifest_path.parent,
        cli_argv=[sys.executable, "-m", "host_hygiene.cli"],
    )
    assert report.passed is True, report.as_dict()
