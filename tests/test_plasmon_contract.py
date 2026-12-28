"""Plasmon Phase 0 black-box contract test for host-hygiene (AIH-gaj01m)."""

from __future__ import annotations

import sys

import pytest

from host_hygiene.plasmon_module import API_VERSION, get_api, get_manifest_path


def test_plasmon_module_api_and_manifest_present() -> None:
    api = get_api()
    assert api.api_version == API_VERSION
    summary = api.status_summary()
    assert summary["name"] == "host-hygiene"
    assert get_manifest_path().is_file()


def test_passes_plasmon_contract_suite() -> None:
    plasmon_contracts = pytest.importorskip("plasmon.contracts")
    manifest_path = get_manifest_path()
    report = plasmon_contracts.run_module_contract_suite(
        manifest_path,
        module_root=manifest_path.parent,
        cli_argv=[sys.executable, "-m", "host_hygiene.cli"],
    )
    assert report.passed is True, report.as_dict()
