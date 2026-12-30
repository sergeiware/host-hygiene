"""Gravion module interface adapter for host-hygiene."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from host_hygiene import __version__

API_VERSION = "1.0.0"


class HostHygieneModuleApi(Protocol):
    api_version: str

    def status_summary(self) -> dict[str, str]: ...


@dataclass(frozen=True)
class _HostHygieneApiImpl:
    api_version: str = API_VERSION

    def status_summary(self) -> dict[str, str]:
        return {
            "name": "host-hygiene",
            "version": __version__,
            "api_version": self.api_version,
        }


def get_api() -> HostHygieneModuleApi:
    return _HostHygieneApiImpl()


def get_manifest() -> Path:
    packaged = Path(__file__).resolve().parent / "gravion.module.toml"
    if packaged.is_file():
        return packaged
    return Path(__file__).resolve().parents[2] / "gravion.module.toml"
