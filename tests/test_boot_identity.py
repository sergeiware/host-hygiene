"""Boot identity is recorded on the non-Linux platforms as well."""

import subprocess
import sys
from types import SimpleNamespace

import psutil
import pytest

from host_hygiene import owner


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_native_boot_identity_is_available_and_stable(platform):
    if sys.platform != platform:
        pytest.skip("requires the native operating system")
    first = owner.boot_id()
    assert first
    assert owner.boot_id() == first
    other = subprocess.check_output(
        [sys.executable, "-c", "from host_hygiene.owner import boot_id; print(boot_id())"],
        text=True,
        timeout=10,
    ).strip()
    assert other == first


def test_macos_boot_identity_comes_from_sysctl(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(stdout="AABBCCDD-0000-0000-0000-000000000001\n"),
    )
    assert owner.boot_id() == "aabbccdd-0000-0000-0000-000000000001"


def test_macos_unreadable_boot_identity_is_unknown(monkeypatch):
    monkeypatch.setattr(sys, "platform", "darwin")

    def denied(*args, **kwargs):
        raise OSError("unavailable")

    monkeypatch.setattr(subprocess, "run", denied)
    assert owner.boot_id() is None


def test_windows_boot_identity_uses_system_process_creation(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")

    def system_process(pid):
        assert pid == 4
        return SimpleNamespace(create_time=lambda: 1234.5)

    monkeypatch.setattr(psutil, "Process", system_process)
    assert owner.boot_id() == "windows-system-1234500000"


def test_windows_unreadable_system_process_is_unknown(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")

    def denied(pid):
        raise psutil.AccessDenied(pid)

    monkeypatch.setattr(psutil, "Process", denied)
    assert owner.boot_id() is None


def test_windows_zero_system_process_creation_is_unknown(monkeypatch):
    # A psutil access-denied fallback can return zero for PID 4; it is not a boot identity.
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(psutil, "Process", lambda pid: SimpleNamespace(create_time=lambda: 0))
    assert owner.boot_id() is None
