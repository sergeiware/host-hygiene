"""A process whose residency the user cannot read is read through a fixed read-only helper."""

from __future__ import annotations

import subprocess
import sys

import pytest
from conftest import OWNER_ROOT_PASS, dead_owner_root, run_cli
from test_residency import CHILD_PID, PARENT_PID, _child, _parent

from host_hygiene import proof
from host_hygiene.run import run_pass

ENABLED = "privileged_residency_read = true"


@pytest.fixture
def source(monkeypatch):
    def install(*processes) -> None:
        monkeypatch.setattr(proof, "PROCESS_SOURCE", lambda: list(processes))

    return install


def _read(monkeypatch, answer):
    calls: list[list[int]] = []

    def fake(pids):
        calls.append(list(pids))
        return answer(pids)

    monkeypatch.setattr(proof, "PRIVILEGED_READ", fake)
    return calls


def _run(setup, children, package: str):
    setup.write(OWNER_ROOT_PASS, package=package)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    result = run_pass(setup.load(), "fast")
    return root, next(c for c in result.classes if c["class"] == "scratch")


def test_given_a_privileged_read_that_places_the_process_elsewhere_then_the_root_is_reaped(
    setup, children, source, monkeypatch
):
    source(_child(), _parent())
    _read(monkeypatch, lambda pids: {pid: ["/elsewhere/cwd"] for pid in pids})

    root, report = _run(setup, children, ENABLED)

    assert not root.exists()
    assert report["reclaimed"] == 1


def test_given_a_privileged_read_that_places_the_process_in_the_root_then_the_root_is_kept(
    setup, children, source, monkeypatch
):
    source(_child(), _parent())
    setup.write(OWNER_ROOT_PASS, package=ENABLED)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    _read(monkeypatch, lambda pids: {pid: [str(root / "held")] for pid in pids})

    result = run_pass(setup.load(), "fast")
    report = next(c for c in result.classes if c["class"] == "scratch")

    assert root.exists()
    assert report["refused"] == {"residency/resident": 1}


def test_given_a_process_the_privileged_read_cannot_answer_then_the_root_is_kept(
    setup, children, source, monkeypatch
):
    source(_child(), _parent())
    _read(monkeypatch, lambda pids: {})

    root, report = _run(setup, children, ENABLED)

    assert root.exists()
    assert report["refused"] == {"residency/unreadable-same-user-process": 1}


def test_given_the_setting_off_then_the_privileged_read_is_never_made(
    setup, children, source, monkeypatch
):
    source(_child(), _parent())
    calls = _read(monkeypatch, lambda pids: {pid: ["/elsewhere"] for pid in pids})

    root, report = _run(setup, children, "")

    assert calls == []
    assert root.exists()
    assert report["refused"] == {"residency/unreadable-same-user-process": 1}


def test_given_a_non_boolean_setting_when_checked_then_config_check_refuses_it(setup, capsys):
    setup.write(OWNER_ROOT_PASS, package='privileged_residency_read = "yes"')

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "privileged_residency_read must be true or false" in err


class _Sudo:
    def __init__(self, outputs: dict[str, bytes]) -> None:
        self.outputs = outputs
        self.code = 0
        self.argvs: list[list[str]] = []

    def __call__(self, argv, **kwargs):
        self.argvs.append(list(argv))
        out = self.outputs.get(argv[2], b"")
        return subprocess.CompletedProcess(argv, self.code, out, b"")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc read")
def test_given_the_linux_helper_when_it_reads_then_it_runs_two_fixed_read_only_commands(
    monkeypatch,
):
    links = b"/proc/9/cwd\0/work\0/proc/9/fd/3\0/data/file (deleted)\0/proc/9/fd/4\0socket:[1]\0"
    maps = b"00400000-00500000 r-xp 0 08:01 7 /usr/lib/libx.so\n7f00-7f01 rw-p 0 00:00 0 \n"
    sudo = _Sudo({"/usr/bin/find": links, "/usr/bin/cat": maps})
    monkeypatch.setattr(proof.subprocess, "run", sudo)

    answer = proof._privileged_linux([9])

    assert answer == {9: ["/work", "/data/file", "/usr/lib/libx.so"]}
    assert [argv[:3] for argv in sudo.argvs] == [
        ["sudo", "-n", "/usr/bin/find"],
        ["sudo", "-n", "/usr/bin/cat"],
    ]
    assert sudo.argvs[1][-1] == "/proc/9/maps"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc read")
def test_given_a_pid_whose_cwd_or_maps_were_not_read_when_helped_then_it_stays_unanswered(
    monkeypatch,
):
    links = b"/proc/9/cwd\0/work\0"
    sudo = _Sudo({"/usr/bin/find": links})
    monkeypatch.setattr(proof.subprocess, "run", sudo)

    assert proof._privileged_linux([9, 10]) == {}


def test_given_sudo_is_missing_when_helped_then_nothing_is_answered(monkeypatch):
    def missing(*args, **kwargs):
        raise FileNotFoundError("sudo")

    monkeypatch.setattr(proof.subprocess, "run", missing)

    assert proof._privileged_linux([9]) == {}


def test_given_a_platform_without_the_helper_then_the_adapter_answers_nothing():
    assert proof._privileged_none([CHILD_PID, PARENT_PID]) == {}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc read")
def test_given_a_listing_that_failed_when_helped_then_the_pid_stays_unanswered(monkeypatch):
    sudo = _Sudo({"/usr/bin/find": b"/proc/9/cwd\0/work\0", "/usr/bin/cat": b"x\n"})
    sudo.code = 1
    monkeypatch.setattr(proof.subprocess, "run", sudo)

    assert proof._privileged_linux([9]) == {}


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc read")
def test_given_a_cwd_fd_batch_with_an_ended_pid_then_it_splits_in_halves_and_caps_calls(
    monkeypatch,
):
    ended = 15
    pids = list(range(10, 18))
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        batch_pids = sorted(
            {int(arg.split("/")[2]) for arg in argv[3:] if arg.startswith("/proc/")}
        )
        if ended in batch_pids:
            return subprocess.CompletedProcess(argv, 1, b"", b"No such file\n")
        chunks = [f"/proc/{pid}/cwd\0/work/{pid}\0".encode() for pid in batch_pids]
        return subprocess.CompletedProcess(argv, 0, b"".join(chunks), b"")

    monkeypatch.setattr(proof.subprocess, "run", fake_run)

    links = proof._privileged_links(pids)
    assert ended not in links
    assert all(pid in links for pid in pids if pid != ended)
    assert len(calls) <= proof.PRIVILEGED_MAX_FIND_CALLS


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc read")
def test_given_a_failing_cwd_fd_chunk_then_sudo_calls_never_exceed_the_cap(monkeypatch):
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append(list(argv))
        return subprocess.CompletedProcess(argv, 1, b"", b"failed\n")

    monkeypatch.setattr(proof.subprocess, "run", fake_run)

    assert proof._privileged_links(list(range(100, 140))) == {}
    assert len(calls) == proof.PRIVILEGED_MAX_FIND_CALLS
