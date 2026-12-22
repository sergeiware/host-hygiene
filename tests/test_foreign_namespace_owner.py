"""An owner record written in another pid namespace is proved dead only when no process on the
host, of any user, is still in that namespace; every gap in that reading stays unknown."""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS

from host_hygiene import owner, proof, pytest_plugin
from host_hygiene.classes import DeadSince, RunContext, _owner_dead_past_grace
from host_hygiene.run import run_pass

if not sys.platform.startswith("linux"):
    pytest.skip("Linux procfs", allow_module_level=True)

BOOT = "7015234c-5fb1-4c17-b870-e5e379e466c1"
SANDBOX_NS = "pid:[4026532542]"
OTHER_NS = "pid:[4026532777]"
CLEAN_MOUNT = "rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw"
NESTED_PASS = OWNER_ROOT_PASS.replace("grace_seconds = 0", "grace_seconds = 0\nnested_depth = 1")
PRIVILEGED = "privileged_residency_read = true"
FIND_TAIL = ["-maxdepth", "1", "-type", "l", "-printf", "%p\\0%l\\0"]


class FakeProc:
    def __init__(self, root: Path, monkeypatch, boot: str) -> None:
        self.root = root
        (root / "self" / "ns").mkdir(parents=True)
        (root / "sys" / "kernel" / "random").mkdir(parents=True)
        (root / "sys" / "kernel" / "random" / "boot_id").write_text(boot + "\n")
        (root / "stat").write_text(f"cpu 1 2 3\nbtime {int(time.time() - 1000)}\n")
        os.symlink(owner.INIT_PID_NS, root / "self" / "ns" / "pid")
        self.mount(CLEAN_MOUNT)
        monkeypatch.setattr(owner, "PROC_ROOT", root)

    def namespace(self, value: str) -> None:
        link = self.root / "self" / "ns" / "pid"
        link.unlink()
        os.symlink(value, link)

    def mount(self, tail: str) -> None:
        (self.root / "self" / "mountinfo").write_text(
            f"25 1 259:1 / / rw - ext4 /dev/root rw\n27 25 0:23 / {self.root} {tail}\n"
        )

    def process(self, pid: int, namespace: str, uid: int = 0) -> None:
        (self.root / str(pid) / "ns").mkdir(parents=True)
        (self.root / str(pid) / "status").write_text(f"Name:\tsleep\nUid:\t{uid}\t{uid}\n")
        os.symlink(namespace, self.root / str(pid) / "ns" / "pid")

    def unreadable(self, pid: int) -> None:
        (self.root / str(pid) / "ns" / "pid").mkdir(parents=True)


class Sudo:
    def __init__(self, monkeypatch, answers: dict[int, str] | None) -> None:
        self.calls: list[list[str]] = []
        self.answers = answers
        monkeypatch.setattr(proof, "_privileged_run", self)

    def __call__(self, argv: list[str]) -> tuple[bytes, bool]:
        self.calls.append(list(argv))
        if self.answers is None:
            return b"", False
        out = b""
        for root in argv[1 : -len(FIND_TAIL)]:
            pid = int(root.split("/")[2])
            if pid in self.answers:
                out += f"{root}/pid\0{self.answers[pid]}\0{root}/net\0net:[1]\0".encode()
        return out, True


@pytest.fixture
def proc(tmp_path, monkeypatch) -> FakeProc:
    found = FakeProc(tmp_path / "proc", monkeypatch, BOOT)
    found.process(1, owner.INIT_PID_NS)
    found.process(4242, OTHER_NS, uid=1001)
    return found


def _record(**changes) -> owner.OwnerRecord:
    values = {
        "schema": 2,
        "pid": 2,
        "start_token": 50_000,
        "boot_id": BOOT,
        "label": pytest_plugin.LABEL,
        "created_at": time.time() - 500,
        "producer": pytest_plugin.PRODUCER,
        "sid": 1,
        "pid_ns": SANDBOX_NS,
    }
    values.update(changes)
    return owner.OwnerRecord(**values)


def _rewrite(root: Path, **changes) -> None:
    path = root / owner.OWNER_FILE
    value = json.loads(path.read_text(encoding="utf-8"))
    value.update(changes)
    path.write_text(json.dumps(value), encoding="utf-8")


def _sandboxed_pytest_root(
    setup, children, monkeypatch, package: str = ""
) -> tuple[Path, Path, FakeProc]:
    setup.write(NESTED_PASS, package=package)
    session = children.start()
    parent = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    runner = children.start()
    nested = owner.create_root(
        parent, label=pytest_plugin.LABEL, pid=runner.pid, producer=pytest_plugin.PRODUCER
    )
    (nested / "basetemp.txt").write_text("left by a sandboxed run")
    _rewrite(nested, pid=2, sid=1, pid_ns=SANDBOX_NS)
    children.stop(runner)
    children.stop(session)
    fake = FakeProc(setup.tmp_path / "proc", monkeypatch, owner.boot_id())
    fake.process(1, owner.INIT_PID_NS)
    return parent, nested, fake


def _scratch(result) -> dict:
    return next(c for c in result.classes if c["class"] == "scratch")


def test_given_a_dead_session_root_with_an_unheld_sandboxed_pytest_root_then_it_is_reclaimed(
    setup, children, monkeypatch
):
    parent, nested, _ = _sandboxed_pytest_root(setup, children, monkeypatch)

    report = _scratch(run_pass(setup.load(), "fast"))

    assert not nested.exists(), report
    assert not parent.exists(), report


def test_given_a_live_process_in_the_recorded_namespace_then_the_pass_keeps_the_root(
    setup, children, monkeypatch
):
    parent, nested, fake = _sandboxed_pytest_root(setup, children, monkeypatch)
    fake.process(9001, SANDBOX_NS)

    report = _scratch(run_pass(setup.load(), "fast"))

    assert nested.exists()
    assert parent.exists()
    assert report["reclaimed"] == 0
    assert owner.liveness(owner.read_record(nested)) is not owner.Liveness.DEAD


def test_given_no_process_in_the_recorded_namespace_then_the_owner_is_dead(proc):
    assert owner.liveness(_record()) is owner.Liveness.DEAD


@pytest.mark.parametrize("uid", [0, 1001, os.geteuid()])
def test_given_a_process_of_any_user_in_the_recorded_namespace_then_the_owner_is_not_dead(
    proc, uid
):
    proc.process(31337, SANDBOX_NS, uid=uid)

    assert owner.liveness(_record()) is not owner.Liveness.DEAD


def test_given_an_unreadable_link_and_the_privileged_read_off_then_sudo_is_never_run(
    proc, monkeypatch
):
    proc.unreadable(5150)
    sudo = Sudo(monkeypatch, {5150: OTHER_NS})

    assert owner.liveness(_record()) is owner.Liveness.UNKNOWN
    assert sudo.calls == []


def test_given_an_unreadable_link_and_a_failed_privileged_read_then_the_owner_is_unknown(
    proc, monkeypatch
):
    proc.unreadable(5150)
    sudo = Sudo(monkeypatch, None)

    assert owner.liveness(_record(), privileged=True) is owner.Liveness.UNKNOWN
    assert sudo.calls == [["/usr/bin/find", "/proc/5150/ns", *FIND_TAIL]]


def test_given_an_unreadable_link_the_privileged_read_places_elsewhere_then_the_owner_is_dead(
    proc, monkeypatch
):
    proc.unreadable(5150)
    proc.unreadable(5151)
    sudo = Sudo(monkeypatch, {5150: OTHER_NS, 5151: owner.INIT_PID_NS})

    assert owner.liveness(_record(), privileged=True) is owner.Liveness.DEAD
    assert sudo.calls == [["/usr/bin/find", "/proc/5150/ns", "/proc/5151/ns", *FIND_TAIL]]


def test_given_an_unreadable_link_the_privileged_read_places_in_the_namespace_then_not_dead(
    proc, monkeypatch
):
    proc.unreadable(5150)
    Sudo(monkeypatch, {5150: SANDBOX_NS})

    assert owner.liveness(_record(), privileged=True) is owner.Liveness.UNKNOWN


def test_given_a_privileged_read_that_misses_a_live_pid_then_the_owner_is_unknown(
    proc, monkeypatch
):
    proc.unreadable(5150)
    proc.unreadable(5151)
    Sudo(monkeypatch, {5150: OTHER_NS})

    assert owner.liveness(_record(), privileged=True) is owner.Liveness.UNKNOWN


def test_given_more_unreadable_pids_than_a_chunk_then_each_chunk_is_its_own_find(proc, monkeypatch):
    pids = list(range(6000, 6000 + proof.PRIVILEGED_CHUNK + 1))
    for pid in pids:
        proc.unreadable(pid)
    sudo = Sudo(monkeypatch, dict.fromkeys(pids, OTHER_NS))

    assert owner.liveness(_record(), privileged=True) is owner.Liveness.DEAD
    assert [len(call) - 1 - len(FIND_TAIL) for call in sudo.calls] == [
        proof.PRIVILEGED_CHUNK,
        1,
    ]


@pytest.mark.parametrize("package", ["", PRIVILEGED])
def test_given_an_unreadable_link_when_a_pass_runs_then_the_package_setting_decides(
    setup, children, monkeypatch, package
):
    _, nested, fake = _sandboxed_pytest_root(setup, children, monkeypatch, package)
    fake.unreadable(5150)
    sudo = Sudo(monkeypatch, {5150: OTHER_NS})

    run_pass(setup.load(), "fast")

    assert nested.exists() is not bool(package)
    assert bool(sudo.calls) is bool(package)
    assert all(call == ["/usr/bin/find", "/proc/5150/ns", *FIND_TAIL] for call in sudo.calls)


@pytest.mark.parametrize(
    "tail",
    [
        "rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw,hidepid=2",
        "rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw,hidepid=invisible",
        "rw,nosuid,nodev,noexec,relatime shared:5 - proc proc rw,subset=pid",
    ],
)
def test_given_a_proc_mount_that_can_hide_processes_then_the_owner_is_unknown(proc, tail):
    proc.mount(tail)

    assert owner.liveness(_record()) is owner.Liveness.UNKNOWN


def test_given_a_record_from_an_earlier_boot_then_the_owner_is_dead(proc):
    proc.process(31337, SANDBOX_NS)

    assert owner.liveness(_record(boot_id="00000000-0000-0000-0000-000000000000")) is (
        owner.Liveness.DEAD
    )


def test_given_an_unreadable_current_boot_id_then_the_owner_is_unknown(proc):
    (proc.root / "sys" / "kernel" / "random" / "boot_id").unlink()

    assert owner.liveness(_record()) is owner.Liveness.UNKNOWN


def test_given_a_record_without_a_boot_id_then_the_owner_is_unknown(proc):
    assert owner.liveness(_record(boot_id=None)) is owner.Liveness.UNKNOWN


def test_given_a_checker_outside_the_init_pid_namespace_then_the_owner_is_unknown(proc):
    proc.namespace(OTHER_NS)

    assert owner.liveness(_record()) is owner.Liveness.UNKNOWN


def test_given_an_empty_proc_listing_then_the_owner_is_unknown(tmp_path, monkeypatch):
    FakeProc(tmp_path / "proc", monkeypatch, BOOT)

    assert owner.liveness(_record()) is owner.Liveness.UNKNOWN


def test_given_an_unlistable_proc_then_the_owner_is_unknown(proc, monkeypatch):
    real = os.listdir

    def refuse(path):
        if Path(path) == proc.root:
            raise PermissionError(path)
        return real(path)

    monkeypatch.setattr(owner.os, "listdir", refuse)

    assert owner.liveness(_record()) is owner.Liveness.UNKNOWN


def test_given_a_pid_that_exits_mid_scan_then_the_owner_is_still_dead(proc, monkeypatch):
    real = os.readlink

    def exits(path):
        if Path(path) == proc.root / "777" / "ns" / "pid":
            raise ProcessLookupError(path)
        return real(path)

    (proc.root / "777").mkdir()
    monkeypatch.setattr(owner.os, "readlink", exits)

    assert owner.liveness(_record()) is owner.Liveness.DEAD


def test_given_a_listed_pid_whose_namespace_link_is_gone_then_it_has_exited(proc):
    (proc.root / "777").mkdir()

    assert owner.liveness(_record()) is owner.Liveness.DEAD


def test_given_a_batch_with_an_ended_pid_then_ns_find_uses_partial_output_without_per_pid_fanout(
    proc, monkeypatch
):
    proc.unreadable(5150)
    proc.unreadable(5151)
    proc.unreadable(5152)
    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append(list(argv[2:]))
        out = (f"/proc/5150/ns/pid\0{OTHER_NS}\0/proc/5152/ns/pid\0{owner.INIT_PID_NS}\0").encode()
        return subprocess.CompletedProcess(argv, 1, out, b"find: '/proc/5151/ns': No such file\n")

    monkeypatch.setattr(proof.subprocess, "run", fake_run)

    read = proof.privileged_pid_namespaces([5150, 5151, 5152])
    assert read == {5150: OTHER_NS, 5152: owner.INIT_PID_NS}
    assert len(calls) == 1
    assert calls[0] == [
        "/usr/bin/find",
        "/proc/5150/ns",
        "/proc/5151/ns",
        "/proc/5152/ns",
        *FIND_TAIL,
    ]

    calls.clear()
    assert owner.liveness(_record(), privileged=True) is owner.Liveness.UNKNOWN
    assert len(calls) == 1


def test_given_multiple_foreign_owners_in_a_run_then_pid_namespaces_are_read_once(
    proc, monkeypatch
):
    proc.unreadable(5150)
    sudo = Sudo(monkeypatch, {5150: OTHER_NS})
    first = _record(pid=200, pid_ns="pid:[4026539001]")
    second = _record(pid=201, pid_ns="pid:[4026539002]")

    with owner.namespace_cache():
        assert owner.liveness(first, privileged=True) is owner.Liveness.DEAD
        assert owner.liveness(second, privileged=True) is owner.Liveness.DEAD
    assert len(sudo.calls) == 1


def test_given_a_record_written_after_the_cached_snapshot_then_owner_is_unknown_and_not_marked(
    setup, proc, monkeypatch, tmp_path
):
    proc.unreadable(5150)
    Sudo(monkeypatch, {5150: OTHER_NS})
    earlier = _record(pid=200, pid_ns="pid:[4026539001]")
    setup.write(OWNER_ROOT_PASS, package=PRIVILEGED)
    cfg = setup.load()
    klass = cfg.classes["scratch"]
    later_dir = tmp_path / "later-owner"
    later_dir.mkdir()
    dead_since = DeadSince.load(tmp_path / "state")
    ctx = RunContext(cfg, time.time(), proof.Visibility(True, 1, 1, 0), False, dead_since)

    with owner.namespace_cache():
        assert owner.liveness(earlier, privileged=True) is owner.Liveness.DEAD
        later = dataclasses.replace(
            _record(pid=201, pid_ns="pid:[4026539999]"),
            created_at=time.time() + 10.0,
        )
        (later_dir / owner.OWNER_FILE).write_text(
            json.dumps(later.as_json()) + "\n", encoding="utf-8"
        )
        _, refusal = _owner_dead_past_grace(later_dir, klass, ctx)
        assert refusal is not None and refusal.reason == "unknown"
        assert dead_since.marks == {}


def test_given_cutoff_find_output_without_trailing_nul_then_truncated_target_is_dropped(
    proc, monkeypatch
):
    proc.unreadable(5150)
    proc.unreadable(5151)

    def fake_run(argv, **kwargs):
        out = f"/proc/5150/ns/pid\0{OTHER_NS}\0/proc/5151/ns/pid\0pid:[402653".encode()
        return subprocess.CompletedProcess(argv, 1, out, b"killed\n")

    monkeypatch.setattr(proof.subprocess, "run", fake_run)

    assert proof.privileged_pid_namespaces([5150, 5151]) == {5150: OTHER_NS}
    assert owner.liveness(_record(), privileged=True) is owner.Liveness.UNKNOWN
