"""An owner-root class with `nested_depth` reaps dead owner roots below its top-level roots."""

from __future__ import annotations

import os
import stat
import sys
import time

import pytest
from conftest import OWNER_ROOT_PASS, cli_json, run_cli

from host_hygiene import classes, owner, pytest_plugin

POSIX_UNREADABLE = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permission bits that bind the running user",
)


def _nested(depth: int, extra: str = "") -> str:
    return OWNER_ROOT_PASS.replace(
        "grace_seconds = 0", f"grace_seconds = 0\nnested_depth = {depth}\n{extra}"
    )


NESTED_PASS = _nested(1)
DEEP_PASS = _nested(2)


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def _session_with_nested_roots(setup, children):
    session = children.start()
    parent = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    leg = children.start()
    dead = owner.create_root(parent, label="cx", pid=leg.pid, producer="host-hygiene-cli")
    (dead / "leg.log").write_text("left by a killed leg")
    children.stop(leg)
    runner = children.start()
    live = owner.create_root(
        parent, label=pytest_plugin.LABEL, pid=runner.pid, producer=pytest_plugin.PRODUCER
    )
    (live / "basetemp.txt").write_text("in use")
    return parent, dead, live


def _deep_tree(setup, children, *, top_alive: bool = False, deep_alive: bool = False):
    session = children.start()
    top = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    work = top / "work"
    work.mkdir()
    leg = children.start()
    deep = owner.create_root(work, label="cx", pid=leg.pid, producer="host-hygiene-cli")
    (deep / "leg.log").write_text("left by a killed leg")
    if not deep_alive:
        children.stop(leg)
    if not top_alive:
        children.stop(session)
    return top, deep


def _deeper_records_veto(setup) -> str:
    script = setup.script(
        "veto.py",
        f"""
        import os, sys
        for line in sys.stdin:
            path = line.strip()
            for here, dirs, files in os.walk(path):
                if here != path and "{owner.OWNER_FILE}" in files:
                    print(path)
                    break
        """,
    )
    return f'delete_veto = ["{_exe()}", "{script}"]'


def _run(capsys, setup, *extra: str) -> dict:
    code, value = cli_json(capsys, "run", "--pass", "fast", *extra, "--config", str(setup.file))
    assert code == 0
    return value["classes"][0]


def test_given_nested_depth_one_when_a_pass_runs_then_only_the_dead_nested_root_is_reaped(
    setup, children, capsys
):
    setup.write(NESTED_PASS)
    parent, dead, live = _session_with_nested_roots(setup, children)

    report = _run(capsys, setup)

    assert not dead.exists()
    assert live.exists()
    assert parent.exists()
    assert report["reclaimed"] == 1
    assert report["refused"] == {"owner/alive": 2}


def test_given_nested_depth_one_when_the_cli_dry_run_runs_then_it_plans_only_the_dead_nested_root(
    setup, children, capsys
):
    setup.write(NESTED_PASS)
    parent, dead, live = _session_with_nested_roots(setup, children)

    report = _run(capsys, setup, "--dry-run")

    assert report["plan"] == [str(dead)]
    assert dead.exists() and live.exists() and parent.exists()


@pytest.mark.parametrize("depth_line", ["", "nested_depth = 0"], ids=["no-key", "zero"])
def test_given_no_nested_depth_when_a_pass_runs_then_nested_roots_are_not_candidates(
    setup, children, capsys, depth_line
):
    setup.write(OWNER_ROOT_PASS.replace("grace_seconds = 0", f"grace_seconds = 0\n{depth_line}"))
    parent, dead, live = _session_with_nested_roots(setup, children)

    report = _run(capsys, setup)

    assert dead.exists() and live.exists() and parent.exists()
    assert report["reclaimed"] == 0
    assert report["refused"] == {"owner/alive": 1}


def test_given_a_resident_process_in_a_dead_nested_root_then_it_is_kept_by_residency(
    setup, children, capsys
):
    setup.write(NESTED_PASS)
    parent, dead, _ = _session_with_nested_roots(setup, children)
    children.start(cwd=dead)

    report = _run(capsys, setup)

    assert dead.exists() and parent.exists()
    assert report["refused"] == {"owner/alive": 2, "residency/resident": 1}


def test_given_an_exit_event_naming_a_nested_owner_then_it_reaps_that_root(setup, children, capsys):
    setup.write(NESTED_PASS.replace("grace_seconds = 0", "grace_seconds = 1"))
    session = children.start()
    parent = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    leg = children.start()
    dead = owner.create_root(parent, label="cx", pid=leg.pid, producer="host-hygiene-cli")
    children.stop(leg)

    code, value = cli_json(
        capsys, "event", "session-end", "--pid", str(leg.pid), "--config", str(setup.file)
    )

    assert code == 0
    assert value["passes"][0]["outcome"] == "completed"
    assert not dead.exists()
    assert parent.exists()


def test_given_a_dead_root_two_levels_deep_when_a_veto_sees_it_then_it_goes_first_and_the_top_next(
    setup, children, capsys
):
    setup.write(DEEP_PASS, package=_deeper_records_veto(setup))
    top, deep = _deep_tree(setup, children)

    first = _run(capsys, setup)

    assert not deep.exists()
    assert top.exists()
    assert first["reclaimed"] == 1
    assert first["refused"] == {"veto/kept-by-veto": 1}

    second = _run(capsys, setup)

    assert not top.exists()
    assert second["reclaimed"] == 1


def test_given_a_dead_root_two_levels_deep_and_no_veto_when_a_pass_runs_then_both_go(
    setup, children, capsys
):
    setup.write(DEEP_PASS)
    top, deep = _deep_tree(setup, children)

    report = _run(capsys, setup)

    assert not top.exists() and not deep.exists()
    assert report["status"] == "completed"
    assert report["reclaimed"] == 1


def test_given_a_live_owner_two_levels_below_a_dead_root_when_a_pass_runs_then_both_are_kept(
    setup, children, capsys
):
    setup.write(DEEP_PASS)
    top, deep = _deep_tree(setup, children, deep_alive=True)

    report = _run(capsys, setup)

    assert top.exists() and deep.exists()
    assert report["reclaimed"] == 0
    assert report["refused"] == {"owner/nested-owner": 1, "owner/alive": 1}
    kept = {item["target"]: item for item in report["details"]}
    assert kept[str(top)]["detail"] == str(deep)


def test_given_an_unreadable_record_below_a_dead_root_when_a_pass_runs_then_it_is_kept_unproven(
    setup, children, capsys
):
    setup.write(DEEP_PASS)
    top, deep = _deep_tree(setup, children)
    broken = top / "work" / "broken"
    broken.mkdir()
    (broken / owner.OWNER_FILE).write_text("not a record")

    report = _run(capsys, setup)

    assert top.exists() and broken.exists()
    assert not deep.exists()
    assert report["refused"] == {"owner/nested-unproven": 1, "owner/missing-record": 1}


@POSIX_UNREADABLE
def test_given_a_live_record_in_an_unsearchable_directory_below_a_dead_root_then_it_is_kept(
    setup, children, capsys
):
    setup.write(DEEP_PASS)
    top, _ = _deep_tree(setup, children)
    holder = children.start()
    locked = owner.create_root(top / "work", label="live", pid=holder.pid, producer="test")
    os.chmod(locked, 0o444)

    try:
        report = _run(capsys, setup)
    finally:
        os.chmod(locked, stat.S_IRWXU)

    assert top.exists()
    assert (locked / owner.OWNER_FILE).exists()
    assert str(top) not in {d["target"] for d in report["details"] if d["verdict"] == "proved"}


def test_given_the_pass_deadline_expires_during_the_nested_proof_then_the_dead_root_is_kept(
    setup, children, capsys, monkeypatch
):
    setup.write(DEEP_PASS)
    top, _ = _deep_tree(setup, children)
    real = classes._nested_owner_proof

    def expire_then_prove(where, candidate, klass, ctx):
        ctx.deadline = time.monotonic() - 1
        return real(where, candidate, klass, ctx)

    monkeypatch.setattr(classes, "_nested_owner_proof", expire_then_prove)

    report = _run(capsys, setup)

    assert top.exists()
    assert report["status"] == "in-progress"
    assert report["deferred"] >= 1
    rows = [(d["action"], d["reason"]) for d in report["details"] if d["target"] == str(top)]
    assert rows == [("deferred", "pass-deadline")]


def test_given_a_tree_past_the_entry_bound_when_a_pass_runs_then_the_dead_root_is_kept_unscanned(
    setup, children, capsys
):
    setup.write(_nested(2, "nested_scan_max_entries = 2"))
    top, _ = _deep_tree(setup, children)
    for name in ("a.txt", "b.txt", "c.txt"):
        (top / name).write_text(name)

    report = _run(capsys, setup)

    assert top.exists()
    assert report["refused"]["owner/nested-unscanned"] == 1


def test_given_a_directory_below_the_depth_limit_when_a_pass_runs_then_the_root_is_kept_unscanned(
    setup, children, capsys
):
    setup.write(NESTED_PASS)
    top, deep = _deep_tree(setup, children)

    report = _run(capsys, setup)

    assert top.exists() and deep.exists()
    assert report["refused"] == {"owner/nested-unscanned": 1}


def test_given_an_owner_record_added_after_the_proof_when_reclaimed_then_the_reproof_keeps_it(
    setup, children, capsys
):
    session = children.start()
    top = owner.create_root(setup.root, label="session", pid=session.pid, producer="test")
    children.stop(session)
    script = setup.script(
        "veto.py",
        f"""
        import os, sys
        for line in sys.stdin:
            late = os.path.join(line.strip(), "late")
            os.mkdir(late)
            open(os.path.join(late, "{owner.OWNER_FILE}"), "w").write("not a record")
        """,
    )
    setup.write(DEEP_PASS, package=f'delete_veto = ["{_exe()}", "{script}"]')

    report = _run(capsys, setup)

    assert (top / "late" / owner.OWNER_FILE).exists()
    assert report["reclaimed"] == 0
    assert report["refused"] == {"owner/nested-unproven": 1}


def test_given_an_exit_event_naming_a_deep_dead_owner_then_it_reaps_that_root(
    setup, children, capsys
):
    setup.write(DEEP_PASS.replace("grace_seconds = 0", "grace_seconds = 1"))
    top, deep = _deep_tree(setup, children, top_alive=True, deep_alive=True)
    leg_pid = owner.read_record(deep).pid
    children.stop(next(child for child in children.started if child.pid == leg_pid))

    code, value = cli_json(
        capsys, "event", "session-end", "--pid", str(leg_pid), "--config", str(setup.file)
    )

    assert code == 0
    assert value["passes"][0]["outcome"] == "completed"
    assert not deep.exists()
    assert top.exists()


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("nested = true", "nested is replaced by nested_depth"),
        ("nested_depth = true", "nested_depth must be an integer of 0 or more"),
        ("nested_depth = -1", "nested_depth must be an integer of 0 or more"),
        ("nested_depth = 1.5", "nested_depth must be an integer of 0 or more"),
        ('nested_depth = "2"', "nested_depth must be an integer of 0 or more"),
        ("nested_scan_max_entries = 0", "nested_scan_max_entries must be a positive integer"),
        ("nested_scan_max_entries = -5", "nested_scan_max_entries must be a positive integer"),
        ("nested_scan_max_entries = true", "nested_scan_max_entries must be a positive integer"),
    ],
)
def test_given_an_invalid_nesting_key_then_config_check_refuses_it(setup, capsys, line, message):
    setup.write(OWNER_ROOT_PASS.replace("grace_seconds = 0", f"grace_seconds = 0\n{line}"))

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert message in err
