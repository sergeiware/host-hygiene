"""Events, the hook backend, pre_run and the event budget."""

from __future__ import annotations

import errno
import json
import os
import sys
import time

import pytest
from conftest import (
    BUDGET_SECONDS,
    OWNER_ROOT_PASS,
    SLOW_SECONDS,
    cli_json,
    dead_owner_root,
    run_cli,
)

from host_hygiene import history, run, trigger
from host_hygiene.run import record, run_pass
from host_hygiene.schedule import api


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def _counting_command(setup, name: str, sleep: float = 0.0) -> str:
    log = (setup.tmp_path / f"{name}.log").as_posix()
    return setup.script(
        f"{name}.py",
        f"""
        import json, time
        time.sleep({sleep})
        open("{log}", "a").write("ran\\n")
        print(json.dumps({{"reclaimed": 0, "bytes_freed": 0, "refused": 0, "errors": []}}))
        """,
    )


def _runs(setup, name: str) -> int:
    log = setup.tmp_path / f"{name}.log"
    return len(log.read_text().splitlines()) if log.exists() else 0


def test_given_an_event_kind_when_the_event_runs_then_passes_listing_it_run(
    setup, children, capsys
):
    setup.write(OWNER_ROOT_PASS)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    code, value = cli_json(capsys, "event", "session-end", "--config", str(setup.file))

    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "session-end"}]
    assert not root.exists()


def test_given_an_unknown_kind_when_the_event_runs_then_it_exits_2_and_runs_nothing(setup, capsys):
    setup.write(OWNER_ROOT_PASS)

    code, value = cli_json(capsys, "event", "no-such-kind", "--config", str(setup.file))

    assert code == 2
    assert value["passes"] == []
    assert not (setup.state / "history").exists()


@pytest.mark.parametrize(
    "argv", [["--pid", "0"], ["--pid", "-4"], ["--path", "relative/dir"], ["--pid", "abc"]]
)
def test_given_a_malformed_pid_or_path_when_the_event_runs_then_it_exits_2(setup, capsys, argv):
    setup.write(OWNER_ROOT_PASS)

    try:
        code, _, _ = run_cli(capsys, "event", "session-end", "--config", str(setup.file), *argv)
    except SystemExit as exit_:
        code = exit_.code

    assert code == 2
    assert not (setup.state / "history").exists()


def test_given_two_events_for_the_same_source_when_queued_then_they_coalesce(setup):
    setup.write(OWNER_ROOT_PASS)
    config = setup.load()
    root = trigger.events_root(config)

    first = trigger._persist("session-end", "pid:7", root, 1.0)
    second = trigger._persist("session-end", "pid:7", root, 2.0)

    assert (first.status, second.status) == ("queued", "coalesced")
    assert second.count == 2
    assert len(list((root / "pending").iterdir())) == 1


def test_given_a_busy_worker_when_an_event_arrives_then_it_is_queued_for_that_worker(setup):
    setup.write(OWNER_ROOT_PASS)
    config = setup.load()
    from host_hygiene.state import single_flight

    with single_flight(trigger.events_root(config) / "worker.lock") as held:
        assert held
        result = trigger.on_event("session-end", config=config, pid=os.getpid())

    assert result.status == "queued"
    assert result.reason == "worker-busy"
    assert result.passes == []
    assert len(list((trigger.events_root(config) / "pending").iterdir())) == 1


def test_pressure_event_is_retained_when_its_pass_is_busy(setup):
    from host_hygiene.state import single_flight

    setup.write(OWNER_ROOT_PASS.replace('on = ["session-end"]', 'on = ["pressure"]'))
    config = setup.load()
    with single_flight(run._lock(config, "fast")) as held:
        assert held
        result = trigger.on_event("pressure", config=config)

    assert result.passes[0]["outcome"] == "skipped-busy"
    assert list((trigger.events_root(config) / "pending").iterdir())
    time.sleep(1.05)
    status, results = trigger.drain(config, budget=10, wait=False)
    assert status == "drained"
    assert results == [{"pass": "fast", "outcome": "completed", "trigger": "pressure"}]


def test_scheduled_busy_pass_does_not_discard_queued_pressure(setup, capsys):
    from host_hygiene.state import single_flight

    setup.write(OWNER_ROOT_PASS.replace('on = ["session-end"]', 'on = ["pressure"]'))
    config = setup.load()
    trigger._persist("pressure", "test", trigger.events_root(config), time.time())
    with single_flight(run._lock(config, "fast")) as held:
        assert held
        _, value = cli_json(
            capsys, "run", "--pass", "fast", "--scheduled", "--config", str(setup.file)
        )
    assert value["outcome"] == "skipped-busy"
    assert list((trigger.events_root(config) / "pending").iterdir())
    time.sleep(1.05)
    _, results = trigger.drain(config, budget=10, wait=False)
    assert results == [{"pass": "fast", "outcome": "completed", "trigger": "pressure"}]


@pytest.mark.parametrize("deferred", [False, True])
def test_pressure_takes_precedence_when_events_are_coalesced(setup, deferred):
    setup.write(OWNER_ROOT_PASS.replace('on = ["session-end"]', 'on = ["install", "pressure"]'))
    config = setup.load()
    root = trigger.events_root(config)
    if deferred:
        trigger.state.write_json(trigger.deferred_path(config), ["fast"])
    for kind in ("pressure",) if deferred else ("install", "pressure"):
        trigger._persist(kind, "test", root, time.time())
    _, results = trigger.drain(config, budget=10, wait=False)
    assert results == [{"pass": "fast", "outcome": "completed", "trigger": "pressure"}]


def _three_pass_config(setup) -> None:
    script = _counting_command(setup, "count")
    passes = "".join(
        f"""
        [[pass]]
        name = "{name}"
        classes = ["count"]
        every_seconds = 300
        on = ["session-end"]
        """
        for name in ("first", "second", "third")
    )
    setup.write(
        f"""
        [[class]]
        name = "count"
        kind = "command"
        run = ["{_exe()}", "{script}"]
        """
        + passes
    )


def test_given_an_os_error_in_one_event_pass_then_the_others_are_kept_and_the_rest_deferred(
    setup, capsys, monkeypatch
):
    _three_pass_config(setup)
    locked_pass = run._locked_pass

    def raising(config, pass_name, *args):
        if pass_name == "second":
            raise PermissionError(errno.EPERM, "killpg")
        return locked_pass(config, pass_name, *args)

    monkeypatch.setattr(run, "_locked_pass", raising)

    code, value = cli_json(capsys, "event", "session-end", "--config", str(setup.file))

    assert (code, value["status"], value["reason"]) == (1, "partial", "drain-EPERM")
    assert value["passes"] == [
        {"pass": "first", "outcome": "completed", "trigger": "session-end"},
        {"pass": "second", "outcome": "error", "trigger": "session-end", "reason": "EPERM"},
        {"pass": "third", "outcome": "in-progress", "trigger": "session-end"},
    ]
    assert _runs(setup, "count") == 1
    config = setup.load()
    assert trigger.read_deferred(config) == ["third"]
    errored = history.recent("pass-second", root=setup.state / "history").records
    assert [(r["outcome"], r["reason"]) for r in errored] == [("error", "EPERM")]

    monkeypatch.setattr(run, "_locked_pass", locked_pass)
    ran = trigger.run_deferred(config)

    assert [r["pass"] for r in ran] == ["third"]
    assert trigger.read_deferred(config) == []


def _budget_config(setup) -> None:
    slow = _counting_command(setup, "slow", sleep=SLOW_SECONDS)
    later = _counting_command(setup, "later")
    setup.write(
        f"""
        [[class]]
        name = "slow"
        kind = "command"
        run = ["{_exe()}", "{slow}"]

        [[class]]
        name = "later"
        kind = "command"
        run = ["{_exe()}", "{later}"]

        [[pass]]
        name = "first"
        classes = ["slow"]
        every_seconds = 300
        on = ["session-end"]

        [[pass]]
        name = "second"
        classes = ["later"]
        every_seconds = 300
        on = ["session-end"]

        [[pass]]
        name = "fast"
        classes = []
        every_seconds = 300
        on = ["install"]
        """.replace("classes = []", 'classes = ["later"]'),
        package="",
    )
    text = setup.file.read_text().replace(
        "event_budget_seconds = 120", f"event_budget_seconds = {BUDGET_SECONDS}"
    )
    setup.file.write_text(text)


def test_given_an_expired_event_budget_then_later_passes_are_deferred_and_run_next_time(setup):
    _budget_config(setup)
    config = setup.load()

    result = trigger.on_event("session-end", config=config, pid=os.getpid())

    outcomes = {p["pass"]: p["outcome"] for p in result.passes}
    assert outcomes == {"first": "in-progress", "second": "in-progress"}
    assert _runs(setup, "later") == 0
    deferred = history.recent("pass-second", root=setup.state / "history").records
    assert [r["outcome"] for r in deferred] == ["in-progress"]

    ran = trigger.run_deferred(config)

    assert [r["pass"] for r in ran] == ["second"]
    assert _runs(setup, "later") == 1
    assert trigger.read_deferred(config) == []


HOOK = """
[[class]]
name = "count"
kind = "command"
run = ["{exe}", "{script}"]

[[pass]]
name = "fast"
classes = ["count"]
every_seconds = 300
on = ["session-end"]

[[pass]]
name = "daily"
classes = ["count"]
every_seconds = 86400
on = ["install"]

[profile.example-host]
platform = "windows"
scheduler = "hook"
reason = "this host may not register scheduled tasks"
"""


def _hook_setup(setup) -> None:
    script = _counting_command(setup, "count")
    setup.write(HOOK.replace("{exe}", _exe()).replace("{script}", script))


def test_given_the_hook_backend_when_schedule_install_runs_then_it_writes_no_os_unit(
    setup, capsys, monkeypatch
):
    _hook_setup(setup)
    calls = []
    monkeypatch.setattr(api, "install", lambda *a, **k: calls.append(a))

    code, value = cli_json(
        capsys,
        "schedule",
        "install",
        "--config",
        str(setup.file),
        "--profile",
        "example-host",
    )

    assert code == 0
    assert calls == []
    assert value["backend"] == "hook"
    recorded = json.loads((setup.state / "scheduler.json").read_text())
    assert recorded["backend"] == "hook"
    assert sorted(p.name for p in setup.state.iterdir()) == ["scheduler.json"]


def test_given_the_hook_backend_when_an_event_runs_then_overdue_passes_run_and_fresh_ones_do_not(
    setup,
):
    _hook_setup(setup)
    config = setup.load(profile="example-host")
    fresh = run_pass(config, "daily")
    assert fresh.outcome == "completed"
    stale = run_pass(config, "fast")
    stale.ended = time.time() - 10_000
    history_root = setup.state / "history"
    history_root.joinpath("pass-fast.jsonl").write_text("")
    record(config, stale)
    lines = history_root.joinpath("pass-fast.jsonl").read_text().splitlines()
    entry = json.loads(lines[-1])
    entry["ended"] = time.time() - 10_000
    history_root.joinpath("pass-fast.jsonl").write_text(json.dumps(entry) + "\n")
    before = _runs(setup, "count")

    result = trigger.on_event("worktree-removed", config=config, pid=os.getpid())

    ran = {p["pass"]: p["trigger"] for p in result.passes}
    assert ran == {"fast": "hook-due"}
    assert _runs(setup, "count") == before + 1


def _pre_run_config(setup, code: int, children) -> tuple:
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    setup.write(
        OWNER_ROOT_PASS.replace('on = ["session-end"]', 'on = ["session-end", "pressure"]'),
        package=f'pre_run = ["{_exe()}", "-c", "raise SystemExit({code})"]',
    )
    return root, setup.load()


def test_given_pre_run_exits_75_when_a_pass_runs_then_it_is_held_and_deletes_nothing(
    setup, children
):
    root, config = _pre_run_config(setup, 75, children)

    result = run_pass(config, "fast")

    assert result.outcome == "held"
    assert root.exists()


def test_given_pre_run_fails_when_a_pass_runs_then_it_is_failing_and_deletes_nothing(
    setup, children
):
    root, config = _pre_run_config(setup, 3, children)

    result = run_pass(config, "fast")

    assert result.outcome == "failing"
    assert result.reason == "pre-run-exit-3"
    assert root.exists()


def test_given_a_pressure_started_run_then_pre_run_is_skipped(setup, children):
    root, config = _pre_run_config(setup, 75, children)

    result = run_pass(config, "fast", trigger="pressure")

    assert result.outcome == "completed"
    assert not root.exists()


@pytest.mark.parametrize(
    ("setting", "overlay", "entry", "gate_exit", "expected"),
    [
        ("", "", ("run", "--pass", "fast", "--scheduled"), 75, "held"),
        ("pre_run = true", "", ("run", "--pass", "fast"), 3, "failing"),
        ("pre_run = false", "", ("run", "--pass", "fast", "--scheduled"), 75, "completed"),
        ("pre_run = false", "", ("run", "--pass", "fast"), 3, "completed"),
        ("pre_run = true", "pre_run = false", ("event", "session-end"), 75, "completed"),
        ("pre_run = false", "", ("event", "pressure"), 3, "completed"),
    ],
)
def test_pass_pre_run_controls_gate_without_skipping_measurement_or_classes(
    setup, capsys, setting, overlay, entry, gate_exit, expected
):
    command = _counting_command(setup, "class")
    gate = setup.script(
        "gate.py",
        f"""
        from pathlib import Path
        Path({(setup.tmp_path / "gate.log").as_posix()!r}).write_text("ran\\n")
        raise SystemExit({gate_exit})
        """,
    )
    profile = (
        f"""
        [profile.example]
        platform = "linux"

        [[profile.example.pass]]
        name = "fast"
        {overlay}
        """
        if overlay
        else ""
    )
    setup.write(
        f"""
        [[volume]]
        name = "work"
        path = "{setup.root.as_posix()}"

        [memory]
        top_processes = 0

        [[class]]
        name = "count"
        kind = "command"
        run = ["{_exe()}", "{command}"]

        [[pass]]
        name = "fast"
        classes = ["count"]
        on = ["session-end", "pressure"]
        {setting}
        """
        + profile,
        package=f'pre_run = ["{_exe()}", "{gate}"]',
    )
    options = ["--config", str(setup.file)]
    if overlay:
        options += ["--profile", "example"]

    code, value = cli_json(capsys, *entry, *options)

    assert code == (1 if expected == "failing" else 0)
    result = (
        json.loads((setup.state / "history" / "pass-fast.jsonl").read_text().splitlines()[-1])
        if entry[0] == "event"
        else value
    )
    assert result["outcome"] == expected
    assert _runs(setup, "gate") == (expected != "completed")
    assert _runs(setup, "class") == (expected == "completed")
    if expected == "completed":
        assert [volume["name"] for volume in result["volumes"]] == ["work"]
        assert "pressure" in result["memory"]


def test_given_a_host_defined_event_kind_when_it_fires_then_its_passes_run(setup, children, capsys):
    setup.write(OWNER_ROOT_PASS.replace('on = ["session-end"]', 'on = ["deploy-done"]'))
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)

    check, _, _ = run_cli(capsys, "config", "check", "--config", str(setup.file))
    code, value = cli_json(capsys, "event", "deploy-done", "--config", str(setup.file))

    assert check == 0
    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "deploy-done"}]
    assert not root.exists()


def test_given_cx_end_when_checked_then_it_is_no_longer_a_built_in_kind():
    from host_hygiene.config import BUILTIN_EVENTS

    assert "cx-end" not in BUILTIN_EVENTS


def test_given_two_concurrent_claimers_then_each_item_is_claimed_once_without_error(setup):
    import threading

    setup.write(OWNER_ROOT_PASS)
    config = setup.load()
    root = trigger.events_root(config)
    for source in ("pid:1", "pid:2", "pid:3"):
        trigger._persist("session-end", source, root, 1.0)
    dirs = trigger._dirs(root)
    start = threading.Barrier(2)
    results, errors = [], []

    def claim():
        start.wait()
        try:
            results.append(trigger._claim(root, dirs, float("inf")))
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=claim) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert sum(len(found) for found in results) == 3
    assert list(dirs["pending"].iterdir()) == []
    assert list(dirs["claimed"].iterdir()) == []
