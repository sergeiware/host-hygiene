"""Every subprocess an event-bound pass starts is bounded by the pass deadline."""

from __future__ import annotations

import json
import os
import sys
import time

import psutil
from conftest import OWNER_ROOT_PASS, TIME_SCALE, alive, cli_json, dead_owner_root

from host_hygiene import delete, health, history, owner, run, trigger
from host_hygiene.classes import CommandClass, OwnerProcessClass
from host_hygiene.run import cursor_path

BUDGET = 1.0 * TIME_SCALE
MARGIN = 1.0 * TIME_SCALE


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def _sleeper(setup, name: str) -> str:
    log = (setup.tmp_path / f"{name}.log").as_posix()
    seconds = (setup.tmp_path / f"{name}.seconds").as_posix()
    return setup.script(
        f"{name}.py",
        f"""
        import json, os, time
        open("{log}", "a").write(f"started {{os.getpid()}}\\n")
        time.sleep(float(open("{seconds}").read()))
        open("{log}", "a").write("finished\\n")
        print(json.dumps({{"reclaimed": 0, "bytes_freed": 0, "refused": 0, "errors": []}}))
        """,
    )


def _sleep_for(setup, name: str, seconds: float) -> None:
    (setup.tmp_path / f"{name}.seconds").write_text(str(seconds))


def _log(setup, name: str) -> list[str]:
    path = setup.tmp_path / f"{name}.log"
    return path.read_text().splitlines() if path.exists() else []


def _budget(setup, seconds: float) -> None:
    text = setup.file.read_text().replace(
        "event_budget_seconds = 120", f"event_budget_seconds = {seconds}"
    )
    setup.file.write_text(text)


def _records(setup, name: str) -> list[dict]:
    return history.recent(f"pass-{name}", root=setup.state / "history").records


def _class(record: dict, name: str) -> dict:
    return next(row for row in record["classes"] if row["class"] == name)


def _install_config(setup) -> None:
    quick = _sleeper(setup, "quick")
    slow = _sleeper(setup, "slow")
    _sleep_for(setup, "quick", 0)
    setup.write(
        f"""
        [[class]]
        name = "quick"
        kind = "command"
        run = ["{_exe()}", "{quick}"]

        [[class]]
        name = "slow"
        kind = "command"
        run = ["{_exe()}", "{slow}"]
        timeout_seconds = 1800

        [[pass]]
        name = "daily"
        classes = ["quick", "slow"]
        every_seconds = 86400
        on = ["install"]
        """
    )
    _budget(setup, BUDGET)


def test_given_an_install_pass_with_a_long_command_when_the_event_runs_then_it_stays_in_budget(
    setup, capsys, state_io
):
    _install_config(setup)
    _sleep_for(setup, "slow", 20 * TIME_SCALE)

    started = time.monotonic()
    code, value = cli_json(capsys, "event", "install", "--config", str(setup.file))
    elapsed = time.monotonic() - started - state_io.seconds

    assert code == 0
    assert elapsed < BUDGET + MARGIN
    assert value["passes"] == [{"pass": "daily", "outcome": "in-progress", "trigger": "install"}]
    [cut] = _records(setup, "daily")
    assert cut["event_deadline"] is True
    assert _class(cut, "slow")["status"] == "in-progress"
    started_line, *rest = _log(setup, "slow")
    assert rest == []
    assert not psutil.pid_exists(int(started_line.split()[1]))
    cursor = json.loads(cursor_path(setup.load(), "daily").read_text())
    assert cursor["class_index"] == 1

    _sleep_for(setup, "slow", BUDGET + 1.0 * TIME_SCALE)
    code, value = cli_json(capsys, "run", "--pass", "daily", "--config", str(setup.file))

    assert code == 0
    assert value["outcome"] == "completed"
    assert _log(setup, "slow")[-1] == "finished"
    assert len(_log(setup, "quick")) == 2


def _veto_config(setup, children, script: str) -> tuple:
    from conftest import OWNER_ROOT_PASS

    setup.write(OWNER_ROOT_PASS, package=f'delete_veto = ["{_exe()}", "{script}"]')
    _budget(setup, BUDGET)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    return root, setup.load()


def test_given_a_veto_that_sleeps_past_the_event_deadline_then_the_whole_batch_is_kept(
    setup, children, state_io
):
    script = _sleeper(setup, "veto")
    _sleep_for(setup, "veto", 20 * TIME_SCALE)
    root, config = _veto_config(setup, children, script)

    started = time.monotonic()
    result = trigger.on_event("session-end", config=config, pid=os.getpid())
    elapsed = time.monotonic() - started - state_io.seconds

    assert elapsed < BUDGET + MARGIN
    assert root.exists()
    assert len(_log(setup, "veto")) == 1
    assert [p["pass"] for p in result.passes] == ["fast"]


def test_given_no_time_left_for_the_veto_then_it_is_not_started_and_the_batch_is_kept(
    setup, children, monkeypatch
):
    script = _sleeper(setup, "veto")
    _sleep_for(setup, "veto", 0)
    root, config = _veto_config(setup, children, script)
    real_veto = delete.veto
    deadlines = []

    def veto_after_the_deadline(paths, argv, **options):
        deadlines.append(options.get("deadline"))
        time.sleep(max(0.0, options["deadline"] - time.monotonic()) + 0.01)
        return real_veto(paths, argv, **options)

    monkeypatch.setattr(run.delete, "veto", veto_after_the_deadline)

    trigger.on_event("session-end", config=config, pid=os.getpid())

    assert len(deadlines) == 1 and deadlines[0] is not None
    assert _log(setup, "veto") == []
    assert root.exists()


def _timeout_config(setup) -> None:
    slow = _sleeper(setup, "slow")
    _sleep_for(setup, "slow", 20 * TIME_SCALE)
    setup.write(
        f"""
        [[class]]
        name = "slow"
        kind = "command"
        run = ["{_exe()}", "{slow}"]
        timeout_seconds = {2 * BUDGET}

        [[pass]]
        name = "fast"
        classes = ["slow"]
        every_seconds = 300
        on = ["session-end"]
        """
    )
    _budget(setup, BUDGET)


def _scheduled(setup, capsys) -> dict:
    _code, value = cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file))
    return value


def _status(setup, capsys) -> dict:
    _code, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))
    return next(p for p in value["passes"] if p["pass"] == "fast")


def test_given_a_command_past_its_own_timeout_then_it_fails_and_an_event_cut_defers_it(
    setup, capsys
):
    _timeout_config(setup)
    config = setup.load()

    scheduled = [_scheduled(setup, capsys) for _ in range(3)]
    trigger.on_event("session-end", config=config, pid=os.getpid())

    assert [_class(r, "slow")["status"] for r in scheduled] == ["failing"] * 3
    assert [_class(r, "slow")["reason"] for r in scheduled] == ["timeout"] * 3
    assert _status(setup, capsys)["verdict"] == "failing"
    event = _records(setup, "fast")[-1]
    assert (event["trigger"], event["outcome"]) == ("session-end", "in-progress")
    assert _class(event, "slow")["status"] == "in-progress"
    assert event["event_deadline"] is True


def test_given_event_deadline_records_between_failing_runs_then_status_stays_failing(setup, capsys):
    _timeout_config(setup)
    config = setup.load()

    trigger.on_event("session-end", config=config, pid=os.getpid())

    assert health.last_success(config, "fast") is None
    assert _status(setup, capsys)["verdict"] == "never"

    for _ in range(2):
        _scheduled(setup, capsys)
        trigger.on_event("session-end", config=config, pid=os.getpid())
    _scheduled(setup, capsys)

    outcomes = [(r["trigger"], r["outcome"]) for r in _records(setup, "fast")]
    assert outcomes == [
        ("session-end", "in-progress"),
        ("manual", "failing"),
        ("session-end", "in-progress"),
        ("manual", "failing"),
        ("session-end", "in-progress"),
        ("manual", "failing"),
    ]
    assert _status(setup, capsys)["verdict"] == "failing"
    assert health.last_success(config, "fast") is None


HOOK_PROFILE = """
[profile.example-host]
platform = "windows"
scheduler = "hook"
reason = "this host may not register scheduled tasks"
"""


HOOK_START_BUDGET = 5.0 * TIME_SCALE


def _hook_config(setup, budget: float = BUDGET) -> None:
    slow = _sleeper(setup, "slow")
    weekly = _sleeper(setup, "weekly")
    _sleep_for(setup, "slow", budget + 2 * MARGIN)
    _sleep_for(setup, "weekly", budget + 2 * MARGIN)
    setup.write(
        f"""
        [[class]]
        name = "slow"
        kind = "command"
        run = ["{_exe()}", "{slow}"]
        timeout_seconds = {10 * budget}

        [[class]]
        name = "weekly"
        kind = "command"
        run = ["{_exe()}", "{weekly}"]
        timeout_seconds = {10 * budget}

        [[pass]]
        name = "daily"
        classes = ["slow"]
        every_seconds = 86400
        on = ["install"]

        [[pass]]
        name = "weekly"
        classes = ["weekly"]
        every_seconds = 604800
        """
        + HOOK_PROFILE
    )
    _budget(setup, budget)


def test_given_the_hook_backend_when_an_overdue_pass_runs_hook_due_then_its_command_finishes(
    setup,
):
    _hook_config(setup, budget=HOOK_START_BUDGET)
    config = setup.load(profile="example-host")

    result = trigger.on_event("session-end", config=config, pid=os.getpid())

    assert result.passes[0] == {"pass": "daily", "outcome": "completed", "trigger": "hook-due"}
    assert _log(setup, "slow")[-1] == "finished"
    record = _records(setup, "daily")[-1]
    assert _class(record, "slow")["status"] == "completed"
    assert record["event_deadline"] is False


def test_given_the_hook_backend_when_install_fires_then_no_hook_due_pass_runs_and_it_is_in_budget(
    setup, capsys, state_io
):
    _hook_config(setup)

    started = time.monotonic()
    code, value = cli_json(
        capsys,
        "event",
        "install",
        "--config",
        str(setup.file),
        "--profile",
        "example-host",
    )
    elapsed = time.monotonic() - started - state_io.seconds

    assert code == 0
    assert elapsed < BUDGET + MARGIN
    assert value["passes"] == [{"pass": "daily", "outcome": "in-progress", "trigger": "install"}]
    assert _log(setup, "weekly") == []


def test_given_a_deferred_pass_when_run_deferred_follows_a_scheduled_run_then_it_is_bounded(
    setup, capsys, state_io
):
    quick = _sleeper(setup, "quick")
    slow = _sleeper(setup, "slow")
    _sleep_for(setup, "quick", 0)
    _sleep_for(setup, "slow", 20 * TIME_SCALE)
    setup.write(
        f"""
        [[class]]
        name = "quick"
        kind = "command"
        run = ["{_exe()}", "{quick}"]

        [[class]]
        name = "slow"
        kind = "command"
        run = ["{_exe()}", "{slow}"]

        [[pass]]
        name = "first"
        classes = ["quick"]
        every_seconds = 300

        [[pass]]
        name = "second"
        classes = ["slow"]
        every_seconds = 300
        on = ["session-end"]
        """
    )
    _budget(setup, BUDGET)
    trigger._defer(setup.load(), "second", "session-end")

    started = time.monotonic()
    code, value = cli_json(capsys, "run", "--pass", "first", "--config", str(setup.file))
    elapsed = time.monotonic() - started - state_io.seconds

    assert code == 0
    assert elapsed < BUDGET + MARGIN
    assert value["deferred_ran"] == [
        {"pass": "second", "outcome": "in-progress", "trigger": "deferred"}
    ]
    cut = _records(setup, "second")[-1]
    assert cut["event_deadline"] is True
    assert (_class(cut, "slow")["status"], _class(cut, "slow")["reason"]) == (
        "in-progress",
        "event-deadline",
    )


def _pre_run_config(setup, children):
    script = _sleeper(setup, "pre")
    _sleep_for(setup, "pre", 20 * TIME_SCALE)
    setup.write(OWNER_ROOT_PASS, package=f'pre_run = ["{_exe()}", "{script}"]')
    _budget(setup, BUDGET)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    return root


def test_given_a_slow_pre_run_cut_by_three_event_drains_then_status_is_not_failing(
    setup, children, capsys, monkeypatch, state_io
):
    root = _pre_run_config(setup, children)
    config = setup.load()

    for _ in range(3):
        started, io_before = time.monotonic(), state_io.seconds
        trigger.on_event("session-end", config=config, pid=os.getpid())
        io = state_io.seconds - io_before
        assert time.monotonic() - started - io < BUDGET + MARGIN

    records = _records(setup, "fast")
    assert [(r["outcome"], r["event_deadline"], r["classes"]) for r in records] == [
        ("in-progress", True, [])
    ] * 3
    assert root.exists()
    assert not cursor_path(config, "fast").exists()
    assert health.last_success(config, "fast") is None
    assert _status(setup, capsys)["verdict"] == "never"

    unstarted = run.run_pass(config, "fast", deadline=time.monotonic() - 1, event_bound=True)

    assert (unstarted.outcome, unstarted.reason) == ("in-progress", "pre-run-not-started")
    assert unstarted.event_deadline is True
    assert root.exists()

    monkeypatch.setattr(run, "PRE_RUN_TIMEOUT_SECONDS", BUDGET)
    value = _scheduled(setup, capsys)

    assert (value["outcome"], value["reason"], value["event_deadline"]) == (
        "failing",
        "timeout",
        False,
    )
    assert root.exists()


def _broker_config(setup, children):
    broker = _sleeper(setup, "broker")
    setup.write(
        """
        [[class]]
        name = "leftovers"
        kind = "owner-process"
        roots = ["tmp"]
        grace_seconds = 0
        term_seconds = 5

        [[pass]]
        name = "fast"
        classes = ["leftovers"]
        every_seconds = 300
        on = ["session-end"]
        """,
        package=f'signal_broker = ["{_exe()}", "{broker}"]',
    )
    owner_process = children.start()
    root = owner.create_root(
        setup.root, label="brokered", pid=owner_process.pid, producer="test", broker_ref={}
    )
    leftover = children.start(cwd=root, marker=root)
    children.stop(owner_process)
    return leftover


def _event_bound_pass(config):
    return run.run_pass(
        config,
        "fast",
        trigger="session-end",
        deadline=time.monotonic() + BUDGET,
        event_bound=True,
    )


def test_given_a_broker_killed_by_the_event_cap_then_the_class_is_deferred_and_neutral(
    setup, children, monkeypatch, state_io
):
    monkeypatch.setattr(run.process, "signal_route", lambda platform=None: "broker")
    leftover = _broker_config(setup, children)
    _sleep_for(setup, "broker", 20 * TIME_SCALE)
    config = setup.load()

    started = time.monotonic()
    result = _event_bound_pass(config)

    assert time.monotonic() - started - state_io.seconds < BUDGET + MARGIN
    row = _class(result.as_json(), "leftovers")
    assert (row["status"], row["refused"], row["deferred"]) == ("in-progress", {}, 1)
    assert (result.outcome, result.event_deadline) == ("in-progress", True)
    assert len(_log(setup, "broker")) == 1
    assert alive(leftover)
    assert json.loads(cursor_path(config, "fast").read_text())["class_index"] == 0
    assert health.last_success(config, "fast") is None


def test_given_a_broker_own_timeout_then_class_and_health_streak_turn_failing(
    setup, children, capsys, monkeypatch
):
    monkeypatch.setattr(run.process, "signal_route", lambda platform=None: "broker")
    monkeypatch.setattr(run.process, "BROKER_TIMEOUT_SECONDS", 0.15 * TIME_SCALE)
    leftover = _broker_config(setup, children)
    _sleep_for(setup, "broker", 1.5 * TIME_SCALE)
    config = setup.load()

    for kind in ("scheduled", "hook-due", "scheduled"):
        result = run.run_pass(config, "fast", trigger=kind)
        row = _class(result.as_json(), "leftovers")
        assert row["status"] == "failing"
        assert row["reason"] == "signal/timeout"
        assert row["refused"] == {"signal/timeout": 1}
        assert result.outcome == "failing"
        assert alive(leftover)

    assert _status(setup, capsys)["verdict"] == "failing"


def test_given_no_time_left_for_the_broker_then_it_is_not_started_and_the_record_is_neutral(
    setup, children, monkeypatch
):
    monkeypatch.setattr(run.process, "signal_route", lambda platform=None: "broker")
    leftover = _broker_config(setup, children)
    _sleep_for(setup, "broker", 0)
    config = setup.load()
    real_candidates = OwnerProcessClass.candidates

    def candidates_past_the_deadline(engine, ctx):
        found = list(real_candidates(engine, ctx))
        time.sleep(max(0.0, ctx.deadline - time.monotonic()) + 0.01)
        return found

    monkeypatch.setattr(OwnerProcessClass, "candidates", candidates_past_the_deadline)

    result = _event_bound_pass(config)

    row = _class(result.as_json(), "leftovers")
    assert (row["status"], row["deferred"]) == ("in-progress", 1)
    assert (result.outcome, result.event_deadline) == ("in-progress", True)
    assert _log(setup, "broker") == []
    assert alive(leftover)
    assert health.last_success(config, "fast") is None


def test_given_the_event_deadline_passes_between_classes_then_the_record_is_neutral(
    setup, children, capsys, monkeypatch
):
    quick = _sleeper(setup, "quick")
    _sleep_for(setup, "quick", 0)
    setup.write(
        f"""
        [[class]]
        name = "quick"
        kind = "command"
        run = ["{_exe()}", "{quick}"]

        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]
        grace_seconds = 0

        [[pass]]
        name = "fast"
        classes = ["quick", "scratch"]
        every_seconds = 300
        on = ["session-end"]
        """
    )
    _budget(setup, BUDGET)
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    config = setup.load()
    real_execute = CommandClass.execute

    def execute_until_the_deadline(engine, ctx):
        report = real_execute(engine, ctx)
        time.sleep(BUDGET + 0.01)
        return report

    monkeypatch.setattr(CommandClass, "execute", execute_until_the_deadline)

    trigger.on_event("session-end", config=config, pid=os.getpid())

    [cut] = _records(setup, "fast")
    assert (cut["outcome"], cut["event_deadline"]) == ("in-progress", True)
    assert _class(cut, "quick")["status"] == "completed"
    assert _class(cut, "scratch")["status"] == "in-progress"
    assert root.exists()
    assert json.loads(cursor_path(config, "fast").read_text())["class_index"] == 1
    assert health.last_success(config, "fast") is None
    assert _status(setup, capsys)["verdict"] == "never"
