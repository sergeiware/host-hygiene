"""An exit event records the owner's death, waits out its grace and runs its passes in budget."""

from __future__ import annotations

import json
import math
import subprocess
import sys
import threading
import time
import types

import psutil
import pytest
from conftest import BUDGET_SECONDS, TIME_SCALE, alive, cli_json, run_cli

from host_hygiene import owner, process, pytest_plugin, trigger
from host_hygiene.cli import main
from host_hygiene.state import single_flight

GRACE = 1.0 * TIME_SCALE
NO_BROKER_ON_MACOS = "macOS: no race-free process handle; signalling needs a broker"
EXIT_PASS = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = {grace}

[[class]]
name = "leftovers"
kind = "owner-process"
roots = ["tmp"]
grace_seconds = {process_grace}
term_seconds = {term}

[[pass]]
name = "fast"
classes = ["leftovers", "scratch"]
every_seconds = 300
on = ["pytest-end", "session-end"]
"""


def _write(
    setup,
    *,
    grace: float = GRACE,
    process_grace: float = GRACE,
    term: float = 1.0,
    budget: float = BUDGET_SECONDS + 30,
) -> None:
    setup.write(EXIT_PASS.format(grace=grace, process_grace=process_grace, term=term))
    text = setup.file.read_text().replace(
        "event_budget_seconds = 120", f"event_budget_seconds = {budget}"
    )
    setup.file.write_text(text)


ROOT_ONLY_PASS = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = {grace}

[[pass]]
name = "fast"
classes = ["scratch"]
every_seconds = 300
on = ["pytest-end"]
"""


def _pytest_root(setup, children):
    process = children.start()
    root = owner.create_root(
        setup.root, label=pytest_plugin.LABEL, pid=process.pid, producer=pytest_plugin.PRODUCER
    )
    basetemp = root / pytest_plugin.BASETEMP
    basetemp.mkdir()
    (basetemp / "test_file.txt").write_text("left by a test")
    return root, process


def _event(capsys, setup, pid: int, kind: str = "pytest-end"):
    started = time.monotonic()
    code, value = cli_json(capsys, "event", kind, "--pid", str(pid), "--config", str(setup.file))
    return code, value, time.monotonic() - started


def _objects(text: str) -> list[dict]:
    decoder = json.JSONDecoder()
    found, index = [], 0
    while index < len(text):
        if text[index].isspace():
            index += 1
            continue
        value, index = decoder.raw_decode(text, index)
        found.append(value)
    return found


def test_given_a_pytest_end_event_alone_then_it_waits_out_the_grace_and_reaps_the_basetemp(
    setup, children, capsys
):
    _write(setup)
    root, process = _pytest_root(setup, children)
    children.stop(process)

    code, value, elapsed = _event(capsys, setup, process.pid)

    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "pytest-end"}]
    assert not root.exists()
    assert elapsed >= GRACE


def test_given_a_sleep_that_wakes_before_the_wall_clock_then_the_event_still_reaps(
    setup, children, capsys, monkeypatch
):
    _write(setup)
    root, process = _pytest_root(setup, children)
    children.stop(process)
    sleep = time.sleep
    monkeypatch.setattr(trigger.time, "sleep", lambda seconds: sleep(seconds * 0.8))

    code, value, _ = _event(capsys, setup, process.pid)

    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "pytest-end"}]
    assert not root.exists()


class _CoarseClocks:
    tick = 1 / 64

    def __init__(self) -> None:
        self.now = 0.0001
        self.sleeps = 0

    def _floor(self, value: float) -> float:
        return math.floor(value / self.tick) * self.tick

    def time(self) -> float:
        return self._floor(self.now)

    def monotonic(self) -> float:
        return self._floor(self.now + self.tick - 0.0002)

    def sleep(self, seconds: float) -> None:
        self.sleeps += 1
        assert self.sleeps < 100
        self.now += max(seconds - 0.0003, 0.0)

    def get_clock_info(self, _name: str):
        return types.SimpleNamespace(resolution=self.tick)


def test_given_coarse_out_of_phase_clocks_when_the_grace_is_waited_then_the_pass_sees_it_passed(
    monkeypatch,
):
    clocks = _CoarseClocks()
    monkeypatch.setattr(trigger, "time", clocks)
    since = clocks.time()

    grace = 1.0

    trigger._wait_for_grace([{"ready": since + grace}], grace)

    assert not clocks.time() - since < grace
    assert clocks.now - 0.0001 <= grace + 3 * clocks.tick


def test_given_an_owner_still_alive_then_the_event_neither_waits_nor_reaps(setup, children, capsys):
    _write(setup)
    root, process = _pytest_root(setup, children)

    code, value, _ = _event(capsys, setup, process.pid)

    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "pytest-end"}]
    assert root.exists()
    item = json.loads((setup.state / "events" / "done" / "pytest-end.json").read_text())
    assert "ready" not in item


def _claimed(setup) -> bool:
    pending = setup.state / "events" / "pending"
    return pending.is_dir() and not any(pending.iterdir())


def test_given_two_exit_events_then_one_drain_waits_and_reaps_both_roots(setup, children, capsys):
    _write(setup)
    first_root, first = _pytest_root(setup, children)
    second_root, second = _pytest_root(setup, children)
    children.stop(first)
    children.stop(second)
    codes = []
    argv = ["event", "pytest-end", "--pid", str(first.pid), "--config", str(setup.file)]
    worker = threading.Thread(target=lambda: codes.append(main(argv)))
    worker.start()
    deadline = time.monotonic() + 5 * TIME_SCALE
    while not _claimed(setup) and time.monotonic() < deadline:
        time.sleep(0.02)
    time.sleep(GRACE / 2)

    code, value, _ = _event(capsys, setup, second.pid)
    first_still_draining = worker.is_alive()
    worker.join()

    assert (code, value["reason"]) == (0, "worker-busy")
    assert first_still_draining
    drained = [v for v in _objects(capsys.readouterr().out) if v.get("reason") == "drained"]
    assert codes == [0]
    assert len(drained) == 1
    assert not first_root.exists()
    assert not second_root.exists()


def test_given_a_busy_worker_then_a_queued_and_a_coalesced_exit_event_each_return_at_once(
    setup, children, capsys
):
    long_grace = 30 * TIME_SCALE
    _write(setup, grace=long_grace, process_grace=long_grace)
    root, process = _pytest_root(setup, children)
    children.stop(process)
    quick = 2 * TIME_SCALE
    replies = []

    with single_flight(setup.state / "events" / "worker.lock") as held:
        assert held
        for _ in range(2):
            replies.append(_event(capsys, setup, process.pid))

    assert [(code, value["status"], value["reason"]) for code, value, _ in replies] == [
        (0, "queued", "worker-busy"),
        (0, "coalesced", "worker-busy"),
    ]
    assert all(elapsed < quick for _, _, elapsed in replies)
    assert root.exists()


@pytest.mark.skipif(sys.platform == "darwin", reason=NO_BROKER_ON_MACOS)
def test_given_an_owner_process_grace_longer_than_the_root_grace_then_the_event_still_reaps(
    setup, children, capsys
):
    longer = 3 * GRACE
    _write(setup, process_grace=longer)
    root, process = _pytest_root(setup, children)
    leftover = children.start(cwd=root, marker=root)
    children.stop(process)

    code, value, elapsed = _event(capsys, setup, process.pid)

    leftover.wait(timeout=10)
    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "pytest-end"}]
    assert not alive(leftover)
    assert not root.exists()
    assert elapsed >= longer


def test_given_an_event_budget_under_the_term_floor_then_config_check_refuses_it(setup, capsys):
    _write(setup, term=10.0, budget=39.0)

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "event_budget_seconds" in err
    assert "term_seconds" in err


def test_given_an_event_budget_at_the_term_floor_then_config_check_accepts_it(setup, capsys):
    _write(setup, term=10.0, budget=40.0)

    code, _, _ = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 0


LATE_CLASS = """
[[root]]
name = "late"
path = "{late}"

[[class]]
name = "late"
kind = "owner-root"
roots = ["late"]
grace_seconds = {grace}
"""


def test_given_a_third_event_while_the_drain_sleeps_then_the_drain_keeps_one_deadline(
    setup, children, capsys
):
    grace = budget = 2 * GRACE
    late = setup.tmp_path / "late"
    late.mkdir()
    body = ROOT_ONLY_PASS.format(grace=grace).replace(
        'classes = ["scratch"]', 'classes = ["scratch", "late"]'
    )
    setup.write(body + LATE_CLASS.format(late=late.as_posix(), grace=4 * budget))
    text = setup.file.read_text().replace(
        "event_budget_seconds = 120", f"event_budget_seconds = {budget}"
    )
    setup.file.write_text(text)
    first_root, first = _pytest_root(setup, children)
    third = children.start()
    third_root = owner.create_root(late, label="t", pid=third.pid, producer="test")
    children.stop(first)
    children.stop(third)
    finished = []
    argv = ["event", "pytest-end", "--pid", str(first.pid), "--config", str(setup.file)]
    started = time.monotonic()
    worker = threading.Thread(target=lambda: finished.append((main(argv), time.monotonic())))
    worker.start()
    while not _claimed(setup) and time.monotonic() < started + 5 * TIME_SCALE:
        time.sleep(0.02)
    time.sleep(max(0.0, started + 0.9 * grace - time.monotonic()))

    code, value, _ = _event(capsys, setup, third.pid)
    first_still_draining = worker.is_alive()
    worker.join()

    assert (code, value["reason"]) == (0, "worker-busy")
    assert first_still_draining
    exit_code, ended = finished[0]
    assert exit_code == 0
    assert ended - started < grace + budget + 0.5 * TIME_SCALE
    assert not first_root.exists()
    drained = [v for v in _objects(capsys.readouterr().out) if v.get("reason") == "drained"]
    assert [(p["pass"], p["outcome"]) for p in drained[0]["passes"]] == [("fast", "completed")]
    assert third_root.exists()
    waiting = list((setup.state / "events" / "pending").iterdir())
    assert len(waiting) == 1
    assert json.loads(waiting[0].read_text())["ready"] > time.time() + budget
    assert trigger.read_deferred(setup.load()) == []
    marks = json.loads((setup.state / "owner-dead-since.json").read_text())
    assert any(key.startswith(f"{third.pid}:") for key in marks)


SLOW_SECONDS = 0.4 * TIME_SCALE
INSTALL_PASSES = 5


def _budget_split_config(setup, *, grace: float, budget: float) -> None:
    script = setup.script(
        "slow.py",
        f"""
        import json, time
        time.sleep({SLOW_SECONDS})
        print(json.dumps({{"reclaimed": 0, "bytes_freed": 0, "refused": 0, "errors": []}}))
        """,
    )
    exe = sys.executable.replace("\\", "/")
    body = ROOT_ONLY_PASS.format(grace=grace)
    for index in range(INSTALL_PASSES):
        body += f"""
[[class]]
name = "slow{index}"
kind = "command"
run = ["{exe}", "{script}"]

[[pass]]
name = "install{index}"
classes = ["slow{index}"]
every_seconds = 300
on = ["install"]
"""
    setup.write(body)
    text = setup.file.read_text().replace(
        "event_budget_seconds = 120", f"event_budget_seconds = {budget}"
    )
    setup.file.write_text(text)


def test_given_an_install_event_that_names_no_owner_then_it_gets_the_budget_alone(
    setup, capsys, monkeypatch
):
    budget = 1.0 * TIME_SCALE
    _budget_split_config(setup, grace=3 * budget, budget=budget)
    deadlines = []
    deferred_at = []
    grace_waits = []
    run_due = trigger._run_due
    defer = trigger._defer
    wait_for_grace = trigger._wait_for_grace

    def observe_due(config, due, ran, deadline, results):
        deadlines.append(deadline)
        return run_due(config, due, ran, deadline, results)

    def observe_defer(config, name, kind, reason="slice-elapsed"):
        deferred_at.append(time.monotonic())
        return defer(config, name, kind, reason)

    def observe_grace(items, allowance):
        waited = wait_for_grace(items, allowance)
        grace_waits.append(waited)
        return waited

    monkeypatch.setattr(trigger, "_run_due", observe_due)
    monkeypatch.setattr(trigger, "_defer", observe_defer)
    monkeypatch.setattr(trigger, "_wait_for_grace", observe_grace)

    code, value = cli_json(capsys, "event", "install", "--config", str(setup.file))

    assert code == 0
    outcomes = [p["outcome"] for p in value["passes"]]
    assert len(outcomes) == INSTALL_PASSES
    done = outcomes.count("completed")
    assert done >= 1
    assert outcomes == ["completed"] * done + ["in-progress"] * (INSTALL_PASSES - done)
    assert deferred_at
    assert len(deadlines) == 1
    assert grace_waits == [0.0]
    assert deferred_at and all(when >= deadlines[0] for when in deferred_at)


def test_given_a_named_owner_event_then_its_wait_is_added_to_the_budget(setup, children, capsys):
    budget = 5.0 * TIME_SCALE
    grace = budget
    _budget_split_config(setup, grace=grace, budget=budget)
    root, process = _pytest_root(setup, children)
    children.stop(process)

    code, value, elapsed = _event(capsys, setup, process.pid)

    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "pytest-end"}]
    assert not root.exists()
    assert elapsed >= grace


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX process groups only")
def test_given_a_command_that_exits_as_its_deadline_cuts_it_then_ending_it_raises_nothing():
    child = subprocess.Popen(
        [sys.executable, "-c", "pass"], start_new_session=True, stdout=subprocess.DEVNULL
    )
    deadline = time.monotonic() + 10 * TIME_SCALE
    while psutil.Process(child.pid).status() != psutil.STATUS_ZOMBIE:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    reap = child.poll
    racing = [None]
    child.poll = lambda: racing.pop() if racing else reap()

    process._end_own_child(child)

    assert child.wait(timeout=5 * TIME_SCALE) == 0
