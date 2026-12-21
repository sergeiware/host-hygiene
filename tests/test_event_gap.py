"""An exit-style event that lands inside a pass's event_min_gap_seconds of its last success
leaves the walk to that run: a busy host's stream of agent and session exits walks once, and
every skip is recorded. Timer runs and pressure events always walk."""

from __future__ import annotations

import json
import sys
import time

import pytest
from conftest import TIME_SCALE, cli_json, dead_owner_root, run_cli, toml_path
from test_veto_batches import Veto

from host_hygiene import owner
from host_hygiene.state import single_flight

GAP_PASS = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[pass]]
name = "fast"
classes = ["scratch"]
every_seconds = 300
on = ["agent-end", "session-end", "memory-pressure"]
event_min_gap_seconds = {gap}
"""


def _history(setup) -> list[dict]:
    path = setup.state / "history" / "pass-fast.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _walks(setup) -> int:
    return sum(1 for row in _history(setup) if row["outcome"] == "completed")


def _event(capsys, setup, kind: str, index: int) -> dict:
    code, value = cli_json(
        capsys,
        "event",
        kind,
        "--path",
        str(setup.tmp_path / "exit" / str(index)),
        "--config",
        str(setup.file),
    )
    assert code == 0
    return value


def test_given_a_burst_of_exit_events_inside_the_gap_when_they_run_then_the_pass_walks_once(
    setup, capsys
):
    setup.write(GAP_PASS.format(gap=300))

    outcomes = [
        _event(capsys, setup, kind, index)["passes"][0]["outcome"]
        for index, kind in enumerate(["agent-end", "session-end"] * 3)
    ]

    assert _walks(setup) == 1
    assert outcomes == ["completed"] + ["skipped-recent"] * 5
    skipped = [row for row in _history(setup) if row["outcome"] == "skipped-recent"]
    assert len(skipped) == 5
    assert all("inside the 300s event gap" in row["reason"] for row in skipped)


def test_given_the_gap_has_elapsed_when_an_exit_event_runs_then_the_pass_walks_again(setup, capsys):
    setup.write(GAP_PASS.format(gap=1))
    _event(capsys, setup, "agent-end", 0)

    time.sleep(1.2)
    value = _event(capsys, setup, "agent-end", 1)

    assert value["passes"][0]["outcome"] == "completed"
    assert _walks(setup) == 2


def test_given_a_fresh_success_when_memory_pressure_or_the_timer_runs_then_both_still_walk(
    setup, capsys
):
    setup.write(GAP_PASS.format(gap=300))
    _event(capsys, setup, "agent-end", 0)

    pressure = _event(capsys, setup, "memory-pressure", 1)
    code, _, _ = run_cli(capsys, "run", "--pass", "fast", "--config", str(setup.file))

    assert pressure["passes"][0]["outcome"] == "completed"
    assert code == 0
    assert _walks(setup) == 3


def test_given_no_gap_configured_when_exit_events_repeat_then_every_one_walks(setup, capsys):
    setup.write(GAP_PASS.replace("event_min_gap_seconds = {gap}\n", ""))

    for index in range(3):
        _event(capsys, setup, "agent-end", index)

    assert _walks(setup) == 3


@pytest.mark.parametrize("selector", ["--pid", "--path"])
def test_given_a_fresh_pass_and_parked_cursor_when_an_owner_exits_then_only_that_root_goes(
    setup, children, capsys, selector
):
    log = setup.tmp_path / "command.log"
    script = setup.script(
        "command.py",
        f"with open({str(log)!r}, 'a', encoding='utf-8') as log:\n    log.write('ran\\n')\n"
        'print(\'{"reclaimed": 0, "bytes_freed": 0, "refused": 0, "errors": []}\')\n',
    )
    setup.write(
        f"""
        [[class]]
        name = "cmd"
        kind = "command"
        run = ["{toml_path(sys.executable)}", "{script}"]
        """
        + GAP_PASS.format(gap=300)
        .replace('classes = ["scratch"]', 'classes = ["cmd", "scratch"]')
        .replace('"memory-pressure"', '"pytest-end"')
    )
    config = ("--config", str(setup.file))
    code, _ = cli_json(capsys, "run", "--pass", "fast", *config)
    assert code == 0
    assert log.read_text().splitlines() == ["ran"]
    _, before = cli_json(capsys, "status", "--json", *config)
    success = before["passes"][0]["last_success"]
    assert 0 <= time.time() - success < 300

    cursor = setup.state / "cursors" / "fast.json"
    cursor.parent.mkdir(exist_ok=True)
    parked = {"class_index": 1, "after": str(setup.root / "zzz-stalled-root")}
    cursor.write_text(json.dumps(parked), encoding="utf-8")
    identity = cursor.stat()
    dead_root, dead_proc = dead_owner_root(setup, children, label="dead")
    live_root, live_proc = dead_owner_root(setup, children, label="live")
    other_root, other_proc = dead_owner_root(setup, children, label="other")
    children.stop(dead_proc)
    children.stop(other_proc)

    live_target = str(live_proc.pid if selector == "--pid" else live_root)
    code, value = cli_json(capsys, "event", "agent-end", selector, live_target, *config)
    assert code == 0
    assert value["passes"][0]["outcome"] == "skipped-recent"

    target = str(dead_proc.pid if selector == "--pid" else dead_root)
    code, value = cli_json(capsys, "event", "agent-end", selector, target, *config)
    assert code == 0
    assert value["passes"][0]["outcome"] == "completed"
    assert not dead_root.exists()
    assert live_root.exists()
    assert other_root.exists()
    assert log.read_text().splitlines() == ["ran"]
    assert json.loads(cursor.read_text()) == parked
    after = cursor.stat()
    assert (after.st_ino, after.st_mtime_ns) == (identity.st_ino, identity.st_mtime_ns)
    _, status = cli_json(capsys, "status", "--json", *config)
    assert status["passes"][0]["last_success"] == success


@pytest.mark.parametrize("selector", ["--pid", "--path"])
@pytest.mark.parametrize("past_class", [False, True])
def test_overdue_exit_event_reclaims_owner_behind_cursor(
    setup, children, capsys, selector, past_class
):
    log = setup.tmp_path / "command.log"
    script = setup.script(
        "command.py",
        f"from pathlib import Path\nPath({str(log)!r}).touch()\n"
        'print(\'{"reclaimed": 0, "bytes_freed": 0, "refused": 0, "errors": []}\')\n',
    )
    order = '"scratch", "cmd"' if past_class else '"cmd", "scratch"'
    setup.write(
        f"""
        [[class]]
        name = "cmd"
        kind = "command"
        run = ["{toml_path(sys.executable)}", "{script}"]
        """
        + GAP_PASS.format(gap=300).replace('classes = ["scratch"]', f"classes = [{order}]")
    )
    config = ("--config", str(setup.file))
    dead_root, dead_proc = dead_owner_root(setup, children, label="dead")
    live_root, _ = dead_owner_root(setup, children, label="live")
    children.stop(dead_proc)
    cursor = setup.state / "cursors" / "fast.json"
    cursor.parent.mkdir(parents=True)
    after = None if past_class else str(setup.root / "zzz-stalled-root")
    assert after is None or str(dead_root) < after
    cursor.write_text(json.dumps({"class_index": 1, "after": after}), encoding="utf-8")

    _, status = cli_json(capsys, "status", "--json", *config)
    assert status["passes"][0]["last_success"] is None
    target = str(dead_proc.pid if selector == "--pid" else dead_root)
    code, value = cli_json(capsys, "event", "agent-end", selector, target, *config)

    assert code == 0
    assert value["passes"][0]["outcome"] == "completed"
    assert not dead_root.exists()
    assert live_root.exists()
    assert log.exists() == past_class
    assert json.loads(cursor.read_text()) == {}
    _, status = cli_json(capsys, "status", "--json", *config)
    assert 0 <= time.time() - status["passes"][0]["last_success"] < 300


def test_overdue_exit_event_gives_target_the_chunk_budget_first(setup, children, capsys):
    veto = Veto(setup)
    budget = 2 * TIME_SCALE
    veto.plan([{}, {"sleep": budget * 2}])
    setup.write(
        GAP_PASS.format(gap=300).replace(
            "every_seconds = 300", f"every_seconds = 300\ntime_budget_seconds = {budget}"
        ),
        package=f"manifest_limit = 3\nveto_batch = 3\ndelete_veto = {veto.argv()}",
    )
    target, exited = dead_owner_root(setup, children, label="target")
    other, other_proc = dead_owner_root(setup, children, label="other")
    target = target.rename(setup.root / ("z-" + target.name))
    other = other.rename(setup.root / ("b-" + other.name))
    for root in (target, other):
        for index in range(3):
            (root / f"{root.name[0]}-{index}").touch()
    children.stop(exited)
    children.stop(other_proc)
    cursor = setup.state / "cursors" / "fast.json"
    cursor.parent.mkdir(parents=True)
    parked = {"class_index": 0, "after": str(setup.root / "a-parked")}
    cursor.write_text(json.dumps(parked), encoding="utf-8")
    config = ("--config", str(setup.file))

    code, value = cli_json(capsys, "event", "agent-end", "--path", str(target), *config)

    assert code == 0
    assert value["passes"][0]["outcome"] == "in-progress"
    assert not list(target.glob("z-*"))
    assert len(list(other.glob("b-*"))) == 3
    assert json.loads(cursor.read_text()) == parked


def test_given_queued_and_coalesced_exit_events_when_drained_then_all_matched_roots_go(
    setup, children, capsys
):
    setup.write(GAP_PASS.format(gap=300))
    config = ("--config", str(setup.file))
    code, _ = cli_json(capsys, "run", "--pass", "fast", *config)
    assert code == 0
    first, proc = dead_owner_root(setup, children)
    hidden = owner.create_root(setup.tmp_path, label="hidden", pid=proc.pid, producer="test")
    third, other = dead_owner_root(setup, children)
    children.stop(proc)
    children.stop(other)

    args = ("event", "agent-end", "--pid", str(proc.pid), *config)
    with single_flight(setup.state / "events" / "worker.lock") as held:
        assert held
        code, queued = cli_json(capsys, *args)
        assert (code, queued["status"], queued["reason"]) == (0, "queued", "worker-busy")
        parked = first.rename(setup.tmp_path / first.name)
        second = hidden.rename(setup.root / hidden.name)
        code, coalesced = cli_json(capsys, *args)
        assert (code, coalesced["status"], coalesced["count"]) == (0, "coalesced", 2)
        pending = setup.state / "events" / "pending" / coalesced["key"]
        assert json.loads(pending.read_text())["targets"] == sorted(map(str, (first, second)))
        parked.rename(first)

    code, drained = cli_json(capsys, "event", "session-end", "--path", str(third), *config)
    assert code == 0
    assert drained["passes"][0]["outcome"] == "completed"
    assert all(not path.exists() for path in (first, second, third))
