"""The [gate] command: a pass, an event pass and status skip their walk when it defers."""

from __future__ import annotations

import json
import os
import sys
import time

import pytest
from conftest import OWNER_ROOT_PASS, cli_json, dead_owner_root, run_cli, toml_path

from host_hygiene import health, measure, process, run, trigger
from host_hygiene.config import ConfigError

GATE = """
import json, sys, time
code = int(sys.argv[1])
if len(sys.argv) > 2:
    time.sleep(float(sys.argv[2]))
print(json.dumps({
    "schema": "maintenance-gate-deferral/v1",
    "defer": code != 0,
    "notices": [],
    "verdict": "full-hold" if code else "clear",
    "hold": "io-pressure" if code else None,
}))
raise SystemExit(code)
"""


def _exe() -> str:
    return toml_path(sys.executable)


def _gate_command(setup, *args: str) -> list[str]:
    return [_exe(), setup.script("gate.py", GATE), *args]


def _write(setup, command: list[str] | None, *, timeout: float = 10, extra: str = "") -> None:
    gate = ""
    if command is not None:
        gate = f"[gate]\ncommand = {json.dumps(command)}\ntimeout_seconds = {timeout}\n"
    setup.write(gate + extra + OWNER_ROOT_PASS)


def _reclaimable(setup, children):
    root, owner_process = dead_owner_root(setup, children)
    children.stop(owner_process)
    return root


def _history(setup) -> list[dict]:
    path = setup.state / "history" / "pass-fast.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def _critical(path) -> measure.Reading:
    return measure.Reading(
        str(path),
        1,
        "ok",
        "",
        1000,
        970,
        30,
        97.0,
        None,
        measure.QuotaReading("unsupported", "user", 0),
    )


def test_given_a_gate_that_exits_0_when_a_pass_runs_then_it_walks_and_reclaims(setup, children):
    _write(setup, _gate_command(setup, "0"))
    root = _reclaimable(setup, children)

    result = run.run_pass(setup.load(), "fast", follow_pressure=False)

    assert result.outcome == "completed"
    assert not root.exists()
    assert result.gate["exit_code"] == 0
    assert result.gate["defer"] is False


def test_given_a_gate_that_exits_3_when_a_pass_runs_then_nothing_is_walked_and_it_is_recorded(
    setup, children, capsys
):
    _write(setup, _gate_command(setup, "3"))
    root = _reclaimable(setup, children)

    result = run.run_pass(setup.load(), "fast", follow_pressure=False)

    assert result.outcome == "skipped-gate"
    assert root.exists()
    assert result.classes == []
    assert result.volumes == []
    [recorded] = _history(setup)
    assert recorded["outcome"] == "skipped-gate"
    assert recorded["reason"] == "gate-exit-3"
    assert recorded["gate"]["exit_code"] == 3
    assert recorded["gate"]["verdict"] == "full-hold"
    assert recorded["gate"]["hold"] == "io-pressure"
    err = capsys.readouterr().err
    assert "gate deferred" in err
    assert "exit=3" in err
    assert "verdict=full-hold" in err
    assert "hold=io-pressure" in err


@pytest.mark.parametrize(
    ("args", "timeout", "reason"),
    [
        (("2",), 10, "gate-exit-2"),
        (("0", "30"), 0.5, "timeout"),
        (None, 10, "spawn-"),
    ],
    ids=["config-unreadable", "timeout", "missing-executable"],
)
def test_given_a_failing_gate_when_a_pass_runs_then_it_defers_without_raising(
    setup, children, args, timeout, reason
):
    command = [toml_path(setup.tmp_path / "no-such-gate")] if args is None else None
    _write(setup, command or _gate_command(setup, *args), timeout=timeout)
    root = _reclaimable(setup, children)

    result = run.run_pass(setup.load(), "fast", follow_pressure=False)

    assert result.outcome == "skipped-gate"
    assert result.reason.startswith(reason)
    assert result.gate["exit_code"] is None or result.gate["exit_code"] == 2
    assert root.exists()


def test_given_a_volume_at_the_critical_tier_when_the_gate_defers_then_the_pass_runs_anyway(
    setup, children, capsys, monkeypatch
):
    volume = f'[[volume]]\nname = "work"\npath = "{toml_path(setup.root)}"\n\n'
    _write(setup, _gate_command(setup, "3"), extra=volume)
    root = _reclaimable(setup, children)
    monkeypatch.setattr(measure, "read", _critical)

    result = run.run_pass(setup.load(), "fast", follow_pressure=False)

    assert result.outcome == "completed"
    assert not root.exists()
    assert result.gate["overridden"] is True
    assert result.gate["exit_code"] == 3
    assert "gate overridden at the critical tier" in capsys.readouterr().err


def test_given_a_skipped_gate_run_when_status_reads_then_the_pass_is_fresh_and_shows_gated(
    setup, children, capsys
):
    _write(setup, _gate_command(setup, "3"))
    run.run_pass(setup.load(), "fast", follow_pressure=False)
    _write(setup, None)

    code, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))

    [row] = value["passes"]
    assert row["verdict"] == "fresh"
    assert row["last_outcome"] == "skipped-gate"
    assert row["last_success"] is None
    assert code == 0


def test_given_a_deferring_gate_when_an_event_arrives_then_no_pass_walks(setup, children, capsys):
    _write(setup, _gate_command(setup, "3"))
    root = _reclaimable(setup, children)

    code, value = cli_json(capsys, "event", "session-end", "--config", str(setup.file))

    assert code == 0
    assert value["status"] == "queued"
    assert value["reason"] == "skipped-gate"
    assert value["passes"] == []
    assert root.exists()


def test_given_a_deferring_gate_when_status_runs_then_it_walks_no_root(setup, children, capsys):
    _write(setup, _gate_command(setup, "3"))
    _reclaimable(setup, children)

    _, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))
    code, out, _ = run_cli(capsys, "status", "--config", str(setup.file))

    assert value["owner_roots"] == []
    assert value["gate"]["defer"] is True
    assert value["gate"]["verdict"] == "full-hold"
    assert "gate\tdeferred\tverdict=full-hold\thold=io-pressure" in out
    assert [p["pass"] for p in value["passes"]] == ["fast"]


def test_given_a_clear_gate_when_status_runs_then_it_lists_owner_roots(setup, children, capsys):
    _write(setup, _gate_command(setup, "0"))
    root = _reclaimable(setup, children)

    _, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))

    assert [row["path"] for row in value["owner_roots"]] == [str(root)]
    assert value["gate"]["defer"] is False


def test_given_no_gate_when_a_pass_runs_then_no_gate_command_is_spawned(
    setup, children, monkeypatch
):
    _write(setup, None)
    root = _reclaimable(setup, children)
    calls = []
    real = process.run_command
    monkeypatch.setattr(
        process, "run_command", lambda argv, **kw: calls.append(argv) or real(argv, **kw)
    )

    result = run.run_pass(setup.load(), "fast", follow_pressure=False)
    report = health.status(setup.load(), result.ended)
    event = trigger.on_event("session-end", config=setup.load(), pid=os.getpid())

    assert calls == []
    assert result.outcome == "completed"
    assert result.gate is None
    assert report.gate is None
    assert event.acknowledged
    assert not root.exists()


@pytest.mark.parametrize(
    "table",
    [
        'command = "gate"',
        "command = [1]",
        "timeout_seconds = 0",
        "max_defer_seconds = 0",
        "max_defer_seconds = -5",
        'max_defer_seconds = "1h"',
        "max_defer_seconds = inf",
        'colour = "red"',
    ],
)
def test_given_a_malformed_gate_table_when_config_loads_then_it_is_refused(setup, table):
    setup.write(f"[gate]\n{table}\n" + OWNER_ROOT_PASS)

    with pytest.raises(ConfigError) as error:
        setup.load()

    assert any("[gate]" in problem for problem in error.value.problems)


def test_given_a_deferred_pass_when_the_gate_defers_its_rerun_then_it_stays_deferred(setup):
    _write(setup, _gate_command(setup, "3"))
    config = setup.load()
    trigger.deferred_path(config).parent.mkdir(parents=True)
    trigger.deferred_path(config).write_text('["fast"]')

    ran = trigger.run_deferred(config)

    assert ran == [{"pass": "fast", "outcome": "skipped-gate", "trigger": "deferred"}]
    assert trigger.read_deferred(config) == ["fast"]


COUNTED_GATE = """
import json, pathlib, sys
count = pathlib.Path(sys.argv[1])
seen = int(count.read_text()) if count.exists() else 0
count.write_text(str(seen + 1))
code = 0 if seen < int(sys.argv[2]) else 3
print(json.dumps({"defer": code != 0, "verdict": "full-hold" if code else "clear",
                  "hold": "io-pressure" if code else None}))
raise SystemExit(code)
"""

TWO_CLASS_PASS = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[class]]
name = "scratch-two"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[pass]]
name = "fast"
classes = ["scratch", "scratch-two"]
every_seconds = 300
on = ["session-end"]
"""


def test_given_a_gate_deferring_after_one_class_when_a_pass_runs_then_it_stops_at_the_next(
    setup, children
):
    count = setup.tmp_path / "gate-count"
    command = [_exe(), setup.script("counted_gate.py", COUNTED_GATE), toml_path(count), "1"]
    setup.write(f"[gate]\ncommand = {json.dumps(command)}\ntimeout_seconds = 10\n" + TWO_CLASS_PASS)
    root = _reclaimable(setup, children)
    config = setup.load()

    result = run.run_pass(config, "fast", follow_pressure=False)

    assert not root.exists(), "the first class ran under the start-of-pass gate"
    assert [row["class"] for row in result.classes] == ["scratch", "scratch-two"], (
        "neither the deferred class nor the quarantine purge walked"
    )
    assert result.classes[1]["status"] == "in-progress"
    assert result.outcome == "partial-deferred"
    assert result.reason == "gate-between-classes:gate-exit-3"
    assert result.gate["defer"] is True
    assert result.gate["verdict"] == "full-hold"
    assert json.loads(run.cursor_path(config, "fast").read_text())["class_index"] == 1
    assert count.read_text() == "2"


def test_given_a_clear_gate_when_a_two_class_pass_runs_then_both_classes_walk(setup, children):
    count = setup.tmp_path / "gate-count"
    command = [_exe(), setup.script("counted_gate.py", COUNTED_GATE), toml_path(count), "9"]
    setup.write(f"[gate]\ncommand = {json.dumps(command)}\ntimeout_seconds = 10\n" + TWO_CLASS_PASS)
    root = _reclaimable(setup, children)

    result = run.run_pass(setup.load(), "fast", follow_pressure=False)

    assert result.outcome == "completed"
    assert not root.exists()
    assert all(row["status"] != "in-progress" for row in result.classes)
    assert count.read_text() == "2"


def _scheduled(setup, capsys) -> dict:
    _, value = cli_json(capsys, "run", "--pass", "fast", "--scheduled", "--config", str(setup.file))
    return value


def test_given_a_gate_that_times_out_every_run_when_scheduled_runs_repeat_then_the_ceiling_runs_it(
    setup, children, capsys
):
    _write(setup, _gate_command(setup, "0", "30"), timeout=0.5, extra="max_defer_seconds = 1\n")
    root = _reclaimable(setup, children)

    outcomes = []
    for _ in range(6):
        value = _scheduled(setup, capsys)
        outcomes.append(value["outcome"])
        if value["outcome"] != "skipped-gate":
            break

    assert outcomes[0] == "skipped-gate"
    assert outcomes[-1] == "completed", outcomes
    assert len(outcomes) <= 4, "a 0.5 s timeout against a 1 s ceiling runs by the fourth try"
    assert not root.exists()
    last = _history(setup)[-1]
    assert last["outcome"] == "completed"
    assert last["gate"]["reason"] == "timeout"
    assert last["gate"]["overridden"] is True
    assert last["gate"]["override"] == "defer-ceiling"


def test_given_a_holding_gate_and_no_ceiling_key_when_the_default_ceiling_passes_then_it_runs_once(
    setup, children, capsys, monkeypatch
):
    _write(setup, _gate_command(setup, "3"))
    root = _reclaimable(setup, children)

    assert _scheduled(setup, capsys)["outcome"] == "skipped-gate"
    assert _scheduled(setup, capsys)["outcome"] == "skipped-gate", "a HOLD under the ceiling defers"
    assert root.exists()
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 3600)

    ran = _scheduled(setup, capsys)
    _, _, err = run_cli(capsys, "run", "--pass", "fast", "--scheduled", "--config", str(setup.file))

    assert ran["outcome"] == "completed"
    assert ran["gate"]["override"] == "defer-ceiling"
    assert not root.exists()
    assert _history(setup)[-1]["outcome"] == "skipped-gate", (
        "the run that cleaned starts a new deferral window"
    )
    assert "gate deferred" in err


def test_given_a_pass_past_the_ceiling_when_the_gate_holds_between_classes_then_every_class_runs(
    setup, children, capsys
):
    command = _gate_command(setup, "3")
    setup.write(
        f"[gate]\ncommand = {json.dumps(command)}\ntimeout_seconds = 10\nmax_defer_seconds = 0.5\n"
        + TWO_CLASS_PASS
    )
    _reclaimable(setup, children)
    assert _scheduled(setup, capsys)["outcome"] == "skipped-gate"
    time.sleep(0.6)

    ran = _scheduled(setup, capsys)

    assert ran["outcome"] == "completed"
    walked = {row["class"]: row["status"] for row in ran["classes"]}
    assert walked["scratch"] == walked["scratch-two"] == "completed"
