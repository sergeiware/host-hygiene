"""Work is bounded by units and checkpoints, not by a wall clock that reports a deferral."""

from __future__ import annotations

import json
import os
import time

import pytest
from test_budget import _budget_pass, _runs

from host_hygiene import health, run
from host_hygiene.run import cursor_path, run_pass

CLASS_AND_PASS = """
[[class]]
name = "residue"
kind = "age-residue"
roots = ["tmp"]
match = ["tmp*"]
min_age_seconds = 600
require = ["not-resident", "no-flock", "visible"]

[[pass]]
name = "fast"
classes = ["residue"]
every_seconds = 300
{budget}
on = ["session-end"]
"""


class Killed(BaseException):
    """A hard kill: nothing after it runs, as when the upkeep job's cap ends the process."""


def _files(setup, count: int) -> list:
    then = time.time() - 7200
    found = []
    for number in range(count):
        path = setup.root / f"tmp{number}.txt"
        path.write_text("x")
        os.utime(path, (then, then))
        found.append(path)
    return found


def _no_limits(setup) -> None:
    text = setup.file.read_text(encoding="utf-8")
    setup.file.write_text(
        text.replace("event_budget_seconds = 120", "event_budget_seconds = 0"), encoding="utf-8"
    )


def test_given_zero_budgets_when_the_clock_races_then_the_pass_is_never_cut(setup, monkeypatch):
    setup.write(CLASS_AND_PASS.format(budget="time_budget_seconds = 0"))
    _no_limits(setup)
    files = _files(setup, 3)
    config = setup.load()
    real = time.monotonic
    ticks = {"n": 0}

    def racing() -> float:
        ticks["n"] += 1
        return real() + 10_000.0 * ticks["n"]

    monkeypatch.setattr(time, "monotonic", racing)

    code, value = cli_json_event(setup, config)

    assert code == 0
    assert value["passes"] == [{"pass": "fast", "outcome": "completed", "trigger": "session-end"}]
    assert not any(path.exists() for path in files)


def cli_json_event(setup, config):
    from host_hygiene import trigger

    result = trigger.on_event("session-end", config=config)
    return result.exit_code, result.as_json()


def test_given_a_kill_between_work_units_then_the_next_run_resumes_after_the_last_unit(
    setup, monkeypatch
):
    setup.write(
        CLASS_AND_PASS.format(budget="time_budget_seconds = 0"),
        package="work_unit_candidates = 2",
    )
    files = _files(setup, 5)
    real = run._reclaim_one
    seen: list[str] = []

    def dying(engine, ctx, candidate, apply, memory):
        if len(seen) == 2:
            raise Killed
        seen.append(candidate.path.name)
        return real(engine, ctx, candidate, apply, memory)

    monkeypatch.setattr(run, "_reclaim_one", dying)
    config = setup.load()

    with pytest.raises(Killed):
        run_pass(config, "fast")

    cursor = json.loads(cursor_path(config, "fast").read_text(encoding="utf-8"))
    assert cursor == {"class_index": 0, "after": str(files[1])}
    assert [path.exists() for path in files] == [False, False, True, True, True]

    monkeypatch.setattr(run, "_reclaim_one", real)
    judged: list[str] = []

    def counting(engine, ctx, candidate, apply, memory):
        judged.append(candidate.path.name)
        return real(engine, ctx, candidate, apply, memory)

    monkeypatch.setattr(run, "_reclaim_one", counting)

    result = run_pass(config, "fast")

    assert result.outcome == "completed"
    assert judged == ["tmp2.txt", "tmp3.txt", "tmp4.txt"]
    assert not any(path.exists() for path in files)
    assert json.loads(cursor_path(config, "fast").read_text(encoding="utf-8")) == {}


def test_given_a_time_cut_then_the_pass_reports_progress_and_is_due_at_once(setup):
    _budget_pass(setup)
    config = setup.load()
    item = config.passes["fast"]

    first = run_pass(config, "fast")

    shown = json.dumps(first.as_json())
    assert first.outcome == "in-progress"
    assert "deferred" not in shown.replace('"deferred": 0', "").replace('"deferred": 1', "")
    assert first.remaining >= 1
    assert health.overdue(config, item, time.time())
    assert _runs(setup, "later") == 1

    second = run_pass(config, "fast")

    assert second.outcome == "completed"
    assert second.remaining == 0
    assert _runs(setup, "later") == 2
    assert not health.overdue(config, item, time.time())


def test_given_a_zero_budget_config_then_it_loads_with_no_wall_limit(setup):
    setup.write(CLASS_AND_PASS.format(budget="time_budget_seconds = 0"))
    _no_limits(setup)

    config = setup.load()

    assert config.package.event_span is None
    assert config.passes["fast"].budget_span is None
