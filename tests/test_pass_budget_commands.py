"""A scheduled pass caps the subprocesses it starts at its own time budget, as an event-bound
pass caps them at the event deadline, so the pass ends near the budget whatever their own
timeouts are."""

from __future__ import annotations

import os
import sys
import time

from conftest import TIME_SCALE, cli_json, dead_owner_root

BUDGET = 1.0 * TIME_SCALE
MARGIN = 1.5 * TIME_SCALE
SLEEP = 20 * TIME_SCALE


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def _sleeper(setup, name: str) -> str:
    log = (setup.tmp_path / f"{name}.log").as_posix()
    return setup.script(
        f"{name}.py",
        f"""
        import json, time
        open("{log}", "a").write("started\\n")
        time.sleep({SLEEP})
        print(json.dumps({{"reclaimed": 0, "bytes_freed": 0, "refused": 0, "errors": []}}))
        """,
    )


def _run(capsys, setup) -> tuple[dict, float]:
    started = time.monotonic()
    code, value = cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file))
    took = time.monotonic() - started
    assert code == 0
    return value, took


def test_given_a_command_longer_than_the_budget_when_a_scheduled_pass_runs_then_it_is_cut(
    setup, capsys
):
    slow = _sleeper(setup, "slow")
    setup.write(
        f"""
        [[class]]
        name = "slow"
        kind = "command"
        run = ["{_exe()}", "{slow}"]
        timeout_seconds = 600

        [[pass]]
        name = "fast"
        classes = ["slow"]
        every_seconds = 300
        time_budget_seconds = {BUDGET}
        """
    )

    value, took = _run(capsys, setup)

    report = value["classes"][0]
    assert took < BUDGET + MARGIN
    assert (report["status"], report["reason"]) == ("in-progress", "pass-deadline")
    assert value["outcome"] == "in-progress"
    assert value["event_deadline"] is False


def test_given_a_veto_longer_than_the_budget_when_a_scheduled_pass_runs_then_the_root_is_deferred(
    setup, children, capsys
):
    veto = _sleeper(setup, "veto")
    setup.write(
        f"""
        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]
        grace_seconds = 0

        [[pass]]
        name = "fast"
        classes = ["scratch"]
        every_seconds = 300
        time_budget_seconds = {BUDGET}
        """,
        package=f'delete_veto = ["{_exe()}", "{veto}"]\nveto_timeout_seconds = 600',
    )
    root, holder = dead_owner_root(setup, children)
    children.stop(holder)

    value, took = _run(capsys, setup)

    report = value["classes"][0]
    assert took < BUDGET + MARGIN
    assert root.exists()
    assert (report["status"], report["deferred"], report["reclaimed"]) == ("in-progress", 1, 0)
    assert len((setup.tmp_path / "veto.log").read_text().splitlines()) == 1
