"""A pass whose `yield_to` names a running pass of the same config skips its yielding classes
and records why, so two passes over the same roots never walk them at the same time. An
owner-root class does not yield by default, so a dead owner's root is reclaimed while the
other pass runs."""

from __future__ import annotations

import json
import os
import time

from conftest import cli_json, dead_owner_root, run_cli

from host_hygiene import owner, pytest_plugin
from host_hygiene.state import single_flight

PASSES = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[pass]]
name = "fast"
classes = ["scratch"]
every_seconds = 300
yield_to = ["daily"]

[[pass]]
name = "daily"
classes = ["scratch"]
every_seconds = 86400
"""


def _run(capsys, setup, name: str) -> dict:
    code, value = cli_json(capsys, "run", "--pass", name, "--config", str(setup.file))
    assert code == 0
    return value


def _dead_root(setup, children):
    root, holder = dead_owner_root(setup, children)
    children.stop(holder)
    return root


def test_given_the_daily_pass_running_when_a_fast_pass_of_owner_roots_starts_then_it_runs(
    setup, children, capsys
):
    setup.write(PASSES)
    root = _dead_root(setup, children)

    with single_flight(setup.state / "locks" / "daily.lock") as held:
        assert held
        value = _run(capsys, setup, "fast")

    assert value["outcome"] == "completed"
    assert value["classes"][0]["reclaimed"] == 1
    assert not root.exists()


def test_given_the_daily_pass_idle_when_the_fast_pass_starts_then_it_runs(setup, children, capsys):
    setup.write(PASSES)
    root = _dead_root(setup, children)

    value = _run(capsys, setup, "fast")

    assert value["outcome"] == "completed"
    assert value["classes"][0]["reclaimed"] == 1
    assert not root.exists()


def test_given_the_fast_pass_running_when_the_daily_pass_starts_then_it_runs(
    setup, children, capsys
):
    setup.write(PASSES)
    root = _dead_root(setup, children)

    with single_flight(setup.state / "locks" / "fast.lock") as held:
        assert held
        value = _run(capsys, setup, "daily")

    assert value["outcome"] == "completed"
    assert not root.exists()


def test_given_yield_to_an_unknown_pass_when_config_is_checked_then_it_is_refused(setup, capsys):
    setup.write(PASSES.replace('yield_to = ["daily"]', 'yield_to = ["weekly"]'))

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "yield_to names unknown pass 'weekly'" in err


MIXED = """
[[class]]
name = "scratch"
kind = "owner-root"
roots = ["tmp"]
grace_seconds = 0

[[class]]
name = "residue"
kind = "age-residue"
roots = ["tmp"]
match = ["tmp*"]
min_age_seconds = 600
require = ["visible"]

[[pass]]
name = "fast"
classes = ["scratch", "residue"]
every_seconds = 300
yield_to = ["daily"]

[[pass]]
name = "daily"
classes = ["scratch", "residue"]
every_seconds = 86400
"""


def _old_residue(setup):
    residue = setup.root / "tmpold"
    residue.write_text("old")
    then = time.time() - 7200
    os.utime(residue, (then, then))
    return residue


def _dead_pytest_root(setup, children):
    holder = children.start()
    root = owner.create_root(
        setup.root, label=pytest_plugin.LABEL, pid=holder.pid, producer=pytest_plugin.PRODUCER
    )
    children.stop(holder)
    return root


def test_given_the_daily_pass_running_when_the_fast_pass_starts_then_owner_roots_are_reclaimed(
    setup, children, capsys
):
    setup.write(MIXED)
    root = _dead_root(setup, children)
    basetemp = _dead_pytest_root(setup, children)
    residue = _old_residue(setup)

    with single_flight(setup.state / "locks" / "daily.lock") as held:
        assert held
        value = _run(capsys, setup, "fast")

    assert (value["outcome"], value["reason"]) == ("yielded", "yield-to-daily")
    assert value["classes"][0]["class"] == "scratch"
    assert value["classes"][0]["reclaimed"] == 2
    assert value["classes"][1] == {"class": "residue", "status": "skipped-busy"}
    assert not root.exists()
    assert not basetemp.exists()
    assert residue.exists()


def test_given_a_saved_cursor_when_a_fast_pass_yields_in_part_then_the_cursor_is_unchanged(
    setup, children, capsys
):
    setup.write(MIXED)
    root = _dead_root(setup, children)
    cursor = setup.state / "cursors" / "fast.json"
    cursor.parent.mkdir(parents=True)
    cursor.write_text(json.dumps({"class_index": 1, "after": None}), encoding="utf-8")
    before = cursor.read_bytes()

    with single_flight(setup.state / "locks" / "daily.lock") as held:
        assert held
        _run(capsys, setup, "fast")

    assert not root.exists()
    assert cursor.read_bytes() == before


def test_given_an_owner_root_class_set_to_yield_when_daily_runs_then_the_fast_pass_skips_it(
    setup, children, capsys
):
    setup.write(MIXED.replace("grace_seconds = 0", "grace_seconds = 0\nyields = true"))
    root = _dead_root(setup, children)

    with single_flight(setup.state / "locks" / "daily.lock") as held:
        assert held
        value = _run(capsys, setup, "fast")

    assert (value["outcome"], value["reason"]) == ("yielded", "yield-to-daily")
    assert value["classes"] == [
        {"class": "scratch", "status": "skipped-busy"},
        {"class": "residue", "status": "skipped-busy"},
    ]
    assert root.exists()


def test_given_yields_not_a_boolean_when_config_is_checked_then_it_is_refused(setup, capsys):
    setup.write(MIXED.replace("grace_seconds = 0", 'grace_seconds = 0\nyields = "no"'))

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "yields must be true or false" in err
