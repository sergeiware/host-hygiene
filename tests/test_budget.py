"""The pass time budget, its resume cursor, and expensive inputs read once per run."""

from __future__ import annotations

import os
import sys
import time

from conftest import BUDGET_SECONDS, SLOW_SECONDS

from host_hygiene import classes, proof
from host_hygiene.run import cursor_path, run_pass


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def _counting(setup, name: str, sleep: float = 0.0) -> str:
    """A command that logs each start and each finish, and sleeps on its first run only, so
    the budget cuts that run and the next pass, which resumes there, lets it finish."""
    log = (setup.tmp_path / f"{name}.log").as_posix()
    return setup.script(
        f"{name}.py",
        f"""
        import json, os, time
        first = not os.path.exists("{log}")
        open("{log}", "a").write("started\\n")
        if first:
            time.sleep({sleep})
        open("{log}", "a").write("ran\\n")
        print(json.dumps({{"reclaimed": 0, "bytes_freed": 0, "refused": 0, "errors": []}}))
        """,
    )


def _lines(setup, name: str, word: str) -> int:
    log = setup.tmp_path / f"{name}.log"
    return log.read_text().splitlines().count(word) if log.exists() else 0


def _runs(setup, name: str) -> int:
    return _lines(setup, name, "ran")


def _budget_pass(setup) -> None:
    slow = _counting(setup, "slow", sleep=SLOW_SECONDS)
    later = _counting(setup, "later")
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
        name = "fast"
        classes = ["slow", "later"]
        every_seconds = 300
        time_budget_seconds = {BUDGET_SECONDS}
        on = ["session-end"]
        """
    )


def test_given_a_class_over_its_share_when_the_pass_runs_then_later_classes_still_run(setup):
    """A first class with a large backlog used the whole budget on every run, so the classes
    behind it never started. It now gets a share, and the next run resumes it."""
    _budget_pass(setup)
    config = setup.load()

    first = run_pass(config, "fast")

    assert first.outcome == "in-progress"
    assert [(c["status"], c.get("reason", "")) for c in first.classes] == [
        ("in-progress", "pass-deadline"),
        ("completed", ""),
    ]
    assert _runs(setup, "later") == 1
    assert cursor_path(config, "fast").exists()

    second = run_pass(config, "fast")

    assert second.outcome == "completed"
    assert (_runs(setup, "slow"), _runs(setup, "later")) == (1, 2)


def test_given_a_class_held_in_progress_when_passes_repeat_then_earlier_classes_still_run(setup):
    """The cursor stays on a class that never finishes. The classes before it still run on
    every pass."""
    early = _counting(setup, "early")
    stuck = setup.script(
        "stuck.py",
        f"""
        import time
        time.sleep({SLOW_SECONDS})
        """,
    )
    setup.write(
        f"""
        [[class]]
        name = "early"
        kind = "command"
        run = ["{_exe()}", "{early}"]

        [[class]]
        name = "stuck"
        kind = "command"
        run = ["{_exe()}", "{stuck}"]

        [[pass]]
        name = "fast"
        classes = ["early", "stuck"]
        every_seconds = 300
        time_budget_seconds = {BUDGET_SECONDS}
        on = ["session-end"]
        """
    )
    config = setup.load()

    first = run_pass(config, "fast")
    second = run_pass(config, "fast")

    assert [c["status"] for c in first.classes] == ["completed", "in-progress"]
    assert {c["class"]: c["status"] for c in second.classes} == {
        "stuck": "in-progress",
        "early": "completed",
    }
    assert _runs(setup, "early") == 2


def test_given_a_corrupt_cursor_when_the_pass_runs_then_it_restarts_and_records_why(setup):
    _budget_pass(setup)
    config = setup.load()
    cursor = cursor_path(config, "fast")
    cursor.parent.mkdir(parents=True)
    cursor.write_text("{broken")

    result = run_pass(config, "fast")

    assert result.reason.startswith("cursor-unreadable")
    assert _lines(setup, "slow", "started") == 1
    assert cursor.read_text() == "{broken"


THREE_ROOTS = """
[[root]]
name = "second"
path = "{second}"

[[root]]
name = "third"
path = "{third}"

[[class]]
name = "residue"
kind = "age-residue"
roots = ["tmp", "second", "third"]
match = ["tmp*"]
exclude = ["tmp-keep*"]
min_age_seconds = 600
require = ["not-resident", "no-flock", "visible"]

[[pass]]
name = "fast"
classes = ["residue"]
every_seconds = 300
on = ["session-end"]
"""


def test_given_three_roots_then_patterns_compile_once_and_proving_shares_one_snapshot(
    setup, monkeypatch
):
    roots = [setup.root, setup.tmp_path / "second", setup.tmp_path / "third"]
    then = time.time() - 7200
    for root in roots:
        root.mkdir(exist_ok=True)
        old = root / "tmpold"
        old.mkdir()
        os.utime(old, (then, then))
    setup.write(
        THREE_ROOTS.replace("{second}", roots[1].as_posix()).replace("{third}", roots[2].as_posix())
    )
    compiled, taken = [], []
    compile_patterns, take = classes.compile_patterns, proof.ResidencySnapshot.take.__func__

    def counting_compile(patterns):
        compiled.append(list(patterns))
        return compile_patterns(patterns)

    def counting_take(cls, **kwargs):
        taken.append(kwargs)
        return take(cls, **kwargs)

    monkeypatch.setattr(classes, "compile_patterns", counting_compile)
    monkeypatch.setattr(proof.ResidencySnapshot, "take", classmethod(counting_take))

    run_pass(setup.load(), "fast")

    assert compiled == [["tmp*"], ["tmp-keep*"]]
    assert len(taken) == 1 + len(roots)
    assert not any((root / "tmpold").exists() for root in roots)
