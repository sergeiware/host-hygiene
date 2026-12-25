"""The nested owner-root scan resumes across passes and stops at its class's share of the pass,
so a tree too large to walk in one pass neither starves the classes after it nor goes unscanned.
"""

from __future__ import annotations

import os
import time

import pytest
from conftest import TIME_SCALE, cli_json, run_cli

from host_hygiene import owner
from host_hygiene.classes import NestedWalk
from host_hygiene.config import ClassConfig

READ_SECONDS = 0.05 * TIME_SCALE
SLACK_SECONDS = 1.5 * TIME_SCALE


@pytest.fixture
def slow_reads(setup, monkeypatch):
    """Every directory read under the configured root waits, as on a disk other walkers
    saturate."""
    real = os.scandir
    root = os.path.realpath(setup.root)

    def scandir(path="."):
        if os.path.realpath(os.fspath(path)).startswith(root):
            time.sleep(READ_SECONDS)
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)


def _write(setup, *, budget: float, depth: int, share: str = "") -> None:
    """A nested owner-root class, then an age class after it. A small manifest limit keeps a
    wide live root from being bound in full, as a live root past the limit is on a real host."""
    body = f"""
    [[class]]
    name = "scratch"
    kind = "owner-root"
    roots = ["tmp"]
    grace_seconds = 0
    nested_depth = {depth}
    {share}

    [[class]]
    name = "later"
    kind = "age-residue"
    roots = ["tmp"]
    match = ["job-*"]
    require = ["visible"]

    [[pass]]
    name = "fast"
    classes = ["scratch", "later"]
    every_seconds = 300
    time_budget_seconds = {budget}
    """
    setup.write(body, package="manifest_limit = 5")


def _live_wide_root(setup, children, width: int):
    holder = children.start()
    top = owner.create_root(setup.root, label="session", pid=holder.pid, producer="test")
    for index in range(width):
        (top / f"d{index:03d}").mkdir()
    return top


def _pass(capsys, setup, *extra: str) -> tuple[dict, float]:
    started = time.monotonic()
    code, value = cli_json(capsys, "run", "--pass", "fast", *extra, "--config", str(setup.file))
    took = time.monotonic() - started
    assert code == 0
    return value, took


def _by_class(value: dict) -> dict[str, dict]:
    """The pass's class reports by name. A pass that resumes at a later class after the last
    pass ran out of time reports only the classes it ran, and a class the pass stopped before
    its nested walk began reports no nested_scan, so a loop over passes skips such a pass."""
    return {item["class"]: item for item in value["classes"]}


def test_given_a_nested_walk_longer_than_the_pass_when_passes_repeat_then_a_later_class_runs(
    setup, children, capsys, slow_reads
):
    """Each pass that stops short moves the cursor forward, so the walk ends and the later
    class runs. The pass count is bounded by the tree, not by how fast the runner reads.

    A scan that completes starts again from the top on the next pass, so the forward check
    restarts with it. A pass that ran out before the nested walk began, or that resumed at the
    later class, reports no scan and is skipped."""
    budget = 1.0 * TIME_SCALE
    width = 60
    _write(setup, budget=budget, depth=4)
    _live_wide_root(setup, children, width)

    statuses = []
    reached: list[str] = []
    for _ in range(width + 2):
        value, took = _pass(capsys, setup)
        assert took < budget + SLACK_SECONDS
        reports = _by_class(value)
        statuses.append(reports["later"]["status"])
        if statuses[-1] == "completed":
            break
        scan = reports.get("scratch", {}).get("nested_scan")
        if scan is None:
            continue
        if scan["status"] == "complete":
            reached = []
            continue
        following = scan["next"]
        assert not reached or following["at"] > reached[-1], (reached, following)
        reached.append(following["at"])

    assert statuses[-1] == "completed", statuses


def test_given_a_nested_scan_share_when_the_walk_outlasts_it_then_the_later_class_runs_same_pass(
    setup, children, capsys, slow_reads
):
    budget = 3.0 * TIME_SCALE
    _write(setup, budget=budget, depth=4, share=f"nested_scan_seconds = {0.5 * TIME_SCALE}")
    top = _live_wide_root(setup, children, 60)

    value, took = _pass(capsys, setup)

    reports = _by_class(value)
    assert took < budget
    assert value["outcome"] == "completed"
    assert reports["scratch"]["status"] == "completed"
    assert reports["scratch"]["refused"] == {"manifest/over-limit": 1}
    assert reports["scratch"]["nested_scan"]["status"] == "partial"
    assert reports["scratch"]["nested_scan"]["next"]["top"] == str(top)
    assert reports["later"]["status"] == "completed"


def test_given_dead_nested_roots_past_one_share_when_passes_repeat_then_every_one_is_reaped(
    setup, children, capsys, slow_reads
):
    budget = 4.0 * TIME_SCALE
    _write(setup, budget=budget, depth=2, share=f"nested_scan_seconds = {0.3 * TIME_SCALE}")
    top = _live_wide_root(setup, children, 30)
    leg = children.start()
    dead = [
        owner.create_root(top / f"d{index:03d}", label="cx", pid=leg.pid, producer="test")
        for index in range(30)
    ]
    children.stop(leg)

    scans = []
    for _ in range(2 * len(dead) + 2):
        value, took = _pass(capsys, setup)
        assert took < budget + SLACK_SECONDS
        report = _by_class(value).get("scratch")
        if report is not None and "nested_scan" in report:
            scans.append(report["nested_scan"]["status"])
        if not any(path.exists() for path in dead):
            break

    assert [path for path in dead if path.exists()] == []
    assert "partial" in scans
    assert top.exists()


def test_given_a_dry_run_cut_by_the_share_when_the_next_runs_then_it_resumes_where_it_stopped(
    setup, children, capsys, slow_reads
):
    _write(
        setup, budget=6.0 * TIME_SCALE, depth=2, share=f"nested_scan_seconds = {0.3 * TIME_SCALE}"
    )
    top = _live_wide_root(setup, children, 30)
    leg = children.start()
    dead = [
        owner.create_root(top / f"d{index:03d}", label="cx", pid=leg.pid, producer="test")
        for index in range(30)
    ]
    children.stop(leg)

    planned: list[str] = []
    for _ in range(2 * len(dead) + 2):
        value, _ = _pass(capsys, setup, "--dry-run")
        report = _by_class(value).get("scratch")
        if report is None:
            continue
        planned.extend(report["plan"])
        if report.get("nested_scan", {}).get("status") == "complete":
            break

    assert sorted(set(planned)) == sorted(str(path) for path in dead)
    assert all(path.exists() for path in dead)
    assert len(planned) < 2 * len(dead)


def test_given_a_corrupt_nested_cursor_when_a_pass_runs_then_it_scans_from_the_start_and_says_so(
    setup, children, capsys
):
    _write(setup, budget=30, depth=2)
    top = _live_wide_root(setup, children, 2)
    cursor = setup.state / "cursors" / "nested" / "scratch.json"
    cursor.parent.mkdir(parents=True)
    cursor.write_text("not json")

    value, _ = _pass(capsys, setup)

    report = _by_class(value)["scratch"]
    assert report["status"] == "completed"
    assert report["nested_scan"] == {"status": "complete", "next": None, "cursor": "malformed"}
    assert top.exists()


@pytest.mark.parametrize("value", ["0", "-1", "true", '"30"'])
def test_given_an_invalid_nested_scan_share_then_config_check_refuses_it(setup, capsys, value):
    _write(setup, budget=30, depth=2, share=f"nested_scan_seconds = {value}")

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert "nested_scan_seconds must be a positive number" in err


def test_given_a_share_shorter_than_one_directory_read_when_passes_repeat_then_each_advances(
    setup, children, capsys, slow_reads
):
    """A slow disk can make one directory read outlast the whole share. Each pass must still
    judge at least one entry the last pass did not, or the cursor never moves and the roots
    past it are never reaped."""
    _write(
        setup, budget=3.0 * TIME_SCALE, depth=2, share=f"nested_scan_seconds = {0.3 * READ_SECONDS}"
    )
    top = _live_wide_root(setup, children, 6)
    leg = children.start()
    dead = [
        owner.create_root(top / f"d{index:03d}", label="cx", pid=leg.pid, producer="test")
        for index in range(6)
    ]
    children.stop(leg)

    planned: list[str] = []
    for _ in range(3 * len(dead)):
        value, _ = _pass(capsys, setup, "--dry-run")
        report = _by_class(value).get("scratch")
        if report is None:
            continue
        planned.extend(report["plan"])
        if report.get("nested_scan", {}).get("status") == "complete":
            break

    assert sorted(set(planned)) == sorted(str(path) for path in dead)


def test_given_a_walk_cut_on_its_way_back_to_the_cursor_then_it_keeps_the_cursor(tmp_path):
    """A pass can reach the nested walk with almost no time left, and the deadline can cut it
    while it re-reads the directories down to its cursor. It must hand back the cursor it was
    given, never the directory it stopped in, or the next pass starts over and the scan loses
    every directory the earlier passes got through."""
    top = tmp_path / "session"
    for index in range(4):
        (top / f"d{index:03d}").mkdir(parents=True)
    resume = top / "d002"
    klass = ClassConfig(name="scratch", kind="owner-root", nested_depth=2)

    walk = NestedWalk(top, klass, time.monotonic(), resume, hard=time.monotonic())

    assert list(walk) == []
    assert walk.stopped_at == str(resume)
