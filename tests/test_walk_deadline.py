"""A pass on a filesystem that blocks on every directory read ends near its time budget: the
nested owner-root enumeration, the manifest, the age walk and the flock walk each stop at the
pass deadline, and a candidate whose proof the deadline stopped is deferred, never judged."""

from __future__ import annotations

import os
import time

import pytest
from conftest import TIME_SCALE, cli_json

from host_hygiene import owner

BUDGET_SECONDS = 1.0 * TIME_SCALE
READ_SECONDS = 0.05 * TIME_SCALE
DIRECTORIES = 60
SLACK_SECONDS = 1.5 * TIME_SCALE


@pytest.fixture
def slow_reads(setup, monkeypatch):
    """Every directory read under the configured root waits, as on a disk other walkers
    saturate; everything else reads at full speed."""
    real = os.scandir
    root = os.path.realpath(setup.root)

    def scandir(path="."):
        if os.path.realpath(os.fspath(path)).startswith(root):
            time.sleep(READ_SECONDS)
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)


@pytest.fixture
def slow_stats(setup, monkeypatch):
    """Every lstat under the configured root waits, so one wide directory is slow to walk."""
    real = os.lstat
    root = os.path.realpath(setup.root)

    def lstat(path, *args, **kwargs):
        if os.path.abspath(os.fspath(path)).startswith(root):
            time.sleep(READ_SECONDS)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(os, "lstat", lstat)


class _SlowListing:
    def __init__(self, entries) -> None:
        self.entries = entries

    def __enter__(self):
        return self

    def __exit__(self, *_exc) -> None:
        self.entries.close()

    def __iter__(self):
        return self

    def __next__(self):
        time.sleep(READ_SECONDS)
        return next(self.entries)

    def close(self) -> None:
        self.entries.close()


@pytest.fixture
def slow_listing(setup, monkeypatch):
    """Each entry of a directory listing under the root arrives slowly, as a large directory
    reads on a saturated disk, so a listing read in full overruns the budget."""
    real = os.scandir
    root = os.path.realpath(setup.root)

    def scandir(path="."):
        entries = real(path)
        if os.path.realpath(os.fspath(path)).startswith(root):
            return _SlowListing(entries)
        return entries

    monkeypatch.setattr(os, "scandir", scandir)


def _deep(top) -> None:
    for index in range(DIRECTORIES):
        (top / f"d{index:03d}").mkdir()


def _aged(path, seconds: float) -> None:
    stamp = time.time() - seconds
    for directory, _, files in os.walk(path):
        for name in files:
            os.utime(os.path.join(directory, name), (stamp, stamp))
        os.utime(directory, (stamp, stamp))


def _run(capsys, setup) -> tuple[dict, float]:
    started = time.monotonic()
    code, value = cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file))
    took = time.monotonic() - started
    assert code == 0
    return value, took


def test_given_slow_reads_when_the_nested_owner_scan_runs_then_the_pass_ends_by_its_budget(
    setup, children, capsys, slow_reads
):
    setup.write(
        f"""
        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]
        grace_seconds = 0
        nested_depth = 4

        [[pass]]
        name = "fast"
        classes = ["scratch"]
        every_seconds = 300
        time_budget_seconds = {BUDGET_SECONDS}
        """
    )
    holder = children.start()
    top = owner.create_root(setup.root, label="session", pid=holder.pid, producer="test")
    _deep(top)

    value, took = _run(capsys, setup)

    assert took < BUDGET_SECONDS + SLACK_SECONDS
    assert value["outcome"] == "in-progress"
    assert value["classes"][0]["status"] == "in-progress"
    assert top.exists()


def test_given_slow_reads_when_an_age_proof_walks_a_tree_then_it_is_deferred_by_the_budget(
    setup, capsys, slow_reads
):
    setup.write(
        f"""
        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 3600
        require = ["no-flock", "visible"]

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        time_budget_seconds = {BUDGET_SECONDS}
        """
    )
    job = setup.root / "job-1"
    job.mkdir()
    _deep(job)
    _aged(job, 86400)

    value, took = _run(capsys, setup)

    report = value["classes"][0]
    assert took < BUDGET_SECONDS + SLACK_SECONDS
    assert value["outcome"] == "in-progress"
    assert report["status"] == "in-progress"
    assert report["deferred"] == 1
    assert report["refused"] == {}
    assert job.exists()


def test_given_slow_stats_in_one_wide_directory_when_an_age_proof_runs_then_it_is_deferred(
    setup, capsys, slow_stats
):
    setup.write(
        f"""
        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 3600
        require = ["visible"]

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        time_budget_seconds = {BUDGET_SECONDS}
        """
    )
    job = setup.root / "job-1"
    job.mkdir()
    for index in range(DIRECTORIES):
        (job / f"f{index:03d}").write_text("x")
    _aged(job, 86400)

    value, took = _run(capsys, setup)

    report = value["classes"][0]
    assert took < BUDGET_SECONDS + SLACK_SECONDS
    assert (report["status"], report["deferred"], report["refused"]) == ("in-progress", 1, {})
    assert job.exists()


def test_given_a_slowly_listed_wide_directory_when_an_age_proof_runs_then_it_is_deferred(
    setup, capsys, slow_listing
):
    setup.write(
        f"""
        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 3600
        require = ["visible"]

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        time_budget_seconds = {BUDGET_SECONDS}
        """
    )
    job = setup.root / "job-1"
    job.mkdir()
    for index in range(DIRECTORIES):
        (job / f"f{index:03d}").write_text("x")
    _aged(job, 86400)

    value, took = _run(capsys, setup)

    report = value["classes"][0]
    assert took < BUDGET_SECONDS + SLACK_SECONDS
    assert (report["status"], report["deferred"], report["refused"]) == ("in-progress", 1, {})
    assert job.exists()


def test_given_fast_reads_when_an_age_proof_walks_a_tree_then_the_entry_is_reclaimed(setup, capsys):
    setup.write(
        """
        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 3600
        require = ["no-flock", "visible"]

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        time_budget_seconds = 60
        """
    )
    job = setup.root / "job-1"
    job.mkdir()
    _deep(job)
    _aged(job, 86400)

    value, _ = _run(capsys, setup)

    assert value["outcome"] == "completed"
    assert value["classes"][0]["reclaimed"] == 1
    assert not job.exists()
