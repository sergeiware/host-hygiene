from __future__ import annotations

import os
import time
import types
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import OWNER_ROOT_PASS, dead_owner_root

from host_hygiene import delete, owner, run, state
from host_hygiene.classes import OwnerRootClass
from host_hygiene.run import cursor_path, run_pass

LIMIT = 200
HOUR = 3600
GRACE = 86400
OVERRUN_SECONDS = 1e6


class Overrun:
    def __init__(self) -> None:
        self.rules: dict[Path, Callable[[Path, int], bool]] = {}
        self.calls: Counter[Path] = Counter()
        self.offset = 0.0

    def slow(self, path: Path, when: Callable[[Path, int], bool] | None = None) -> None:
        self.rules[path] = when or (lambda where, _nth: _entries(where) > 2)


@pytest.fixture
def overrun(monkeypatch) -> Overrun:
    fake = Overrun()
    real_clock = time.monotonic
    real_bind = run.bind

    def bind(candidate, *, limit, deadline=None):
        rule = fake.rules.get(candidate.path)
        if rule is not None:
            fake.calls[candidate.path] += 1
            if rule(candidate.path, fake.calls[candidate.path]):
                fake.offset += OVERRUN_SECONDS
        return real_bind(candidate, limit=limit, deadline=deadline)

    monkeypatch.setattr(time, "monotonic", lambda: real_clock() + fake.offset)
    monkeypatch.setattr(run, "bind", bind)
    return fake


def _entries(path: Path) -> int:
    return 1 + sum(len(dirs) + len(files) for _, dirs, files in os.walk(path))


def _owner_pass(setup, extra: str = "") -> None:
    setup.write(
        f"""
        [[class]]
        name = "scratch"
        kind = "owner-root"
        roots = ["tmp"]
        grace_seconds = 0
        {extra}

        [[pass]]
        name = "fast"
        classes = ["scratch"]
        every_seconds = 300
        time_budget_seconds = 300
        """,
        package=f"manifest_limit = {LIMIT}",
    )


def _dead_root(setup, children, label: str, parts: int) -> Path:
    root, owner_process = dead_owner_root(setup, children, label=label)
    for part in range(parts):
        (root / f"part{part:02d}").mkdir()
        for index in range(9):
            (root / f"part{part:02d}" / f"f{index}").write_text("x")
    children.stop(owner_process)
    return root


def _report(result, name: str) -> dict:
    (report,) = [row for row in result.classes if row["class"] == name]
    return report


def _rows(report: dict, path: Path) -> list[tuple[str, str, str]]:
    return [
        (row["action"], row["stage"], row["reason"])
        for row in report["details"]
        if row["target"] == str(path)
    ]


def _touching(report: dict, path: Path) -> list[str]:
    return [
        row["action"]
        for row in report["details"]
        if Path(row["target"]) == path or path in Path(row["target"]).parents
    ]


def test_given_the_first_root_overruns_the_budget_when_passes_run_then_it_has_a_row_and_the_rest_go(
    setup, children, overrun
):
    _owner_pass(setup)
    first = _dead_root(setup, children, "a", parts=6)
    rest = [_dead_root(setup, children, label, parts=1) for label in ("b", "c")]
    overrun.slow(first)

    one = _report(run_pass(setup.load(), "fast"), "scratch")

    assert _rows(one, first) == [("deferred", "manifest", "pass-deadline")]
    assert one["status"] == "in-progress"
    assert one["deferred"] == 3
    assert all(path.exists() for path in rest)

    two = _report(run_pass(setup.load(), "fast"), "scratch")

    assert not any(path.exists() for path in rest)
    assert [_rows(two, path) for path in rest] == [[("removed", "proof", "all-checks-held")]] * 2


def test_given_a_dead_root_cut_short_on_every_whole_proof_when_passes_run_then_it_is_reclaimed(
    setup, children, overrun
):
    _owner_pass(setup)
    root = _dead_root(setup, children, "a", parts=6)
    overrun.slow(root)

    reports = []
    for _ in range(4):
        reports.append(_report(run_pass(setup.load(), "fast"), "scratch"))
        if not root.exists():
            break

    assert not root.exists()
    assert _rows(reports[0], root) == [("deferred", "manifest", "pass-deadline")]
    assert reports[1]["chunked"][0]["path"] == str(root)
    assert reports[1]["reclaimed"] >= 1


def test_given_a_cut_short_proof_when_the_pass_ends_then_nothing_of_the_candidate_is_reclaimed(
    setup, children, overrun
):
    _owner_pass(setup)
    root = _dead_root(setup, children, "a", parts=6)
    before = _entries(root)
    overrun.slow(root)

    report = _report(run_pass(setup.load(), "fast"), "scratch")

    assert _entries(root) == before
    assert _touching(report, root) == ["deferred"]
    assert report["reclaimed"] == 0


def test_given_the_deadline_past_before_any_proof_when_a_pass_runs_then_it_defers_with_the_cursor(
    setup, children
):
    _owner_pass(setup)
    roots = [_dead_root(setup, children, label, parts=1) for label in ("a", "b", "c")]
    config = setup.load()
    state.write_json(cursor_path(config, "fast"), {"class_index": 0, "after": str(roots[0])})

    result = run_pass(config, "fast", deadline=time.monotonic() - 1)

    report = _report(result, "scratch")
    assert report["status"] == "in-progress"
    assert report.get("details", []) == []
    assert all(path.exists() for path in roots)
    assert state.read_json(cursor_path(config, "fast")).value == {
        "class_index": 0,
        "after": str(roots[0]),
    }


def _aged(path: Path, seconds: float) -> None:
    stamp = time.time() - seconds
    for directory, _, files in os.walk(path):
        for name in files:
            os.utime(os.path.join(directory, name), (stamp, stamp))
        os.utime(directory, (stamp, stamp))


def _job(setup, name: str, hours: float, size: int = 64 * 1024) -> Path:
    path = setup.root / name
    (path / "sub").mkdir(parents=True)
    (path / "sub" / "data.bin").write_bytes(b"x" * size)
    _aged(path, hours * HOUR)
    return path


def _age_pass(setup, extra: str = "", min_age: int = 600) -> None:
    setup.write(
        f"""
        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = {min_age}
        require = ["not-resident", "no-flock", "visible"]
        {extra}

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        """
    )


@pytest.mark.parametrize("extra", ["", "max_bytes = 1073741824"], ids=["cursor", "budget"])
def test_given_the_first_age_entry_overruns_the_budget_when_passes_run_then_the_rest_go(
    setup, overrun, extra
):
    _age_pass(setup, extra)
    first = _job(setup, "job-a", hours=2)
    rest = [_job(setup, name, hours=2) for name in ("job-b", "job-c")]
    overrun.slow(first, lambda _where, _nth: True)

    one = _report(run_pass(setup.load(), "fast"), "residue")

    assert _rows(one, first) == [("deferred", "manifest", "pass-deadline")]
    assert all(path.exists() for path in rest)

    two = _report(run_pass(setup.load(), "fast"), "residue")

    assert _rows(two, first) == [("deferred", "budget", "cut-short")]
    assert first.exists()
    assert not any(path.exists() for path in rest)

    three = _report(run_pass(setup.load(), "fast"), "residue")

    assert _rows(three, first) == [("deferred", "manifest", "pass-deadline")]


def test_given_the_oldest_entry_overruns_its_budget_proof_when_passes_run_then_the_next_is_evicted(
    setup, overrun
):
    _age_pass(
        setup,
        """
        max_bytes = 150000
        budget_min_age_seconds = 3600
        budget_scan_seconds = 30
        """,
        min_age=86400,
    )
    oldest = _job(setup, "job-a", hours=10)
    middle = _job(setup, "job-b", hours=8)
    newest = _job(setup, "job-c", hours=6)
    overrun.slow(oldest, lambda _where, nth: nth % 2 == 0)

    one = _report(run_pass(setup.load(), "fast"), "residue")

    assert _rows(one, oldest) == [("deferred", "manifest", "pass-deadline")]
    assert all(path.exists() for path in (oldest, middle, newest))

    two = _report(run_pass(setup.load(), "fast"), "residue")

    assert _rows(two, oldest) == [("deferred", "budget", "cut-short")]
    assert oldest.exists()
    assert not middle.exists()
    assert newest.exists()


def test_given_the_first_quarantine_entry_overruns_the_budget_when_passes_run_then_the_rest_go(
    setup, overrun, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    quarantine = setup.root / delete.QUARANTINE_DIR
    quarantine.mkdir(mode=delete.QUARANTINE_MODE)
    os.chmod(quarantine, delete.QUARANTINE_MODE)
    first = quarantine / "iso-0123456789abcdef0123456789abcdef"
    later = quarantine / "q-0123456789abcdef0123456789abcdef"
    for entry in (first, later):
        (entry / "sub").mkdir(parents=True, mode=0o700)
        (entry / "sub" / "left.bin").write_bytes(b"x" * 4096)
    overrun.slow(first, lambda _where, _nth: True)
    shifted = types.SimpleNamespace(
        time=lambda: time.time() + GRACE + 60, monotonic=time.monotonic, sleep=time.sleep
    )
    monkeypatch.setattr(run, "time", shifted)

    one = _report(run_pass(setup.load(), "fast"), "quarantine-purge")

    assert _rows(one, first) == [("deferred", "manifest", "pass-deadline")]
    assert later.exists()

    two = _report(run_pass(setup.load(), "fast"), "quarantine-purge")

    assert _rows(two, first) == [("deferred", "budget", "cut-short")]
    assert first.exists()
    assert not later.exists()


def test_given_the_first_roots_delete_reproof_overruns_when_passes_run_then_all_are_reclaimed(
    setup, children, overrun, monkeypatch
):
    _owner_pass(setup)
    first = _dead_root(setup, children, "a", parts=6)
    rest = [_dead_root(setup, children, label, parts=1) for label in ("b", "c")]
    real = OwnerRootClass.prove

    def prove(engine, candidate, ctx, *, path=None, snapshot=None):
        if candidate.path == first and path is not None and _entries(path) > 2:
            overrun.offset += OVERRUN_SECONDS
        return real(engine, candidate, ctx, path=path, snapshot=snapshot)

    monkeypatch.setattr(OwnerRootClass, "prove", prove)

    one = _report(run_pass(setup.load(), "fast"), "scratch")

    (row,) = _rows(one, first)
    assert (row[0], row[2]) == ("deferred", "pass-deadline")
    assert first.exists()
    assert all(path.exists() for path in rest)

    for _ in range(3):
        run_pass(setup.load(), "fast")
        if not first.exists():
            break

    assert not first.exists()
    assert not any(path.exists() for path in rest)


def test_given_a_cut_root_with_a_held_chunk_when_chunking_ends_then_it_stays_on_the_chunk_route(
    setup, children, overrun
):
    _owner_pass(setup, "chunk_entries = 10")
    root = _dead_root(setup, children, "a", parts=4)
    holder = children.start(cwd=root / "part00")
    overrun.slow(root)

    one = _report(run_pass(setup.load(), "fast"), "scratch")
    two = _report(run_pass(setup.load(), "fast"), "scratch")

    assert _rows(one, root) == [("deferred", "manifest", "pass-deadline")]
    assert two["chunked"][0]["chunks_kept"] == 1
    assert sorted(os.listdir(root)) == sorted([owner.OWNER_FILE, "part00"])

    children.stop(holder)
    three = _report(run_pass(setup.load(), "fast"), "scratch")

    assert _rows(three, root) == []
    assert three["chunked"][0]["chunks_reclaimed"] == 1

    four = _report(run_pass(setup.load(), "fast"), "scratch")

    assert _rows(four, root) == [("removed", "proof", "all-checks-held")]
    assert not root.exists()
