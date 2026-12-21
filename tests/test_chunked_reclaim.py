"""A dead owner's root too large to prove whole is reclaimed in chunks across passes, with every
proof applied to each chunk and the owner record removed last."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from conftest import TIME_SCALE, cli_json, dead_owner_root, run_cli
from test_veto_batches import Veto

from host_hygiene import classes, owner, proof
from host_hygiene.config import ConfigError, load
from host_hygiene.run import run_pass

LIMIT = 20


def _write(
    setup,
    *,
    limit: int = LIMIT,
    extra: str = "",
    budget: float = 300,
    depth: int = 0,
    grace: float = 0,
    package: str = "",
):
    body = f"""
    [[class]]
    name = "scratch"
    kind = "owner-root"
    roots = ["tmp"]
    grace_seconds = {grace}
    nested_depth = {depth}
    {extra}

    [[pass]]
    name = "fast"
    classes = ["scratch"]
    every_seconds = 300
    time_budget_seconds = {budget}
    """
    setup.write(body, package=f"manifest_limit = {limit}\n{package}")


def _fill(directory: Path, files: int) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    for index in range(files):
        (directory / f"f{index:03d}").write_text("x")
    return directory


def _entries(path: Path) -> int:
    return 1 + sum(len(dirs) + len(files) for _, dirs, files in os.walk(path))


def _dead_wide_root(setup, children, parts: int, files: int = 9) -> Path:
    root, owner_process = dead_owner_root(setup, children)
    for index in range(parts):
        _fill(root / f"part{index:02d}", files)
    children.stop(owner_process)
    return root


def _report(result) -> dict:
    (report,) = [row for row in result.classes if row["class"] == "scratch"]
    return report


def _removed(report: dict) -> list[dict]:
    return [row for row in report["details"] if row["action"] == "removed"]


def _until_gone(setup, root: Path, passes: int) -> list[dict]:
    reports = []
    for _ in range(passes):
        reports.append(_report(run_pass(setup.load(), "fast")))
        if not root.exists():
            break
    return reports


def test_given_slow_veto_batches_when_a_wide_root_is_chunked_then_each_pass_makes_progress(
    setup, children, capsys
):
    veto = Veto(setup)
    veto.plan([{"sleep": 0.35 * TIME_SCALE}])
    _write(
        setup,
        limit=30,
        budget=1.0 * TIME_SCALE,
        package=f"veto_batch = 2\ndelete_veto = {veto.argv()}",
    )
    root = _dead_wide_root(setup, children, parts=10, files=2)
    assert _entries(root) > 30

    args = ("run", "--pass", "fast", "--config", str(setup.file))
    _, result = cli_json(capsys, *args)
    (first,) = result["classes"]

    assert first["reclaimed"] >= 1
    assert first["chunked"][0]["chunks_reclaimed"] >= 1
    assert first["status"] == "in-progress"
    for _ in range(10):
        if not root.exists():
            break
        cli_json(capsys, *args)
    assert not root.exists()


def test_given_a_dead_root_over_the_manifest_limit_when_passes_run_then_it_is_reclaimed_in_chunks(
    setup, children
):
    _write(setup)
    root = _dead_wide_root(setup, children, parts=6)
    assert _entries(root) > LIMIT

    first = _report(run_pass(setup.load(), "fast"))

    assert "manifest/over-limit" not in first["refused"]
    assert first["reclaimed"] == 3
    assert all(row["inodes"] <= LIMIT for row in _removed(first))
    assert sorted(os.listdir(root)) == [owner.OWNER_FILE]
    assert first["chunked"] == [
        {"path": str(root), "chunks_reclaimed": 3, "chunks_kept": 0, "entries_left": 2}
    ]

    second = _report(run_pass(setup.load(), "fast"))

    assert not root.exists()
    assert second["reclaimed"] == 1
    assert "chunked" not in second


def test_given_no_grace_and_chunks_stamped_after_the_pass_clock_when_chunked_then_they_go(
    setup, children
):
    _write(setup)
    root = _dead_wide_root(setup, children, parts=6)
    ahead = time.time() + 5
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            os.utime(os.path.join(directory, name), (ahead, ahead))

    first = _report(run_pass(setup.load(), "fast"))

    assert "age/within-grace" not in first["refused"]
    assert first["reclaimed"] == 3


def test_given_a_dead_root_over_the_flock_limit_when_passes_run_then_it_is_reclaimed_in_chunks(
    setup, children, monkeypatch
):
    monkeypatch.setattr(proof, "FLOCK_FILE_LIMIT", 10)
    _write(setup, limit=50000)
    root = _dead_wide_root(setup, children, parts=4, files=6)

    reports = _until_gone(setup, root, passes=2)

    assert not root.exists()
    assert reports[0]["refused"] == {}
    assert all(row["inodes"] <= 10 for row in _removed(reports[0]))
    assert [r["reclaimed"] for r in reports] == [4, 1]


def test_given_a_directory_too_large_for_one_chunk_when_chunked_then_its_deepest_subtrees_go_first(
    setup, children
):
    _write(setup, extra="chunk_entries = 8")
    root, owner_process = dead_owner_root(setup, children)
    _fill(root / "top", 3)
    _fill(root / "top" / "mid", 3)
    _fill(root / "top" / "mid" / "deep", 14)
    children.stop(owner_process)

    first = _report(run_pass(setup.load(), "fast"))

    order = [Path(row["target"]).relative_to(root) for row in _removed(first)]
    depths = [len(path.parts) for path in order]
    assert depths == sorted(depths, reverse=True), order
    assert len(order) == 4
    assert all(row["inodes"] <= 8 for row in _removed(first))
    assert root.exists() and (root / owner.OWNER_FILE).exists()


def test_given_a_chunk_with_an_open_file_when_chunked_then_only_that_chunk_and_the_record_stay(
    setup, children
):
    _write(setup)
    root = _dead_wide_root(setup, children, parts=5)
    held = root / "part02" / "f000"
    holder = children.start("--open", str(held))

    reports = [_report(run_pass(setup.load(), "fast")) for _ in range(3)]

    assert sorted(os.listdir(root)) == [owner.OWNER_FILE, "part02", "part03"]
    assert held.exists()
    assert reports[0]["refused"] == {"residency/resident": 1}
    (kept,) = [row for row in reports[0]["details"] if row["action"] == "kept"]
    assert kept["target"] == str(root / "part02")
    assert reports[0]["chunked"][0]["chunks_kept"] == 1
    holder.kill()


def test_given_a_chunk_with_a_live_nested_owner_when_chunked_then_its_subtree_stays(
    setup, children
):
    _write(setup)
    root = _dead_wide_root(setup, children, parts=4)
    nested = root / "part01" / "inner"
    nested.mkdir()
    live = children.start()
    owner.write_record(nested, pid=live.pid, label="inner", producer="test")

    first = _report(run_pass(setup.load(), "fast"))

    assert first["refused"] == {"owner/nested-owner": 1}
    assert owner.read_record(nested).pid == live.pid
    assert sorted(os.listdir(root)) == [owner.OWNER_FILE, "part01"]


def test_given_an_oversized_live_nested_owner_in_a_dead_root_when_chunked_then_none_of_it_goes(
    setup, children
):
    _write(setup)
    root = _dead_wide_root(setup, children, parts=2)
    nested = _fill(root / "inner", 25)
    live = children.start()
    owner.write_record(nested, pid=live.pid, label="inner", producer="test")

    first = _report(run_pass(setup.load(), "fast"))

    assert first["refused"] == {"owner/nested-owner": 2}
    assert len(os.listdir(nested)) == 26
    assert sorted(os.listdir(root)) == [owner.OWNER_FILE, "inner"]


def test_given_a_chunk_written_within_grace_when_chunked_then_that_chunk_stays(setup, children):
    grace = 1.0 * TIME_SCALE
    _write(setup, grace=grace)
    root = _dead_wide_root(setup, children, parts=4)
    old = time.time() - 3600
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            os.utime(os.path.join(directory, name), (old, old))

    marked = _report(run_pass(setup.load(), "fast"))
    assert marked["refused"] == {"manifest/over-limit": 1}
    assert "chunked" not in marked
    time.sleep(grace + 0.2)
    (root / "part03" / "fresh").write_text("new")

    chunked = _report(run_pass(setup.load(), "fast"))

    assert chunked["refused"] == {"age/within-grace": 1}
    assert sorted(os.listdir(root)) == [owner.OWNER_FILE, "part03"]


def test_given_a_cap_of_chunks_per_pass_when_passes_repeat_then_the_root_goes_in_a_pinned_count(
    setup, children
):
    _write(setup, extra="chunk_max_per_pass = 2")
    root = _dead_wide_root(setup, children, parts=8)

    reports = _until_gone(setup, root, passes=10)

    assert not root.exists()
    assert len(reports) == 3
    assert [r["reclaimed"] for r in reports] == [2, 2, 1]
    targets = [row["target"] for report in reports[:2] for row in _removed(report)]
    assert len(targets) == len(set(targets)) == 4
    for report in reports[:2]:
        assert report["status"] == "completed"


def test_given_the_pass_deadline_mid_root_when_passes_repeat_then_each_resumes_until_reclaimed(
    setup, children, monkeypatch
):
    budget = 1.0 * TIME_SCALE
    _write(setup, budget=budget)
    parts = 12
    root = _dead_wide_root(setup, children, parts=parts)
    real = classes.OwnerRootChunks.prove

    def slow(self, members, ctx, *, paths=None, snapshot=None):
        if paths is None:
            time.sleep(0.3 * TIME_SCALE)
        return real(self, members, ctx, paths=paths, snapshot=snapshot)

    monkeypatch.setattr(classes.OwnerRootChunks, "prove", slow)

    results = []
    for _ in range(parts + 2):
        results.append(run_pass(setup.load(), "fast"))
        if not root.exists():
            break

    assert not root.exists()
    assert len(results) <= parts + 1
    cut = [r for r in results if _report(r)["status"] == "in-progress"]
    assert cut, [_report(r) for r in results]
    for result in cut:
        assert result.outcome == "in-progress"
        assert _report(result)["reclaimed"] >= 1
    targets = [row["target"] for r in results for row in _removed(_report(r))]
    assert len(targets) == len(set(targets))


def test_given_a_capped_chunked_root_when_passes_run_then_the_record_outlives_every_chunk(
    setup, children
):
    _write(setup, extra="chunk_max_per_pass = 1")
    root = _dead_wide_root(setup, children, parts=4)
    (root / "loose").write_text("x")

    for report in _until_gone(setup, root, passes=10):
        targets = [Path(row["target"]) for row in report["details"]]
        assert all(target.name != owner.OWNER_FILE for target in targets)
        if root.exists():
            assert (root / owner.OWNER_FILE).exists()
            assert report["reclaimed"] == 1
    assert not root.exists()


def test_given_an_oversized_nested_root_inside_a_dead_root_when_chunked_then_its_record_goes_last(
    setup, children
):
    _write(setup, extra="chunk_max_per_pass = 1")
    root, owner_process = dead_owner_root(setup, children)
    nested = _fill(root / "inner", 25)
    gone = children.start()
    owner.write_record(nested, pid=gone.pid, label="inner", producer="test")
    children.stop(gone)
    children.stop(owner_process)

    for _ in range(30):
        if not nested.exists():
            break
        report = _report(run_pass(setup.load(), "fast"))
        assert report["reclaimed"] == 1, report
        assert not nested.exists() or (nested / owner.OWNER_FILE).exists()
    assert not nested.exists()

    reports = _until_gone(setup, root, passes=3)
    assert not root.exists(), reports


def test_given_a_live_or_unknown_owner_over_the_limit_when_passes_run_then_nothing_is_chunked(
    setup, children, monkeypatch
):
    _write(setup)
    root, owner_process = dead_owner_root(setup, children)
    for index in range(4):
        _fill(root / f"part{index}", 9)
    before = _entries(root)

    alive = _report(run_pass(setup.load(), "fast"))
    monkeypatch.setattr(owner, "liveness", lambda record, privileged=False: owner.Liveness.UNKNOWN)
    unknown = _report(run_pass(setup.load(), "fast"))

    assert alive["refused"] == {"manifest/over-limit": 1}
    assert unknown["refused"] == {"owner/unknown": 1}
    for report in (alive, unknown):
        assert report["reclaimed"] == 0
        assert "chunked" not in report
    assert _entries(root) == before
    assert owner_process.poll() is None


def test_given_a_remembered_over_limit_root_whose_owner_dies_when_a_pass_runs_then_it_is_chunked(
    setup, children
):
    _write(setup)
    root, owner_process = dead_owner_root(setup, children)
    for index in range(4):
        _fill(root / f"part{index}", 9)
    kept = _report(run_pass(setup.load(), "fast"))
    assert kept["refused"] == {"manifest/over-limit": 1}
    memory = setup.state / "over-limit" / "scratch.json"
    assert str(root) in json.loads(memory.read_text(encoding="utf-8"))

    children.stop(owner_process)
    chunked = _report(run_pass(setup.load(), "fast"))

    assert chunked["reclaimed"] == 2
    assert str(root) not in json.loads(memory.read_text(encoding="utf-8"))


def test_given_a_dead_nested_root_inside_a_live_parent_when_chunked_then_the_parent_stays(
    setup, children
):
    _write(setup, depth=2)
    live = children.start()
    parent = owner.create_root(setup.root, label="session", pid=live.pid, producer="test")
    nested = parent / "cx"
    for index in range(4):
        _fill(nested / f"part{index}", 9)
    gone = children.start()
    owner.write_record(nested, pid=gone.pid, label="cx", producer="test")
    children.stop(gone)
    _fill(parent / "own", 2)

    reports = _until_gone(setup, nested, passes=3)

    assert not nested.exists(), reports
    assert owner.read_record(parent).pid == live.pid
    assert sorted(os.listdir(parent / "own")) == ["f000", "f001"]


def test_given_a_root_being_chunked_when_status_runs_then_it_names_the_root_and_its_entries_left(
    setup, children, capsys
):
    _write(setup, extra="chunk_max_per_pass = 2")
    root = _dead_wide_root(setup, children, parts=5)
    run_pass(setup.load(), "fast")

    code, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))
    (row,) = value["chunking"]
    assert (row["class"], row["path"]) == ("scratch", str(root))
    assert row["entries_left"] == _entries(root)
    assert row["chunks_reclaimed"] == 2
    _, text, _ = run_cli(capsys, "status", "--config", str(setup.file))
    assert f"chunking\t{root}\tentries_left={_entries(root)}" in text.splitlines()

    _until_gone(setup, root, passes=5)
    _, value = cli_json(capsys, "status", "--json", "--config", str(setup.file))
    assert value["chunking"] == []
    assert code in (0, 1)


def test_given_a_chunk_setting_that_is_not_a_positive_integer_when_loaded_then_config_refuses(
    setup,
):
    for key in ("chunk_entries", "chunk_max_per_pass"):
        _write(setup, extra=f"{key} = 0")
        try:
            load(setup.file)
        except ConfigError as error:
            assert f"{key} must be a positive integer" in str(error)
        else:
            raise AssertionError(key)
