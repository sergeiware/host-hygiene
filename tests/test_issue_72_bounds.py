"""Issue #72: status size budget and fast-skip for exit events with no files."""

from __future__ import annotations

import time
from pathlib import Path

from host_hygiene import classes, health, owner, trigger


def test_status_size_budget_bounds_owner_root_walk(setup, children, monkeypatch):
    from conftest import OWNER_ROOT_PASS

    setup.write(OWNER_ROOT_PASS)
    proc = children.start()
    root = owner.create_root(setup.root, label="big", pid=proc.pid, producer="test")
    (root / "file.txt").write_text("hello", encoding="utf-8")
    monkeypatch.setattr(health, "STATUS_SIZE_BUDGET_S", 0.0)

    report = health.status(setup.load(), time.time())
    assert len(report.owner_roots) == 1
    assert report.owner_roots[0]["bytes"] is None
    assert report.owner_roots[0]["liveness"] == owner.Liveness.UNKNOWN.value


def test_session_end_with_no_files_fast_skips_when_pass_is_recent(setup):
    from conftest import OWNER_ROOT_PASS

    setup.write(OWNER_ROOT_PASS + "\nevent_min_gap_seconds = 300\n")
    config = setup.load()
    first = trigger.on_event("session-end", config=config, pid=99999998)
    assert first.acknowledged
    second = trigger.on_event("session-end", config=config, pid=99999999)
    assert second.exit_code == 0
    assert second.reason == "skipped-no-targets"
    assert [p["outcome"] for p in second.passes] == [trigger.SKIPPED_RECENT]


def test_record_exit_targets_direct_path_skips_root_scan(setup, children, monkeypatch):
    from conftest import OWNER_ROOT_PASS

    setup.write(OWNER_ROOT_PASS)
    proc = children.start()
    root = owner.create_root(setup.root, label="direct", pid=proc.pid, producer="test")
    children.stop(proc)

    def fail_scan(*_args, **_kwargs):
        raise AssertionError("should not scan roots for direct --path")

    monkeypatch.setattr(classes, "_top_owner_roots", fail_scan)
    ready, targets = classes.record_exit_targets(
        setup.load(), kind="session-end", pid=None, path=str(root), instant=time.time()
    )
    assert ready is not None
    assert targets == [str(Path(root).resolve())]
