"""Verify _measure reads pass history once across multiple volumes."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from host_hygiene import history, measure, policy, run


def test_given_multiple_volumes_when_measure_runs_then_history_is_read_once_per_pass(
    tmp_path: Path, monkeypatch
):
    calls: list[str] = []

    def fake_recent(mechanism: str, *, root: Path, since: float = 0.0):
        calls.append(mechanism)
        return history.HistoryRead(mechanism)

    monkeypatch.setattr(history, "recent", fake_recent)
    monkeypatch.setattr(
        measure,
        "read",
        lambda path: measure.Reading(
            path=path,
            device="dev",
            status="ok",
            reason="",
            bytes_total=100,
            bytes_used=20,
            bytes_avail=80,
            bytes_pct=20.0,
            inodes_pct=5.0,
            quota=SimpleNamespace(
                pct=None,
                status="unsupported",
                reason="none",
                as_json=lambda: {"status": "unsupported"},
            ),
        ),
    )
    monkeypatch.setattr(run, "_memory", lambda _cfg: None)

    band = policy.Band(
        warn=80.0,
        act=90.0,
        critical=95.0,
        act_exit=85.0,
        critical_exit=90.0,
        transition_seconds=60.0,
        trim=65.0,
    )
    pressure = SimpleNamespace(
        band=band,
        trim_exit_pct=None,
        trim_exit_free_gib=None,
        time_to_full_minutes=60.0,
        bytes_band=lambda _r: None,
    )
    config = SimpleNamespace(
        package=SimpleNamespace(state_dir=tmp_path),
        passes={"guard": object(), "fast": object(), "daily": object()},
        volumes=[
            SimpleNamespace(name="v1", path="/a"),
            SimpleNamespace(name="v2", path="/b"),
            SimpleNamespace(name="v3", path="/c"),
            SimpleNamespace(name="v4", path="/d"),
        ],
        pressure=pressure,
    )

    run._measure(config, 1000.0)

    expected_calls = len(config.passes)
    assert len(calls) == expected_calls
