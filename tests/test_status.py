"""status verdicts, corrupt state, the scheduler fallback and failing schedule actions."""

from __future__ import annotations

import json
import time

import pytest
from conftest import OWNER_ROOT_PASS, cli_json, run_cli

from host_hygiene import history
from host_hygiene.schedule import api

UNAVAILABLE = {"state": "unavailable(no-scheduler)", "exit_code": 3}


def _history(setup, *outcomes_and_ages: tuple[str, float]) -> None:
    root = setup.state / "history"
    root.mkdir(parents=True, exist_ok=True)
    now = time.time()
    lines = [
        json.dumps(
            {
                "schema": history.SCHEMA,
                "mechanism": "pass-fast",
                "outcome": outcome,
                "started": now - age,
                "ended": now - age,
            }
        )
        for outcome, age in outcomes_and_ages
    ]
    (root / "pass-fast.jsonl").write_text("\n".join(lines) + "\n")


def _scheduler(setup, backend: str, installed_ago: float, reason: str = "") -> None:
    setup.state.mkdir(parents=True, exist_ok=True)
    (setup.state / "scheduler.json").write_text(
        json.dumps(
            {"backend": backend, "reason": reason, "installed_at": time.time() - installed_ago}
        )
    )


def _status(setup, capsys, *extra: str) -> tuple[int, dict]:
    return cli_json(capsys, "status", "--json", "--config", str(setup.file), *extra)


def _pass(value: dict) -> dict:
    return next(p for p in value["passes"] if p["pass"] == "fast")


def test_given_a_recent_success_then_status_is_fresh_and_exits_0(setup, capsys):
    setup.write(OWNER_ROOT_PASS)
    _scheduler(setup, "native", 10)
    _history(setup, ("completed", 10))

    code, value = _status(setup, capsys)

    assert code == 0
    assert _pass(value)["verdict"] == "fresh"
    assert value["backend"] == "native"


def test_given_an_old_success_then_status_is_stale_and_exits_1(setup, capsys):
    setup.write(OWNER_ROOT_PASS)
    _history(setup, ("completed", 10_000))

    code, value = _status(setup, capsys)

    assert code == 1
    assert _pass(value)["verdict"] == "stale"


INTERVAL = 300


def _timed_pass(setup, budget: float, margin: float) -> None:
    setup.write(
        OWNER_ROOT_PASS.replace(
            f"every_seconds = {INTERVAL}",
            f"every_seconds = {INTERVAL}\ntime_budget_seconds = {budget}",
        ),
        package=f"unit_timeout_margin_seconds = {margin}",
    )


def test_given_a_success_past_twice_the_interval_but_within_the_run_allowance_then_it_is_fresh(
    setup, capsys
):
    _timed_pass(setup, budget=240, margin=0)
    _history(setup, ("partial-deferred", 2 * INTERVAL + 1))

    code, value = _status(setup, capsys)

    assert _pass(value)["verdict"] == "fresh"
    assert _pass(value)["healthy"] is True
    assert code == 0


def test_given_an_in_progress_run_that_made_progress_then_status_is_fresh(setup, capsys):
    setup.write(OWNER_ROOT_PASS)
    root = setup.state / "history"
    root.mkdir(parents=True, exist_ok=True)
    now = time.time()
    records = [
        {
            "schema": history.SCHEMA,
            "mechanism": "pass-fast",
            "outcome": "completed",
            "started": now - 10_000,
            "ended": now - 10_000,
        },
        {
            "schema": history.SCHEMA,
            "mechanism": "pass-fast",
            "outcome": "in-progress",
            "started": now - 30,
            "ended": now - 10,
            "classes": [
                {
                    "class": "session-scratch",
                    "reclaimed": 3,
                    "chunked": [
                        {
                            "path": "/tmp/hh-session-big",
                            "chunks_reclaimed": 3,
                            "chunks_kept": 0,
                        }
                    ],
                }
            ],
        },
    ]
    (root / "pass-fast.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n")

    code, value = _status(setup, capsys)

    assert code == 0
    assert _pass(value)["verdict"] == "fresh"
    assert _pass(value)["healthy"] is True


def test_given_an_in_progress_run_with_no_progress_then_status_is_still_stale(setup, capsys):
    setup.write(OWNER_ROOT_PASS)
    root = setup.state / "history"
    root.mkdir(parents=True, exist_ok=True)
    now = time.time()
    records = [
        {
            "schema": history.SCHEMA,
            "mechanism": "pass-fast",
            "outcome": "completed",
            "started": now - 10_000,
            "ended": now - 10_000,
        },
        {
            "schema": history.SCHEMA,
            "mechanism": "pass-fast",
            "outcome": "in-progress",
            "started": now - 30,
            "ended": now - 10,
            "classes": [
                {
                    "class": "session-scratch",
                    "reclaimed": 0,
                    "quarantined": 0,
                    "purged": 0,
                    "bytes_freed": 0,
                    "chunked": [
                        {
                            "path": "/tmp/hh-session-stuck",
                            "chunks_reclaimed": 0,
                            "chunks_kept": 5,
                        }
                    ],
                }
            ],
        },
    ]
    (root / "pass-fast.jsonl").write_text("\n".join(json.dumps(r) for r in records) + "\n")

    code, value = _status(setup, capsys)

    assert code == 1
    assert _pass(value)["verdict"] == "stale"
    assert _pass(value)["healthy"] is False


def test_given_unreadable_dir_in_dead_owner_root_then_pass_completes_and_clears_chunking(
    setup, capsys
):
    import os
    import sys

    if sys.platform == "win32" or os.geteuid() == 0:
        pytest.skip("POSIX EACCES requires non-root user")
    setup.write(OWNER_ROOT_PASS)
    victim = setup.root / "hh-session-sealed"
    sealed = victim / "quarantine" / "0"
    sealed.mkdir(parents=True)
    (sealed / "file.txt").write_text("x")
    (victim / ".host-hygiene-owner.json").write_text(
        json.dumps(
            {
                "schema": 1,
                "pid": 999_999_999,
                "start_ticks": 1,
                "label": "session",
                "created_at": time.time() - 7200,
            }
        )
    )
    progress_dir = setup.state / "chunk-progress"
    progress_dir.mkdir(parents=True, exist_ok=True)
    (progress_dir / "scratch.json").write_text(
        json.dumps(
            {str(victim): {"chunks_reclaimed": 2, "chunks_kept": 0, "at": time.time() - 3600}}
        )
    )
    os.chmod(sealed, 0o000)
    try:
        code, result = cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file))
        assert code == 0
        assert result["outcome"] == "completed"
        _, status = _status(setup, capsys)
        assert all(row["path"] != str(victim) for row in status["chunking"])
    finally:
        os.chmod(sealed, 0o700)


def test_given_a_success_past_twice_the_interval_plus_the_run_allowance_then_it_is_stale(
    setup, capsys
):
    _timed_pass(setup, budget=240, margin=60)
    _history(setup, ("partial-deferred", 2 * INTERVAL + 240 + 60 + 1))

    code, value = _status(setup, capsys)

    assert _pass(value)["verdict"] == "stale"
    assert _pass(value)["healthy"] is False
    assert code == 1


@pytest.mark.parametrize(("budget", "verdict"), [(240, "fresh"), (0.5, "stale")])
def test_given_the_same_success_age_when_the_time_budget_changes_then_the_verdict_follows_it(
    setup, capsys, budget, verdict
):
    _timed_pass(setup, budget=budget, margin=0)
    _history(setup, ("completed", 2 * INTERVAL + 1))

    _, value = _status(setup, capsys)

    assert _pass(value)["verdict"] == verdict


def test_given_three_failures_in_a_row_then_status_is_failing(setup, capsys):
    setup.write(OWNER_ROOT_PASS)
    _history(setup, ("completed", 50), ("failing", 30), ("failing", 20), ("failing", 10))

    code, value = _status(setup, capsys)

    assert code == 1
    assert _pass(value)["verdict"] == "failing"


@pytest.mark.parametrize(("installed_ago", "expected"), [(900, 1), (60, 0)])
def test_given_no_run_since_install_then_never_is_unhealthy_past_twice_the_interval(
    setup, capsys, installed_ago, expected
):
    setup.write(OWNER_ROOT_PASS)
    _scheduler(setup, "native", installed_ago)

    code, value = _status(setup, capsys)

    assert _pass(value)["verdict"] == "never"
    assert code == expected


def test_given_a_corrupt_history_file_then_status_exits_1_names_it_and_leaves_it(setup, capsys):
    setup.write(OWNER_ROOT_PASS)
    path = setup.state / "history" / "pass-fast.jsonl"
    path.parent.mkdir(parents=True)
    path.write_text("{not json\n")

    code, value = _status(setup, capsys)

    assert code == 1
    assert _pass(value)["verdict"] == "unknown"
    assert any(str(path) in problem for problem in value["problems"])
    assert path.read_text() == "{not json\n"


def test_given_an_unreadable_scheduler_record_then_every_pass_is_unknown(setup, capsys):
    setup.write(OWNER_ROOT_PASS)
    _history(setup, ("completed", 10))
    record = setup.state / "scheduler.json"
    record.write_text("[[[")

    code, value = _status(setup, capsys)

    assert code == 1
    assert {p["verdict"] for p in value["passes"]} == {"unknown"}
    assert any(str(record) in problem for problem in value["problems"])
    assert record.read_text() == "[[["


class FakeApi:
    def __init__(self, cron: dict) -> None:
        self.cron = cron
        self.calls: list[str | None] = []

    def install(self, config, *, platform=None):
        self.calls.append(platform)
        return self.cron if platform == "cron" else UNAVAILABLE


def _isolated_home(setup, monkeypatch) -> None:
    home = setup.tmp_path / "home"
    home.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "AppData" / "Local"))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)


def _install(setup, capsys, monkeypatch, cron: dict, *extra: str):
    _isolated_home(setup, monkeypatch)
    fake = FakeApi(cron)
    monkeypatch.setattr(api, "install", fake.install)
    code, out, _ = run_cli(capsys, "schedule", "install", "--config", str(setup.file), *extra)
    return fake, code, out


def test_given_no_native_scheduler_when_cron_works_then_install_falls_back_to_cron(
    setup, capsys, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)

    fake, code, out = _install(
        setup,
        capsys,
        monkeypatch,
        {"state": "installed"},
        "--fallback",
        "cron,hook",
        "--platform",
        "linux",
    )

    assert code == 0
    assert out.startswith("state=fallback-cron")
    assert fake.calls == [None, "cron"]
    assert json.loads((setup.state / "scheduler.json").read_text())["backend"] == "cron"


def test_given_cron_also_unavailable_then_install_falls_back_to_hook_and_status_is_degraded(
    setup, capsys, monkeypatch
):
    setup.write(OWNER_ROOT_PASS)
    _, code, out = _install(
        setup, capsys, monkeypatch, UNAVAILABLE, "--fallback", "cron,hook", "--platform", "macos"
    )
    _history(setup, ("completed", 10))

    status_code, value = _status(setup, capsys)

    assert code == 0
    assert out.startswith("state=fallback-hook")
    assert value["backend"] == "hook"
    assert value["state"] == "degraded-no-schedule"
    assert status_code == 1


def test_given_windows_when_falling_back_then_cron_is_skipped(setup, capsys, monkeypatch):
    setup.write(OWNER_ROOT_PASS)

    fake, code, out = _install(
        setup,
        capsys,
        monkeypatch,
        {"state": "installed"},
        "--fallback",
        "cron,hook",
        "--platform",
        "windows",
    )

    assert code == 0
    assert out.startswith("state=fallback-hook")
    assert "cron" not in fake.calls


def test_given_a_hook_profile_then_install_tries_no_fallback_and_status_is_not_degraded(
    setup, capsys, monkeypatch
):
    setup.write(
        OWNER_ROOT_PASS
        + """
        [profile.example-host]
        platform = "windows"
        scheduler = "hook"
        reason = "no task registration on this host"
        """
    )

    fake, code, _ = _install(
        setup,
        capsys,
        monkeypatch,
        {"state": "installed"},
        "--fallback",
        "cron,hook",
        "--profile",
        "example-host",
    )
    _history(setup, ("completed", 10))
    status_code, value = _status(setup, capsys, "--profile", "example-host")

    assert code == 0
    assert fake.calls == []
    assert value["backend"] == "hook"
    assert value["state"] == "scheduled"
    assert status_code == 0


@pytest.mark.parametrize("action", ["remove", "kick"])
def test_given_the_scheduler_fails_when_removing_or_kicking_then_it_exits_non_zero(
    setup, capsys, monkeypatch, action
):
    setup.write(OWNER_ROOT_PASS)
    _scheduler(setup, "native", 10)
    before = (setup.state / "scheduler.json").read_text()

    def fail(*_args, **_kwargs):
        raise OSError("scheduler refused")

    monkeypatch.setattr(api, action, fail)
    argv = ["schedule", action, "--config", str(setup.file)]
    if action == "kick":
        argv += ["--pass", "fast"]

    code, _, err = run_cli(capsys, *argv)

    assert code != 0
    assert "scheduler refused" in err
    assert (setup.state / "scheduler.json").read_text() == before
    assert not (setup.state / "history").exists()


def test_given_quarantine_leftovers_then_status_reports_their_count_and_bytes(setup, capsys):
    setup.write(OWNER_ROOT_PASS)
    quarantine = setup.root / ".host-hygiene-quarantine"
    (quarantine / "left").mkdir(parents=True)
    (quarantine / "left" / "data").write_bytes(b"x" * 10)
    (quarantine / "loose").write_bytes(b"y" * 5)

    _, value = _status(setup, capsys)

    assert value["quarantine"] == [
        {"root": "tmp", "path": str(quarantine), "entries": 2, "bytes": 15}
    ]


def test_given_installed_profile_when_status_omits_profile_then_removed_passes_excluded(
    setup, capsys, monkeypatch
):
    from host_hygiene.config import current_platform

    setup.write(
        OWNER_ROOT_PASS
        + f"""
        [[pass]]
        name = "guard"
        classes = ["scratch"]
        every_seconds = 60

        [profile.example-host]
        platform = "{current_platform()}"
        remove_passes = ["guard"]
        reason = "guard is disabled on this host"
        """
    )

    monkeypatch.setattr(api, "install", lambda _config: {"state": "installed", "exit_code": 0})
    code, _, _ = run_cli(
        capsys,
        "schedule",
        "install",
        "--config",
        str(setup.file),
        "--profile",
        "example-host",
    )
    assert code == 0
    _history(setup, ("completed", 10))

    status_code, value = _status(setup, capsys)
    assert status_code == 0
    assert value["ok"] is True
    assert [row["pass"] for row in value["passes"]] == ["fast"]

    seen_passes: list[list[str]] = []

    def fake_schedule_status(config):
        seen_passes.append(list(config.passes))
        return {"state": "scheduled", "exit_code": 0, "passes": list(config.passes)}

    monkeypatch.setattr(api, "status", fake_schedule_status)
    sched_code, out, _ = run_cli(capsys, "schedule", "status", "--config", str(setup.file))
    assert sched_code == 0
    assert seen_passes == [["fast"]]
    assert json.loads(out)["passes"] == ["fast"]


def test_given_an_unknown_installed_profile_when_status_omits_profile_then_it_falls_back_to_base(
    setup, capsys
):
    setup.write(OWNER_ROOT_PASS)
    setup.state.mkdir(parents=True, exist_ok=True)
    (setup.state / "scheduler.json").write_text(
        json.dumps({"backend": "native", "installed_at": 10.0, "profile": "removed-host"})
    )
    _history(setup, ("completed", 10))

    status_code, value = _status(setup, capsys)
    assert status_code == 0
    assert [row["pass"] for row in value["passes"]] == ["fast"]
