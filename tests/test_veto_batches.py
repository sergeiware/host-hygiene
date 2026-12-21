"""The delete veto judges at most veto_batch paths per call, and each judged batch is reclaimed
before the next call, so a slow veto still lets a pass make progress. A call that is not
answered keeps its batch as veto/unjudged, apart from the paths a veto keeps on purpose."""

from __future__ import annotations

import json
import os
import sys
import time

import pytest
from conftest import TIME_SCALE, cli_json, run_cli, toml_path

from host_hygiene import classes, delete, measure, process

HOUR = 3600
TOTAL = 1_000_000

VETO = """
import json, os, sys, time
log, plan_file = sys.argv[1], sys.argv[2]
paths = [line.strip() for line in sys.stdin if line.strip()]
root = os.path.dirname(paths[0])
with open(log, "a", encoding="utf-8") as handle:
    calls = sum(1 for _ in open(log, encoding="utf-8")) if os.path.getsize(log) else 0
plan = json.load(open(plan_file, encoding="utf-8"))
step = plan[min(calls, len(plan) - 1)]
existing = sorted(name for name in os.listdir(root) if name.startswith("job-"))
with open(log, "a", encoding="utf-8") as handle:
    handle.write(json.dumps({"paths": [os.path.basename(p) for p in paths],
                             "existing": existing}) + "\\n")
time.sleep(step.get("sleep", 0))
for path in paths:
    if os.path.basename(path) in step.get("print", []):
        print(path)
sys.exit(step.get("exit", 0))
"""


def _exe() -> str:
    return sys.executable.replace(os.sep, "/")


def aged(path, seconds: float) -> None:
    stamp = time.time() - seconds
    for directory, _, files in os.walk(path):
        for name in files:
            os.utime(os.path.join(directory, name), (stamp, stamp))
        os.utime(directory, (stamp, stamp))
    os.utime(path, (stamp, stamp))


def entries(setup, count: int, hours: float, *, files: bool = False) -> list[str]:
    names = [f"job-{index:03d}" for index in range(count)]
    for name in names:
        path = setup.root / name
        if files:
            path.write_bytes(b"x" * 64)
        else:
            path.mkdir()
            (path / "data.bin").write_bytes(b"x" * 4096)
        aged(path, hours * HOUR)
    return names


def seam_volume(monkeypatch, setup, pct: float) -> None:
    """The one OS reading a test cannot set: the volume's used percentage."""

    def read(path, **_):
        used = int(TOTAL * pct / 100)
        return measure.Reading(
            str(path),
            os.stat(setup.root).st_dev,
            "ok",
            "",
            TOTAL,
            used,
            TOTAL - used,
            100.0 * used / TOTAL,
            None,
            measure.QuotaReading("unsupported", "user", 0),
        )

    monkeypatch.setattr(measure, "read", read)


SITES = {
    "plain": ("", "", 48),
    "trim": (
        "trim_min_age_seconds = 7200",
        """
        [pressure]
        trim_pct = 70
        warn_pct = 80
        act_pct = 90
        critical_pct = 95
        exit_margin_pct = 5
        """,
        48,
    ),
    "budget": (
        "max_bytes = 1\nbudget_min_age_seconds = 3600\nbudget_scan_seconds = 30",
        "",
        3,
    ),
}


class Veto:
    def __init__(self, setup) -> None:
        self.log = setup.tmp_path / "veto.log"
        self.log.write_text("", encoding="utf-8")
        self.plan_file = setup.tmp_path / "veto-plan.json"
        self.script = setup.script("veto.py", VETO)
        self.plan([{}])

    def plan(self, steps: list[dict]) -> None:
        self.plan_file.write_text(json.dumps(steps), encoding="utf-8")
        self.log.write_text("", encoding="utf-8")

    def argv(self) -> str:
        return json.dumps([_exe(), self.script, toml_path(self.log), toml_path(self.plan_file)])

    def calls(self) -> list[dict]:
        text = self.log.read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines() if line.strip()]


def write(setup, veto: Veto | None, *, site: str = "plain", package: str = "", budget=300):
    class_extra, extra, _ = SITES[site]
    veto_line = "" if veto is None else f"delete_veto = {veto.argv()}"
    setup.write(
        f"""
        [[volume]]
        name = "work"
        path = "{toml_path(setup.root)}"
        {extra}

        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 86400
        require = ["not-resident", "no-flock", "visible"]
        {class_extra}

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        time_budget_seconds = {budget}
        on = []
        """,
        package=f"{veto_line}\n{package}",
    )


def run(capsys, setup, *extra):
    return cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file), *extra)


def left(setup) -> list[str]:
    return sorted(name for name in os.listdir(setup.root) if name.startswith("job-"))


def report_of(value):
    return next(row for row in value["classes"] if row["class"] == "residue")


def kept(report) -> dict[str, str]:
    return {
        os.path.basename(row["target"]): f"{row['stage']}/{row['reason']}"
        for row in report["details"]
        if row["action"] == "kept"
    }


@pytest.mark.parametrize("site", sorted(SITES))
def test_given_veto_batch_2_when_applied_then_each_batch_goes_before_the_next_call(
    setup, capsys, monkeypatch, site
):
    seam_volume(monkeypatch, setup, 90)
    names = entries(setup, 5, SITES[site][2])
    veto = Veto(setup)
    write(setup, veto, site=site, package="veto_batch = 2")

    code, value = run(capsys, setup)

    assert code == 0, value
    calls = veto.calls()
    assert [len(call["paths"]) for call in calls] == [2, 2, 1]
    judged: list[str] = []
    for call in calls:
        assert not set(judged) & set(call["existing"]), call
        judged.extend(call["paths"])
    assert sorted(judged) == names
    assert left(setup) == []
    assert report_of(value)["reclaimed"] == 5


@pytest.mark.parametrize("site", sorted(SITES))
def test_given_veto_batch_2_when_dry_run_then_each_batch_is_listed_would_remove(
    setup, capsys, monkeypatch, site
):
    seam_volume(monkeypatch, setup, 90)
    names = entries(setup, 5, SITES[site][2])
    veto = Veto(setup)
    write(setup, veto, site=site, package="veto_batch = 2")

    code, value = run(capsys, setup, "--dry-run")

    assert code == 0, value
    assert [len(call["paths"]) for call in veto.calls()] == [2, 2, 1]
    report = report_of(value)
    assert report["would_remove"] == 5
    assert sorted(os.path.basename(p) for p in report["plan"]) == names
    assert left(setup) == names


@pytest.mark.parametrize(
    ("failure", "steps", "package", "detail"),
    [
        ("exit-3", [{"exit": 3}, {}], "", "exit-3"),
        ("timeout", [{"sleep": 30}, {}], f"veto_timeout_seconds = {2 * TIME_SCALE}", "timeout"),
    ],
)
@pytest.mark.parametrize("site", sorted(SITES))
def test_given_a_first_veto_call_fails_when_applied_then_its_batch_is_unjudged_the_next_judged(
    setup, capsys, monkeypatch, site, failure, steps, package, detail
):
    seam_volume(monkeypatch, setup, 90)
    names = entries(setup, 4, SITES[site][2])
    veto = Veto(setup)
    veto.plan(steps)
    write(setup, veto, site=site, package=f"veto_batch = 2\n{package}")

    code, value = run(capsys, setup)

    assert code == 0, value
    calls = veto.calls()
    assert len(calls) == 2
    first = calls[0]["paths"]
    assert left(setup) == sorted(first)
    report = report_of(value)
    assert kept(report) == {name: "veto/unjudged" for name in first}
    assert report["refused"] == {"veto/unjudged": 2}
    assert {row["detail"] for row in report["details"] if row["action"] == "kept"} == {detail}
    assert report["reclaimed"] == 2
    assert sorted(first + calls[1]["paths"]) == names


def test_given_a_veto_that_cannot_start_when_applied_then_every_batch_is_unjudged_not_vetoed(
    setup, capsys
):
    names = entries(setup, 3, 48)
    write(
        setup,
        None,
        package='veto_batch = 2\ndelete_veto = ["{}"]'.format(
            toml_path(setup.tmp_path / "no-such-veto")
        ),
    )

    code, value = run(capsys, setup)

    assert code == 0, value
    assert left(setup) == names
    report = report_of(value)
    assert report["refused"] == {"veto/unjudged": 3}
    assert {row["detail"] for row in report["details"]} == {"spawn-FileNotFoundError"}


@pytest.mark.parametrize("site", sorted(SITES))
def test_given_a_veto_exit_0_when_applied_then_exactly_the_printed_paths_are_kept(
    setup, capsys, monkeypatch, site
):
    seam_volume(monkeypatch, setup, 90)
    entries(setup, 4, SITES[site][2])
    veto = Veto(setup)
    veto.plan([{"print": ["job-001"]}, {}])
    write(setup, veto, site=site, package="veto_batch = 2")

    code, value = run(capsys, setup)

    assert code == 0, value
    assert left(setup) == ["job-001"]
    assert kept(report_of(value)) == {"job-001": "veto/kept-by-veto"}


def test_given_a_veto_exit_0_with_no_output_when_applied_then_the_whole_batch_is_approved(
    setup, capsys
):
    entries(setup, 3, 48)
    veto = Veto(setup)
    write(setup, veto)

    code, value = run(capsys, setup)

    assert code == 0, value
    assert [len(call["paths"]) for call in veto.calls()] == [3]
    assert left(setup) == []
    assert report_of(value)["refused"] == {}


def test_given_deadline_bounded_veto_times_out_before_clock_ticks_then_the_batch_is_deferred(
    setup, capsys, monkeypatch
):
    entries(setup, 6, 48)
    veto = Veto(setup)
    write(setup, veto, package="veto_batch = 2", budget=30)
    original = process.run_command
    calls = 0

    def early_timeout(argv, *, timeout, stdin_text=None):
        nonlocal calls
        calls += 1
        if calls == 2:
            return process.CommandResult(None, "", "", "timeout")
        return original(argv, timeout=timeout, stdin_text=stdin_text)

    monkeypatch.setattr(process, "run_command", early_timeout)
    code, value = run(capsys, setup)

    assert code == 0
    assert value["outcome"] == "in-progress"
    assert report_of(value)["deferred"] == 4
    assert calls == 2


@pytest.mark.parametrize("site", sorted(SITES))
def test_given_the_deadline_passes_during_a_veto_call_when_applied_then_no_later_batch_is_judged(
    setup, capsys, monkeypatch, site
):
    seam_volume(monkeypatch, setup, 90)
    names = entries(setup, 6, SITES[site][2])
    veto = Veto(setup)
    budget = 2 * TIME_SCALE
    veto.plan([{}, {"sleep": budget + 1 * TIME_SCALE}, {}])
    write(setup, veto, site=site, package="veto_batch = 2", budget=budget)

    code, value = run(capsys, setup)

    assert code == 0, value
    calls = veto.calls()
    assert len(calls) == 2
    first, second = calls[0]["paths"], calls[1]["paths"]
    assert value["outcome"] == "in-progress"
    report = report_of(value)
    assert report["status"] == "in-progress"
    assert report["deferred"] == 4
    assert report["reclaimed"] == 2
    assert left(setup) == sorted(set(names) - set(first))
    assert not set(second) & set(first)

    veto.plan([{}])
    code, value = run(capsys, setup)

    assert code == 0, value
    assert value["outcome"] == "completed"
    assert left(setup) == []


@pytest.mark.parametrize(
    ("line", "key"),
    [
        ("veto_batch = 0", "veto_batch"),
        ("veto_batch = -1", "veto_batch"),
        ("veto_batch = 2.5", "veto_batch"),
        ("veto_batch = true", "veto_batch"),
        ('veto_batch = "8"', "veto_batch"),
        ("veto_timeout_seconds = 0", "veto_timeout_seconds"),
        ("veto_timeout_seconds = -5", "veto_timeout_seconds"),
        ("veto_timeout_seconds = nan", "veto_timeout_seconds"),
        ("veto_timeout_seconds = inf", "veto_timeout_seconds"),
        ('veto_timeout_seconds = "60"', "veto_timeout_seconds"),
    ],
)
def test_given_a_bad_veto_key_when_config_check_then_it_exits_2_naming_the_key(
    setup, capsys, line, key
):
    write(setup, None, package=line)

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    assert code == 2
    assert f"[package] {key}" in err


def test_given_valid_veto_keys_when_config_check_then_accepted(setup, capsys):
    write(setup, None, package="veto_batch = 1\nveto_timeout_seconds = 0.25")

    code, value = cli_json(capsys, "config", "check", "--config", str(setup.file))

    assert code == 0
    assert value["ok"] is True


def test_given_neither_veto_key_when_201_entries_are_applied_then_batches_of_200_with_a_60s_timeout(
    setup, capsys, monkeypatch
):
    entries(setup, 201, 48, files=True)
    veto = Veto(setup)
    write(setup, veto)
    timeouts = []
    run_command = delete.process.run_command

    def observed(argv, *, timeout, stdin_text=None):
        timeouts.append(timeout)
        return run_command(argv, timeout=timeout, stdin_text=stdin_text)

    monkeypatch.setattr(delete.process, "run_command", observed)

    code, value = run(capsys, setup)

    assert code == 0, value
    assert [len(call["paths"]) for call in veto.calls()] == [200, 1]
    assert timeouts == [60.0, 60.0]
    assert left(setup) == []


def seam_shrinking_volume(monkeypatch, setup, *, base: float, per_entry: float) -> None:
    """Volume percent = base + per_entry for each job-* entry still in the root."""

    def read(path, **_):
        count = sum(1 for name in os.listdir(setup.root) if name.startswith("job-"))
        used = int(TOTAL * (base + per_entry * count) / 100)
        return measure.Reading(
            str(path),
            os.stat(setup.root).st_dev,
            "ok",
            "",
            TOTAL,
            used,
            TOTAL - used,
            100.0 * used / TOTAL,
            None,
            measure.QuotaReading("unsupported", "user", 0),
        )

    monkeypatch.setattr(measure, "read", read)


def sized(setup, names) -> int:
    return sum(classes.tree_size(setup.root / name, float("inf")).bytes for name in names)


def budget_of(setup, max_bytes: int) -> None:
    text = setup.file.read_text(encoding="utf-8")
    setup.file.write_text(text.replace("max_bytes = 1\n", f"max_bytes = {max_bytes}\n"), "utf-8")


def test_given_the_volume_crosses_the_trim_exit_after_a_batch_then_no_later_batch_is_judged(
    setup, capsys, monkeypatch
):
    # 6 entries read 74 percent, at trim (70); two removals read 64, under the exit (65).
    seam_shrinking_volume(monkeypatch, setup, base=44, per_entry=5)
    names = entries(setup, 6, 3)
    veto = Veto(setup)
    write(setup, veto, site="trim", package="veto_batch = 2")

    code, value = run(capsys, setup)

    assert code == 0, value
    assert [call["paths"] for call in veto.calls()] == [names[:2]]
    assert left(setup) == names[2:]
    report = report_of(value)
    assert report["trim"]["active"] is True
    assert report["reclaimed"] == 2
    assert kept(report) == {name: "trim/below-exit" for name in names[2:]}


@pytest.mark.parametrize(
    ("steps", "package"),
    [([{"exit": 3}, {}], ""), ([{"sleep": 30}, {}], f"veto_timeout_seconds = {2 * TIME_SCALE}")],
    ids=["exit-3", "timeout"],
)
def test_given_an_unjudged_budget_batch_when_applied_then_its_bytes_stay_counted_over_budget(
    setup, capsys, monkeypatch, steps, package
):
    seam_volume(monkeypatch, setup, 50)
    names = entries(setup, 4, 3)
    each = sized(setup, names[:1])
    measured = sized(setup, names)
    veto = Veto(setup)
    veto.plan(steps)
    write(setup, veto, site="budget", package=f"veto_batch = 1\n{package}")
    budget_of(setup, 2 * each)

    code, value = run(capsys, setup)

    assert code == 0, value
    assert [call["paths"] for call in veto.calls()] == [names[:1], names[1:2]]
    assert left(setup) == [names[0], *names[2:]]
    report = report_of(value)
    assert kept(report)[names[0]] == "veto/unjudged"
    assert report["budget"] == {
        "max_bytes": 2 * each,
        "measured_bytes": measured,
        "measured_partial": False,
        "state": "over_budget",
        "evicted": 1,
        "would_evict": 0,
    }


def test_given_the_deadline_passes_during_a_budget_veto_call_then_deferred_bytes_stay_counted(
    setup, capsys, monkeypatch
):
    seam_volume(monkeypatch, setup, 50)
    names = entries(setup, 6, 3)
    measured = sized(setup, names)
    veto = Veto(setup)
    budget = 2 * TIME_SCALE
    veto.plan([{}, {"sleep": budget + 1 * TIME_SCALE}, {}])
    write(setup, veto, site="budget", package="veto_batch = 2", budget=budget)

    code, value = run(capsys, setup)

    assert code == 0, value
    assert len(veto.calls()) == 2
    report = report_of(value)
    assert report["status"] == "in-progress"
    assert report["deferred"] == 4
    assert report["reclaimed"] == 2
    assert report["budget"] == {
        "max_bytes": 1,
        "measured_bytes": measured,
        "measured_partial": False,
        "state": "over_budget",
        "evicted": 2,
        "would_evict": 0,
    }
