"""Absolute free-GiB pressure tiers: a fixed baseline cannot pin a volume in a tier.

bms-win's 128 GB C: sits at a 66.4% fixed baseline, so a percent trim exit of 65 can never
be reached and trim never ends. A free-GiB trim line enters and leaves on the space that is
actually free. The volume reading is the one seam, computed from the entries left in the root.
"""

from __future__ import annotations

import os
import time

import pytest
from conftest import cli_json, run_cli, toml_path

from host_hygiene import measure

GIB = 1024**3
TOTAL = 128 * GIB
HOUR = 3600


def entry(setup, name: str, hours: float):
    path = setup.root / name
    path.mkdir()
    (path / "data.bin").write_bytes(b"x" * 64)
    stamp = time.time() - hours * HOUR
    os.utime(path / "data.bin", (stamp, stamp))
    os.utime(path, (stamp, stamp))
    return path


def seam_volume(monkeypatch, setup, *, base_used_pct: float, gib_per_entry: float = 0.0):
    def read(path, **_):
        count = sum(1 for name in os.listdir(setup.root) if name.startswith("job-"))
        used = int(TOTAL * base_used_pct / 100 + gib_per_entry * GIB * count)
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


def write(setup, *, pressure: str, extra: str = "") -> None:
    setup.write(
        f"""
        [[volume]]
        name = "work"
        path = "{toml_path(setup.root)}"

        [pressure]
        {pressure}

        [[class]]
        name = "residue"
        kind = "age-residue"
        roots = ["tmp"]
        match = ["job-*"]
        min_age_seconds = 86400
        trim_min_age_seconds = 7200
        require = ["not-resident", "no-flock", "visible"]

        [[pass]]
        name = "fast"
        classes = ["residue"]
        every_seconds = 300
        on = []
        {extra}
        """
    )


def run(capsys, setup):
    return cli_json(capsys, "run", "--pass", "fast", "--config", str(setup.file))


def left(setup) -> list[str]:
    return sorted(name for name in os.listdir(setup.root) if name.startswith("job-"))


def make_entries(setup):
    for name, hours in [
        ("job-old", 48),
        ("job-6h", 6),
        ("job-5h", 5),
        ("job-4h", 4),
        ("job-3h", 3),
        ("job-young", 0.5),
    ]:
        entry(setup, name, hours)


def test_given_a_free_gib_trim_line_when_removals_free_enough_then_trim_stops_at_the_free_exit(
    setup, monkeypatch, capsys
):
    write(
        setup,
        pressure="trim_free_gib = 45\nexit_margin_free_gib = 2\n"
        "warn_pct = 97\nact_pct = 98\ncritical_pct = 99",
    )
    make_entries(setup)
    seam_volume(monkeypatch, setup, base_used_pct=60, gib_per_entry=2)

    code, value = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-3h", "job-young"]
    volume = value["volumes"][0]
    assert volume["trim_exit_free_gib"] == 47.0
    assert volume["tier"] == "trim"


def test_given_a_66_percent_baseline_when_only_percent_tiers_are_set_then_trim_cannot_stop_early(
    setup, monkeypatch, capsys
):
    write(
        setup,
        pressure="trim_pct = 62\nexit_margin_pct = 5\n"
        "warn_pct = 90\nact_pct = 95\ncritical_pct = 98",
    )
    make_entries(setup)
    seam_volume(monkeypatch, setup, base_used_pct=66.4, gib_per_entry=0.5)

    run(capsys, setup)

    assert left(setup) == ["job-young"]


def test_given_a_66_percent_baseline_when_a_free_gib_trim_line_is_set_then_trim_leaves_the_tier(
    setup, monkeypatch, capsys
):
    write(
        setup,
        pressure="trim_free_gib = 40\nexit_margin_free_gib = 1\n"
        "warn_pct = 97\nact_pct = 98\ncritical_pct = 99",
    )
    make_entries(setup)
    seam_volume(monkeypatch, setup, base_used_pct=66.4, gib_per_entry=1)

    code, _ = run(capsys, setup)

    assert code == 0
    assert left(setup) == ["job-3h", "job-young"]


@pytest.mark.parametrize(
    ("free_gib_used_pct", "tier"),
    [(66.4, "warn"), (30.0, "below_warn")],
)
def test_given_a_free_gib_warn_line_when_the_volume_reads_then_the_tier_follows_free_space(
    setup, monkeypatch, capsys, free_gib_used_pct, tier
):
    write(
        setup,
        pressure="warn_free_gib = 50\nact_free_gib = 20\ncritical_free_gib = 5\n"
        "warn_pct = 97\nact_pct = 98\ncritical_pct = 99",
    )
    seam_volume(monkeypatch, setup, base_used_pct=free_gib_used_pct)

    code, value = run(capsys, setup)

    assert code == 0
    assert value["volumes"][0]["tier"] == tier


def test_given_a_free_gib_critical_line_when_free_space_is_under_it_then_the_tier_is_critical(
    setup, monkeypatch, capsys
):
    write(
        setup,
        pressure="warn_free_gib = 50\nact_free_gib = 20\ncritical_free_gib = 5\n"
        "warn_pct = 97\nact_pct = 98\ncritical_pct = 99",
    )
    seam_volume(monkeypatch, setup, base_used_pct=97.0)

    code, value = run(capsys, setup)

    assert code == 0
    assert value["volumes"][0]["tier"] == "critical"


@pytest.mark.parametrize(
    ("pressure", "named"),
    [
        ("warn_free_gib = 10\nact_free_gib = 20", "warn_free_gib must be above act_free_gib"),
        ("trim_free_gib = -1", "trim_free_gib"),
        ("trim_free_gib = 10\nexit_margin_free_gib = 0", "exit_margin_free_gib"),
        ("trim_free_gib = 10", None),
    ],
)
def test_given_free_gib_tiers_when_config_check_then_bad_ones_are_refused_naming_the_key(
    setup, capsys, pressure, named
):
    write(setup, pressure=pressure)

    code, _, err = run_cli(capsys, "config", "check", "--config", str(setup.file))

    if named is None:
        assert code == 0
    else:
        assert code == 2
        assert named in err


def test_given_a_profile_overlay_with_free_gib_lines_when_loaded_then_the_profile_wins(setup):
    write(
        setup,
        pressure="trim_free_gib = 45",
        extra="""
        [profile.small]
        platform = "linux"

        [profile.small.pressure]
        trim_free_gib = 30
        act_free_gib = 8
        """,
    )

    config = setup.load(profile="small")

    assert config.pressure.trim_free_gib == 30
    assert config.pressure.act_free_gib == 8
