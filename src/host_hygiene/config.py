"""TOML config: load at call time, expand placeholders per OS, apply a profile overlay, check."""

from __future__ import annotations

import dataclasses
import math
import ntpath
import os
import posixpath
import re
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import platformdirs

from host_hygiene import measure, owner, policy
from host_hygiene.policy import Band, band_from_pressure
from host_hygiene.proof import DEFAULT_MANIFEST_LIMIT, AllowEntry

KINDS = ("owner-root", "owner-process", "age-residue", "tool-command", "command")
PATH_KINDS = ("owner-root", "owner-process", "age-residue")
COMMAND_KINDS = ("tool-command", "command")
REQUIREMENTS = ("not-resident", "no-flock", "visible", "not-tmpdir", "not-argv")
PLATFORMS = ("linux", "macos", "windows")
SCHEDULERS = ("native", "hook")
BUILTIN_EVENTS = (
    "session-end",
    "agent-end",
    "pytest-end",
    "worktree-removed",
    "install",
    "pressure",
    "low-disk",
    "memory-pressure",
    "manual",
)
MIN_AGE_FLOOR_SECONDS = 600
DEFAULT_QUARANTINE_GRACE_SECONDS = 86400.0
GIB = 1024**3
DEFAULT_EXIT_MARGIN_FREE_GIB = 2.0
DEFAULT_EVENT_BUDGET_SECONDS = 120.0
TERM_MARGIN_SECONDS = 30.0
DEFAULT_LIVE_BUDGET_SCAN_SECONDS = 20.0
DEFAULT_NESTED_SCAN_MAX_ENTRIES = 200000
DEFAULT_NESTED_SCAN_SECONDS = 30.0
DEFAULT_MIN_AGE_SECONDS = 21600
DEFAULT_BUDGET_SCAN_SECONDS = 30.0
DEFAULT_VETO_BATCH = 200
DEFAULT_VETO_TIMEOUT_SECONDS = 60.0
DEFAULT_UNIT_TIMEOUT_MARGIN_SECONDS = 60.0
DEFAULT_DRY_RUN_SIZE_SECONDS = 30.0
DEFAULT_WORK_UNIT_CANDIDATES = 200
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
EVENT = re.compile(r"[a-z][a-z0-9-]{0,31}")
PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
CONFIG_ENV = "HOST_HYGIENE_CONFIG"
RUNTIME_PLACEHOLDERS = ("volume", "shortfall_bytes")

TOP_KEYS = {
    "package",
    "volume",
    "pressure",
    "memory",
    "root",
    "class",
    "pass",
    "profile",
    "vars",
    "gate",
}
GATE_KEYS = {"command", "timeout_seconds", "max_defer_seconds"}
DEFAULT_GATE_TIMEOUT_SECONDS = 10.0
DEFAULT_GATE_MAX_DEFER_SECONDS = 3600.0
MEMORY_KEYS = {"available_min_pct", "swap_max_pct", "top_processes"}
PACKAGE_KEYS = {
    "apply",
    "state_dir",
    "event_budget_seconds",
    "delete_veto",
    "veto_batch",
    "veto_timeout_seconds",
    "scheduler",
    "pre_run",
    "signal_broker",
    "signal_keep_exe",
    "manifest_limit",
    "quarantine_grace_seconds",
    "residency_unreadable_allow",
    "privileged_residency_read",
    "over_budget_notify",
    "unit_timeout_margin_seconds",
    "dry_run_size_seconds",
    "work_unit_candidates",
}
VOLUME_KEYS = {"name", "path"}
ROOT_KEYS = {"name", "path"}
PRESSURE_KEYS = {
    "trim_pct",
    "warn_pct",
    "act_pct",
    "critical_pct",
    "exit_margin_pct",
    "time_to_full_minutes",
    "trim_free_gib",
    "warn_free_gib",
    "act_free_gib",
    "critical_free_gib",
    "exit_margin_free_gib",
}
PASS_KEYS = {
    "name",
    "classes",
    "pre_run",
    "every_seconds",
    "on",
    "time_budget_seconds",
    "yield_to",
    "start_when_fresh",
    "event_min_gap_seconds",
    "cpu_quota_percent",
}
CLASS_KEYS = {
    "owner-root": {
        "name",
        "kind",
        "apply",
        "yields",
        "roots",
        "grace_seconds",
        "nested_depth",
        "nested_scan_max_entries",
        "nested_scan_seconds",
        "live_budget_bytes",
        "live_budget_scan_seconds",
        "chunk_entries",
        "chunk_max_per_pass",
    },
    "owner-process": {
        "name",
        "kind",
        "apply",
        "yields",
        "roots",
        "grace_seconds",
        "term_seconds",
    },
    "age-residue": {
        "name",
        "kind",
        "apply",
        "yields",
        "roots",
        "match",
        "exclude",
        "min_age_seconds",
        "trim_min_age_seconds",
        "max_bytes",
        "budget_min_age_seconds",
        "budget_scan_seconds",
        "require",
    },
    "tool-command": {
        "name",
        "kind",
        "apply",
        "yields",
        "run",
        "timeout_seconds",
        "volume",
        "busy_output",
        "target",
    },
    "command": {"name", "kind", "apply", "yields", "run", "timeout_seconds"},
}
PROFILE_KEYS = {
    "platform",
    "reason",
    "scheduler",
    "apply",
    "pressure",
    "memory",
    "remove_classes",
    "remove_passes",
    "class",
    "pass",
}
PROOF_KEYS = {"kind", "require"}
TARGETS = ("act", "trim")
OVERLAY_PRESSURE_KEYS = {
    "trim_pct",
    "trim_free_gib",
    "warn_free_gib",
    "act_free_gib",
    "critical_free_gib",
    "exit_margin_free_gib",
}
REPLACED_KEYS = {"nested": "; nested is replaced by nested_depth, an integer of 0 or more"}


class ConfigError(ValueError):
    def __init__(self, problems: list[str]) -> None:
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass(frozen=True)
class PackageConfig:
    apply: bool
    state_dir: Path
    event_budget_seconds: float
    delete_veto: tuple[str, ...]
    scheduler: str
    scheduler_reason: str
    pre_run: tuple[str, ...]
    signal_broker: tuple[str, ...] = ()
    signal_keep_exe: tuple[str, ...] = ()
    manifest_limit: int = DEFAULT_MANIFEST_LIMIT
    quarantine_grace_seconds: float = DEFAULT_QUARANTINE_GRACE_SECONDS
    residency_unreadable_allow: tuple[AllowEntry, ...] = ()
    privileged_residency_read: bool = False
    over_budget_notify: tuple[str, ...] = ()
    veto_batch: int = DEFAULT_VETO_BATCH
    veto_timeout_seconds: float = DEFAULT_VETO_TIMEOUT_SECONDS
    unit_timeout_margin_seconds: float = DEFAULT_UNIT_TIMEOUT_MARGIN_SECONDS
    dry_run_size_seconds: float = DEFAULT_DRY_RUN_SIZE_SECONDS
    work_unit_candidates: int = DEFAULT_WORK_UNIT_CANDIDATES

    @property
    def event_span(self) -> float | None:
        """Seconds one event drain may run, or None (no wall limit) when it is 0."""
        return self.event_budget_seconds or None


@dataclass(frozen=True)
class Location:
    name: str
    path: Path


def _used_pct_at_free(total: int, free_gib: float) -> float:
    return max(0.0, min(100.0, 100.0 * (1.0 - free_gib * GIB / total)))


@dataclass(frozen=True)
class Pressure:
    warn_pct: float = 80.0
    act_pct: float = 90.0
    critical_pct: float = 95.0
    exit_margin_pct: float = 5.0
    time_to_full_minutes: float = 120.0
    trim_pct: float | None = None
    trim_free_gib: float | None = None
    warn_free_gib: float | None = None
    act_free_gib: float | None = None
    critical_free_gib: float | None = None
    exit_margin_free_gib: float = DEFAULT_EXIT_MARGIN_FREE_GIB

    @property
    def band(self) -> Band:
        self._check_absolute()
        return band_from_pressure(
            warn_pct=self.warn_pct,
            act_pct=self.act_pct,
            critical_pct=self.critical_pct,
            exit_margin_pct=self.exit_margin_pct,
            trim_pct=self.trim_pct,
        )

    @property
    def trim_exit_pct(self) -> float | None:
        return None if self.trim_pct is None else self.trim_pct - self.exit_margin_pct

    @property
    def trim_exit_free_gib(self) -> float | None:
        if self.trim_free_gib is None:
            return None
        return self.trim_free_gib + self.exit_margin_free_gib

    @property
    def trim_enabled(self) -> bool:
        return self.trim_pct is not None or self.trim_free_gib is not None

    def _check_absolute(self) -> None:
        tiers = [
            (name, value)
            for name, value in (
                ("trim_free_gib", self.trim_free_gib),
                ("warn_free_gib", self.warn_free_gib),
                ("act_free_gib", self.act_free_gib),
                ("critical_free_gib", self.critical_free_gib),
            )
            if value is not None
        ]
        for name, value in tiers:
            if not math.isfinite(value) or value < 0:
                raise ValueError(f"{name} must be a finite number of GiB, zero or more")
        if not math.isfinite(self.exit_margin_free_gib) or self.exit_margin_free_gib <= 0:
            raise ValueError("exit_margin_free_gib must be a finite number of GiB above zero")
        for (upper, high), (lower, low) in zip(tiers, tiers[1:], strict=False):
            if not high > low:
                raise ValueError(
                    f"{upper} must be above {lower}: a tier is entered as free space falls"
                )

    def bytes_band(self, reading: measure.Reading) -> Band:
        """The bytes-dimension band for one volume: each configured tier is entered at the
        earlier of its percent line and its absolute free-GiB line, and left only once both
        lines are cleared. A volume too small for the absolute lines keeps the percent band."""
        total = reading.bytes_used + reading.bytes_avail
        if total <= 0 or not self._has_absolute:
            return self.band
        self._check_absolute()

        def line(percent: float | None, free_gib: float | None, exit_gib: float | None = None):
            options = [] if percent is None else [percent]
            if free_gib is not None:
                options.append(_used_pct_at_free(total, free_gib if exit_gib is None else exit_gib))
            return min(options) if options else None

        margin = self.exit_margin_free_gib
        try:
            return Band(
                line(self.warn_pct, self.warn_free_gib),
                line(self.act_pct, self.act_free_gib),
                line(self.critical_pct, self.critical_free_gib),
                line(
                    self.act_pct - self.exit_margin_pct,
                    self.act_free_gib,
                    None if self.act_free_gib is None else self.act_free_gib + margin,
                ),
                line(
                    self.critical_pct - self.exit_margin_pct,
                    self.critical_free_gib,
                    None if self.critical_free_gib is None else self.critical_free_gib + margin,
                ),
                trim=line(self.trim_pct, self.trim_free_gib),
            )
        except ValueError:
            return self.band

    @property
    def _has_absolute(self) -> bool:
        return any(
            value is not None
            for value in (
                self.trim_free_gib,
                self.warn_free_gib,
                self.act_free_gib,
                self.critical_free_gib,
            )
        )

    def trim_entered(self, reading: measure.Reading) -> bool | None:
        """Whether the volume is at or past the trim line, or None when it cannot be read."""
        value = policy.used_pct(reading)
        if value is None:
            return None
        if self.trim_pct is not None and value >= self.trim_pct:
            return True
        free = self.trim_free_gib
        return free is not None and reading.bytes_avail <= free * GIB

    def trim_exited(self, reading: measure.Reading) -> bool:
        """Whether trimming may stop: below the percent exit and above the free-GiB exit."""
        value = policy.used_pct(reading)
        if value is None:
            return True
        exit_pct = self.trim_exit_pct
        if exit_pct is not None and value >= exit_pct:
            return False
        exit_gib = self.trim_exit_free_gib
        return exit_gib is None or reading.bytes_avail >= exit_gib * GIB

    def trim_shortfall(self, reading: measure.Reading) -> int:
        """Bytes to free to leave the trim tier by every configured line."""
        total = reading.bytes_used + reading.bytes_avail
        need = 0
        if self.trim_exit_pct is not None:
            need = max(need, math.ceil(reading.bytes_used - self.trim_exit_pct / 100.0 * total))
        exit_gib = self.trim_exit_free_gib
        if exit_gib is not None:
            need = max(need, math.ceil(exit_gib * GIB - reading.bytes_avail))
        return max(0, need)


@dataclass(frozen=True)
class Memory:
    available_min_pct: float = 15.0
    swap_max_pct: float = 50.0
    top_processes: int = 5


@dataclass(frozen=True)
class Gate:
    command: tuple[str, ...] = ()
    timeout_seconds: float = DEFAULT_GATE_TIMEOUT_SECONDS
    max_defer_seconds: float = DEFAULT_GATE_MAX_DEFER_SECONDS


@dataclass(frozen=True)
class ClassConfig:
    name: str
    kind: str
    apply: bool | None = None
    roots: tuple[str, ...] = ()
    grace_seconds: float = 60.0
    nested_depth: int = 0
    nested_scan_max_entries: int = DEFAULT_NESTED_SCAN_MAX_ENTRIES
    nested_scan_seconds: float = DEFAULT_NESTED_SCAN_SECONDS
    live_budget_bytes: int | None = None
    live_budget_scan_seconds: float = DEFAULT_LIVE_BUDGET_SCAN_SECONDS
    chunk_entries: int | None = None
    chunk_max_per_pass: int | None = None
    term_seconds: float = 10.0
    match: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    min_age_seconds: float = DEFAULT_MIN_AGE_SECONDS
    trim_min_age_seconds: float | None = None
    max_bytes: int | None = None
    budget_min_age_seconds: float | None = None
    budget_scan_seconds: float = DEFAULT_BUDGET_SCAN_SECONDS
    require: tuple[str, ...] = ()
    run: tuple[str, ...] = ()
    timeout_seconds: float = 600.0
    volume: str | None = None
    busy_output: tuple[str, ...] = ()
    target: str = "act"
    yields: bool | None = None

    @property
    def yielding(self) -> bool:
        """Whether this class is skipped while a pass named in its pass's yield_to runs. An
        owner-root class runs by default, so a dead owner's root is not left for the pass it
        yields to; every other kind yields by default."""
        return self.kind != "owner-root" if self.yields is None else self.yields


@dataclass(frozen=True)
class PassConfig:
    name: str
    classes: tuple[str, ...]
    every_seconds: float
    on: tuple[str, ...]
    time_budget_seconds: float = 300.0
    yield_to: tuple[str, ...] = ()
    start_when_fresh: bool | None = None
    event_min_gap_seconds: float = 0.0
    cpu_quota_percent: int | None = None
    pre_run: bool = True

    @property
    def budget_span(self) -> float | None:
        """Seconds one run of the pass may take, or None (no wall limit) when it is 0."""
        return self.time_budget_seconds or None


@dataclass(frozen=True)
class Config:
    source: Path | None
    package: PackageConfig
    volumes: tuple[Location, ...]
    pressure: Pressure
    roots: Mapping[str, Location]
    classes: Mapping[str, ClassConfig]
    passes: Mapping[str, PassConfig]
    profile: str | None = None
    platform: str | None = None
    vars: Mapping[str, str] = field(default_factory=dict)
    memory: Memory | None = None
    gate: Gate = field(default_factory=Gate)

    def class_apply(self, klass: ClassConfig) -> bool:
        return self.package.apply if klass.apply is None else klass.apply

    @property
    def event_kinds(self) -> frozenset[str]:
        kinds = set(BUILTIN_EVENTS)
        for item in self.passes.values():
            kinds.update(item.on)
        return frozenset(kinds)

    def effective_json(self) -> dict[str, Any]:
        return {
            "source": None if self.source is None else str(self.source),
            "profile": self.profile,
            "platform": self.platform,
            "apply": self.package.apply,
            "scheduler": self.package.scheduler,
            "scheduler_reason": self.package.scheduler_reason,
            "state_dir": str(self.package.state_dir),
            "event_budget_seconds": self.package.event_budget_seconds,
            "veto_batch": self.package.veto_batch,
            "veto_timeout_seconds": self.package.veto_timeout_seconds,
            "unit_timeout_margin_seconds": self.package.unit_timeout_margin_seconds,
            "dry_run_size_seconds": self.package.dry_run_size_seconds,
            "work_unit_candidates": self.package.work_unit_candidates,
            "roots": {name: str(item.path) for name, item in self.roots.items()},
            "volumes": {item.name: str(item.path) for item in self.volumes},
            "pressure": dataclasses.asdict(self.pressure),
            "memory": None if self.memory is None else dataclasses.asdict(self.memory),
            "gate": dataclasses.asdict(self.gate),
            "classes": {
                name: {
                    "kind": item.kind,
                    "apply": self.class_apply(item),
                    "yields": item.yielding,
                    **_tuning(item),
                }
                for name, item in self.classes.items()
            },
            "passes": {
                name: {
                    "classes": list(item.classes),
                    "pre_run": item.pre_run,
                    "every_seconds": item.every_seconds,
                    "on": list(item.on),
                    "yield_to": list(item.yield_to),
                    "start_when_fresh": item.start_when_fresh,
                    "event_min_gap_seconds": item.event_min_gap_seconds,
                    "cpu_quota_percent": item.cpu_quota_percent,
                }
                for name, item in self.passes.items()
            },
        }


TUNING_KEYS = (
    "trim_min_age_seconds",
    "max_bytes",
    "budget_min_age_seconds",
    "budget_scan_seconds",
    "target",
)


def _tuning(klass: ClassConfig) -> dict[str, Any]:
    defaults = ClassConfig(klass.name, klass.kind)
    found: dict[str, Any] = {
        key: getattr(klass, key)
        for key in TUNING_KEYS
        if key in CLASS_KEYS[klass.kind] and getattr(klass, key) != getattr(defaults, key)
    }
    if "require" in CLASS_KEYS[klass.kind]:
        found["require"] = list(klass.require)
    return found


def default_path() -> Path:
    configured = os.environ.get(CONFIG_ENV)
    if configured:
        return Path(configured)
    return Path(platformdirs.user_config_dir("host-hygiene", appauthor=False)) / "host-hygiene.toml"


ALLOW_FORMS = (
    '{ exe = "/abs/path" }, { name = "x", root_parent = "y" } or '
    '{ name = "x", parent_exe = "/abs/path", started_within_seconds = N } or '
    '{ systemd_user_unit = "name.service" } (Linux only)'
)
ALLOW_STRING_KEYS = {"exe", "name", "root_parent", "parent_exe", "systemd_user_unit"}
START_WINDOW_LIMIT_SECONDS = 10


def _allow_entries(value: Any, check: Any, platform: str) -> tuple[AllowEntry, ...]:
    where = "[package] residency_unreadable_allow"
    if not isinstance(value, list):
        check.add(f"{where} must be a list of tables, each {ALLOW_FORMS}")
        return ()
    flavour = ntpath if platform == "windows" else posixpath
    entries = []
    for index, item in enumerate(value):
        at = f"{where}[{index}]"
        if not isinstance(item, dict):
            check.add(f"{at} must be a table, {ALLOW_FORMS}; a bare name is not accepted")
            continue
        keys = set(item)
        strings = [item[key] for key in keys & ALLOW_STRING_KEYS]
        if not all(isinstance(v, str) and v.strip() for v in strings):
            check.add(f"{at}: every name and path must be a non-empty string")
        elif keys == {"exe"}:
            if not flavour.isabs(item["exe"]):
                check.add(f"{at}: exe must be an absolute path")
            else:
                entries.append(AllowEntry(exe=os.path.normpath(item["exe"])))
        elif keys == {"systemd_user_unit"}:
            unit = item["systemd_user_unit"]
            if platform != "linux":
                check.add(f"{at}: the systemd_user_unit form is Linux only")
            elif "/" in unit or not unit.endswith(".service"):
                check.add(f"{at}: systemd_user_unit must name a .service unit, such as x.service")
            else:
                entries.append(AllowEntry(unit=unit))
        elif keys == {"name", "root_parent"}:
            if platform == "windows":
                check.add(f"{at}: the name and root_parent form is POSIX only")
            else:
                entries.append(AllowEntry(name=item["name"], root_parent=item["root_parent"]))
        elif keys == {"name", "parent_exe", "started_within_seconds"}:
            window = item["started_within_seconds"]
            if platform == "windows":
                check.add(f"{at}: the name and parent_exe form is POSIX only")
            elif not flavour.isabs(item["parent_exe"]):
                check.add(f"{at}: parent_exe must be an absolute path")
            elif not _number(window) or not 0 <= window <= START_WINDOW_LIMIT_SECONDS:
                check.add(
                    f"{at}: started_within_seconds must be a number from 0 to "
                    f"{START_WINDOW_LIMIT_SECONDS}"
                )
            else:
                entries.append(
                    AllowEntry(
                        name=item["name"],
                        parent_exe=os.path.normpath(item["parent_exe"]),
                        started_within_seconds=float(window),
                    )
                )
        else:
            check.add(f"{at} has keys {sorted(keys)}; it must be exactly {ALLOW_FORMS}")
    return tuple(entries)


def current_platform() -> str:
    if sys.platform == "win32":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _number(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int | float)


def _strings(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


class _Checker:
    def __init__(self) -> None:
        self.problems: list[str] = []

    def add(self, problem: str) -> None:
        self.problems.append(problem)

    def keys(self, table: object, allowed: set[str], where: str) -> dict[str, Any]:
        if not isinstance(table, dict):
            self.add(f"{where} must be a table")
            return {}
        for key in sorted(set(table) - allowed):
            hint = REPLACED_KEYS.get(key, "")
            self.add(f"{where}: unknown key {key!r}{hint}")
        return table

    def tables(self, value: object, where: str) -> list[dict[str, Any]]:
        if value is None:
            return []
        if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
            self.add(f"{where} must be an array of tables")
            return []
        return value


def _class_where(raw: dict[str, Any], where: str) -> str:
    return f"{where} {raw.get('name', '?')!r}"


def _check_class_keys(check: _Checker, raw: dict[str, Any], where: str, kind: object) -> None:
    allowed = CLASS_KEYS.get(kind) if isinstance(kind, str) else None
    if allowed is None:
        allowed = set().union(*CLASS_KEYS.values())
    check.keys(raw, allowed, _class_where(raw, where))


def _merge_overlay(
    check: _Checker, document: dict[str, Any], profile: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    profiles = document.get("profile", {})
    if not isinstance(profiles, dict) or profile not in profiles:
        check.add(f"profile {profile!r} is not defined")
        return document, {}
    overlay = check.keys(profiles[profile], PROFILE_KEYS, f"[profile.{profile}]")
    merged = dict(document)
    classes = [dict(item) for item in check.tables(document.get("class"), "[[class]]")]
    passes = [dict(item) for item in check.tables(document.get("pass"), "[[pass]]")]
    removed_classes = overlay.get("remove_classes", [])
    removed_passes = overlay.get("remove_passes", [])
    for key, value in (("remove_classes", removed_classes), ("remove_passes", removed_passes)):
        if not _strings(value):
            check.add(f"[profile.{profile}] {key} must list names")
    if _strings(removed_classes):
        classes = [c for c in classes if c.get("name") not in removed_classes]
        for item in passes:
            if _strings(item.get("classes")):
                item["classes"] = [c for c in item["classes"] if c not in removed_classes]
    if _strings(removed_passes):
        passes = [p for p in passes if p.get("name") not in removed_passes]
    by_name = {c.get("name"): c for c in classes}
    for raw in check.tables(overlay.get("class"), f"[[profile.{profile}.class]]"):
        existing = by_name.get(raw.get("name"))
        if existing is None:
            _check_class_keys(check, raw, f"[[profile.{profile}.class]]", raw.get("kind"))
            classes.append(dict(raw))
            by_name[raw.get("name")] = classes[-1]
            continue
        for key in sorted(PROOF_KEYS & set(raw)):
            where = f"[[profile.{profile}.class]] {raw.get('name')!r}"
            check.add(f"{where}: an overlay may not change {key!r}")
        _check_class_keys(check, raw, f"[[profile.{profile}.class]]", existing.get("kind"))
        existing.update({k: v for k, v in raw.items() if k not in PROOF_KEYS})
    pass_by_name = {p.get("name"): p for p in passes}
    for raw in check.tables(overlay.get("pass"), f"[[profile.{profile}.pass]]"):
        check.keys(raw, PASS_KEYS, f"[[profile.{profile}.pass]] {raw.get('name', '?')!r}")
        existing = pass_by_name.get(raw.get("name"))
        if existing is None:
            passes.append(dict(raw))
            pass_by_name[raw.get("name")] = passes[-1]
        else:
            existing.update(raw)
    if "pressure" in overlay:
        tuned = check.keys(
            overlay["pressure"], OVERLAY_PRESSURE_KEYS, f"[profile.{profile}.pressure]"
        )
        base = document.get("pressure", {})
        merged["pressure"] = {**(base if isinstance(base, dict) else {}), **tuned}
    if "memory" in overlay:
        tuned = check.keys(overlay["memory"], MEMORY_KEYS, f"[profile.{profile}.memory]")
        base = document.get("memory", {})
        merged["memory"] = {**(base if isinstance(base, dict) else {}), **tuned}
    merged["class"] = classes
    merged["pass"] = passes
    return merged, overlay


class _Expander:
    def __init__(self, check: _Checker, values: dict[str, str]) -> None:
        self.check = check
        self.values = values

    def __call__(self, text: str, where: str, *, keep: tuple[str, ...] = ()) -> str:
        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name in keep:
                return match.group(0)
            if name not in self.values:
                self.check.add(f"{where}: unknown placeholder {{{name}}}")
                return match.group(0)
            return self.values[name]

        return PLACEHOLDER.sub(replace, text)


def _package(
    check: _Checker, raw: dict[str, Any], overlay: dict[str, Any], expand: _Expander
) -> PackageConfig:
    table = check.keys(raw.get("package", {}), PACKAGE_KEYS, "[package]")
    apply = overlay.get("apply", table.get("apply", False))
    if not isinstance(apply, bool):
        check.add("apply must be true or false")
        apply = False
    state = table.get("state_dir", "auto")
    if not isinstance(state, str):
        check.add("[package] state_dir must be a string")
        state = "auto"
    if state == "auto":
        state_dir = Path(platformdirs.user_state_dir("host-hygiene", appauthor=False))
    else:
        state_dir = Path(expand(state, "[package] state_dir")).expanduser()
    budget = table.get("event_budget_seconds", DEFAULT_EVENT_BUDGET_SECONDS)
    if not _number(budget) or budget < 0:
        check.add("[package] event_budget_seconds must be a non-negative number (0 = no limit)")
        budget = DEFAULT_EVENT_BUDGET_SECONDS
    unit = table.get("work_unit_candidates", DEFAULT_WORK_UNIT_CANDIDATES)
    if isinstance(unit, bool) or not isinstance(unit, int) or unit <= 0:
        check.add("[package] work_unit_candidates must be a positive integer")
        unit = DEFAULT_WORK_UNIT_CANDIDATES
    lists = {}
    limit = table.get("manifest_limit", DEFAULT_MANIFEST_LIMIT)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        check.add("[package] manifest_limit must be a positive integer")
        limit = DEFAULT_MANIFEST_LIMIT
    grace = table.get("quarantine_grace_seconds", DEFAULT_QUARANTINE_GRACE_SECONDS)
    if not _number(grace) or grace < MIN_AGE_FLOOR_SECONDS:
        check.add(f"[package] quarantine_grace_seconds must be a number >= {MIN_AGE_FLOOR_SECONDS}")
        grace = DEFAULT_QUARANTINE_GRACE_SECONDS
    veto_batch = table.get("veto_batch", DEFAULT_VETO_BATCH)
    if isinstance(veto_batch, bool) or not isinstance(veto_batch, int) or veto_batch < 1:
        check.add("[package] veto_batch must be an integer >= 1")
        veto_batch = DEFAULT_VETO_BATCH
    veto_timeout = table.get("veto_timeout_seconds", DEFAULT_VETO_TIMEOUT_SECONDS)
    if not _number(veto_timeout) or not 0 < veto_timeout < math.inf:
        check.add("[package] veto_timeout_seconds must be a finite number > 0")
        veto_timeout = DEFAULT_VETO_TIMEOUT_SECONDS
    margin = table.get("unit_timeout_margin_seconds", DEFAULT_UNIT_TIMEOUT_MARGIN_SECONDS)
    if not _number(margin) or not 0 <= margin < math.inf:
        check.add("[package] unit_timeout_margin_seconds must be a finite number >= 0")
        margin = DEFAULT_UNIT_TIMEOUT_MARGIN_SECONDS
    privileged = table.get("privileged_residency_read", False)
    if not isinstance(privileged, bool):
        check.add("[package] privileged_residency_read must be true or false")
        privileged = False
    sizing = table.get("dry_run_size_seconds", DEFAULT_DRY_RUN_SIZE_SECONDS)
    if not _number(sizing) or not 0 < sizing < math.inf:
        check.add("[package] dry_run_size_seconds must be a finite number > 0")
        sizing = DEFAULT_DRY_RUN_SIZE_SECONDS
    for key in (
        "delete_veto",
        "pre_run",
        "signal_broker",
        "signal_keep_exe",
        "over_budget_notify",
    ):
        value = table.get(key, [])
        if not _strings(value):
            check.add(f"[package] {key} must be a list of strings")
            value = []
        lists[key] = tuple(expand(v, f"[package] {key}") for v in value)
    scheduler = table.get("scheduler", "native")
    if scheduler == "hook":
        check.add(
            '[package] scheduler = "hook" is selected only by a profile overlay with a reason'
        )
    reason = ""
    if "scheduler" in overlay:
        scheduler = overlay["scheduler"]
        reason = overlay.get("reason", "")
        if scheduler == "hook" and (not isinstance(reason, str) or not reason.strip()):
            check.add('a profile that sets scheduler = "hook" must give a non-empty reason')
    if scheduler not in SCHEDULERS:
        check.add(f"scheduler must be one of {', '.join(SCHEDULERS)}")
        scheduler = "native"
    return PackageConfig(
        apply=apply,
        state_dir=state_dir,
        event_budget_seconds=float(budget),
        delete_veto=lists["delete_veto"],
        scheduler=scheduler,
        scheduler_reason=reason if isinstance(reason, str) else "",
        pre_run=lists["pre_run"],
        signal_broker=lists["signal_broker"],
        signal_keep_exe=lists["signal_keep_exe"],
        over_budget_notify=lists["over_budget_notify"],
        manifest_limit=limit,
        quarantine_grace_seconds=float(grace),
        veto_batch=veto_batch,
        veto_timeout_seconds=float(veto_timeout),
        unit_timeout_margin_seconds=float(margin),
        dry_run_size_seconds=float(sizing),
        work_unit_candidates=unit,
        privileged_residency_read=privileged,
        residency_unreadable_allow=_allow_entries(
            table.get("residency_unreadable_allow", []),
            check,
            overlay.get("platform") or current_platform(),
        ),
    )


def _locations(
    check: _Checker, raw: object, where: str, allowed: set[str], expand: _Expander
) -> list[Location]:
    found = []
    seen = set()
    for item in check.tables(raw, where):
        check.keys(item, allowed, f"{where} {item.get('name', '?')!r}")
        name, path = item.get("name"), item.get("path")
        if not isinstance(name, str) or NAME.fullmatch(name) is None:
            check.add(f"{where}: name must match {NAME.pattern}")
            continue
        if name in seen:
            check.add(f"{where}: duplicate name {name!r}")
        seen.add(name)
        if not isinstance(path, str):
            check.add(f"{where} {name!r}: path must be a string")
            continue
        resolved = Path(expand(path, f"{where} {name!r}")).expanduser()
        if not resolved.is_absolute():
            check.add(f"{where} {name!r}: path must be absolute after expansion")
            continue
        found.append(Location(name, resolved))
    return found


def _pressure(check: _Checker, raw: object) -> Pressure:
    table = check.keys(raw if raw is not None else {}, PRESSURE_KEYS, "[pressure]")
    values = {}
    for key in PRESSURE_KEYS:
        if key in table:
            if not _number(table[key]):
                check.add(f"[pressure] {key} must be a number")
                continue
            values[key] = float(table[key])
    pressure = Pressure(**values)
    try:
        _ = pressure.band
    except ValueError as error:
        check.add(f"[pressure] {error}")
        return Pressure()
    return pressure


def _memory(check: _Checker, raw: object) -> Memory | None:
    if raw is None:
        return None
    table = check.keys(raw, MEMORY_KEYS, "[memory]")
    values: dict[str, Any] = {}
    for key in ("available_min_pct", "swap_max_pct"):
        if key in table:
            value = table[key]
            if not _number(value) or not 0 <= value <= 100:
                check.add(f"[memory] {key} must be a number from 0 to 100")
                continue
            values[key] = float(value)
    if "top_processes" in table:
        count = table["top_processes"]
        if isinstance(count, bool) or not isinstance(count, int) or count < 0:
            check.add("[memory] top_processes must be an integer of 0 or more")
        else:
            values["top_processes"] = count
    return Memory(**values)


def _gate(check: _Checker, raw: object, expand: _Expander) -> Gate:
    if raw is None:
        return Gate()
    table = check.keys(raw, GATE_KEYS, "[gate]")
    command = table.get("command", [])
    if not _strings(command):
        check.add("[gate] command must be a list of strings")
        command = []
    timeout = table.get("timeout_seconds", DEFAULT_GATE_TIMEOUT_SECONDS)
    if not _number(timeout) or not 0 < timeout < math.inf:
        check.add("[gate] timeout_seconds must be a finite number > 0")
        timeout = DEFAULT_GATE_TIMEOUT_SECONDS
    ceiling = table.get("max_defer_seconds", DEFAULT_GATE_MAX_DEFER_SECONDS)
    if not _number(ceiling) or not 0 < ceiling < math.inf:
        check.add("[gate] max_defer_seconds must be a finite number > 0")
        ceiling = DEFAULT_GATE_MAX_DEFER_SECONDS
    return Gate(tuple(expand(v, "[gate] command") for v in command), float(timeout), float(ceiling))


def _seconds(check: _Checker, raw: dict, key: str, default: float, where: str, *, zero: bool):
    value = raw.get(key, default)
    if not _number(value) or value < 0 or (value == 0 and not zero):
        check.add(f"{where}: {key} must be a {'non-negative' if zero else 'positive'} number")
        return default
    return float(value)


def _class(
    check: _Checker,
    raw: dict[str, Any],
    roots: set[str],
    volumes: set[str],
    expand: _Expander,
) -> ClassConfig | None:
    name, kind = raw.get("name"), raw.get("kind")
    where = f"[[class]] {name!r}"
    if not isinstance(name, str) or NAME.fullmatch(name) is None:
        check.add(f"[[class]]: name must match {NAME.pattern}")
        return None
    if kind not in KINDS:
        check.add(f"{where}: kind must be one of {', '.join(KINDS)}")
        return None
    check.keys(raw, CLASS_KEYS[kind], where)
    apply = raw.get("apply")
    if apply is not None and not isinstance(apply, bool):
        check.add(f"{where}: apply must be true or false")
        apply = None
    yields = raw.get("yields")
    if yields is not None and not isinstance(yields, bool):
        check.add(f"{where}: yields must be true or false")
        yields = None
    values: dict[str, Any] = {"name": name, "kind": kind, "apply": apply, "yields": yields}
    if kind in PATH_KINDS:
        named = raw.get("roots")
        if not _strings(named) or not named:
            check.add(f"{where}: roots must list at least one [[root]] name")
            named = []
        for root in named:
            if root not in roots:
                check.add(f"{where}: root {root!r} names no [[root]]")
        values["roots"] = tuple(named)
    if kind in ("owner-root", "owner-process"):
        values["grace_seconds"] = _seconds(check, raw, "grace_seconds", 60.0, where, zero=True)
    if kind == "owner-root":
        depth = raw.get("nested_depth", 0)
        if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
            check.add(f"{where}: nested_depth must be an integer of 0 or more")
            depth = 0
        values["nested_depth"] = depth
        bound = raw.get("nested_scan_max_entries", DEFAULT_NESTED_SCAN_MAX_ENTRIES)
        if isinstance(bound, bool) or not isinstance(bound, int) or bound <= 0:
            check.add(f"{where}: nested_scan_max_entries must be a positive integer")
            bound = DEFAULT_NESTED_SCAN_MAX_ENTRIES
        values["nested_scan_max_entries"] = bound
        values["nested_scan_seconds"] = _seconds(
            check, raw, "nested_scan_seconds", DEFAULT_NESTED_SCAN_SECONDS, where, zero=False
        )
        budget = raw.get("live_budget_bytes")
        if budget is not None and (
            isinstance(budget, bool) or not isinstance(budget, int) or budget <= 0
        ):
            check.add(f"{where}: live_budget_bytes must be a positive integer")
            budget = None
        values["live_budget_bytes"] = budget
        values["live_budget_scan_seconds"] = _seconds(
            check,
            raw,
            "live_budget_scan_seconds",
            DEFAULT_LIVE_BUDGET_SCAN_SECONDS,
            where,
            zero=False,
        )
        for key in ("chunk_entries", "chunk_max_per_pass"):
            count = raw.get(key)
            if count is not None and (
                isinstance(count, bool) or not isinstance(count, int) or count <= 0
            ):
                check.add(f"{where}: {key} must be a positive integer")
                count = None
            values[key] = count
    if kind == "owner-process":
        values["term_seconds"] = _seconds(check, raw, "term_seconds", 10.0, where, zero=False)
    if kind == "age-residue":
        for key in ("match", "exclude"):
            value = raw.get(key, [])
            if not _strings(value):
                check.add(f"{where}: {key} must be a list of glob strings")
                value = []
            values[key] = tuple(value)
        if not values["match"]:
            check.add(f"{where}: match must list at least one glob")
        require = raw.get("require", [])
        if not _strings(require) or not require:
            check.add(f"{where}: an age-residue class needs at least one require entry")
            require = []
        for entry in require:
            if entry not in REQUIREMENTS:
                check.add(f"{where}: require entry {entry!r} is not one of {REQUIREMENTS}")
        values["require"] = tuple(require)
        age = raw.get("min_age_seconds", DEFAULT_MIN_AGE_SECONDS)
        if not _number(age) or age < MIN_AGE_FLOOR_SECONDS:
            check.add(f"{where}: min_age_seconds must be at least {MIN_AGE_FLOOR_SECONDS}")
            age = DEFAULT_MIN_AGE_SECONDS
        values["min_age_seconds"] = float(age)
        values["trim_min_age_seconds"] = _age_floor(check, raw, "trim_min_age_seconds", where)
        budget = raw.get("max_bytes")
        if budget is not None and (
            isinstance(budget, bool) or not isinstance(budget, int) or budget < 1
        ):
            check.add(f"{where}: max_bytes must be a positive integer")
            budget = None
        values["max_bytes"] = budget
        floor = _age_floor(check, raw, "budget_min_age_seconds", where)
        if floor is None:
            floor = values["trim_min_age_seconds"] or values["min_age_seconds"]
        values["budget_min_age_seconds"] = floor
        values["budget_scan_seconds"] = _seconds(
            check, raw, "budget_scan_seconds", DEFAULT_BUDGET_SCAN_SECONDS, where, zero=False
        )
    if kind in COMMAND_KINDS:
        run = raw.get("run")
        if not _strings(run) or not run:
            check.add(f"{where}: run must be a non-empty argv list")
            run = []
        keep = RUNTIME_PLACEHOLDERS if kind == "tool-command" else ()
        values["run"] = tuple(expand(v, where, keep=keep) for v in run)
        if kind == "tool-command":
            volume = raw.get("volume")
            uses = {n for v in values["run"] for n in PLACEHOLDER.findall(v)}
            if volume is None and uses & set(RUNTIME_PLACEHOLDERS):
                check.add(f"{where}: run uses {{volume}} or {{shortfall_bytes}} with no volume key")
            elif volume is not None and volume not in volumes:
                check.add(f"{where}: volume {volume!r} names no [[volume]]")
            values["volume"] = volume if isinstance(volume, str) else None
            values["busy_output"] = _busy_output(check, raw.get("busy_output", []), where)
            target = raw.get("target", "act")
            if target not in TARGETS:
                check.add(f"{where}: target must be one of {', '.join(TARGETS)}")
                target = "act"
            elif target == "trim" and volume is None:
                check.add(f'{where}: target = "trim" needs a volume key naming a [[volume]]')
            values["target"] = target
        values["timeout_seconds"] = _seconds(
            check, raw, "timeout_seconds", 600.0, where, zero=False
        )
    return ClassConfig(**values)


def _age_floor(check: _Checker, raw: dict[str, Any], key: str, where: str) -> float | None:
    value = raw.get(key)
    if value is None:
        return None
    if not _number(value) or value < MIN_AGE_FLOOR_SECONDS:
        check.add(f"{where}: {key} must be at least {MIN_AGE_FLOOR_SECONDS}")
        return None
    return float(value)


def _busy_output(check: _Checker, value: object, where: str) -> tuple[str, ...]:
    if not _strings(value):
        check.add(f"{where}: busy_output must be a list of regular expressions")
        return ()
    for pattern in value:
        try:
            re.compile(pattern)
        except re.error as error:
            check.add(f"{where}: busy_output {pattern!r} is not a regular expression: {error}")
            return ()
    return tuple(value)


def _pass(check: _Checker, raw: dict[str, Any], classes: list[str]) -> PassConfig | None:
    name = raw.get("name")
    where = f"[[pass]] {name!r}"
    check.keys(raw, PASS_KEYS, where)
    if not isinstance(name, str) or NAME.fullmatch(name) is None:
        check.add(f"[[pass]]: name must match {NAME.pattern}")
        return None
    named = raw.get("classes")
    if not _strings(named) or not named:
        check.add(f"{where}: classes must list class names or '*'")
        named = []
    expanded: list[str] = []
    for item in named:
        if item == "*":
            expanded.extend(c for c in classes if c not in expanded)
        elif item not in classes:
            check.add(f"{where}: names unknown class {item!r}")
        elif item not in expanded:
            expanded.append(item)
    every = _seconds(check, raw, "every_seconds", 300.0, where, zero=False)
    events = raw.get("on", [])
    if not _strings(events) or not all(EVENT.fullmatch(e) for e in events):
        check.add(f"{where}: on must list event kind names")
        events = []
    budget = _seconds(check, raw, "time_budget_seconds", 300.0, where, zero=True)
    yields = raw.get("yield_to", [])
    if not _strings(yields):
        check.add(f"{where}: yield_to must list pass names")
        yields = []
    fresh = raw.get("start_when_fresh")
    if fresh is not None and not isinstance(fresh, bool):
        check.add(f"{where}: start_when_fresh must be true or false")
        fresh = None
    gap = _seconds(check, raw, "event_min_gap_seconds", 0.0, where, zero=True)
    quota = raw.get("cpu_quota_percent")
    if quota is not None and (isinstance(quota, bool) or not isinstance(quota, int) or quota <= 0):
        check.add(f"{where}: cpu_quota_percent must be a positive integer")
        quota = None
    return PassConfig(
        name,
        tuple(expanded),
        every,
        tuple(events),
        budget,
        tuple(yields),
        fresh,
        gap,
        quota,
        pre_run=raw.get("pre_run", True),
    )


def _check_pass_pre_run(check: _Checker, entries: Any, table: str) -> None:
    # Validate declarations before an overlay can replace or remove them.
    if not isinstance(entries, list):
        return
    for raw in entries:
        if isinstance(raw, dict) and not isinstance(raw.get("pre_run", True), bool):
            check.add(f"{table} {raw.get('name', '?')!r}: pre_run must be true or false")


def parse(document: dict[str, Any], *, source: Path | None, profile: str | None) -> Config:
    check = _Checker()
    check.keys(document, TOP_KEYS, "config")
    _check_pass_pre_run(check, document.get("pass"), "[[pass]]")
    profiles = document.get("profile", {})
    if not isinstance(profiles, dict):
        check.add("[profile] must be a table of profiles")
        profiles = {}
    for name, table in profiles.items():
        if isinstance(table, dict):
            _check_pass_pre_run(check, table.get("pass"), f"[[profile.{name}.pass]]")
            platform = table.get("platform")
            if platform not in PLATFORMS:
                check.add(f"[profile.{name}] platform must be one of {', '.join(PLATFORMS)}")
    overlay: dict[str, Any] = {}
    if profile is not None:
        document, overlay = _merge_overlay(check, document, profile)
    variables = document.get("vars", {})
    if not isinstance(variables, dict) or not all(isinstance(v, str) for v in variables.values()):
        check.add("[vars] must map names to strings")
        variables = {}
    values = {"tmp": owner.host_temp_dir(), "home": str(Path.home())}
    values.update({k: v for k, v in variables.items() if k not in ("tmp", "home", "state")})
    expand = _Expander(check, values)
    package = _package(check, document, overlay, expand)
    values["state"] = str(package.state_dir)
    volumes = _locations(check, document.get("volume"), "[[volume]]", VOLUME_KEYS, expand)
    roots = _locations(check, document.get("root"), "[[root]]", ROOT_KEYS, expand)
    root_names = {item.name for item in roots}
    pressure = _pressure(check, document.get("pressure"))
    memory = _memory(check, document.get("memory"))
    gate = _gate(check, document.get("gate"), expand)
    classes: dict[str, ClassConfig] = {}
    for raw in check.tables(document.get("class"), "[[class]]"):
        klass = _class(check, raw, root_names, {v.name for v in volumes}, expand)
        if klass is None:
            continue
        if klass.name in classes:
            check.add(f"[[class]]: duplicate name {klass.name!r}")
        classes[klass.name] = klass
    if not pressure.trim_enabled:
        for klass in classes.values():
            if klass.target == "trim":
                check.add(
                    f'[[class]] {klass.name!r}: target = "trim" needs [pressure] trim_pct '
                    "or trim_free_gib"
                )
    passes: dict[str, PassConfig] = {}
    for raw in check.tables(document.get("pass"), "[[pass]]"):
        item = _pass(check, raw, list(classes))
        if item is None:
            continue
        if item.name in passes:
            check.add(f"[[pass]]: duplicate name {item.name!r}")
        passes[item.name] = item
    for item in passes.values():
        for other in item.yield_to:
            if other == item.name or other not in passes:
                check.add(f"[[pass]] {item.name!r}: yield_to names unknown pass {other!r}")
    yielded_to = {other for item in passes.values() for other in item.yield_to}
    passes = {
        name: item
        if item.start_when_fresh is not None
        else dataclasses.replace(item, start_when_fresh=name not in yielded_to)
        for name, item in passes.items()
    }
    evented = {name for item in passes.values() if item.on for name in item.classes}
    terms = [
        classes[name].term_seconds
        for name in evented
        if name in classes and classes[name].kind == "owner-process"
    ]
    if (
        terms
        and package.event_budget_seconds
        and (package.event_budget_seconds < max(terms) + TERM_MARGIN_SECONDS)
    ):
        floor = max(terms) + TERM_MARGIN_SECONDS
        check.add(
            f"[package] event_budget_seconds ({package.event_budget_seconds:g}) must be at least "
            f"the largest owner-process term_seconds plus {TERM_MARGIN_SECONDS:g} ({floor:g})"
        )
    if check.problems:
        raise ConfigError(check.problems)
    return Config(
        source=source,
        package=package,
        volumes=tuple(volumes),
        pressure=pressure,
        roots={item.name: item for item in roots},
        classes=classes,
        passes=passes,
        profile=profile,
        platform=overlay.get("platform") if overlay else None,
        vars=dict(variables),
        memory=memory,
        gate=gate,
    )


def source_line(source: Path | None, name: str, key: str, value: str) -> int | None:
    """The line of *source* that holds *value* as a quoted string in the *key* list of the
    table named *name*, else the first line holding it, else None. A profile overlay's table
    of the same name is found when the base table's list does not hold the value."""
    if source is None:
        return None
    try:
        lines = source.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None
    quoted = (f'"{value}"', f"'{value}'")
    named = re.compile(rf"""^\s*name\s*=\s*["']{re.escape(name)}["']""")
    keyed = re.compile(rf"^\s*{re.escape(key)}\s*=")
    table = re.compile(r"^\s*\[")
    holding = [index for index, text in enumerate(lines) if any(q in text for q in quoted)]
    for start, text in enumerate(lines):
        if not named.match(text):
            continue
        listed = None
        for index in range(start + 1, len(lines)):
            if table.match(lines[index]) and listed is None:
                break
            if listed is None and keyed.match(lines[index]):
                listed = index
            if listed is not None:
                if any(q in lines[index] for q in quoted):
                    return index + 1
                if "]" in lines[index].split("#", 1)[0]:
                    break
    return holding[0] + 1 if holding else None


def load(path: Path | str | None = None, *, profile: str | None = None) -> Config:
    source = Path(path) if path is not None else default_path()
    try:
        document = tomllib.loads(source.read_text(encoding="utf-8"))
    except OSError as error:
        raise ConfigError([f"cannot read {source}: {type(error).__name__}"]) from None
    except tomllib.TOMLDecodeError as error:
        raise ConfigError([f"{source}: invalid TOML: {error}"]) from None
    return parse(document, source=source, profile=profile)
