"""Pressure tiers per volume with hysteresis per dimension, and time-to-full from history."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Literal

from host_hygiene.measure import Reading

Dimension = Literal["bytes", "inodes", "quota"]
DIMENSIONS: tuple[Dimension, ...] = ("bytes", "inodes", "quota")
MAX_PCT = 100


class Tier(Enum):
    BELOW_WARN = "below_warn"
    TRIM = "trim"
    WARN = "warn"
    ACT = "act"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


_RANK = {
    Tier.BELOW_WARN: 0,
    Tier.TRIM: 1,
    Tier.WARN: 2,
    Tier.ACT: 3,
    Tier.CRITICAL: 4,
    Tier.UNKNOWN: 5,
}


@dataclass(frozen=True)
class Band:
    warn: float
    act: float
    critical: float
    act_exit: float
    critical_exit: float
    transition_seconds: float = 0.0
    trim: float | None = None

    def __post_init__(self) -> None:
        values = (
            self.warn,
            self.act,
            self.critical,
            self.act_exit,
            self.critical_exit,
            self.transition_seconds,
        )
        if any(isinstance(v, bool) or not isinstance(v, int | float) for v in values):
            raise ValueError("band values must be numbers")
        if not all(math.isfinite(v) for v in values):
            raise ValueError("band values must be finite")
        if not 0 <= self.warn < self.act < self.critical <= MAX_PCT:
            raise ValueError("warn_pct < act_pct < critical_pct must ascend within 0..100")
        if not self.act_exit < self.act or not self.critical_exit < self.critical:
            raise ValueError("each exit threshold must sit below its enter threshold")
        if self.transition_seconds < 0:
            raise ValueError("transition_seconds must be non-negative")
        if self.trim is not None and (
            isinstance(self.trim, bool)
            or not isinstance(self.trim, int | float)
            or not math.isfinite(self.trim)
            or not 0 <= self.trim < self.warn
        ):
            raise ValueError("trim_pct must be a number from 0 up to, not including, warn_pct")

    def enter(self, value: float) -> Tier:
        if value >= self.critical:
            return Tier.CRITICAL
        if value >= self.act:
            return Tier.ACT
        if value >= self.warn:
            return Tier.WARN
        if self.trim is not None and value >= self.trim:
            return Tier.TRIM
        return Tier.BELOW_WARN


def band_from_pressure(
    *,
    warn_pct: float,
    act_pct: float,
    critical_pct: float,
    exit_margin_pct: float,
    trim_pct: float | None = None,
) -> Band:
    return Band(
        warn_pct,
        act_pct,
        critical_pct,
        act_pct - exit_margin_pct,
        critical_pct - exit_margin_pct,
        trim=trim_pct,
    )


def used_pct(reading: Reading | None) -> float | None:
    """The highest measured dimension of a reading, or None when it could not be read."""
    if reading is None or reading.status != "ok":
        return None
    values = [reading.bytes_pct]
    values += [v for v in (reading.inodes_pct, reading.quota.pct) if v is not None]
    return max(values)


@dataclass(frozen=True)
class DimensionState:
    tier: Tier
    value: float | None
    below_exit_since: float | None = None


@dataclass(frozen=True)
class VolumeTierState:
    tier: Tier
    dimensions: Mapping[Dimension, DimensionState] = field(default_factory=dict)
    skipped: Mapping[Dimension, str] = field(default_factory=dict)

    @property
    def over_act(self) -> bool:
        return self.tier in (Tier.ACT, Tier.CRITICAL)

    @property
    def measured_over_act(self) -> bool:
        return any(
            state.tier in (Tier.ACT, Tier.CRITICAL)
            for name, state in self.dimensions.items()
            if name not in self.skipped
        )

    @property
    def acting(self) -> bool:
        return self.over_act or self.tier is Tier.UNKNOWN

    def as_json(self) -> dict[str, object]:
        return {
            "tier": self.tier.value,
            "dimensions": {
                name: {
                    "tier": state.tier.value,
                    "value": state.value,
                    "below_exit_since": state.below_exit_since,
                }
                for name, state in self.dimensions.items()
            },
            "skipped": dict(self.skipped),
        }

    @classmethod
    def from_json(cls, value: object) -> VolumeTierState | None:
        if not isinstance(value, Mapping):
            return None
        try:
            dimensions = {
                name: DimensionState(
                    Tier(state["tier"]), state.get("value"), state.get("below_exit_since")
                )
                for name, state in value.get("dimensions", {}).items()
                if name in DIMENSIONS
            }
            return cls(Tier(value["tier"]), dimensions, dict(value.get("skipped", {})))
        except (KeyError, ValueError, TypeError, AttributeError):
            return None


def _values(reading: Reading) -> tuple[dict[Dimension, float], dict[Dimension, str]]:
    values: dict[Dimension, float] = {"bytes": reading.bytes_pct}
    skipped: dict[Dimension, str] = {}
    if reading.inodes_pct is not None:
        values["inodes"] = reading.inodes_pct
    else:
        skipped["inodes"] = "unsupported"
    quota = reading.quota
    if quota.pct is not None:
        values["quota"] = quota.pct
    else:
        skipped["quota"] = quota.status if quota.status != "ok" else "no-limit"
    return values, skipped


def _step(previous: DimensionState | None, value: float, band: Band, now: float) -> DimensionState:
    tier = Tier.BELOW_WARN if previous is None else previous.tier
    since = None if previous is None else previous.below_exit_since
    if tier in (Tier.UNKNOWN, Tier.BELOW_WARN, Tier.TRIM, Tier.WARN):
        return DimensionState(band.enter(value), value)
    if tier is Tier.ACT:
        if value >= band.critical:
            return DimensionState(Tier.CRITICAL, value)
        if value >= band.act_exit:
            return DimensionState(Tier.ACT, value)
        since = now if since is None else since
        if now - since >= band.transition_seconds:
            return DimensionState(band.enter(value), value)
        return DimensionState(Tier.ACT, value, since)
    if value >= band.critical_exit:
        return DimensionState(Tier.CRITICAL, value)
    since = now if since is None else since
    if now - since >= band.transition_seconds:
        if value >= band.act_exit:
            return DimensionState(Tier.ACT, value)
        return DimensionState(band.enter(value), value)
    return DimensionState(Tier.CRITICAL, value, since)


def classify(
    reading: Reading,
    band: Band,
    previous: VolumeTierState | None,
    now: float,
    bytes_band: Band | None = None,
) -> VolumeTierState:
    if reading.status != "ok":
        unknown = {name: DimensionState(Tier.UNKNOWN, None) for name in DIMENSIONS}
        return VolumeTierState(Tier.UNKNOWN, unknown, {})
    values, skipped = _values(reading)
    before = {} if previous is None else previous.dimensions
    states = {
        name: _step(
            before.get(name),
            value,
            bytes_band if name == "bytes" and bytes_band is not None else band,
            now,
        )
        for name, value in values.items()
    }
    for name, why in skipped.items():
        held = before.get(name)
        if why == "unreadable" and held is not None and held.tier is not Tier.UNKNOWN:
            states[name] = held
    tier = max((state.tier for state in states.values()), key=_RANK.__getitem__)
    return VolumeTierState(tier, states, skipped)


def time_to_full_seconds(samples: Iterable[tuple[float, int, int]]) -> float | None:
    ordered = sorted(samples)
    if len(ordered) < 2:
        return None
    (t0, used0, _), (t1, used1, avail1) = ordered[0], ordered[-1]
    if t1 <= t0 or used1 <= used0:
        return None
    rate = (used1 - used0) / (t1 - t0)
    return avail1 / rate
