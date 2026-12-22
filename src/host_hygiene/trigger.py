"""The event entry: persist or coalesce one queue item, then run the passes it names in budget."""

from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from host_hygiene import classes, health, state
from host_hygiene.classes import IN_PROGRESS
from host_hygiene.config import Config
from host_hygiene.run import SKIPPED_GATE, PassResult, read_gate, record, run_pass
from host_hygiene.state import single_flight

SCHEMA = 1
LOCK_SECONDS = 1.5
MAX_CLAIM_ROUNDS = 3
KIND = re.compile(r"[a-z][a-z0-9-]{0,31}")
_SLUG = re.compile(r"[^a-z0-9-]+")

INSTALL = "install"
HOOK_DUE = "hook-due"
DEFERRED = "deferred"
FRESH_HELD = (INSTALL, DEFERRED)
SKIPPED_RECENT = "skipped-recent"
GAP_EXEMPT = frozenset(
    {INSTALL, DEFERRED, HOOK_DUE, "pressure", "low-disk", "memory-pressure", "manual"}
)

EXIT_OK = 0
EXIT_NOT_QUEUED = 1
EXIT_REFUSED = 2


@dataclass
class TriggerResult:
    status: str
    kind: str
    key: str = ""
    count: int = 0
    reason: str = ""
    passes: list[dict[str, Any]] = field(default_factory=list)

    @property
    def acknowledged(self) -> bool:
        return self.status in {"queued", "coalesced"}

    @property
    def exit_code(self) -> int:
        if self.acknowledged:
            return EXIT_OK
        if self.status == "unknown-kind":
            return EXIT_REFUSED
        return EXIT_NOT_QUEUED

    def as_json(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "kind": self.kind,
            "key": self.key,
            "count": self.count,
            "reason": self.reason,
            "passes": self.passes,
        }


def events_root(config: Config) -> Path:
    return config.package.state_dir / "events"


def item_name(kind: str, source: str) -> str:
    slug = _SLUG.sub("-", source.lower()).strip("-")[:40] or "none"
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:8]
    return f"{kind}.{slug}.{digest}.json"


def _fsync_dir(directory: Path) -> None:
    flag = getattr(os, "O_DIRECTORY", None)
    if flag is None:
        return
    descriptor = os.open(directory, os.O_RDONLY | flag)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_atomic(staging: Path, target: Path, value: dict) -> None:
    payload = json.dumps(value, sort_keys=True).encode("utf-8") + b"\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(staging, flags, 0o600)
    try:
        os.write(descriptor, payload)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    state.replace_file(staging, target)
    _fsync_dir(target.parent)


def _read_item(path: Path) -> dict | None:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        return None
    return value


def _dirs(root: Path) -> dict[str, Path]:
    dirs = {name: root / name for name in ("pending", "staging", "claimed", "done")}
    for directory in dirs.values():
        directory.mkdir(parents=True, exist_ok=True)
    return dirs


def _persist(
    kind: str,
    source: str,
    root: Path,
    instant: float,
    ready: float | None = None,
    *,
    targets: tuple[str, ...] | list[str] = (),
) -> TriggerResult:
    name = item_name(kind, source)
    dirs = _dirs(root)
    with single_flight(root / "queue.lock", wait_seconds=LOCK_SECONDS) as held:
        if not held:
            return TriggerResult("lock-timeout", kind, key=name, reason="lock")
        target = dirs["pending"] / name
        existing = _read_item(target) if target.exists() else None
        if existing is None:
            item = {
                "schema": SCHEMA,
                "kind": kind,
                "source": source,
                "first": instant,
                "last": instant,
                "count": 1,
            }
            if ready is not None:
                item["ready"] = ready
            status = "queued"
        else:
            item = {
                **existing,
                "first": min(float(existing.get("first", instant)), instant),
                "last": max(float(existing.get("last", instant)), instant),
                "count": int(existing.get("count", 1)) + 1,
            }
            readies = [r for r in (_ready(existing), ready) if r is not None]
            if readies:
                item["ready"] = max(readies)
            status = "coalesced"
        if targets:
            item["targets"] = sorted(set(targets) | _targets(item))
        _write_atomic(dirs["staging"] / name, target, item)
    return TriggerResult(status, kind, key=name, count=int(item["count"]))


def _ready(item: dict) -> float | None:
    value = item.get("ready")
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def _targets(item: dict) -> frozenset[str]:
    value = item.get("targets")
    if not isinstance(value, list):
        return frozenset()
    return frozenset(path for path in value if isinstance(path, str) and os.path.isabs(path))


def _longest_grace(config: Config) -> float:
    owners = classes.exit_owner_classes(config)
    return max((klass.grace_seconds for klass in owners), default=0.0)


def _wait_for_grace(items: list[dict], allowance: float) -> float:
    readies = [r for r in (_ready(item) for item in items) if r is not None]
    if not readies:
        return 0.0
    target = max(readies)
    tick = sum(time.get_clock_info(clock).resolution for clock in ("time", "monotonic"))
    started = time.monotonic()
    limit = started + allowance + tick
    while (now := time.time()) <= target and (left := limit - time.monotonic()) > 0:
        time.sleep(min(max(target - now, tick), left))
    return time.monotonic() - started


def _ready_by(path: Path, horizon: float) -> bool:
    if path.suffix != ".json":
        return False
    value = _read_item(path)
    ready = None if value is None else _ready(value)
    return ready is None or ready <= horizon


def _ready_pending(dirs: dict[str, Path], horizon: float) -> bool:
    return any(_ready_by(item, horizon) for item in dirs["pending"].iterdir())


def _claim(root: Path, dirs: dict[str, Path], horizon: float) -> list[dict]:
    claimed = []
    with single_flight(root / "queue.lock", wait_seconds=LOCK_SECONDS) as held:
        if not held:
            return claimed
        for item in sorted(dirs["pending"].iterdir()):
            if _ready_by(item, horizon):
                _move(item, dirs["claimed"] / item.name)
        for path in sorted(dirs["claimed"].iterdir()):
            value = _read_item(path)
            kind = value.get("kind") if value else None
            if not isinstance(kind, str) or KIND.fullmatch(kind) is None:
                kind = "malformed"
            if _move(path, dirs["done"] / f"{kind}.json") and value is not None:
                claimed.append(value)
    return claimed


def _move(source: Path, target: Path) -> bool:
    try:
        state.replace_file(source, target)
    except FileNotFoundError:
        return False
    return True


def _due(config: Config, kinds: set[str], ran: set[str], now: float) -> list[tuple[str, str]]:
    install = INSTALL in kinds
    deferred = [] if install else read_deferred(config)
    due = [
        (name, DEFERRED)
        for name in deferred
        if name in config.passes
        and not ("pressure" in kinds and "pressure" in config.passes[name].on)
    ]
    hook = state.backend(config) == "hook" and not install
    for item in config.passes.values():
        if item.name in ran or any(name == item.name for name, _ in due):
            continue
        matched = sorted(kinds & set(item.on))
        if matched:
            due.append((item.name, "pressure" if "pressure" in matched else matched[0]))
        elif hook and health.overdue(config, item, now):
            due.append((item.name, HOOK_DUE))
    return due


def deferred_path(config: Config) -> Path:
    return events_root(config) / state.DEFERRED_FILE


def read_deferred(config: Config) -> list[str]:
    value = state.read_json(deferred_path(config), expect=list).value or []
    return [name for name in value if isinstance(name, str)]


def _errname(error: OSError) -> str:
    return errno.errorcode.get(error.errno or 0, "io-error")


def _defer(config: Config, name: str, kind: str, reason: str = "slice-elapsed") -> None:
    pending = read_deferred(config)
    if name not in pending:
        state.write_json(deferred_path(config), [*pending, name])
    record(config, PassResult(name, IN_PROGRESS, kind, False, time.time(), reason=reason))


def _ran(config: Config, name: str) -> None:
    pending = read_deferred(config)
    if name in pending:
        state.write_json(deferred_path(config), [n for n in pending if n != name])


def _fresh(config: Config, name: str, kind: str) -> bool:
    """Whether an install event or a deferred rerun leaves *name* alone because the pass sets
    start_when_fresh = false and its last success is within its every_seconds."""
    item = config.passes[name]
    if kind not in FRESH_HELD or item.start_when_fresh is not False:
        return False
    return not health.overdue(config, item, time.time())


def _recent(config: Config, name: str, kind: str, now: float) -> float | None:
    """Seconds since *name* last succeeded when an exit-style event lands inside the pass's
    event_min_gap_seconds, so the walk is left to the run that just finished."""
    gap = config.passes[name].event_min_gap_seconds
    if gap <= 0 or kind in GAP_EXEMPT:
        return None
    success = health.last_success(config, name)
    if success is None or now - success >= gap:
        return None
    return now - success


def _run_due(
    config: Config,
    due: list[tuple[str, str]],
    ran: set[str],
    deadline: float | None,
    results: list,
    *,
    targets: frozenset[str] = frozenset(),
) -> bool:
    retry_pressure = False
    for name, kind in due:
        if name in ran:
            continue
        ran.add(name)
        if _fresh(config, name, kind):
            _ran(config, name)
            results.append({"pass": name, "outcome": "skipped-fresh", "trigger": kind})
            continue
        since = _recent(config, name, kind, time.time())
        targeted_only = (
            since is not None
            and bool(targets)
            and any(
                config.classes[klass].kind in classes.OWNER_KINDS
                for klass in config.passes[name].classes
            )
        )
        if since is not None and not targeted_only:
            gap = config.passes[name].event_min_gap_seconds
            reason = f"last success {since:.0f}s ago, inside the {gap:.0f}s event gap"
            record(
                config, PassResult(name, SKIPPED_RECENT, kind, False, time.time(), reason=reason)
            )
            results.append(
                {"pass": name, "outcome": SKIPPED_RECENT, "trigger": kind, "reason": reason}
            )
            continue
        if deadline is not None and time.monotonic() >= deadline:
            _defer(config, name, kind)
            results.append({"pass": name, "outcome": IN_PROGRESS, "trigger": kind})
            continue
        try:
            result = run_pass(
                config,
                name,
                trigger=kind,
                deadline=deadline,
                event_bound=kind != HOOK_DUE,
                targets=targets or None,
                targeted_only=targeted_only,
            )
        except OSError as error:
            reason = _errname(error)
            record(config, PassResult(name, "error", kind, False, time.time(), reason=reason))
            results.append({"pass": name, "outcome": "error", "trigger": kind, "reason": reason})
            for rest, rest_kind in due:
                if rest not in ran:
                    ran.add(rest)
                    _defer(config, rest, rest_kind, reason=f"drain-{reason}")
                    results.append({"pass": rest, "outcome": IN_PROGRESS, "trigger": rest_kind})
            raise
        if not targeted_only and result.outcome not in ("skipped-busy", SKIPPED_GATE):
            _ran(config, name)
        elif result.outcome == "skipped-busy" and kind == "pressure":
            now = time.time()
            retry = _persist(kind, f"retry:{name}", events_root(config), now, now + 1)
            if not retry.acknowledged:
                raise OSError(errno.EBUSY, "could not retain the busy pressure event")
            retry_pressure = True
        results.append({"pass": name, "outcome": result.outcome, "trigger": kind})
    return retry_pressure


def drain(
    config: Config,
    *,
    budget: float | None,
    now: float | None = None,
    results: list[dict[str, Any]] | None = None,
    wait: bool = True,
    skip: str | None = None,
) -> tuple[str, list]:
    root = events_root(config)
    dirs = _dirs(root)
    results = [] if results is None else results
    span = math.inf if budget is None else budget
    longest = min(_longest_grace(config), span) if wait else 0.0
    started = time.monotonic()
    ceiling = started + longest + span
    waited = 0.0
    deadline = started + span
    rounds = 0
    status = "worker-busy"
    while True:
        with single_flight(root / "worker.lock") as held:
            if not held:
                return status, results
            status = "drained"
            while rounds < MAX_CLAIM_ROUNDS and time.monotonic() < deadline:
                rounds += 1
                allowance = min(longest, ceiling - time.monotonic())
                items = _claim(root, dirs, time.time() + allowance)
                if not items:
                    break
                waited += _wait_for_grace(items, allowance)
                deadline = min(started + waited + span, ceiling)
                kinds = {item["kind"] for item in items if isinstance(item.get("kind"), str)}
                # A scheduled pass cannot stand in for a pressure event: it may be
                # busy or held by pre_run, which pressure deliberately bypasses.
                pressure_for_skip = (
                    skip is not None
                    and skip in config.passes
                    and "pressure" in kinds
                    and "pressure" in config.passes[skip].on
                )
                ran: set[str] = set() if skip is None or pressure_for_skip else {skip}
                due = _due(config, kinds, ran, time.time() if now is None else now)
                targets = frozenset(path for item in items for path in _targets(item))
                target_args = {"targets": targets} if targets else {}
                if _run_due(
                    config, due, ran, None if budget is None else deadline, results, **target_args
                ):
                    return status, results
        if rounds >= MAX_CLAIM_ROUNDS or time.monotonic() >= deadline:
            return status, results
        if not _ready_pending(dirs, time.time() + min(longest, ceiling - time.monotonic())):
            return status, results


def drain_ready(config: Config, *, skip: str | None = None) -> dict[str, Any]:
    passes: list[dict[str, Any]] = []
    budget = config.package.event_span
    try:
        status, _ = drain(config, budget=budget, results=passes, wait=False, skip=skip)
    except OSError as error:
        return {"status": "partial", "reason": f"drain-{_errname(error)}", "passes": passes}
    return {"status": status, "reason": "", "passes": passes}


def run_deferred(config: Config, *, skip: str | None = None) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    names = [n for n in read_deferred(config) if n in config.passes and n != skip]
    if skip is not None:
        _ran(config, skip)
    span = config.package.event_span
    deadline = None if span is None else time.monotonic() + span
    _run_due(config, [(n, DEFERRED) for n in names], set(), deadline, results)
    return results


def _recent_fast_skip(config: Config, kind: str, now: float) -> list[dict[str, Any]] | None:
    matching = [item.name for item in config.passes.values() if kind in item.on]
    if not matching:
        return None
    skipped: list[dict[str, Any]] = []
    for name in matching:
        since = _recent(config, name, kind, now)
        if since is None:
            return None
        gap = config.passes[name].event_min_gap_seconds
        reason = f"last success {since:.0f}s ago, inside the {gap:.0f}s event gap"
        skipped.append({"pass": name, "outcome": SKIPPED_RECENT, "trigger": kind, "reason": reason})
    for row in skipped:
        record(
            config, PassResult(row["pass"], SKIPPED_RECENT, kind, False, now, reason=row["reason"])
        )
    return skipped


def on_event(
    kind: str,
    *,
    config: Config,
    path: str | None = None,
    pid: int | None = None,
    source: str | None = None,
    now: float | None = None,
) -> TriggerResult:
    if KIND.fullmatch(kind or "") is None or kind not in config.event_kinds:
        return TriggerResult("unknown-kind", kind, reason="kind")
    origin = source or path or (f"pid:{pid}" if pid is not None else "none")
    instant = time.time() if now is None else now
    gate = read_gate(config)
    gated = gate is not None and gate.defer
    try:
        ready, targets = (
            (None, [])
            if gated
            else classes.record_exit_targets(config, kind=kind, pid=pid, path=path, instant=instant)
        )
        if (
            not gated
            and (pid is not None or path is not None)
            and not targets
            and (skipped := _recent_fast_skip(config, kind, instant)) is not None
        ):
            return TriggerResult("queued", kind, reason="skipped-no-targets", passes=skipped)
        result = _persist(kind, origin, events_root(config), instant, ready, targets=targets)
    except OSError as error:
        return TriggerResult("persist-failed", kind, reason=_errname(error))
    if gated:
        result.reason = SKIPPED_GATE
    if gated or not result.acknowledged:
        return result
    try:
        budget = config.package.event_span
        state, result.passes = drain(config, budget=budget, now=now, results=result.passes)
    except OSError as error:
        result.status = "partial"
        result.reason = f"drain-{_errname(error)}"
        return result
    result.reason = state
    return result
