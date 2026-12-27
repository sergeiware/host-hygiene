"""Freshness per pass from history: fresh, stale, never or failing, plus live owner roots."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from host_hygiene import history, owner, state
from host_hygiene.classes import IN_PROGRESS, chunk_progress_path
from host_hygiene.config import Config, PassConfig
from host_hygiene.delete import QUARANTINE_DIR
from host_hygiene.run import SKIPPED_GATE, YIELDED, read_gate

SUCCESS = frozenset({"completed", "partial-deferred", YIELDED})
FAILING_RUNS = 3
STALE_FACTOR = 2
ROOT_SIZE_FILE_LIMIT = 20000
STATUS_SIZE_BUDGET_S = 2.0


def _history_root(config: Config) -> Path:
    return config.package.state_dir / "history"


def _records(config: Config, name: str) -> list[dict]:
    return history.recent(f"pass-{name}", root=_history_root(config)).records


def _counted(records: list[dict]) -> list[dict]:
    return [
        r
        for r in records
        if r.get("targeted") is not True
        and (
            r.get("outcome") == "failing"
            or (r.get("outcome") in SUCCESS and r.get("event_deadline") is not True)
        )
    ]


def last_success(config: Config, name: str) -> float | None:
    records = _counted(_records(config, name))
    times = [float(r["ended"]) for r in records if r.get("outcome") in SUCCESS]
    return max(times, default=None)


def resuming(config: Config, name: str) -> bool:
    """Whether the pass's latest counted run stopped part-way and left a checkpoint, so the
    next run continues it at once instead of waiting out every_seconds."""
    records = [r for r in _records(config, name) if r.get("targeted") is not True]
    return bool(records) and records[-1].get("outcome") == IN_PROGRESS


def overdue(config: Config, item: PassConfig, now: float) -> bool:
    success = last_success(config, item.name)
    return success is None or now - success >= item.every_seconds or resuming(config, item.name)


def longest_run(config: Config, item: PassConfig) -> float:
    return (item.budget_span or 0.0) + config.package.unit_timeout_margin_seconds


def fresh_for_schedule(config: Config, item: PassConfig, now: float) -> bool:
    """Whether a scheduled run of *item* skips: the pass sets start_when_fresh = false and its
    last success ended less than every_seconds minus the longest a unit may run before it
    (time_budget_seconds plus unit_timeout_margin_seconds). The timer's own interval counts
    from the start of the last run, so that run's next interval tick always runs."""
    if item.start_when_fresh is not False:
        return False
    success = last_success(config, item.name)
    return success is not None and now - success < item.every_seconds - longest_run(config, item)


@dataclass(frozen=True)
class PassStatus:
    name: str
    verdict: str
    interval: float
    last_success: float | None
    last_run: float | None
    last_outcome: str | None
    residency_unknown: dict[str, Any] | None = None
    memory: dict[str, Any] | None = None

    def as_json(self) -> dict[str, Any]:
        return {
            "pass": self.name,
            "verdict": self.verdict,
            "interval": self.interval,
            "last_success": self.last_success,
            "last_run": self.last_run,
            "last_outcome": self.last_outcome,
            "residency_unknown": self.residency_unknown,
            "memory": self.memory,
        }


DEGRADED = "degraded-no-schedule"


@dataclass
class StatusReport:
    now: float
    backend: str = "native"
    installed_at: float | None = None
    passes: list[PassStatus] = field(default_factory=list)
    owner_roots: list[dict[str, Any]] = field(default_factory=list)
    quarantine: list[dict[str, Any]] = field(default_factory=list)
    chunking: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    state: str = "scheduled"
    gate: dict[str, Any] | None = None

    def _unhealthy(self, row: PassStatus) -> bool:
        if row.verdict in ("stale", "failing", "unknown"):
            return True
        if row.verdict == "never" and self.installed_at is not None:
            return self.now - self.installed_at > STALE_FACTOR * row.interval
        return False

    @property
    def exit_code(self) -> int:
        return 1 if self.problems or any(self._unhealthy(p) for p in self.passes) else 0

    def as_json(self) -> dict[str, Any]:
        return {
            "now": self.now,
            "ok": self.exit_code == 0,
            "backend": self.backend,
            "state": self.state,
            "installed_at": self.installed_at,
            "passes": [{**p.as_json(), "healthy": not self._unhealthy(p)} for p in self.passes],
            "owner_roots": self.owner_roots,
            "quarantine": self.quarantine,
            "chunking": self.chunking,
            "problems": self.problems,
            "gate": self.gate,
        }


def _made_progress(record: dict) -> bool:
    for row in record.get("classes") or ():
        if (
            int(row.get("reclaimed") or 0) > 0
            or int(row.get("quarantined") or 0) > 0
            or int(row.get("purged") or 0) > 0
            or int(row.get("bytes_freed") or 0) > 0
        ):
            return True
        for chunk in row.get("chunked") or ():
            if int(chunk.get("chunks_reclaimed") or 0) > 0:
                return True
    return False


def _verdict(records: list[dict], interval: float, longest: float, now: float) -> PassStatus:
    ran = _counted(records)
    successes = [float(r["ended"]) for r in ran if r.get("outcome") in SUCCESS]
    success = max(successes, default=None)
    gated = [
        float(r["ended"])
        for r in records
        if r.get("outcome") == SKIPPED_GATE and r.get("targeted") is not True
    ]
    progressed = [
        float(r["ended"])
        for r in records
        if r.get("outcome") == IN_PROGRESS and r.get("targeted") is not True and _made_progress(r)
    ]
    fresh = max([*successes, *gated, *progressed], default=None)
    last = records[-1] if records else None
    recent = ran[-FAILING_RUNS:]
    if len(recent) == FAILING_RUNS and all(r.get("outcome") == "failing" for r in recent):
        verdict = "failing"
    elif fresh is None:
        verdict = "never"
    elif now - fresh > STALE_FACTOR * interval + longest:
        verdict = "stale"
    else:
        verdict = "fresh"
    return PassStatus(
        "",
        verdict,
        interval,
        success,
        None if last is None else float(last.get("ended", last.get("started"))),
        None if last is None else last.get("outcome"),
    )


def _tree_bytes(path: Path, *, deadline: float | None = None) -> int | None:
    if deadline is not None and time.monotonic() >= deadline:
        return None
    total = 0
    count = 0
    for directory, _subdirs, files in os.walk(path, followlinks=False):
        if deadline is not None and time.monotonic() >= deadline:
            return None
        for name in files:
            count += 1
            if count > ROOT_SIZE_FILE_LIMIT:
                return None
            if deadline is not None and (count & 0xFF) == 0 and time.monotonic() >= deadline:
                return None
            try:
                total += os.lstat(os.path.join(directory, name)).st_size
            except OSError:
                continue
    return total


def _quarantine(config: Config, *, deadline: float | None = None) -> list[dict[str, Any]]:
    found = []
    for name, root in sorted(config.roots.items()):
        directory = Path(root.path) / QUARANTINE_DIR
        try:
            entries = list(os.scandir(directory))
        except OSError:
            continue
        if entries:
            found.append(
                {
                    "root": name,
                    "path": str(directory),
                    "entries": len(entries),
                    "bytes": _tree_bytes(directory, deadline=deadline),
                }
            )
    return found


def _owner_roots(config: Config, *, deadline: float | None = None) -> list[dict[str, Any]]:
    privileged = config.package.privileged_residency_read
    seen = set()
    found = []
    for klass in config.classes.values():
        if klass.kind != "owner-root":
            continue
        for root_name in klass.roots:
            root = config.roots[root_name].path
            if root in seen:
                continue
            seen.add(root)
            try:
                entries = list(os.scandir(root))
            except OSError:
                continue
            for entry in entries:
                record = owner.read_record(Path(entry.path))
                if record is None:
                    continue
                if deadline is not None and time.monotonic() >= deadline:
                    liveness_val = owner.Liveness.UNKNOWN.value
                    size_val = None
                else:
                    liveness_val = owner.liveness(record, privileged=privileged).value
                    size_val = _tree_bytes(Path(entry.path), deadline=deadline)
                found.append(
                    {
                        "path": entry.path,
                        "label": record.label,
                        "pid": record.pid,
                        "liveness": liveness_val,
                        "bytes": size_val,
                    }
                )
    found.sort(key=lambda r: -(r["bytes"] or 0))
    return found


def _chunking(config: Config) -> list[dict[str, Any]]:
    found = []
    for klass in config.classes.values():
        if klass.kind != "owner-root":
            continue
        progress = state.read_json(chunk_progress_path(config, klass.name)).value
        for path, row in sorted((progress if isinstance(progress, dict) else {}).items()):
            if isinstance(row, dict) and os.path.lexists(path):
                found.append({"class": klass.name, "path": path, **row})
    return found


STATE_FILES = ("owner-dead-since.json", "pressure-state.json", state.SCHEDULER_RECORD)


def _state_problems(config: Config) -> list[str]:
    problems = []
    directory = config.package.state_dir
    paths = [directory / name for name in STATE_FILES]
    paths.append(directory / "events" / state.DEFERRED_FILE)
    paths.extend(directory / "cursors" / f"{name}.json" for name in config.passes)
    for path in paths:
        expect = list if path.name == state.DEFERRED_FILE else dict
        found = state.read_json(path, expect=expect)
        if found.corrupt:
            problems.append(f"{path}: {found.problem}")
    return problems


def status(config: Config, now: float) -> StatusReport:
    record = state.scheduler_record(config.package.state_dir)
    installed = record.value.get("installed_at") if isinstance(record.value, dict) else None
    report = StatusReport(
        now,
        backend=state.backend(config),
        installed_at=float(installed) if isinstance(installed, int | float) else None,
    )
    report.problems.extend(_state_problems(config))
    if report.backend == "hook" and config.package.scheduler != "hook":
        report.state = DEGRADED
        report.problems.append(f"{DEGRADED}: the hook backend is a fallback, nothing is scheduled")
    for item in config.passes.values():
        read = history.recent(f"pass-{item.name}", root=_history_root(config))
        row = _verdict(read.records, item.every_seconds, longest_run(config, item), now)
        verdict = "unknown" if record.corrupt else row.verdict
        if read.malformed or read.error:
            verdict = "unknown"
            path = _history_root(config) / f"pass-{item.name}.jsonl"
            why = read.error or f"{read.malformed}-malformed-lines"
            report.problems.append(f"{path}: {why}")
        report.passes.append(
            PassStatus(
                item.name,
                verdict,
                row.interval,
                row.last_success,
                row.last_run,
                row.last_outcome,
                read.records[-1].get("residency_unknown") if read.records else None,
                read.records[-1].get("memory") if read.records else None,
            )
        )
    gate = read_gate(config)
    report.gate = None if gate is None else gate.as_json()
    if gate is None or not gate.defer:
        deadline = time.monotonic() + STATUS_SIZE_BUDGET_S
        report.owner_roots = _owner_roots(config, deadline=deadline)
        report.quarantine = _quarantine(config, deadline=deadline)
    report.chunking = _chunking(config)
    return report
