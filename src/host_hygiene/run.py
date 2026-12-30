"""One pass: single-flight lock, pre_run, measure, classes, proofs, reclaim, history."""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from host_hygiene import delete, history, measure, owner, policy, process, state
from host_hygiene import proof as _proof
from host_hygiene.classes import (
    DEAD_SINCE_KEEP_SECONDS,
    EVENT_DEADLINE,
    IN_PROGRESS,
    OWNER_KINDS,
    PASS_DEADLINE,
    AgeResidueClass,
    ClassReport,
    DeadSince,
    OwnerProcessClass,
    OwnerRootChunks,
    OwnerRootClass,
    QuarantinePurge,
    RunContext,
    build,
    chunk_paths,
    chunk_progress_path,
    entries_left,
)
from host_hygiene.config import ClassConfig, Config
from host_hygiene.proof import (
    CUT_SHORT,
    OVER_LIMIT,
    Candidate,
    Outcome,
    ProofResult,
    Unbound,
    Visibility,
    bind,
    refused,
    under_visibility,
)
from host_hygiene.state import single_flight

HELD_EXIT = 75
LOCK_WAIT_SECONDS = 1.0
PRE_RUN_TIMEOUT_SECONDS = 300.0
PRESSURE_STATE_FILE = "pressure-state.json"
HISTORY_WINDOW_SECONDS = 3600
CUT_SHORT_DETAIL = "proof cut short by the pass budget on an earlier pass"
PURGE_KINDS = ("owner-root", "age-residue")
NOTIFY_TIMEOUT_SECONDS = 120.0
MEMORY_EVENT = "memory-pressure"
OVER_LIMIT_DIR = "over-limit"
SKIPPED_GATE = "skipped-gate"
YIELDED = "yielded"


def history_root(config: Config) -> Path:
    return config.package.state_dir / "history"


def mechanism(pass_name: str) -> str:
    return f"pass-{pass_name}"


@dataclass
class PassResult:
    pass_name: str
    outcome: str
    trigger: str
    dry_run: bool
    started: float
    ended: float = 0.0
    reason: str = ""
    classes: list[dict[str, Any]] = field(default_factory=list)
    volumes: list[dict[str, Any]] = field(default_factory=list)
    visibility: dict[str, Any] | None = None
    pressure: bool = False
    residency_unknown: dict[str, Any] | None = None
    event_deadline: bool = False
    over_budget_notice: dict[str, Any] | None = None
    memory: dict[str, Any] | None = None
    gate: dict[str, Any] | None = None
    targeted: bool = False

    @property
    def exit_code(self) -> int:
        return 1 if self.outcome == "failing" else 0

    @property
    def remaining(self) -> int:
        """Work a cut left for the next run: the candidates a class did not reach, and one for
        each class that stopped or never started without counting any."""
        return sum(
            max(1, int(row.get("deferred") or 0))
            for row in self.classes
            if row.get("status") == IN_PROGRESS
        )

    def as_json(self) -> dict[str, Any]:
        return {
            "pass": self.pass_name,
            "outcome": self.outcome,
            "trigger": self.trigger,
            "dry_run": self.dry_run,
            "started": self.started,
            "ended": self.ended,
            "reason": self.reason,
            "remaining": self.remaining,
            "classes": self.classes,
            "volumes": self.volumes,
            "visibility": self.visibility,
            "pressure": self.pressure,
            "residency_unknown": self.residency_unknown,
            "event_deadline": self.event_deadline,
            "over_budget_notice": self.over_budget_notice,
            "memory": self.memory,
            "gate": self.gate,
            **({"targeted": True} if self.targeted else {}),
        }

    @property
    def memory_pressure(self) -> bool:
        return bool(self.memory and self.memory.get("pressure"))


def _load_pressure_state(config: Config) -> dict[str, Any]:
    return state.read_json(config.package.state_dir / PRESSURE_STATE_FILE).value or {}


def _save_pressure_state(config: Config, value: dict[str, Any]) -> None:
    state.write_json(config.package.state_dir / PRESSURE_STATE_FILE, value)


def _all_samples(config: Config, now: float) -> dict[str, list[tuple[float, int, int]]]:
    by_path: dict[str, list[tuple[float, int, int]]] = {}
    since = now - HISTORY_WINDOW_SECONDS
    root = history_root(config)
    for name in config.passes:
        records = history.recent(mechanism(name), root=root, since=since).records
        for record in records:
            ended = float(record["ended"])
            for volume in record.get("volumes", []):
                if volume.get("status") == "ok":
                    by_path.setdefault(volume.get("path"), []).append(
                        (ended, volume["bytes_used"], volume["bytes_avail"])
                    )
    return by_path


def _samples(config: Config, path: str, now: float) -> list[tuple[float, int, int]]:
    return _all_samples(config, now).get(path, [])


@dataclass(frozen=True)
class GateRead:
    defer: bool
    exit_code: int | None
    reason: str
    verdict: str | None
    hold: str | None
    overridden: bool = False
    override: str = ""

    def as_json(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def _gate_fields(stdout: str) -> dict[str, str]:
    try:
        value = json.loads(stdout)
    except ValueError:
        return {}
    if not isinstance(value, dict):
        return {}
    return {key: value[key] for key in ("verdict", "hold") if isinstance(value.get(key), str)}


def _storage_critical(config: Config, now: float) -> bool:
    previous = _load_pressure_state(config)
    for volume in config.volumes:
        reading = measure.read(volume.path)
        tier = policy.classify(
            reading,
            config.pressure.band,
            policy.VolumeTierState.from_json(previous.get(volume.name)),
            now,
            config.pressure.bytes_band(reading),
        )
        if tier.tier is policy.Tier.CRITICAL:
            return True
    return False


def _deferring_since(config: Config, pass_name: str) -> float | None:
    """When the pass's current run of skipped-gate records began: the first skipped-gate run
    after the last run that was not skipped, or None when the pass is not deferring."""
    since = None
    for record in history.recent(mechanism(pass_name), root=history_root(config)).records:
        outcome = str(record.get("outcome", ""))
        if not outcome.startswith("skipped-"):
            since = None
        elif outcome == SKIPPED_GATE and since is None:
            since = float(record.get("started") or record.get("ended") or 0)
    return since


def _past_ceiling(config: Config, pass_name: str | None, now: float) -> bool:
    if pass_name is None:
        return False
    since = _deferring_since(config, pass_name)
    return since is not None and now - since >= config.gate.max_defer_seconds


def read_gate(config: Config, pass_name: str | None = None) -> GateRead | None:
    """Run the [gate] command. With *pass_name*, a defer is overridden once that pass has been
    skipped by the gate for max_defer_seconds, so a gate that holds or times out on every run
    delays a pass but never starves it."""
    if not config.gate.command:
        return None
    result = process.run_command(config.gate.command, timeout=config.gate.timeout_seconds)
    code = result.returncode
    fields = _gate_fields(result.stdout)
    read = GateRead(
        code != 0,
        code,
        "" if code == 0 else result.reason or f"gate-exit-{code}",
        fields.get("verdict"),
        fields.get("hold"),
    )
    now = time.time()
    if read.defer and _storage_critical(config, now):
        read = dataclasses.replace(read, defer=False, overridden=True, override="critical-tier")
    elif read.defer and _past_ceiling(config, pass_name, now):
        read = dataclasses.replace(read, defer=False, overridden=True, override="defer-ceiling")
    if read.defer or read.overridden:
        action = {
            "critical-tier": "overridden at the critical tier",
            "defer-ceiling": "overridden at the defer ceiling",
        }.get(read.override, "deferred")
        print(
            f"host-hygiene: gate {action}: exit={code} reason={read.reason}"
            f" verdict={read.verdict} hold={read.hold}",
            file=sys.stderr,
        )
    return read


@dataclass
class Measured:
    readings: dict[str, measure.Reading]
    rows: list[dict]
    pressured: bool
    measured_pressure: bool
    memory: dict[str, Any] | None = None


def _measure(config: Config, now: float) -> Measured:
    readings = {}
    rows = []
    pressured = False
    measured_pressure = False
    previous = _load_pressure_state(config)
    state = {}
    trim_exit = {
        key: value
        for key, value in (
            ("trim_exit_pct", config.pressure.trim_exit_pct),
            ("trim_exit_free_gib", config.pressure.trim_exit_free_gib),
        )
        if value is not None
    }
    samples_by_path = _all_samples(config, now)
    for volume in config.volumes:
        reading = measure.read(volume.path)
        readings[volume.name] = reading
        tier = policy.classify(
            reading,
            config.pressure.band,
            policy.VolumeTierState.from_json(previous.get(volume.name)),
            now,
            config.pressure.bytes_band(reading),
        )
        state[volume.name] = tier.as_json()
        samples = list(samples_by_path.get(reading.path, ()))
        if reading.status == "ok":
            samples.append((now, reading.bytes_used, reading.bytes_avail))
        ttf = policy.time_to_full_seconds(samples)
        filling = ttf is not None and ttf < config.pressure.time_to_full_minutes * 60
        pressured = pressured or tier.acting or filling
        measured_pressure = measured_pressure or tier.measured_over_act or filling
        rows.append(
            {
                "name": volume.name,
                **reading.as_json(),
                "tier": tier.tier.value,
                "time_to_full_seconds": ttf,
                **trim_exit,
            }
        )
    _save_pressure_state(config, state)
    return Measured(readings, rows, pressured, measured_pressure, _memory(config))


def _memory(config: Config) -> dict[str, Any] | None:
    """The pass's memory reading, with ``pressure`` set when available memory is below its
    floor or used swap above its ceiling. An unknown reading is never pressure."""
    limits = config.memory
    if limits is None:
        return None
    reading = measure.read_memory(limits.top_processes)
    pressure = reading.status == "ok" and (
        reading.available_pct < limits.available_min_pct or reading.swap_pct > limits.swap_max_pct
    )
    return {**reading.as_json(), "pressure": pressure}


@dataclass
class Cursor:
    class_index: int = 0
    after: str | None = None
    problem: str = ""
    frozen: bool = False


def cursor_path(config: Config, pass_name: str) -> Path:
    return config.package.state_dir / "cursors" / f"{pass_name}.json"


def load_cursor(config: Config, pass_name: str) -> Cursor:
    found = state.read_json(cursor_path(config, pass_name))
    if found.corrupt:
        return Cursor(problem=found.problem)
    value = found.value or {}
    index, after = value.get("class_index", 0), value.get("after")
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        return Cursor(problem="malformed")
    if after is not None and not isinstance(after, str):
        return Cursor(problem="malformed")
    return Cursor(index, after)


def _deferred(ctx: RunContext, report: ClassReport, remaining: int) -> None:
    report.status = IN_PROGRESS
    report.deferred += remaining


def _done_prefix(ordered: list[str], done: set[str], after: str | None) -> str | None:
    last = after
    for path in ordered:
        if path not in done:
            break
        last = path
    return last


def _path_class(
    engine: AgeResidueClass | OwnerRootClass | QuarantinePurge,
    ctx: RunContext,
    report: ClassReport,
    apply: bool,
    after: str | None,
    memory: OverLimitMemory | None = None,
    *,
    targets: frozenset[str] | None = None,
    priority_targets: frozenset[str] | None = None,
) -> str | None:
    if priority_targets and isinstance(engine, OwnerRootClass):
        matched = sorted(
            engine.candidates(ctx, targets=priority_targets), key=lambda c: str(c.path)
        )
        saved, ctx.checkpoint = ctx.checkpoint, None
        try:
            _walk_paths(engine, ctx, report, apply, matched, None, memory)
        finally:
            ctx.checkpoint = saved
        if report.status == IN_PROGRESS:
            return after
    candidates = (
        engine.candidates(ctx, targets=targets)
        if targets is not None and isinstance(engine, OwnerRootClass)
        else engine.candidates(ctx)
    )
    found_all = sorted(
        (
            candidate
            for candidate in candidates
            if (after is None or str(candidate.path) > after)
            and (
                not priority_targets
                or os.path.normcase(str(candidate.path)) not in priority_targets
            )
        ),
        key=lambda c: str(c.path),
    )
    return _walk_paths(engine, ctx, report, apply, found_all, after, memory)


def _walk_paths(
    engine: AgeResidueClass | OwnerRootClass | QuarantinePurge,
    ctx: RunContext,
    report: ClassReport,
    apply: bool,
    found_all: list[Candidate],
    after: str | None,
    memory: OverLimitMemory | None,
) -> str | None:
    if ctx.expired():
        _deferred(ctx, report, len(found_all))
        return after
    package = ctx.config.package
    unit = max(1, package.work_unit_candidates, package.veto_batch if package.delete_veto else 1)
    for low in range(0, len(found_all), unit):
        window = found_all[low : low + unit]
        resume = _walk_window(engine, ctx, report, apply, window, after, memory)
        if report.status == IN_PROGRESS:
            report.deferred += len(found_all) - low - len(window)
            return resume
        after = str(window[-1].path)
        if ctx.checkpoint is not None and low + unit < len(found_all):
            ctx.checkpoint(after)
    return None


def _walk_window(
    engine: AgeResidueClass | OwnerRootClass | QuarantinePurge,
    ctx: RunContext,
    report: ClassReport,
    apply: bool,
    found_all: list[Candidate],
    after: str | None,
    memory: OverLimitMemory | None,
) -> str | None:
    """Prove, then reclaim, one work unit of candidates. A unit reclaims before the next is
    proved, so a slow host frees space from the first unit on and the caller checkpoints
    between units."""
    ordered = [str(c.path) for c in found_all]
    done: set[str] = set()
    proved = []
    chunked: list[Candidate] = []
    for position, found in enumerate(found_all):
        if ctx.expired():
            _deferred(ctx, report, len(found_all) - position)
            return _done_prefix(ordered, done, after)
        candidate, proof = _bound_proof(engine, ctx, found, memory)
        if _cut_short(ctx, proof):
            _cut(ctx, report, str(found.path), proof, len(found_all) - position)
            return _done_prefix(ordered, done, after)
        if proof.proved:
            proved.append(candidate)
            continue
        if isinstance(engine, OwnerRootClass):
            refusal = engine.chunk_refusal(found, proof, ctx)
            if refusal is None:
                if memory is not None and proof.reason != CUT_SHORT:
                    memory.forget(str(found.path))
                chunked.append(found)
                continue
            proof = refusal
        elif _skip_cut(report, memory, str(found.path), proof):
            done.add(str(found.path))
            continue
        report.record(Outcome(str(found.path), proof, "kept"))
        done.add(str(found.path))
        if isinstance(engine, OwnerRootClass) and not ctx.dry_run:
            _clear_chunk_progress(ctx, engine.name, str(found.path))
        if (
            candidate is not None
            and report.over_budget is not None
            and (proof.stage, proof.reason) == ("owner", "alive")
        ):
            found_over = engine.over_budget(candidate, ctx)
            if found_over is not None:
                report.over_budget.append(found_over)
    judged = _Judged(ctx, proved, _path_of)
    for candidate, refusal in judged:
        done.add(str(candidate.path))
        if refusal is not None:
            report.record(Outcome(str(candidate.path), refusal, "kept"))
            continue
        report.record(_reclaim_one(engine, ctx, candidate, apply, memory))
    if judged.stopped_at is not None:
        _deferred(ctx, report, len(proved) + len(chunked) - judged.stopped_at)
        return _done_prefix(ordered, done, after)
    if chunked:
        finished = _chunk_roots(engine, ctx, report, apply, chunked)
        done.update(finished)
        if memory is not None:
            held = {row["path"] for row in report.chunked or [] if row["chunks_kept"]}
            for path in set(finished) - held:
                memory.forget(path)
        if len(finished) < len(chunked):
            _deferred(ctx, report, len(chunked) - len(finished))
            return _done_prefix(ordered, done, after)
    return None


def _chunk_roots(
    engine: OwnerRootClass,
    ctx: RunContext,
    report: ClassReport,
    apply: bool,
    roots: list[Candidate],
) -> list[str]:
    limit = engine.chunk_entries(ctx)
    package = ctx.config.package
    max_members = package.veto_batch if package.delete_veto else None
    cap = engine.klass.chunk_max_per_pass
    previous = report.chunked or []
    taken = sum(row["chunks_reclaimed"] + row["chunks_kept"] for row in previous)
    finished: list[str] = []
    rows = []
    for found in sorted(roots, key=lambda c: (-len(c.path.parts), str(c.path))):
        chunks = OwnerRootChunks(engine, found.path)
        row = {"path": str(found.path), "chunks_reclaimed": 0, "chunks_kept": 0}
        rows.append(row)
        cut = False
        for paths in chunk_paths(found.path, limit, ctx.deadline, max_members=max_members):
            if ctx.expired() or (cap is not None and taken >= cap):
                break
            taken += 1
            members = [Candidate(path, found.root, engine.name) for path in paths]
            outcome = _chunk_one(chunks, ctx, apply, members, limit)
            if outcome is None:
                cut = True
                break
            report.record(outcome)
            row["chunks_kept" if outcome.action in ("kept", "error") else "chunks_reclaimed"] += 1
        row["entries_left"] = entries_left(found.path, ctx.deadline)
        if cut or ctx.expired():
            break
        finished.append(str(found.path))
    report.chunked = previous + rows
    if not ctx.dry_run:
        _save_chunk_progress(ctx, engine.name, rows)
    return finished


def _chunk_one(
    chunks: OwnerRootChunks, ctx: RunContext, apply: bool, found: list[Candidate], limit: int
) -> Outcome | None:
    target = str(found[0].path)
    members, proof = _bound_group(chunks, ctx, found, limit)
    if _cut_short(ctx, proof):
        return None
    if members is None or not proof.proved:
        return Outcome(target, proof, "kept")
    judged = _Judged(ctx, members, _path_of)
    for _, refusal in judged:
        if refusal is not None:
            return Outcome(target, refusal, "kept")
    if judged.stopped_at is not None:
        return None

    def reprove(paths: list[Path]) -> ProofResult:
        return under_visibility(chunks.prove(members, ctx, paths=paths), ctx.visibility)

    return delete.reclaim_group(members, reprove, apply=apply)


def _bound_group(
    chunks: OwnerRootChunks, ctx: RunContext, found: list[Candidate], limit: int
) -> tuple[list[Candidate] | None, ProofResult]:
    members: list[Candidate] = []
    manifest: set[_proof.Identity] = set()
    for member in found:
        bound = bind(member, limit=limit, deadline=ctx.deadline)
        if isinstance(bound, Unbound):
            return None, dataclasses.replace(refused("manifest", bound.reason), detail=bound.detail)
        manifest |= bound.manifest
        if len(manifest) > limit:
            return None, dataclasses.replace(
                refused("manifest", OVER_LIMIT), detail=_proof.over_limit_detail("manifest", limit)
            )
        members.append(bound)
    proof = chunks.prove(members, ctx, snapshot=ctx.snapshot())
    return members, under_visibility(proof, ctx.visibility)


def _clear_chunk_progress(ctx: RunContext, name: str, root_path: str) -> None:
    path = chunk_progress_path(ctx.config, name)
    found = state.read_json(path).value
    if not isinstance(found, dict) or root_path not in found:
        return
    progress = {
        key: value for key, value in found.items() if key != root_path and os.path.lexists(key)
    }
    state.write_json(path, progress)


def _save_chunk_progress(ctx: RunContext, name: str, rows: list[dict[str, Any]]) -> None:
    path = chunk_progress_path(ctx.config, name)
    found = state.read_json(path).value
    progress = {
        key: value
        for key, value in (found if isinstance(found, dict) else {}).items()
        if os.path.lexists(key)
    }
    for row in rows:
        if os.path.lexists(row["path"]):
            progress[row["path"]] = {**{k: v for k, v in row.items() if k != "path"}, "at": ctx.now}
        else:
            progress.pop(row["path"], None)
    state.write_json(path, progress)


def _path_of(candidate: Candidate) -> str:
    return str(candidate.path)


class _Judged:
    """Yield each item with its veto refusal, judging at most ``veto_batch`` paths per call.

    A batch is formed, and judged, only once every item before it has been yielded, so the
    caller reclaims a batch before the next veto call starts. ``settled`` is asked about each
    item as its batch forms: an item it already keeps is yielded with that refusal and never
    sent to the veto. Once the pass deadline passes no further batch is judged, and
    ``stopped_at`` is the position of the first item not yielded.
    """

    def __init__(
        self,
        ctx: RunContext,
        items: list[Any],
        path_of: Callable[[Any], str],
        settled: Callable[[Any], ProofResult | None] = lambda _item: None,
    ) -> None:
        self.ctx = ctx
        self.items = items
        self.path_of = path_of
        self.settled = settled
        self.stopped_at: int | None = None

    def __iter__(self) -> Iterator[tuple[Any, ProofResult | None]]:
        package = self.ctx.config.package
        position = 0
        while position < len(self.items):
            if self.ctx.expired():
                self.stopped_at = position
                return
            end, judged, refusals = position, [], {}
            while end < len(self.items) and len(judged) < package.veto_batch:
                refusal = self.settled(self.items[end])
                if refusal is None:
                    judged.append(self.path_of(self.items[end]))
                else:
                    refusals[end] = refusal
                end += 1
            verdict = delete.veto(
                judged,
                package.delete_veto,
                timeout=package.veto_timeout_seconds,
                deadline=self.ctx.command_deadline(),
            )
            if verdict.deadline_cut:
                self.stopped_at = position
                return
            for index in range(position, end):
                if self.ctx.expired():
                    self.stopped_at = index
                    return
                item = self.items[index]
                yield item, refusals.get(index) or verdict.refusal(self.path_of(item))
            position = end


def _cut_short(ctx: RunContext, proof: ProofResult) -> bool:
    """Whether a refusal may come from a walk the pass deadline stopped, so the candidate is
    deferred to the next pass rather than kept on a verdict nobody reached."""
    return not proof.proved and ctx.expired()


def _cut_row(ctx: RunContext, path: str, proof: ProofResult) -> Outcome:
    return Outcome(path, dataclasses.replace(proof, reason=ctx.cut_reason), "deferred")


def _cut(ctx: RunContext, report: ClassReport, path: str, proof: ProofResult, left: int) -> None:
    report.record(_cut_row(ctx, path, proof))
    _deferred(ctx, report, left - 1)


def _skip_cut(
    report: ClassReport, memory: OverLimitMemory | None, path: str, proof: ProofResult
) -> bool:
    if proof.reason != CUT_SHORT:
        return False
    if memory is not None:
        memory.forget(path)
    report.record(Outcome(path, proof, "deferred"))
    return True


class OverLimitMemory:
    """A class's candidates refused only for the size of their tree, kept in
    ``over-limit/<class>.json`` with the identity and mtime of the candidate and the limit it
    exceeded. A later pass that reads the same identity, mtime and limit keeps the candidate
    again without walking it. A changed top-level entry, a changed limit, or a walk that is
    no longer over the limit drops the record. A candidate whose proof the pass deadline cut
    short is recorded by device and inode alone, so a later pass routes a dead owner root to
    chunks and skips any other candidate once instead of walking it whole again."""

    def __init__(self, config: Config, name: str) -> None:
        self.config = config
        self.path = config.package.state_dir / OVER_LIMIT_DIR / f"{name}.json"
        found = state.read_json(self.path).value
        self.loaded: dict[str, Any] = found if isinstance(found, dict) else {}
        self.records = dict(self.loaded)
        self.seen: set[str] = set()

    def limits(self) -> dict[str, int]:
        return {"manifest": self.config.package.manifest_limit, "flock": _proof.FLOCK_FILE_LIMIT}

    @staticmethod
    def key(path: Path | str) -> list[int] | None:
        try:
            info = os.lstat(path)
        except OSError:
            return None
        return [info.st_dev, info.st_ino, info.st_mtime_ns]

    @staticmethod
    def matches(record: Any, key: list[int] | None) -> bool:
        if key is None or not isinstance(record, dict):
            return False
        if record.get("cut") is True:
            found = record.get("key")
            return isinstance(found, list) and found[:2] == key[:2]
        return record.get("key") == key

    def recall(self, path: str, key: list[int] | None) -> ProofResult | None:
        self.seen.add(path)
        record = self.records.get(path)
        if not self.matches(record, key):
            return None
        if record.get("cut") is True:
            return dataclasses.replace(refused("budget", CUT_SHORT), detail=CUT_SHORT_DETAIL)
        stage = record.get("stage")
        if not isinstance(stage, str) or record.get("limit") != self.limits().get(stage):
            return None
        return dataclasses.replace(
            refused(stage, OVER_LIMIT), detail=_proof.over_limit_detail(stage, record["limit"])
        )

    def note(self, path: str, key: list[int] | None, proof: ProofResult) -> None:
        limit = self.limits().get(proof.stage)
        if key is not None and proof.reason == OVER_LIMIT and limit is not None:
            self.records[path] = {"key": key, "stage": proof.stage, "limit": limit}
        else:
            self.records.pop(path, None)

    def note_cut(self, path: str, key: list[int] | None) -> None:
        if key is not None:
            self.records[path] = {"key": key, "cut": True}

    def forget(self, path: str) -> None:
        self.seen.add(path)
        self.records.pop(path, None)

    def save(self) -> None:
        kept = {
            path: record
            for path, record in self.records.items()
            if path in self.seen or self.matches(record, self.key(path))
        }
        if kept != self.loaded:
            state.write_json(self.path, kept)


def _bound_proof(
    engine: Any,
    ctx: RunContext,
    found: Candidate,
    memory: OverLimitMemory | None = None,
    **floor: float | None,
) -> tuple[Candidate | None, ProofResult]:
    path = str(found.path)
    key = None if memory is None else memory.key(found.path)
    remembered = None if memory is None else memory.recall(path, key)
    if remembered is not None:
        return None, remembered
    candidate = bind(found, limit=ctx.config.package.manifest_limit, deadline=ctx.deadline)
    if isinstance(candidate, Unbound):
        proof = dataclasses.replace(refused("manifest", candidate.reason), detail=candidate.detail)
        _remember(ctx, memory, path, key, proof)
        return None, proof
    proof = engine.prove(candidate, ctx, snapshot=ctx.snapshot(), **floor)
    _remember(ctx, memory, path, key, proof)
    return candidate, under_visibility(proof, ctx.visibility)


def _remember(
    ctx: RunContext,
    memory: OverLimitMemory | None,
    path: str,
    key: list[int] | None,
    proof: ProofResult,
) -> None:
    if memory is None:
        return
    if not ctx.expired():
        memory.note(path, key, proof)
    elif not proof.proved:
        memory.note_cut(path, key)


def _reclaim_one(
    engine: Any,
    ctx: RunContext,
    candidate: Candidate,
    apply: bool,
    memory: OverLimitMemory | None = None,
) -> Outcome:
    def reprove(path: Path) -> ProofResult:
        return under_visibility(engine.prove(candidate, ctx, path=path), ctx.visibility)

    outcome = delete.reclaim(candidate, reprove, apply=apply)
    if (
        outcome.action == "removed"
        and isinstance(engine, QuarantinePurge)
        and delete.is_retained_holder(candidate.path)
    ):
        return dataclasses.replace(outcome, action="purged")
    if outcome.action != "kept" or not _cut_short(ctx, outcome.proof):
        return outcome
    if memory is not None:
        memory.note_cut(outcome.target, memory.key(candidate.path))
    cut = _cut_row(ctx, outcome.target, outcome.proof)
    return dataclasses.replace(outcome, proof=cut.proof, action=cut.action)


class _TrimStop:
    """Whether a trim volume has fallen below the trim exit, re-read after each removal."""

    def __init__(self, ctx: RunContext) -> None:
        self.ctx = ctx
        self.stale: set[str] = set()
        self.stopped: set[str] = set()

    def changed(self) -> None:
        self.stale = {item.name for item in self.ctx.config.volumes}

    def below_exit(self, volume: str) -> bool:
        if volume in self.stopped:
            return True
        if volume in self.stale:
            self.stale.discard(volume)
            reading = self.ctx.reread(volume)
        else:
            reading = self.ctx.reading(volume)
        pressure = self.ctx.config.pressure
        if not pressure.trim_enabled or pressure.trim_exited(reading):
            self.stopped.add(volume)
            return True
        return False


def _flush(report: ClassReport, kept: dict[str, ProofResult]) -> None:
    for path in sorted(kept):
        report.record(Outcome(path, kept[path], "kept"))
    kept.clear()


def _age_class(
    engine: AgeResidueClass,
    ctx: RunContext,
    report: ClassReport,
    apply: bool,
    after: str | None,
    memory: OverLimitMemory | None = None,
) -> str | None:
    """An age-residue class with a trim floor or a budget.

    Trim roots take candidates at the trim floor, oldest first, and a trim-only candidate
    stops once its volume reads below the trim exit. Then the budget sizes what is left and
    takes the oldest entries past the budget floor until the class is under max_bytes. The
    order is by age, so a class cut short restarts next pass rather than resuming.
    """
    trim = engine.trim_roots(ctx)
    if trim is None and engine.klass.max_bytes is None:
        return _path_class(engine, ctx, report, apply, after, memory)
    if trim is not None:
        report.trim = engine.trim_json(trim)
    roots = ctx.config.roots
    active = {roots[name].path: item.volume for name, item in (trim or {}).items() if item.active}
    found_all = sorted(engine.candidates(ctx), key=lambda c: str(c.path))
    kept: dict[str, ProofResult] = {}
    proved = []
    for position, found in enumerate(found_all):
        if ctx.expired():
            _flush(report, kept)
            _deferred(ctx, report, len(found_all) - position)
            return None
        floor = engine.trim_floor if found.root in active else None
        candidate, proof = _bound_proof(engine, ctx, found, memory, min_age=floor)
        if _cut_short(ctx, proof):
            _flush(report, kept)
            _cut(ctx, report, str(found.path), proof, len(found_all) - position)
            return None
        if proof.proved:
            proved.append(candidate)
        elif not _skip_cut(report, memory, str(found.path), proof):
            kept[str(found.path)] = proof
    proved.sort(key=lambda c: (engine.newest(c.path) or 0.0, str(c.path)))
    stop = _TrimStop(ctx)
    gone: set[str] = set()

    def trim_stopped(candidate: Candidate) -> ProofResult | None:
        volume = active.get(candidate.root)
        if (
            volume is not None
            and engine.trim_only(candidate.path, ctx.now)
            and stop.below_exit(volume)
        ):
            return refused("trim", "below-exit")
        return None

    judged = _Judged(ctx, proved, _path_of, trim_stopped)
    for candidate, refusal in judged:
        path = str(candidate.path)
        refusal = refusal or trim_stopped(candidate)
        if refusal is not None:
            kept[path] = refusal
            continue
        outcome = _reclaim_one(engine, ctx, candidate, apply, memory)
        report.record(outcome)
        if outcome.reclaimed:
            stop.changed()
        if outcome.reclaimed or outcome.action == "planned":
            gone.add(path)
    if judged.stopped_at is not None:
        _flush(report, kept)
        _deferred(ctx, report, len(proved) - judged.stopped_at)
        return None
    if engine.klass.max_bytes is not None:
        remaining = [c for c in found_all if str(c.path) not in gone]
        _budget(engine, ctx, report, apply, remaining, kept, memory)
    _flush(report, kept)
    return None


BUDGET_EVICTABLE = {("age", "too-young"), ("trim", "below-exit")}


def _budget(
    engine: AgeResidueClass,
    ctx: RunContext,
    report: ClassReport,
    apply: bool,
    remaining: list[Candidate],
    kept: dict[str, ProofResult],
    memory: OverLimitMemory | None = None,
) -> None:
    """Take the oldest counted entries, each past the budget floor and proved, while the
    counted bytes exceed max_bytes. A partial walk counts a floor of the true total over the
    same oldest-first order, so what it takes is a subset of what a full walk would."""
    klass = engine.klass
    deadline = time.monotonic() + klass.budget_scan_seconds
    if ctx.deadline is not None:
        deadline = min(deadline, ctx.deadline)
    walk = engine.budget_walk(remaining, deadline)
    total = walk.bytes
    chosen: list[tuple[Candidate, int]] = []
    for found, size in walk.counted:
        if total <= klass.max_bytes or ctx.expired():
            break
        path = str(found.path)
        if path not in kept or (kept[path].stage, kept[path].reason) not in BUDGET_EVICTABLE:
            continue
        candidate, proof = _bound_proof(
            engine, ctx, found, memory, min_age=klass.budget_min_age_seconds
        )
        if _cut_short(ctx, proof):
            kept.pop(path, None)
            report.record(_cut_row(ctx, path, proof))
            break
        if not proof.proved:
            kept[path] = proof
            continue
        chosen.append((candidate, size))
        total -= size
    evicted = planned = 0
    judged = _Judged(ctx, chosen, lambda item: str(item[0].path))
    for (candidate, size), refusal in judged:
        path = str(candidate.path)
        if refusal is not None:
            kept[path] = refusal
            total += size
            continue
        kept.pop(path, None)
        outcome = _reclaim_one(engine, ctx, candidate, apply, memory)
        report.record(outcome)
        if outcome.reclaimed:
            evicted += 1
        elif outcome.action == "planned":
            planned += 1
        else:
            total += size
    if judged.stopped_at is not None:
        _deferred(ctx, report, len(chosen) - judged.stopped_at)
        total += sum(size for _, size in chosen[judged.stopped_at :])
    if walk.partial:
        state = "unknown"
    else:
        state = "under_budget" if total <= klass.max_bytes else "over_budget"
    report.budget = {
        "max_bytes": klass.max_bytes,
        "measured_bytes": walk.bytes,
        "measured_partial": walk.partial,
        "state": state,
        "evicted": evicted,
        "would_evict": planned,
    }


def _broker_timed_out(outcome: Outcome) -> bool:
    return outcome.action == "kept" and (outcome.proof.stage, outcome.proof.reason) == (
        "signal",
        "timeout",
    )


def _process_class(
    engine: OwnerProcessClass,
    ctx: RunContext,
    report: ClassReport,
    apply: bool,
    targets: frozenset[str] | None,
):
    candidates = (
        engine.candidates(ctx) if targets is None else engine.candidates(ctx, targets=targets)
    )
    found_all = list(candidates)
    for position, candidate in enumerate(found_all):
        budget = None if ctx.expired() else ctx.command_timeout(process.BROKER_TIMEOUT_SECONDS)
        if budget is None:
            _deferred(ctx, report, len(found_all) - position)
            return

        def reprove(candidate=candidate):
            return under_visibility(engine.prove(candidate, ctx), ctx.visibility)

        outcome = process.terminate(
            candidate,
            reprove,
            apply=apply,
            term_seconds=engine.klass.term_seconds,
            broker=ctx.config.package.signal_broker,
            broker_timeout=budget[0],
        )
        if _broker_timed_out(outcome):
            if budget[1]:
                _cut(ctx, report, outcome.target, outcome.proof, len(found_all) - position)
                return
            report.record(outcome)
            report.status = "failing"
            report.reason = f"{outcome.proof.stage}/{outcome.proof.reason}"
            continue
        if outcome.reclaimed:
            ctx.processes_changed()
        report.record(outcome)


def _run_class(
    name: str,
    ctx: RunContext,
    after: str | None,
    *,
    targets: frozenset[str] | None = None,
    priority_targets: frozenset[str] | None = None,
) -> tuple[ClassReport, str | None]:
    klass = ctx.config.classes[name]
    engine = build(klass)
    apply = ctx.config.class_apply(klass) and not ctx.dry_run
    if hasattr(engine, "execute"):
        return engine.execute(ctx), None
    report = ClassReport(name, klass.kind)
    if isinstance(engine, OwnerRootClass):
        report.over_budget = []
    resume = None
    memory = OverLimitMemory(ctx.config, name)
    try:
        if isinstance(engine, OwnerProcessClass):
            _process_class(engine, ctx, report, apply, targets)
        elif isinstance(engine, AgeResidueClass):
            resume = _age_class(engine, ctx, report, apply, after, memory)
            if ctx.dry_run:
                report.note_excluded(engine.excluded(ctx))
                ctx.size_walk(report)
        elif isinstance(engine, OwnerRootClass):
            resume = _path_class(
                engine,
                ctx,
                report,
                apply,
                after,
                memory,
                targets=targets,
                priority_targets=priority_targets,
            )
            report.nested_scan = engine.nested_scan
            if ctx.dry_run:
                ctx.size_walk(report)
    except OSError as error:
        report.status = "failing"
        report.reason = f"{type(error).__name__}-{error.errno}"
    else:
        memory.save()
    return report, resume


def _pre_run(
    config: Config, pass_name: str, trigger: str, deadline: float | None, event_bound: bool
) -> tuple[str, str]:
    if not config.passes[pass_name].pre_run or not config.package.pre_run or trigger == "pressure":
        return "", ""
    budget = process.bounded_timeout(PRE_RUN_TIMEOUT_SECONDS, deadline)
    if budget is None:
        return IN_PROGRESS, "pre-run-not-started"
    result = process.run_command(config.package.pre_run, timeout=budget[0])
    if budget[1] and result.reason == "timeout":
        return IN_PROGRESS, f"pre-run-{EVENT_DEADLINE if event_bound else PASS_DEADLINE}"
    if result.returncode == 0:
        return "", ""
    if result.returncode == HELD_EXIT:
        return "held", "pre-run-exit-75"
    return "failing", result.reason or f"pre-run-exit-{result.returncode}"


def record(config: Config, result: PassResult) -> PassResult:
    result.ended = time.time()
    error = history.record_run(
        mechanism(result.pass_name), result.as_json(), root=history_root(config)
    )
    if error is not None:
        print(f"host-hygiene: history not written ({error})", file=sys.stderr)
    return result


def _hold_at(
    config: Config,
    pass_name: str,
    cursor: Cursor,
    result: PassResult,
    index: int,
    after: str | None,
    unstarted: list[str],
    outcome: str = IN_PROGRESS,
) -> None:
    if result.outcome != "failing":
        result.outcome = outcome
    save_cursor(config, pass_name, cursor, index, after)
    for rest in unstarted:
        result.classes.append({"class": rest, "status": IN_PROGRESS})


def save_cursor(
    config: Config, pass_name: str, cursor: Cursor, index: int, after: str | None
) -> None:
    """Persist where the next run of *pass_name* resumes, unless its cursor is unreadable or
    frozen for this run."""
    if not cursor.problem and not cursor.frozen:
        state.write_json(cursor_path(config, pass_name), {"class_index": index, "after": after})


def _gate_defers_between(config: Config, result: PassResult) -> bool:
    """Re-read the gate before the next class. A pass that began before a hold walked every
    class to its budget, because the gate was read only at its start; now a defer stops it at
    the next class boundary, with the cursor left there for the next pass."""
    gate = read_gate(config, result.pass_name)
    if gate is None or not gate.defer:
        return False
    result.gate = gate.as_json()
    result.reason = result.reason or f"gate-between-classes:{gate.reason}"
    return True


def _record_class(result: PassResult, report: ClassReport) -> None:
    result.classes.append(report.as_json())
    if report.status == "failing":
        result.outcome = "failing"
        result.reason = result.reason or f"{report.name}:{report.reason}"


@contextlib.contextmanager
def _class_share(ctx: RunContext, *, last: bool):
    """Give a class with others behind it half of the time left, so one backlog cannot keep
    every later class from ever starting; unused time passes on."""
    saved = ctx.deadline, ctx.budget_deadline
    if not last:
        now = time.monotonic()
        ctx.deadline, ctx.budget_deadline = (
            None if end is None else now + max(0.0, end - now) / 2 for end in saved
        )
    try:
        yield
    finally:
        ctx.deadline, ctx.budget_deadline = saved


def _classes(
    config: Config,
    pass_name: str,
    ctx: RunContext,
    result: PassResult,
    yielded: tuple[str, frozenset[str]] | None = None,
    targets: frozenset[str] | None = None,
) -> None:
    """Run the pass's classes from its cursor. While one is held in progress the run wraps
    round to the classes before the cursor, so it cannot keep them from running. With
    *yielded* (the running pass and the classes that yield to it) every class is taken from
    the start, a yielding class reads skipped-busy, and the cursor is left for the next full
    pass."""
    cursor = load_cursor(config, pass_name)
    if cursor.problem:
        result.reason = f"cursor-unreadable-{cursor.problem}"
    names = config.passes[pass_name].classes
    start = cursor.class_index if cursor.class_index < len(names) else 0
    after = cursor.after if start == cursor.class_index else None
    if yielded is not None:
        cursor = dataclasses.replace(cursor, frozen=True)
        start, after = 0, None
        if result.outcome != "failing":
            result.outcome, result.reason = YIELDED, f"yield-to-{yielded[0]}"
    skip = frozenset() if yielded is None else yielded[1]
    if result.targeted:
        names = [name for name in names if config.classes[name].kind in OWNER_KINDS]
        cursor = dataclasses.replace(cursor, frozen=True)
        start, after = 0, None
    purged = bool(
        ctx.dry_run and not result.targeted and _purge_roots(config, pass_name, True, skip)
    )
    if not result.targeted and targets:
        for name in names[:start]:
            if config.classes[name].kind in OWNER_KINDS:
                report, _ = _run_class(name, ctx, None, targets=targets)
                _record_class(result, report)
    held: tuple[int, str | None] | None = None
    order = list(range(start, len(names))) + [
        index
        for index in range(start)
        if not (targets and config.classes[names[index]].kind in OWNER_KINDS)
    ]
    for position, index in enumerate(order):
        name = names[index]
        last = position + 1 == len(order)
        rest = [names[i] for i in order[position + 1 :] if held is not None or i >= start]
        if ctx.expired():
            resume = after if index == start else None
            at, resume = held or (index, resume)
            _hold_at(config, pass_name, cursor, result, at, resume, [name, *rest])
            return
        if yielded is not None and name in yielded[1]:
            result.classes.append({"class": name, "status": "skipped-busy"})
            continue
        if position and _gate_defers_between(config, result):
            at, resume = held or (index, None)
            _hold_at(
                config, pass_name, cursor, result, at, resume, [name, *rest], "partial-deferred"
            )
            return
        if ctx.dry_run:
            ahead = [n for n in [name, *rest] if n not in skip]
            sized = sum(config.classes[n].kind in PURGE_KINDS for n in ahead)
            ctx.size_walks = sized + purged
        ctx.checkpoint = (
            None
            if result.targeted or held
            else lambda resume, at=index: save_cursor(config, pass_name, cursor, at, resume)
        )
        try:
            with _class_share(ctx, last=last):
                report, resume = _run_class(
                    name,
                    ctx,
                    after if index == start else None,
                    targets=targets if result.targeted else None,
                    priority_targets=targets if not result.targeted else None,
                )
        finally:
            ctx.checkpoint = None
        _record_class(result, report)
        if report.status == "skipped-busy" and result.outcome != "failing":
            result.outcome = "partial-deferred"
        if report.status == IN_PROGRESS and held is None:
            held = (index, resume)
            if result.outcome != "failing":
                result.outcome = IN_PROGRESS
            save_cursor(config, pass_name, cursor, index, resume)
            rest = [names[i] for i in order[position + 1 :]]
        if held is None and index + 1 == len(names):
            if not result.targeted:
                save_cursor(config, pass_name, cursor, index + 1, None)
            break
        if ctx.expired() and not last:
            at, resume = held or (order[position + 1], None)
            _hold_at(config, pass_name, cursor, result, at, resume, rest)
            return
        if not result.targeted and held is None:
            save_cursor(config, pass_name, cursor, index + 1, None)
    if held is None and not cursor.problem and not cursor.frozen:
        state.write_json(cursor_path(config, pass_name), {})


def _purge_roots(
    config: Config, pass_name: str, dry_run: bool, skip: frozenset[str] = frozenset()
) -> dict[Path, bool]:
    roots: dict[Path, bool] = {}
    for name in config.passes[pass_name].classes:
        if name in skip:
            continue
        klass = config.classes[name]
        if klass.kind not in PURGE_KINDS:
            continue
        applies = config.class_apply(klass) and not dry_run
        for root in klass.roots:
            if root in config.roots:
                path = config.roots[root].path
                roots[path] = roots.get(path, False) or applies
    return roots


def _same_dir(path: Path) -> str:
    return os.path.normcase(os.path.realpath(path))


def _purge_owners(config: Config, roots: Iterable[Path]) -> dict[Path, ClassConfig]:
    base = ClassConfig(QuarantinePurge.name, QuarantinePurge.kind)
    owners: dict[Path, ClassConfig] = {}
    for path in roots:
        real = _same_dir(path)
        covering = [
            klass
            for klass in config.classes.values()
            if klass.kind == "owner-root"
            and any(
                name in config.roots and _same_dir(config.roots[name].path) == real
                for name in klass.roots
            )
        ]
        owners[path] = base
        if covering:
            owners[path] = dataclasses.replace(
                base,
                grace_seconds=max(klass.grace_seconds for klass in covering),
                nested_scan_max_entries=max(klass.nested_scan_max_entries for klass in covering),
            )
    return owners


def _purge_quarantine(
    config: Config,
    pass_name: str,
    ctx: RunContext,
    result: PassResult,
    skip: frozenset[str] = frozenset(),
) -> None:
    roots = _purge_roots(config, pass_name, ctx.dry_run, skip)
    if not roots or ctx.expired():
        return
    report = ClassReport(QuarantinePurge.name, QuarantinePurge.kind)
    owners = _purge_owners(config, roots)
    memory = OverLimitMemory(config, QuarantinePurge.name)
    try:
        for apply in (True, False):
            chosen = sorted(path for path, applies in roots.items() if applies is apply)
            if chosen:
                _path_class(QuarantinePurge(chosen, owners), ctx, report, apply, None, memory)
        if ctx.dry_run:
            ctx.size_walk(report)
    except OSError as error:
        report.status = "failing"
        report.reason = f"{type(error).__name__}-{error.errno}"
    else:
        memory.save()
    result.classes.append(report.as_json())
    if report.status == "failing":
        result.outcome = "failing"
        result.reason = result.reason or f"{report.name}:{report.reason}"
    elif report.status == IN_PROGRESS and result.outcome != "failing":
        result.outcome = IN_PROGRESS


def _notify_over_budget(config: Config, ctx: RunContext, result: PassResult) -> None:
    """Send the pass's over-budget live roots to ``over_budget_notify`` as JSON on stdin.

    A dry run sends nothing. A notifier that cannot start, times out or exits non-zero
    makes the pass ``failing``, so ``status`` shows a notice that did not go out.
    """
    found = [row for report in result.classes for row in report.get("over_budget") or []]
    argv = config.package.over_budget_notify
    if not found or not argv or ctx.dry_run:
        return
    budget = process.bounded_timeout(NOTIFY_TIMEOUT_SECONDS, ctx.command_deadline())
    if budget is None:
        result.over_budget_notice = {"status": "deferred", "reason": ctx.cut_reason}
        return
    payload = {"pass": result.pass_name, "over_budget": found}
    sent = process.run_command(argv, timeout=budget[0], stdin_text=json.dumps(payload))
    if sent.returncode == 0:
        result.over_budget_notice = {"status": "sent", "roots": len(found)}
        return
    reason = sent.reason or f"exit-{sent.returncode}"
    result.over_budget_notice = {"status": "failing", "reason": reason}
    result.outcome = "failing"
    result.reason = result.reason or f"over-budget-notice:{reason}"


def _any_deferred(result: PassResult) -> bool:
    return any(row.get("status") == IN_PROGRESS for row in result.classes)


def _residency_unknown(result: PassResult) -> bool:
    return any(
        key.startswith("residency/unreadable")
        for report in result.classes
        for key in report.get("refused", {})
    )


def _locked_pass(
    config: Config,
    pass_name: str,
    result: PassResult,
    visibility: Visibility | None,
    deadline: float | None,
    event_bound: bool,
    budget: float | None,
    yielded: tuple[str, frozenset[str]] | None = None,
    targets: frozenset[str] | None = None,
) -> PassResult:
    gate = read_gate(config, pass_name)
    if gate is not None:
        result.gate = gate.as_json()
        if gate.defer:
            result.outcome, result.reason = SKIPPED_GATE, gate.reason
            return record(config, result)
    commands = deadline if event_bound else budget
    outcome, reason = _pre_run(config, pass_name, result.trigger, commands, event_bound)
    if outcome == "failing":
        result.outcome, result.reason = outcome, reason
        return record(config, result)
    if outcome == IN_PROGRESS:
        result.outcome, result.reason = IN_PROGRESS, reason
        result.event_deadline = event_bound
        return record(config, result)
    now = time.time()
    measured = _measure(config, now)
    result.volumes = measured.rows
    result.memory = measured.memory
    if outcome == "held":
        result.outcome, result.reason = outcome, reason
        result.pressure = measured.measured_pressure
        return record(config, result)
    result.pressure = measured.pressured
    seen = visibility if visibility is not None else _proof.scan_visibility()
    result.visibility = seen.as_json()
    dead_since = DeadSince.load(config.package.state_dir)
    ctx = RunContext(
        config,
        now,
        seen,
        result.dry_run,
        dead_since,
        measured.readings,
        deadline,
        event_bound=event_bound,
        budget_deadline=budget,
    )
    with owner.namespace_cache():
        _classes(config, pass_name, ctx, result, yielded, targets)
    if not result.targeted:
        skipped = frozenset() if yielded is None else yielded[1]
        if not (result.gate or {}).get("defer"):
            _purge_quarantine(config, pass_name, ctx, result, skipped)
        _notify_over_budget(config, ctx, result)
    result.event_deadline = event_bound and _any_deferred(result)
    if ctx.unreadable and _residency_unknown(result):
        result.residency_unknown = _proof.unreadable_cause(ctx.unreadable.values())
    dead_since.save(now - DEAD_SINCE_KEEP_SECONDS)
    return record(config, result)


def _lock(config: Config, pass_name: str) -> Path:
    return config.package.state_dir / "locks" / f"{pass_name}.lock"


def _running(config: Config, pass_name: str) -> str | None:
    """The first pass in ``yield_to`` that holds its lock now. The probe takes and drops each
    lock at once, and a pass waits LOCK_WAIT_SECONDS for its own lock, so a probe never
    makes the pass it reads skip."""
    for other in config.passes[pass_name].yield_to:
        with single_flight(_lock(config, other)) as free:
            if not free:
                return other
    return None


def _yielded(config: Config, pass_name: str, result: PassResult, other: str) -> PassResult:
    result.outcome, result.reason = YIELDED, f"yield-to-{other}"
    result.classes = [
        {"class": name, "status": "skipped-busy"}
        for name in config.passes[pass_name].classes
        if not result.targeted or config.classes[name].kind in OWNER_KINDS
    ]
    return record(config, result)


def run_pass(
    config: Config,
    pass_name: str,
    *,
    dry_run: bool = False,
    trigger: str = "manual",
    deadline: float | None = None,
    visibility: Visibility | None = None,
    follow_pressure: bool = True,
    event_bound: bool = False,
    targets: frozenset[str] | None = None,
    targeted_only: bool = False,
) -> PassResult:
    if pass_name not in config.passes:
        raise KeyError(pass_name)
    norm_targets = frozenset(os.path.normcase(path) for path in targets or ())
    started = time.time()
    span = config.passes[pass_name].budget_span
    budget = None if span is None else time.monotonic() + span
    deadline = budget if deadline is None else deadline if budget is None else min(deadline, budget)
    with single_flight(_lock(config, pass_name), wait_seconds=LOCK_WAIT_SECONDS) as held:
        if not held:
            return record(
                config,
                PassResult(
                    pass_name, "skipped-busy", trigger, dry_run, started, targeted=targeted_only
                ),
            )
        result = PassResult(
            pass_name, "completed", trigger, dry_run, started, targeted=targeted_only
        )
        other = _running(config, pass_name)
        yielded = None
        if other is not None:
            names = config.passes[pass_name].classes
            skip = frozenset(name for name in names if config.classes[name].yielding)
            if skip.issuperset(names):
                return _yielded(config, pass_name, result, other)
            if skip:
                yielded = (other, skip)
        _locked_pass(
            config,
            pass_name,
            result,
            visibility,
            deadline,
            event_bound,
            budget,
            yielded,
            norm_targets,
        )
    if follow_pressure and not dry_run and not targeted_only:
        from host_hygiene import trigger as events

        if result.pressure and trigger != "pressure":
            events.on_event("pressure", config=config, source=f"pass:{pass_name}")
        if result.memory_pressure and trigger != MEMORY_EVENT:
            events.on_event(MEMORY_EVENT, config=config, source=f"pass:{pass_name}")
    return result
