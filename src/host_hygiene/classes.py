"""The generic classes: owner-root, owner-process, age-residue, tool-command and command."""

from __future__ import annotations

import dataclasses
import fnmatch
import itertools
import json
import math
import os
import re
import sys
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psutil

from host_hygiene import measure, owner, process, proof, state
from host_hygiene.config import ClassConfig, Config, source_line
from host_hygiene.delete import (
    QUARANTINE_DIR,
    allocated_bytes,
    is_retained_holder,
    retention_deadline,
)
from host_hygiene.proof import (
    PROVED,
    Candidate,
    Outcome,
    ProofResult,
    ResidencySnapshot,
    Unreadable,
    Visibility,
    flock_state,
    listing,
    past,
    real_dir,
    refused,
    tree_entries,
    unreadable_cause,
)

RESERVED_PREFIX = ".host-hygiene"
DEAD_SINCE_FILE = "owner-dead-since.json"
DEAD_SINCE_LOCK = "owner-dead-since.lock"
DEAD_SINCE_WAIT_SECONDS = 2.0
DEAD_SINCE_KEEP_SECONDS = 7 * 86400
OWNER_KINDS = ("owner-root", "owner-process")
AGE_ENTRY_LIMIT = 10000
DETAIL_LIMIT = 25
EVENT_DEADLINE = "event-deadline"
PASS_DEADLINE = "pass-deadline"
LARGEST_LIMIT = 5
CHUNKS_DIR = "chunks"


@dataclass
class DeadSince:
    path: Path
    marks: dict[str, float] = field(default_factory=dict)

    @classmethod
    def load(cls, state_dir: Path) -> DeadSince:
        path = Path(state_dir) / DEAD_SINCE_FILE
        value = state.read_json(path).value or {}
        marks = {
            k: float(v)
            for k, v in value.items()
            if isinstance(v, int | float) and not isinstance(v, bool)
        }
        return cls(path, marks)

    def mark(self, record: owner.OwnerRecord, now: float) -> float:
        key = f"{record.pid}:{record.start_token}:{record.boot_id}"
        return self.marks.setdefault(key, now)

    def save(self, keep_after: float) -> None:
        lock = self.path.with_name(DEAD_SINCE_LOCK)
        with state.single_flight(lock, wait_seconds=DEAD_SINCE_WAIT_SECONDS):
            merged = DeadSince.load(self.path.parent).marks
            for key, value in self.marks.items():
                merged[key] = min(value, merged.get(key, value))
            state.write_json(self.path, {k: v for k, v in merged.items() if v >= keep_after})


def exit_owner_classes(config: Config, kind: str | None = None) -> list[ClassConfig]:
    names = {
        name
        for item in config.passes.values()
        if (kind in item.on if kind is not None else bool(item.on))
        for name in item.classes
    }
    return [
        config.classes[name]
        for name in sorted(names)
        if name in config.classes and config.classes[name].kind in OWNER_KINDS
    ]


def record_exit(
    config: Config, *, kind: str, pid: int | None, path: str | None, instant: float
) -> float | None:
    return record_exit_targets(config, kind=kind, pid=pid, path=path, instant=instant)[0]


EXIT_DISCOVERY_BUDGET_S = 1.0


def record_exit_targets(
    config: Config,
    *,
    kind: str,
    pid: int | None,
    path: str | None,
    instant: float,
    deadline: float | None = None,
) -> tuple[float | None, list[str]]:
    owners = exit_owner_classes(config, kind)
    if not owners or (pid is None and path is None):
        return None, []
    named = None if path is None else os.path.normcase(os.path.abspath(path))
    dead_since = DeadSince.load(config.package.state_dir)
    privileged = config.package.privileged_residency_read
    if named is not None and pid is None:
        direct = Path(os.path.abspath(path))
        record = owner.read_record(direct)
        if (
            record is None
            or owner.liveness(record, privileged=privileged) is not owner.Liveness.DEAD
        ):
            return None, []
        grace = max((klass.grace_seconds for klass in owners), default=0.0)
        since = dead_since.mark(record, instant)
        dead_since.save(instant - DEAD_SINCE_KEEP_SECONDS)
        return since + grace, [str(direct)]
    scan_deadline = time.monotonic() + EXIT_DISCOVERY_BUDGET_S
    if deadline is not None:
        scan_deadline = min(scan_deadline, deadline)
    entries: dict[str, os.DirEntry[str]] = {}
    waits: dict[str, float] = {}
    ns_cache = owner.NamespaceCache()
    for klass in owners:
        for _, entry in _top_owner_roots(klass, config):
            entries[entry.path] = entry
            waits[entry.path] = max(waits.get(entry.path, 0.0), klass.grace_seconds)

    ready = None
    targets = []
    for _, entry in sorted(entries.items()):
        record = owner.read_record(Path(entry.path))
        if record is None:
            continue
        by_path = named is not None and os.path.normcase(entry.path) == named
        if not by_path and record.pid != pid:
            continue
        if (
            owner.liveness(record, privileged=privileged, ns_cache=ns_cache)
            is not owner.Liveness.DEAD
        ):
            continue
        targets.append(entry.path)
        since = dead_since.mark(record, instant)
        ready = max(ready or 0.0, since + waits[entry.path])
    if ready is not None:
        dead_since.save(instant - DEAD_SINCE_KEEP_SECONDS)
    return ready, targets


IN_PROGRESS = "in-progress"


@dataclass
class RunContext:
    config: Config
    now: float
    visibility: Visibility
    dry_run: bool
    dead_since: DeadSince
    readings: dict[str, measure.Reading] = field(default_factory=dict)
    deadline: float | None = None
    _snapshot: ResidencySnapshot | None = None
    _tmpdirs: TmpdirSnapshot | None = None
    _argvs: ArgvSnapshot | None = None
    _keep_exe: frozenset[str] | None = None
    unreadable: dict[int, Unreadable] = field(default_factory=dict)
    event_bound: bool = False
    budget_deadline: float | None = None
    size_spent: float = 0.0
    size_walks: int = 1
    checkpoint: Callable[[str | None], None] | None = None

    ns_cache: owner.NamespaceCache = field(default_factory=owner.NamespaceCache)

    def expired(self) -> bool:
        return self.deadline is not None and time.monotonic() >= self.deadline

    def size_walk(self, report: ClassReport) -> None:
        """Size *report*'s rows. Only time spent inside these walks counts against the pass's
        ``dry_run_size_seconds``; each class gets an equal share of what is unspent, split over
        ``size_walks`` classes still to walk and capped by the pass deadline, so time an earlier
        class did not use passes on and no non-size work between walks uses any up."""
        start = time.monotonic()
        left = self.config.package.dry_run_size_seconds - self.size_spent
        if self.deadline is not None:
            left = min(left, self.deadline - start)
        share = max(0.0, left) / max(1, self.size_walks)
        self.size_walks = max(1, self.size_walks - 1)
        try:
            report.size_details(start + share)
        finally:
            self.size_spent += time.monotonic() - start

    def command_deadline(self) -> float | None:
        """The cap on a subprocess: the event deadline for an event-bound pass, else the
        pass's own time budget, so an overdue pass a hook runs may outlive the event."""
        return self.deadline if self.event_bound else self.budget_deadline

    @property
    def cut_reason(self) -> str:
        return EVENT_DEADLINE if self.event_bound else PASS_DEADLINE

    def command_timeout(self, configured: float) -> tuple[float, bool] | None:
        return process.bounded_timeout(configured, self.command_deadline())

    def snapshot(self) -> ResidencySnapshot:
        if self._snapshot is None:
            self._snapshot = self.fresh_snapshot()
        return self._snapshot

    def fresh_snapshot(self) -> ResidencySnapshot:
        taken = ResidencySnapshot.take(
            allow=self.config.package.residency_unreadable_allow,
            privileged=self.config.package.privileged_residency_read,
        )
        self.unreadable.update({item.pid: item for item in taken.unreadable})
        return taken

    def processes_changed(self) -> None:
        self._snapshot = None
        self._tmpdirs = None
        self._argvs = None

    def tmpdirs(self) -> TmpdirSnapshot:
        if self._tmpdirs is None:
            self._tmpdirs = self.fresh_tmpdirs()
        return self._tmpdirs

    def fresh_tmpdirs(self) -> TmpdirSnapshot:
        return TmpdirSnapshot.take(self.config.package.residency_unreadable_allow)

    def argvs(self) -> ArgvSnapshot:
        if self._argvs is None:
            self._argvs = ArgvSnapshot.take()
        return self._argvs

    def keep_exe(self) -> frozenset[str]:
        if self._keep_exe is None:
            self._keep_exe = frozenset(_normal(p) for p in self.config.package.signal_keep_exe)
        return self._keep_exe

    def reading(self, volume: str) -> measure.Reading | None:
        if volume not in self.readings:
            for item in self.config.volumes:
                if item.name == volume:
                    self.readings[volume] = measure.read(item.path)
        return self.readings.get(volume)

    def reread(self, volume: str) -> measure.Reading | None:
        self.readings.pop(volume, None)
        return self.reading(volume)

    def volume_of(self, path: Path) -> str | None:
        """The first [[volume]] whose reading is on *path*'s device (``st_dev``)."""
        try:
            device = os.stat(path).st_dev
        except OSError:
            return None
        for item in self.config.volumes:
            reading = self.reading(item.name)
            if reading is not None and reading.device == device:
                return item.name
        return None


@dataclass
class ClassReport:
    name: str
    kind: str
    status: str = "completed"
    reason: str = ""
    reclaimed: int = 0
    quarantined: int = 0
    purged: int = 0
    bytes_freed: int = 0
    would_remove: int = 0
    deferred: int = 0
    refused: Counter[str] = field(default_factory=Counter)
    details: list[dict[str, Any]] = field(default_factory=list)
    plan: list[str] = field(default_factory=list)
    command: dict[str, Any] | None = None
    over_budget: list[dict[str, Any]] | None = None
    trim: dict[str, Any] | None = None
    budget: dict[str, Any] | None = None
    nested_scan: dict[str, Any] | None = None
    chunked: list[dict[str, Any]] | None = None

    def record(self, outcome: Outcome) -> None:
        if outcome.action == "planned":
            self.would_remove += 1
            self.plan.append(outcome.target)
        elif outcome.action == "deferred":
            self.deferred += 1
        elif outcome.action == "quarantined":
            self.quarantined += 1
        elif outcome.reclaimed:
            self.reclaimed += 1
            self.bytes_freed += outcome.bytes_freed
            if outcome.action == "purged":
                self.purged += 1
        else:
            self.refused[f"{outcome.proof.stage}/{outcome.proof.reason}"] += 1
            if outcome.action == "error":
                self.status = "failing"
                self.reason = f"{outcome.proof.stage}/{outcome.proof.reason}"
        if len(self.details) < DETAIL_LIMIT or outcome.moved_to is not None:
            self.details.append(outcome.as_json())

    def note_excluded(self, outcomes: Iterable[Outcome]) -> None:
        """List up to DETAIL_LIMIT excluded entries after the class's own rows, uncounted."""
        for outcome in itertools.islice(outcomes, DETAIL_LIMIT):
            self.details.append(outcome.as_json())

    def size_details(self, deadline: float) -> None:
        """Give each listed path its allocated bytes. Each row walks for an equal share of the
        time left before *deadline*, so a row that finishes early leaves its time to the rest."""
        for position, row in enumerate(self.details):
            now = time.monotonic()
            share = max(0.0, deadline - now) / (len(self.details) - position)
            size = tree_size(Path(row["target"]), now + share)
            row["size_bytes"] = size.bytes
            row["size_partial"] = size.partial

    def as_json(self) -> dict[str, Any]:
        return {
            "class": self.name,
            "kind": self.kind,
            "status": self.status,
            "reason": self.reason,
            "reclaimed": self.reclaimed,
            **({"quarantined": self.quarantined} if self.quarantined else {}),
            **({"purged": self.purged} if self.kind == "quarantine" else {}),
            "bytes_freed": self.bytes_freed,
            "would_remove": self.would_remove,
            "deferred": self.deferred,
            "refused": dict(sorted(self.refused.items())),
            "plan": self.plan[:DETAIL_LIMIT],
            "details": self.details,
            "command": self.command,
            **({} if self.over_budget is None else {"over_budget": self.over_budget}),
            **({} if self.trim is None else {"trim": self.trim}),
            **({} if self.budget is None else {"budget": self.budget}),
            **({} if self.nested_scan is None else {"nested_scan": self.nested_scan}),
            **({} if self.chunked is None else {"chunked": self.chunked}),
        }


def _root_paths(klass: ClassConfig, config: Config) -> list[Path]:
    return [config.roots[name].path for name in klass.roots if name in config.roots]


def _entries(root: Path, deadline: float | None = None) -> list[os.DirEntry[str]]:
    try:
        found = listing(root, deadline) or []
    except OSError:
        return []
    return [e for e in found if not e.name.startswith(RESERVED_PREFIX)]


def _is_owner_root(entry: os.DirEntry[str]) -> bool:
    try:
        return (
            entry.is_dir(follow_symlinks=False)
            and real_dir(entry.stat(follow_symlinks=False))
            and os.path.lexists(os.path.join(entry.path, owner.OWNER_FILE))
        )
    except OSError:
        return False


def nested_cursor_path(config: Config, name: str) -> Path:
    return config.package.state_dir / "cursors" / "nested" / f"{name}.json"


def chunk_progress_path(config: Config, name: str) -> Path:
    return config.package.state_dir / CHUNKS_DIR / f"{name}.json"


def _top_owner_roots(klass: ClassConfig, config: Config) -> list[tuple[Path, os.DirEntry[str]]]:
    return [
        (root, entry)
        for root in _root_paths(klass, config)
        for entry in _entries(root)
        if _is_owner_root(entry)
    ]


def _owner_root_entries(
    klass: ClassConfig, config: Config, deadline: float | None = None
) -> Iterable[tuple[Path, os.DirEntry[str]]]:
    for root, entry in _top_owner_roots(klass, config):
        yield root, entry
        if klass.nested_depth > 0:
            for inner in NestedWalk(Path(entry.path), klass, deadline):
                yield root, inner


def _descends(entry: os.DirEntry[str], top: os.stat_result) -> bool | None:
    try:
        info = entry.stat(follow_symlinks=False)
    except OSError:
        return None
    return real_dir(info) and _same_device(info, top)


def _holds_record(directory: str) -> bool:
    return os.path.lexists(os.path.join(directory, owner.OWNER_FILE))


def _record_presence(directory: str) -> bool | None:
    try:
        os.lstat(os.path.join(directory, owner.OWNER_FILE))
    except FileNotFoundError:
        return False
    except OSError:
        return None
    return True


class NestedWalk:
    """The owner roots below *top*, down to ``nested_depth`` levels, in a stable order.

    The walk lists each directory sorted by name and judges its entries as it lists it, so
    the order is the same on every pass. When *deadline* stops it, ``stopped_at`` is the first
    directory it had not finished listing: every directory before it in walk order has been
    listed. A walk given that directory as *resume* lists again only the directories on the way
    down to it, then goes on from it. A walk stopped on that way down hands *resume* back
    unchanged, so the cursor never moves backwards.

    *deadline* is the class's share, and it binds only once the walk has finished listing a
    directory off the way down to *resume*, which is the unit the cursor records. Until then
    only *hard*, the pass's own deadline, stops it. Without that floor, a share shorter than
    the reads back down to the cursor would stop every pass at the same directory, and the
    roots past it would never be reached.
    """

    def __init__(
        self,
        top: Path,
        klass: ClassConfig,
        deadline: float | None = None,
        resume: Path | None = None,
        hard: float | None = None,
    ) -> None:
        self.top = top
        self.klass = klass
        self.deadline = deadline
        self.hard = hard
        self.advanced = False
        self.resume = _resume_parts(top, resume)
        self.resume_at = str(resume) if self.resume else None
        self.stopped_at: str | None = None

    def binding(self) -> float | None:
        """The deadline that stops the walk now: the share once it has advanced, else *hard*."""
        return self.deadline if self.advanced else self.hard

    def _stop(self, directory: str) -> None:
        """Record where the next walk resumes. A walk stopped before it got past *resume* keeps
        *resume*: the directory it stopped in is on the way down to it, and resuming there
        would throw away every directory the earlier walks got through."""
        self.stopped_at = directory if self.advanced or self.resume_at is None else self.resume_at

    def __iter__(self) -> Iterator[os.DirEntry[str]]:
        try:
            info = os.lstat(self.top)
        except OSError:
            return
        stack = [(str(self.top), 0, bool(self.resume))]
        seen = 0
        while stack:
            directory, level, on_path = stack.pop()
            if past(self.binding()):
                self._stop(directory)
                return
            try:
                found = listing(directory, self.binding())
            except OSError:
                continue
            if found is None:
                self._stop(directory)
                return
            ahead = on_path and level < len(self.resume)
            below = []
            for entry in sorted(found, key=lambda item: item.name):
                if entry.name.startswith(RESERVED_PREFIX):
                    continue
                if ahead and entry.name < self.resume[level]:
                    continue
                if past(self.binding()):
                    self._stop(directory)
                    return
                above = ahead and entry.name == self.resume[level] and level + 1 < len(self.resume)
                if not above:
                    seen += 1
                    if seen > self.klass.nested_scan_max_entries:
                        return
                if not _descends(entry, info):
                    continue
                if not above and _holds_record(entry.path):
                    yield entry
                if level + 1 < self.klass.nested_depth:
                    below.append((entry.path, level + 1, above))
            if not ahead:
                self.advanced = True
            stack.extend(reversed(below))


def _resume_parts(top: Path, resume: Path | None) -> tuple[str, ...]:
    if resume is None:
        return ()
    try:
        parts = resume.relative_to(top).parts
    except ValueError:
        return ()
    return () if any(part in ("", ".", "..") for part in parts) else parts


def _nested_refusal(reason: str, path: str) -> ProofResult:
    return dataclasses.replace(refused("owner", reason), detail=path)


def _nested_owner_proof(
    where: Path, candidate: Candidate, klass: ClassConfig, ctx: RunContext
) -> ProofResult | None:
    try:
        level = len(candidate.path.relative_to(candidate.root).parts) - 1
        top = os.lstat(where)
    except (ValueError, OSError):
        return _nested_refusal("nested-unscanned", str(where))
    stack = [(str(where), level)]
    seen = 0
    while stack:
        if ctx.expired():
            return _nested_refusal("nested-unscanned", str(where))
        directory, depth = stack.pop()
        try:
            found = listing(directory, ctx.deadline)
        except OSError:
            return _nested_refusal("nested-unscanned", directory)
        if found is None:
            return _nested_refusal("nested-unscanned", str(where))
        entries = [e for e in found if e.name != owner.OWNER_FILE]
        for entry in entries:
            seen += 1
            if seen > klass.nested_scan_max_entries:
                return _nested_refusal("nested-unscanned", str(where))
            descends = _descends(entry, top)
            if descends is None:
                return _nested_refusal("nested-unscanned", entry.path)
            if not descends:
                continue
            if depth + 1 > klass.nested_depth:
                return _nested_refusal("nested-unscanned", entry.path)
            holds = _record_presence(entry.path)
            if holds is None:
                return _nested_refusal("nested-unscanned", entry.path)
            if holds:
                record, refusal = _owner_dead_past_grace(Path(entry.path), klass, ctx)
                if record is None:
                    return _nested_refusal("nested-unproven", entry.path)
                if refusal is not None:
                    return _nested_refusal("nested-owner", entry.path)
            stack.append((entry.path, depth + 1))
    return None


def _owner_dead_past_grace(
    path: Path, klass: ClassConfig, ctx: RunContext
) -> tuple[owner.OwnerRecord | None, ProofResult | None]:
    record = owner.read_record(path)
    if record is None:
        return None, refused("owner", "missing-record")
    state = owner.liveness(
        record,
        privileged=ctx.config.package.privileged_residency_read,
        ns_cache=ctx.ns_cache,
    )
    if state is owner.Liveness.ALIVE:
        return record, refused("owner", "alive")
    if state is owner.Liveness.UNKNOWN:
        return record, refused("owner", "unknown")
    since = ctx.dead_since.mark(record, ctx.now)
    if ctx.now - since < klass.grace_seconds:
        return record, refused("owner", "within-grace")
    return record, None


def _leftover_record_proof(
    directory: str, bound: ClassConfig, ctx: RunContext
) -> ProofResult | None:
    try:
        os.lstat(os.path.join(directory, owner.OWNER_FILE))
    except FileNotFoundError:
        return None
    except OSError:
        return _nested_refusal("nested-unscanned", directory)
    record, refusal = _owner_dead_past_grace(Path(directory), bound, ctx)
    if record is None:
        return _nested_refusal("nested-unproven", directory)
    if refusal is not None:
        return _nested_refusal("nested-owner", directory)
    return None


def _leftover_owner_proof(where: Path, bound: ClassConfig, ctx: RunContext) -> ProofResult | None:
    try:
        top = os.lstat(where)
    except OSError:
        return _nested_refusal("nested-unscanned", str(where))
    if not real_dir(top):
        return None
    stack = [str(where)]
    seen = 0
    while stack:
        if ctx.expired():
            return _nested_refusal("nested-unscanned", str(where))
        directory = stack.pop()
        refusal = _leftover_record_proof(directory, bound, ctx)
        if refusal is not None:
            return refusal
        try:
            found = listing(directory, ctx.deadline)
        except OSError:
            return _nested_refusal("nested-unscanned", directory)
        if found is None:
            return _nested_refusal("nested-unscanned", str(where))
        entries = [e for e in found if e.name != owner.OWNER_FILE]
        for entry in entries:
            seen += 1
            if seen > bound.nested_scan_max_entries:
                return _nested_refusal("nested-unscanned", str(where))
            descends = _descends(entry, top)
            if descends is None:
                return _nested_refusal("nested-unscanned", entry.path)
            if descends:
                stack.append(entry.path)
    return None


class QuarantinePurge:
    name = "quarantine-purge"
    kind = "quarantine"

    def __init__(self, roots: list[Path], owners: dict[Path, ClassConfig]) -> None:
        self.roots = roots
        self.owners = owners

    def candidates(self, ctx: RunContext) -> Iterable[Candidate]:
        for root in self.roots:
            directory = root / QUARANTINE_DIR
            try:
                if not real_dir(os.lstat(directory)):
                    continue
                entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
            except OSError:
                continue
            for entry in entries:
                yield Candidate(Path(entry.path), root, self.name)

    def prove(
        self,
        candidate: Candidate,
        ctx: RunContext,
        *,
        path: Path | None = None,
        snapshot: ResidencySnapshot | None = None,
    ) -> ProofResult:
        where = path or candidate.path
        if is_retained_holder(candidate.path):
            until = retention_deadline(where)
            if until is None:
                return refused("age", "retention-unknown")
            if ctx.now < until:
                return refused("age", "within-retention")
        elif path is None:
            newest = _quarantined_at(where, ctx.deadline)
            if newest is None:
                return refused("age", "unknown")
            if ctx.now - newest < ctx.config.package.quarantine_grace_seconds:
                return refused("age", "within-grace")
        refusal = _leftover_owner_proof(where, self.owners[candidate.root], ctx)
        if refusal is not None:
            return refusal
        refusal = _residency_and_flock(
            [where],
            snapshot or ctx.fresh_snapshot(),
            residency=True,
            flock=True,
            deadline=ctx.deadline,
        )
        return refusal or PROVED


def _quarantined_at(path: Path, deadline: float | None = None) -> float | None:
    newest = _newest_mtime(path, deadline)
    if newest is None or sys.platform == "win32":
        return newest
    try:
        return max(newest, os.lstat(path).st_ctime)
    except OSError:
        return None


def _unreadable_detail(found) -> str:
    cause = unreadable_cause(found.unreadable)
    listed = ", ".join(
        f"pid {item['pid']} ({item['name']}, {item['exe']}, denied {item['denied']})"
        for item in cause["processes"]
    )
    more = f" and {cause['more']} more" if cause["more"] else ""
    return f"{listed}{more}; see [package] residency_unreadable_allow"


def _residency_and_flock(
    paths: Sequence[Path],
    snapshot: ResidencySnapshot,
    *,
    residency: bool,
    flock: bool,
    deadline: float | None = None,
) -> ProofResult | None:
    for path in paths if residency else ():
        found = snapshot.residents(path)
        if found.state == "resident":
            return refused("residency", "resident")
        if found.state == "unknown":
            reason = refused("residency", found.reason or "unknown")
            return dataclasses.replace(reason, detail=_unreadable_detail(found))
    if flock:
        state = flock_state(paths, deadline)
        if state == "held":
            return refused("flock", "held")
        if state == proof.OVER_LIMIT:
            return dataclasses.replace(
                refused("flock", proof.OVER_LIMIT),
                detail=proof.over_limit_detail("flock", proof.FLOCK_FILE_LIMIT),
            )
        if state == "unknown":
            return refused("flock", "unknown")
    return None


@dataclass(frozen=True)
class TreeSize:
    bytes: int
    children: dict[str, int]
    partial: bool


def _same_device(info: os.stat_result, top: os.stat_result) -> bool:
    """Whether a directory entry is on *top*'s device. Windows ``DirEntry.stat`` leaves
    ``st_dev`` 0, and a mounted volume there is a reparse point ``real_dir`` already skips."""
    return sys.platform == "win32" or info.st_dev == top.st_dev


def tree_size(path: Path, deadline: float) -> TreeSize:
    """Allocated bytes under *path*, by top-level child, on its own device, until *deadline*."""
    try:
        top = os.lstat(path)
    except OSError:
        return TreeSize(0, {}, True)
    total = allocated_bytes(top)
    if not real_dir(top):
        return TreeSize(total, {}, False)
    children: dict[str, int] = {}
    stack: list[tuple[str, str | None]] = [(str(path), None)]
    partial = False
    while stack:
        directory, child = stack.pop()
        try:
            entries = listing(directory, deadline)
        except OSError:
            partial = True
            continue
        if entries is None:
            partial = True
            break
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                partial = True
                continue
            name = entry.name if child is None else child
            size = allocated_bytes(info)
            total += size
            children[name] = children.get(name, 0) + size
            if real_dir(info) and _same_device(info, top):
                stack.append((entry.path, name))
        if stack and time.monotonic() >= deadline:
            partial = True
            break
    return TreeSize(total, children, partial)


class OwnerRootClass:
    def __init__(self, klass: ClassConfig) -> None:
        self.klass = klass
        self.name = klass.name
        self._scan_deadline: float | None = None
        self.nested_scan: dict[str, Any] | None = None

    def over_budget(self, candidate: Candidate, ctx: RunContext) -> dict[str, Any] | None:
        """The budget reading of a live top-level owner root over ``live_budget_bytes``.

        Every root of one class shares one ``live_budget_scan_seconds`` walk bound per pass,
        inside the pass deadline. A walk cut short reports only a reading already over.
        """
        budget = self.klass.live_budget_bytes
        if budget is None or candidate.path.parent != candidate.root:
            return None
        record = owner.read_record(candidate.path)
        if record is None:
            return None
        if self._scan_deadline is None:
            self._scan_deadline = time.monotonic() + self.klass.live_budget_scan_seconds
        deadline = self._scan_deadline
        if ctx.deadline is not None:
            deadline = min(deadline, ctx.deadline)
        size = tree_size(candidate.path, deadline)
        if size.bytes <= budget:
            return None
        listed = (item for item in size.children.items() if item[0] != owner.OWNER_FILE)
        largest = sorted(listed, key=lambda item: (-item[1], item[0]))
        return {
            "class": self.name,
            "path": str(candidate.path),
            "owner": {
                "pid": record.pid,
                "start_token": record.start_token,
                "label": record.label,
                "producer": record.producer,
                "created_at": record.created_at,
            },
            "budget_bytes": budget,
            "bytes": size.bytes,
            "measured_partial": size.partial,
            "largest": [
                {"path": str(candidate.path / name), "bytes": used}
                for name, used in largest[:LARGEST_LIMIT]
            ],
        }

    def candidates(
        self, ctx: RunContext, *, targets: frozenset[str] | None = None
    ) -> Iterable[Candidate]:
        if targets is not None:
            for root, entry in _owner_root_entries(self.klass, ctx.config, ctx.deadline):
                if os.path.normcase(entry.path) in targets:
                    yield Candidate(Path(entry.path), root, self.name)
            return
        tops = _top_owner_roots(self.klass, ctx.config)
        for root, entry in tops:
            yield Candidate(Path(entry.path), root, self.name)
        if self.klass.nested_depth > 0:
            for root, entry in self._nested(ctx, tops):
                yield Candidate(Path(entry.path), root, self.name)

    def _nested(
        self, ctx: RunContext, tops: list[tuple[Path, os.DirEntry[str]]]
    ) -> Iterable[tuple[Path, os.DirEntry[str]]]:
        """The nested owner roots this pass's share reaches, resuming the last pass's walk.

        The walk goes through the top-level roots in path order from the root the cursor
        names, for at most ``nested_scan_seconds``. Where it stops, the cursor records the
        top-level root and the path inside it, and the next pass starts there.
        """
        path = nested_cursor_path(ctx.config, self.name)
        found = state.read_json(path)
        cursor = {} if found.corrupt or found.value is None else found.value
        top_at = cursor.get("top") if isinstance(cursor.get("top"), str) else None
        resume_at = cursor.get("at") if isinstance(cursor.get("at"), str) else None
        problem = found.problem or ("" if top_at is not None or not cursor else "malformed")
        order = sorted(tops, key=lambda item: item[1].path)
        start = (
            0
            if top_at is None
            else next((index for index, item in enumerate(order) if item[1].path >= top_at), 0)
        )
        deadline = time.monotonic() + self.klass.nested_scan_seconds
        if ctx.deadline is not None:
            deadline = min(deadline, ctx.deadline)
        following: dict[str, str | None] | None = None
        for root, entry in order[start:]:
            at = resume_at if entry.path == top_at else None
            if past(deadline):
                following = {"top": entry.path, "at": at}
                break
            resume = None if at is None else Path(at)
            walk = NestedWalk(Path(entry.path), self.klass, deadline, resume, hard=ctx.deadline)
            for inner in walk:
                yield root, inner
            if walk.stopped_at is not None:
                following = {"top": entry.path, "at": walk.stopped_at}
                break
        if not problem:
            state.write_json(path, following or {})
        self.nested_scan = {
            "status": "complete" if following is None else "partial",
            "next": following,
            **({"cursor": problem} if problem else {}),
        }

    def chunk_refusal(
        self, candidate: Candidate, kept: ProofResult, ctx: RunContext
    ) -> ProofResult | None:
        over = kept.reason == proof.OVER_LIMIT and kept.stage in ("manifest", "flock")
        if not over and kept.reason != proof.CUT_SHORT:
            return kept
        _, refusal = _owner_dead_past_grace(candidate.path, self.klass, ctx)
        if refusal is not None and refusal.reason in ("alive", "within-grace"):
            return kept
        return refusal

    def chunk_entries(self, ctx: RunContext) -> int:
        limits = [ctx.config.package.manifest_limit, proof.FLOCK_FILE_LIMIT]
        if self.klass.chunk_entries is not None:
            limits.append(self.klass.chunk_entries)
        return min(limits)

    def prove(
        self,
        candidate: Candidate,
        ctx: RunContext,
        *,
        path: Path | None = None,
        snapshot: ResidencySnapshot | None = None,
    ) -> ProofResult:
        where = path or candidate.path
        _, refusal = _owner_dead_past_grace(where, self.klass, ctx)
        if refusal is not None:
            return refusal
        if self.klass.nested_depth > 0:
            refusal = _nested_owner_proof(where, candidate, self.klass, ctx)
            if refusal is not None:
                return refusal
        refusal = _residency_and_flock(
            [where],
            snapshot or ctx.fresh_snapshot(),
            residency=True,
            flock=True,
            deadline=ctx.deadline,
        )
        return refusal or PROVED


def chunk_paths(
    top: Path, limit: int, deadline: float | None, *, max_members: int | None = None
) -> Iterator[list[Path]]:
    try:
        info = os.lstat(top)
    except OSError:
        return
    stack: list[tuple[str, list[list[Path]] | None]] = [(str(top), None)]
    while stack:
        directory, groups = stack.pop()
        if groups is not None:
            yield from groups
            continue
        try:
            found = listing(directory, deadline)
        except OSError:
            continue
        if found is None:
            return
        groups, group, count, split = [], [], 0, []
        for entry in sorted(found, key=lambda item: item.name):
            if entry.name.startswith(RESERVED_PREFIX):
                continue
            descends = _descends(entry, info)
            if descends is None:
                continue
            size = 1
            if descends:
                inside = tree_entries(Path(entry.path), limit - 1, deadline)
                if inside is None:
                    if past(deadline):
                        return
                    split.append(entry.path)
                    continue
                size += len(inside)
            elif not _regular(entry):
                continue
            if group and (
                count + size > limit or (max_members is not None and len(group) >= max_members)
            ):
                groups.append(group)
                group, count = [], 0
            group.append(Path(entry.path))
            count += size
        if group:
            groups.append(group)
        stack.append((directory, groups))
        stack.extend((path, None) for path in reversed(split))


def _regular(entry: os.DirEntry[str]) -> bool:
    try:
        return entry.is_file(follow_symlinks=False)
    except OSError:
        return False


def entries_left(path: Path, deadline: float | None) -> int | None:
    try:
        top = os.lstat(path)
    except OSError:
        return None
    count = 1
    stack = [str(path)] if real_dir(top) else []
    while stack:
        try:
            found = listing(stack.pop(), deadline)
        except OSError:
            return None
        if found is None:
            return None
        for entry in found:
            count += 1
            if _descends(entry, top):
                stack.append(entry.path)
    return count


class OwnerRootChunks:
    def __init__(self, engine: OwnerRootClass, owner_root: Path) -> None:
        self.klass = engine.klass
        self.name = engine.name
        self.owner_root = owner_root

    def prove(
        self,
        members: Sequence[Candidate],
        ctx: RunContext,
        *,
        paths: Sequence[Path] | None = None,
        snapshot: ResidencySnapshot | None = None,
    ) -> ProofResult:
        wheres = list(paths) if paths is not None else [m.path for m in members]
        if any(m.path.name == owner.OWNER_FILE for m in members):
            return refused("owner", "record")
        _, refusal = _owner_dead_past_grace(self.owner_root, self.klass, ctx)
        if refusal is not None:
            return refusal
        if any(self.owner_root not in m.path.parents for m in members):
            return refused("containment", "outside-owner-root")
        between = {
            above
            for m in members
            for above in itertools.takewhile(lambda p: p != self.owner_root, m.path.parents)
        }
        for above in sorted(between, key=lambda p: (-len(p.parts), str(p))):
            refusal = _leftover_record_proof(str(above), self.klass, ctx)
            if refusal is not None:
                return refusal
        if (
            paths is None
            and self.klass.grace_seconds > 0
            and any(
                m.newest is not None and ctx.now - m.newest < self.klass.grace_seconds
                for m in members
            )
        ):
            return refused("age", "within-grace")
        for where in wheres:
            refusal = _leftover_owner_proof(where, self.klass, ctx)
            if refusal is not None:
                return refusal
        refusal = _residency_and_flock(
            wheres,
            snapshot or ctx.fresh_snapshot(),
            residency=True,
            flock=True,
            deadline=ctx.deadline,
        )
        return refusal or PROVED


def _newest_mtime(path: Path, deadline: float | None = None) -> float | None:
    try:
        info = os.lstat(path)
    except OSError:
        return None
    newest = info.st_mtime
    if real_dir(info):
        entries = tree_entries(path, AGE_ENTRY_LIMIT, deadline)
        if entries is None:
            return None
        for entry in entries:
            try:
                newest = max(newest, os.lstat(entry).st_mtime)
            except FileNotFoundError:
                continue
            except OSError:
                return None
    return newest


def compile_patterns(patterns: Iterable[str]) -> re.Pattern[str] | None:
    patterns = list(patterns)
    if not patterns:
        return None
    return re.compile("|".join(f"(?:{fnmatch.translate(p)})" for p in patterns))


TRIM_ACTIVE = "active"


@dataclass
class BudgetWalk:
    counted: list[tuple[Candidate, int]] = field(default_factory=list)
    bytes: int = 0
    partial: bool = False


@dataclass(frozen=True)
class TrimRoot:
    volume: str | None
    state: str

    @property
    def active(self) -> bool:
        return self.state == TRIM_ACTIVE


class AgeResidueClass:
    def __init__(self, klass: ClassConfig) -> None:
        self.klass = klass
        self.name = klass.name
        self._match = compile_patterns(klass.match)
        self._keep = compile_patterns(klass.exclude)
        self._newest: dict[Path, float | None] = {}

    def newest(self, path: Path, deadline: float | None = None) -> float | None:
        if path not in self._newest:
            self._newest[path] = _newest_mtime(path, deadline)
        return self._newest[path]

    @property
    def trim_floor(self) -> float | None:
        floor = self.klass.trim_min_age_seconds
        return None if floor is None else min(floor, self.klass.min_age_seconds)

    def trim_roots(self, ctx: RunContext) -> dict[str, TrimRoot] | None:
        """Each root's trim state, or None when the class or the config has no trim tier."""
        pressure = ctx.config.pressure
        if not pressure.trim_enabled or self.trim_floor is None:
            return None
        found = {}
        for name in self.klass.roots:
            if name not in ctx.config.roots:
                continue
            volume = ctx.volume_of(ctx.config.roots[name].path)
            if volume is None:
                found[name] = TrimRoot(None, "trim/no-volume")
                continue
            entered = pressure.trim_entered(ctx.reading(volume))
            if entered is None:
                state = "trim/unknown-reading"
            else:
                state = TRIM_ACTIVE if entered else "trim/below-trim"
            found[name] = TrimRoot(volume, state)
        return found

    def trim_json(self, roots: dict[str, TrimRoot]) -> dict[str, Any]:
        active = any(item.active for item in roots.values())
        return {
            "active": active,
            "min_age_seconds": self.trim_floor if active else self.klass.min_age_seconds,
            "roots": {
                name: {"volume": item.volume, "state": item.state} for name, item in roots.items()
            },
        }

    def budget_walk(self, candidates: Iterable[Candidate], deadline: float) -> BudgetWalk:
        """Size *candidates* oldest first, by each entry's own mtime, until *deadline*.

        The counted entries are always the oldest prefix. A walk that stops at the deadline,
        or meets an entry it could not read in full, is partial, and its total is a floor. An
        entry whose age cannot be read leaves no true oldest prefix, so that walk counts nothing.
        """
        dated = []
        for candidate in candidates:
            try:
                dated.append((os.lstat(candidate.path).st_mtime, str(candidate.path), candidate))
            except FileNotFoundError:
                continue
            except OSError:
                return BudgetWalk(partial=True)
        walk = BudgetWalk()
        for _, _, candidate in sorted(dated, key=lambda item: item[:2]):
            if time.monotonic() >= deadline:
                walk.partial = True
                break
            size = tree_size(candidate.path, deadline)
            walk.counted.append((candidate, size.bytes))
            walk.bytes += size.bytes
            walk.partial = walk.partial or size.partial
        return walk

    def trim_only(self, path: Path, now: float) -> bool:
        """Whether *path* is eligible only through the trim floor, not by min_age_seconds."""
        newest = self.newest(path)
        return newest is not None and now - newest < self.klass.min_age_seconds

    def _selected(self, name: str) -> bool:
        if self._match is None or self._match.match(name) is None:
            return False
        return self._keep is None or self._keep.match(name) is None

    def candidates(self, ctx: RunContext) -> Iterable[Candidate]:
        for root in _root_paths(self.klass, ctx.config):
            for entry in _entries(root):
                if self._selected(entry.name) and not _is_owner_root(entry):
                    yield Candidate(Path(entry.path), root, self.name)

    def excluded(self, ctx: RunContext) -> Iterable[Outcome]:
        """Each entry ``match`` selects and ``exclude`` keeps, kept as ``config/excluded`` with
        the pattern and the config line that names it."""
        if self._match is None or self._keep is None or ctx.expired():
            return
        source = ctx.config.source
        for root in _root_paths(self.klass, ctx.config):
            for entry in sorted(_entries(root, ctx.deadline), key=lambda item: item.name):
                if self._match.match(entry.name) is None or _is_owner_root(entry):
                    continue
                pattern = next(
                    (p for p in self.klass.exclude if fnmatch.fnmatchcase(entry.name, p)), None
                )
                if pattern is None:
                    continue
                line = source_line(source, self.name, "exclude", pattern)
                where = "" if source is None else f" ({source}{'' if line is None else f':{line}'})"
                detail = f'exclude = "{pattern}" in [[class]] {self.name}{where}'
                kept = dataclasses.replace(refused("config", "excluded"), detail=detail)
                yield Outcome(entry.path, kept, "kept")

    def prove(
        self,
        candidate: Candidate,
        ctx: RunContext,
        *,
        path: Path | None = None,
        snapshot: ResidencySnapshot | None = None,
        min_age: float | None = None,
    ) -> ProofResult:
        where = path or candidate.path
        if path is None:
            if candidate.newest is not None:
                self._newest[where] = candidate.newest
            newest = self.newest(where, ctx.deadline)
            if newest is None:
                return refused("age", "unknown")
            floor = self.klass.min_age_seconds if min_age is None else min_age
            if ctx.now - newest < floor:
                return refused("age", "too-young")
        refusal = _residency_and_flock(
            [where],
            snapshot or ctx.fresh_snapshot(),
            residency="not-resident" in self.klass.require,
            flock="no-flock" in self.klass.require,
            deadline=ctx.deadline,
        )
        if refusal is None and "not-tmpdir" in self.klass.require:
            markers = ctx.tmpdirs() if path is None else ctx.fresh_tmpdirs()
            refusal = markers.check(candidate.path)
        if refusal is None and "not-argv" in self.klass.require:
            named = ctx.argvs() if path is None else ArgvSnapshot.take()
            refusal = named.check(candidate.path)
        return refusal or PROVED


def _same_user(proc: psutil.Process) -> bool | None:
    try:
        if sys.platform == "win32":
            return proc.username() == psutil.Process().username()
        return proc.uids().real == os.getuid()
    except psutil.NoSuchProcess:
        return False
    except psutil.Error:
        return None


def _marker_names() -> tuple[str, ...]:
    return ("TEMP", "TMP") if sys.platform == "win32" else ("TMPDIR",)


def _normal(path: str) -> str:
    resolved = os.path.normpath(os.path.realpath(path))
    return os.path.normcase(resolved) if sys.platform == "win32" else resolved


TMPDIR_NAMES = ("TMPDIR", "TEMP", "TMP")


def _markers(proc: psutil.Process, names: Iterable[str]) -> tuple[str, ...] | None:
    """The normalised temp-dir variables *names* of *proc*: none when it is gone or a zombie
    (which holds no environment and no files), None when its environment cannot be read."""
    try:
        environment = proc.environ()
    except psutil.NoSuchProcess:
        return ()
    except (psutil.Error, OSError):
        return () if _zombie(proc) else None
    return tuple(_normal(environment[name]) for name in names if environment.get(name))


def _zombie(proc: psutil.Process) -> bool:
    try:
        return proc.status() == psutil.STATUS_ZOMBIE
    except psutil.NoSuchProcess:
        return True
    except psutil.Error:
        return False


def _marked(proc: psutil.Process, root: Path) -> bool | None:
    found = _markers(proc, _marker_names())
    return None if found is None else _normal(str(root)) in found


def _marked_pids(roots: list[Path]) -> dict[Path, set[int]]:
    wanted = {_normal(str(root)): root for root in roots}
    found: dict[Path, set[int]] = {root: set() for root in roots}
    own = os.getpid()
    for proc in proof.PROCESS_SOURCE():
        if proc.pid == own or _same_user(proc) is not True:
            continue
        for value in _markers(proc, _marker_names()) or ():
            if value in wanted:
                found[wanted[value]].add(proc.pid)
    return found


@dataclass(frozen=True)
class TmpdirSnapshot:
    """Every same-user process's TMPDIR, TEMP and TMP, this one's included, and the pids whose
    environment could not be read. A process the residency allow list trusts is skipped for both."""

    markers: tuple[str, ...]
    unreadable: tuple[int, ...]

    @classmethod
    def take(cls, allow: tuple[proof.AllowEntry, ...] = ()) -> TmpdirSnapshot:
        own = os.getpid()
        table = {proc.pid: proc for proc in proof.PROCESS_SOURCE()}
        markers = [_normal(os.environ[name]) for name in TMPDIR_NAMES if os.environ.get(name)]
        unreadable: list[int] = []
        for proc in table.values():
            same = None if proc.pid == own else _same_user(proc)
            if proc.pid == own or same is False:
                continue
            found = None if same is None else _markers(proc, TMPDIR_NAMES)
            if found is not None:
                markers.extend(found)
            elif not proof._allowed(proc, allow, table):
                unreadable.append(proc.pid)
        return cls(tuple(markers), tuple(unreadable))

    def check(self, path: Path) -> ProofResult | None:
        root = _normal(str(path))
        if any(proof._inside(marker, root) for marker in self.markers):
            return refused("tmpdir", "in-use")
        if self.unreadable:
            return refused("tmpdir", "unknown")
        return None


def _argv_values(argv: list[str]) -> tuple[list[str], bool]:
    """The path-like values of *argv*: every element, and the value of each ``--opt=value``
    element. The flag is whether a relative value after argv[0] needs the working directory."""
    values: list[str] = []
    relative = False
    for position, item in enumerate(argv):
        if item.startswith("--") and "=" in item:
            item = item.split("=", 1)[1]
        elif item.startswith("-"):
            continue
        if not item:
            continue
        values.append(item)
        relative = relative or (position > 0 and not os.path.isabs(item))
    return values, relative


def _argv_normal(value: str, cwd: str | None) -> str | None:
    if not os.path.isabs(value):
        if cwd is None:
            return None
        value = os.path.join(cwd, value)
    try:
        return _normal(value)
    except (OSError, ValueError):
        return os.path.normcase(os.path.normpath(value))


def _command_line(proc: psutil.Process) -> list[str]:
    """The not-argv read: it only ever keeps a candidate, never selects a process to signal."""
    return proc.cmdline()


def _gone(proc: psutil.Process, error: Exception) -> bool:
    return isinstance(error, psutil.NoSuchProcess) or _zombie(proc)


@dataclass(frozen=True)
class ArgvSnapshot:
    """Every same-user process's command-line paths, this one's included, and the processes
    whose owner, command line or needed working directory could not be read.

    No allow list applies: residency_unreadable_allow certifies only that a process holds no
    file, not that its command line names no path. A zombie counts as gone.
    """

    named: tuple[tuple[int, str], ...]
    unknown: tuple[tuple[int, str], ...]

    @classmethod
    def take(cls) -> ArgvSnapshot:
        table = {proc.pid: proc for proc in proof.PROCESS_SOURCE()}
        own = os.getpid()
        if own not in table:
            table[own] = psutil.Process(own)
        named: list[tuple[int, str]] = []
        unknown: list[tuple[int, str]] = []
        for proc in table.values():
            same = _same_user(proc)
            if same is False:
                continue
            if same is None:
                if not _zombie(proc):
                    unknown.append((proc.pid, "owner"))
                continue
            try:
                argv = _command_line(proc)
            except (psutil.Error, OSError) as error:
                if not _gone(proc, error):
                    unknown.append((proc.pid, "cmdline"))
                continue
            values, relative = _argv_values(argv)
            cwd = None
            if relative:
                try:
                    cwd = proc.cwd()
                except (psutil.Error, OSError) as error:
                    if not _gone(proc, error):
                        unknown.append((proc.pid, "cwd"))
            for value in values:
                found = _argv_normal(value, cwd)
                if found is not None:
                    named.append((proc.pid, found))
        return cls(tuple(named), tuple(sorted(unknown)))

    def check(self, path: Path) -> ProofResult | None:
        root = _normal(str(path))
        for pid, value in self.named:
            if proof._inside(value, root):
                return dataclasses.replace(refused("argv", "named"), detail=f"pid={pid}")
        if self.unknown:
            pid, what = self.unknown[0]
            detail = f"pid={pid} field={what}"
            return dataclasses.replace(refused("argv", "unknown"), detail=detail)
        return None


class OwnerProcessClass:
    def __init__(self, klass: ClassConfig) -> None:
        self.klass = klass
        self.name = klass.name

    def candidates(
        self, ctx: RunContext, *, targets: frozenset[str] | None = None
    ) -> Iterable[process.ProcessCandidate]:
        dead_roots = []
        for root in _root_paths(self.klass, ctx.config):
            for entry in _entries(root):
                if targets is not None and os.path.normcase(entry.path) not in targets:
                    continue
                if not _is_owner_root(entry):
                    continue
                path = Path(entry.path)
                _, refusal = _owner_dead_past_grace(path, self.klass, ctx)
                if refusal is None:
                    dead_roots.append(path)
        if not dead_roots:
            return
        marked = _marked_pids(dead_roots)
        snapshot = ctx.snapshot()
        for path in dead_roots:
            record = owner.read_record(path)
            try:
                info = os.stat(path)
            except OSError:
                continue
            fence = {"root": str(path), "st_dev": info.st_dev, "st_ino": info.st_ino}
            pids = marked[path] | set(snapshot.residents(path).pids)
            for pid in sorted(pids):
                token = owner.start_token(pid)
                if token is not None:
                    yield process.ProcessCandidate(
                        pid,
                        token,
                        path,
                        self.name,
                        None if record is None else record.as_json(),
                        fence,
                    )

    def prove(self, candidate: process.ProcessCandidate, ctx: RunContext) -> ProofResult:
        if candidate.pid == os.getpid():
            return refused("process", "self")
        record, refusal = _owner_dead_past_grace(candidate.root, self.klass, ctx)
        if refusal is not None:
            return refusal
        found = owner.probe(candidate.pid)
        if found.state is owner.Liveness.DEAD:
            return refused("process", "gone")
        if found.state is owner.Liveness.UNKNOWN:
            return refused("process", "unknown")
        if found.start_token != candidate.start_token:
            return refused("process", "token-changed")
        try:
            proc = psutil.Process(candidate.pid)
        except psutil.Error:
            return refused("process", "gone")
        same = _same_user(proc)
        if same is None:
            return refused("process", "user-unknown")
        if not same:
            return refused("process", "other-user")
        if record is None or candidate.start_token <= record.start_token:
            return refused("process", "not-younger-than-owner")
        marker = _marked(proc, candidate.root)
        if marker is None:
            return refused("process", "environ-unknown")
        if not marker:
            return refused("process", "no-marker")
        if hasattr(os, "getsid"):
            if record.sid is None:
                return refused("process", "owner-sid-unknown")
            sid = owner.session_id(candidate.pid)
            if sid is None:
                return refused("process", "session-unknown")
            if sid != record.sid:
                return refused("process", "left-session")
        keep = ctx.keep_exe()
        if keep:
            try:
                exe = proc.exe()
            except (psutil.Error, OSError):
                return refused("process", "exe-unknown")
            if not exe or _normal(exe) in keep:
                return refused("process", "keep-exe")
        return PROVED


def shortfall_bytes(reading: measure.Reading, config: Config, exit_pct: float | None = None) -> int:
    """Bytes to free to fall to *exit_pct* (default ``act_pct - exit_margin_pct``)."""
    target = config.pressure.act_pct - config.pressure.exit_margin_pct
    if exit_pct is not None:
        target = exit_pct
    total = reading.bytes_used + reading.bytes_avail
    return max(0, math.ceil(reading.bytes_used - target / 100.0 * total))


def render_tool_argv(
    argv: Iterable[str], *, volume: str | None, shortfall: int | None
) -> list[str]:
    rendered = []
    for part in argv:
        if volume is not None:
            part = part.replace("{volume}", volume)
        if shortfall is not None:
            part = part.replace("{shortfall_bytes}", str(shortfall))
        rendered.append(part)
    return rendered


class ToolCommandClass:
    def __init__(self, klass: ClassConfig) -> None:
        self.klass = klass
        self.name = klass.name

    def execute(self, ctx: RunContext) -> ClassReport:
        report = ClassReport(self.name, self.klass.kind)
        volume_path: str | None = None
        shortfall: int | None = None
        if self.klass.volume is not None:
            reading = ctx.reading(self.klass.volume)
            if reading is None or reading.status != "ok":
                report.status = "skipped-unknown-reading"
                report.reason = "no-reading" if reading is None else reading.reason
                return report
            volume_path = reading.path
            pressure = ctx.config.pressure
            if self.klass.target == "trim":
                if not pressure.trim_enabled or not pressure.trim_entered(reading):
                    report.status = "skipped-not-needed"
                    return report
                shortfall = pressure.trim_shortfall(reading)
            else:
                shortfall = shortfall_bytes(reading, ctx.config)
                if shortfall == 0:
                    report.status = "skipped-not-needed"
                    return report
        argv = render_tool_argv(self.klass.run, volume=volume_path, shortfall=shortfall)
        report.command = {"argv": argv}
        if ctx.dry_run or not ctx.config.class_apply(self.klass):
            report.status = "skipped-dry-run"
            return report
        budget = ctx.command_timeout(self.klass.timeout_seconds)
        if budget is None:
            return _cut(report, ctx)
        result = process.run_command(argv, timeout=budget[0])
        report.command.update({"exit": result.returncode, "reason": result.reason})
        if budget[1] and result.reason == "timeout":
            return _cut(report, ctx)
        if result.returncode != 0:
            report.status = "failing"
            report.reason = result.reason or f"exit-{result.returncode}"
            report.command["stderr"] = result.stderr_excerpt
            if not result.reason.startswith("spawn-") and _busy(self.klass, result.stderr):
                report.status, report.reason = "skipped-busy", "busy"
        return report


def _busy(klass: ClassConfig, stderr: str) -> bool:
    return any(re.search(pattern, stderr) for pattern in klass.busy_output)


def _cut(report: ClassReport, ctx: RunContext) -> ClassReport:
    report.status = IN_PROGRESS
    report.reason = ctx.cut_reason
    return report


COMMAND_RESULT_KEYS = {"reclaimed": int, "bytes_freed": int, "refused": int, "errors": list}


class CommandClass:
    def __init__(self, klass: ClassConfig) -> None:
        self.klass = klass
        self.name = klass.name

    def execute(self, ctx: RunContext) -> ClassReport:
        report = ClassReport(self.name, self.klass.kind)
        argv = list(self.klass.run)
        if ctx.dry_run or not ctx.config.class_apply(self.klass):
            argv.append("--dry-run")
        report.command = {"argv": argv}
        budget = ctx.command_timeout(self.klass.timeout_seconds)
        if budget is None:
            return _cut(report, ctx)
        result = process.run_command(argv, timeout=budget[0])
        report.command.update({"exit": result.returncode, "reason": result.reason})
        if budget[1] and result.reason == "timeout":
            return _cut(report, ctx)
        parsed: Any = None
        if result.returncode == 0:
            try:
                parsed = json.loads(result.stdout)
            except ValueError:
                parsed = None
        valid = isinstance(parsed, dict) and all(
            isinstance(parsed.get(key), kind) and not isinstance(parsed.get(key), bool)
            for key, kind in COMMAND_RESULT_KEYS.items()
        )
        if not valid:
            report.status = "failing"
            report.reason = result.reason or (
                f"exit-{result.returncode}" if result.returncode else "unparsable-output"
            )
            report.command["stderr"] = result.stderr_excerpt
            return report
        report.reclaimed = parsed["reclaimed"]
        report.bytes_freed = parsed["bytes_freed"]
        report.refused["command/refused"] = parsed["refused"]
        report.command["result"] = parsed
        if parsed["errors"]:
            report.status = "failing"
            report.reason = "command-errors"
        return report


def build(klass: ClassConfig) -> Any:
    kinds = {
        "owner-root": OwnerRootClass,
        "owner-process": OwnerProcessClass,
        "age-residue": AgeResidueClass,
        "tool-command": ToolCommandClass,
        "command": CommandClass,
    }
    return kinds[klass.kind](klass)
