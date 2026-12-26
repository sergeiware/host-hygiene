"""Proof verdicts, run visibility, residency of processes in a tree and the flock probe."""

from __future__ import annotations

import errno
import os
import re
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from enum import Enum
from itertools import repeat
from pathlib import Path
from typing import Literal

import psutil

REASON_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{0,79}")
VISIBILITY_STAGE = "visibility"
IDENTITY_UID_MAP = ("0", "0", "4294967295")
DEFAULT_MAX_BLIND_RATIO = 0.05
RESIDENCY_FILE_LIMIT = 2000
FLOCK_FILE_LIMIT = 10000
_VANISHED = frozenset({errno.ENOENT, errno.ESRCH})
_DENIED = frozenset({errno.EACCES, errno.EPERM})

Residency = Literal["none", "resident", "unknown"]
FlockState = Literal["none", "held", "unknown", "over-limit"]
OVER_LIMIT = "over-limit"
CUT_SHORT = "cut-short"


class SharingViolation(PermissionError):
    pass


class Verdict(Enum):
    PROVED = "proved"
    REFUSED = "refused"
    BLIND = "blind"
    ERROR = "error"


def token(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._:+-]+", "-", str(value)).strip("-")[:80]
    return cleaned if REASON_PATTERN.fullmatch(cleaned or "") else "unspecified"


@dataclass(frozen=True)
class ProofResult:
    verdict: Verdict
    stage: str
    reason: str
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.verdict, Verdict):
            raise ValueError("verdict must be a Verdict")
        for value, what in ((self.stage, "stage"), (self.reason, "reason")):
            if not isinstance(value, str) or REASON_PATTERN.fullmatch(value) is None:
                raise ValueError(f"{what} must be a bounded token, got {value!r:.40}")

    @property
    def proved(self) -> bool:
        return self.verdict is Verdict.PROVED

    def as_json(self) -> dict[str, str]:
        value = {"verdict": self.verdict.value, "stage": self.stage, "reason": self.reason}
        if self.detail:
            value["detail"] = self.detail
        return value


PROVED = ProofResult(Verdict.PROVED, "proof", "all-checks-held")


def refused(stage: str, reason: str) -> ProofResult:
    return ProofResult(Verdict.REFUSED, stage, token(reason))


Identity = tuple[int, int]
DEFAULT_MANIFEST_LIMIT = 50000
REPARSE_ATTRIBUTE = 0x400


def identity_of(info: os.stat_result) -> Identity:
    return (info.st_dev, info.st_ino)


def is_reparse(info: os.stat_result) -> bool:
    return bool(getattr(info, "st_file_attributes", 0) & REPARSE_ATTRIBUTE)


def real_dir(info: os.stat_result) -> bool:
    return stat.S_ISDIR(info.st_mode) and not is_reparse(info)


def _walks(entry: os.DirEntry[str]) -> bool:
    return entry.is_dir(follow_symlinks=False) and real_dir(entry.stat(follow_symlinks=False))


def path_identity(path: str | os.PathLike[str]) -> Identity:
    if sys.platform == "win32":
        return _windows_identity(os.fspath(path))
    return identity_of(os.lstat(path))


@dataclass(frozen=True)
class Candidate:
    path: Path
    root: Path
    klass: str
    identity: Identity | None = None
    parent_identity: Identity | None = None
    manifest: frozenset[Identity] | None = None
    newest: float | None = None

    def __post_init__(self) -> None:
        path = Path(os.path.abspath(self.path))
        root = Path(os.path.abspath(self.root))
        if path == root or not path.is_relative_to(root):
            raise ValueError("a candidate must sit inside its configured root")
        object.__setattr__(self, "path", path)
        object.__setattr__(self, "root", root)

    @property
    def bound(self) -> bool:
        return (
            self.identity is not None
            and self.parent_identity is not None
            and self.manifest is not None
        )


def past(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def listing(
    directory: str | os.PathLike[str], deadline: float | None
) -> list[os.DirEntry[str]] | None:
    """The entries of *directory*, read one at a time so a directory too large to list before
    *deadline* returns None instead of blocking past it. A read error raises OSError."""
    found = []
    with os.scandir(directory) as entries:
        for entry in entries:
            if past(deadline):
                return None
            found.append(entry)
    return found


@dataclass(frozen=True)
class Unbound:
    """Why a candidate could not be bound: ``over-limit`` when its tree holds more entries
    than the limit, else ``unknown`` (a read error or the deadline). ``detail`` names the
    limit, or the call, errno and path that failed."""

    reason: str
    detail: str = field(default="", compare=False)


def over_limit_detail(stage: str, limit: int) -> str:
    if stage == "manifest":
        return f"more than manifest_limit = {limit} entries"
    return f"more than {limit} files, the flock probe's file limit"


def _failed(call: str, error: OSError, path: str | os.PathLike[str]) -> Unbound:
    name = errno.errorcode.get(error.errno or 0, type(error).__name__)
    return Unbound("unknown", f"{call} {name}: {os.fspath(path)}")


_DEADLINE = Unbound("unknown", "stopped at the pass deadline")


class TreeOverLimit(Exception):
    pass


def _entry_identity(entry: os.DirEntry[str], info: os.stat_result) -> Identity:
    if sys.platform == "win32":
        return path_identity(entry.path)
    return identity_of(info)


def bind(
    candidate: Candidate, *, limit: int = DEFAULT_MANIFEST_LIMIT, deadline: float | None = None
) -> Candidate | Unbound:
    """*candidate* with its identity, the manifest of every entry in its tree and the newest
    mtime among them, all read from one lstat per entry. Unbound when the tree cannot be read
    in full, holds more than *limit* entries or *deadline* passes."""
    try:
        info = os.lstat(candidate.path)
    except OSError as error:
        return _failed("lstat", error, candidate.path)
    try:
        own = path_identity(candidate.path)
        parent = path_identity(candidate.path.parent)
    except OSError as error:
        return _failed("identity", error, candidate.path)
    manifest = {own}
    newest = info.st_mtime
    if real_dir(info):
        stack = [str(candidate.path)]
        while stack:
            if past(deadline):
                return _DEADLINE
            directory = stack.pop()
            try:
                entries = listing(directory, deadline)
            except OSError as error:
                return _failed("scandir", error, directory)
            if entries is None:
                return _DEADLINE
            for entry in entries:
                if past(deadline):
                    return _DEADLINE
                try:
                    entry_info = os.lstat(entry.path)
                except OSError as error:
                    return _failed("lstat", error, entry.path)
                try:
                    identity = _entry_identity(entry, entry_info)
                except OSError as error:
                    return _failed("identity", error, entry.path)
                manifest.add(identity)
                if len(manifest) > limit:
                    return Unbound(OVER_LIMIT, over_limit_detail("manifest", limit))
                newest = max(newest, entry_info.st_mtime)
                if real_dir(entry_info):
                    stack.append(entry.path)
    return Candidate(
        candidate.path,
        candidate.root,
        candidate.klass,
        own,
        parent,
        frozenset(manifest),
        newest,
    )


@dataclass(frozen=True)
class Outcome:
    target: str
    proof: ProofResult
    action: Literal[
        "removed",
        "planned",
        "kept",
        "deferred",
        "terminated",
        "killed",
        "error",
        "quarantined",
        "purged",
    ]
    inodes: int = 0
    bytes_freed: int = 0
    moved_to: str | None = None

    @property
    def reclaimed(self) -> bool:
        return self.action in ("removed", "terminated", "killed", "purged")

    def as_json(self) -> dict[str, object]:
        return {
            "target": self.target,
            "action": self.action,
            **self.proof.as_json(),
            "inodes": self.inodes,
            "bytes_freed": self.bytes_freed,
            **({"moved_to": self.moved_to} if self.moved_to is not None else {}),
        }


@dataclass(frozen=True)
class Visibility:
    state: Literal["visible", "blind"]
    reason: str
    readable: int
    blind: int

    @property
    def is_blind(self) -> bool:
        return self.state == "blind"

    def as_json(self) -> dict[str, object]:
        return {
            "state": self.state,
            "reason": self.reason,
            "readable": self.readable,
            "blind": self.blind,
        }


def under_visibility(proof: ProofResult, seen: Visibility) -> ProofResult:
    if not seen.is_blind:
        return proof
    return ProofResult(Verdict.BLIND, VISIBILITY_STAGE, token(seen.reason or "blind"))


def _verdict(readable: int, blind: int, max_blind_ratio: float) -> Visibility:
    seen = readable + blind
    if seen == 0:
        return Visibility("blind", "proc-unreadable", readable, blind)
    if blind / seen > max_blind_ratio:
        return Visibility("blind", "blind-pid-ratio", readable, blind)
    return Visibility("visible", "", readable, blind)


def scan_visibility(
    *, proc_root: Path = Path("/proc"), max_blind_ratio: float = DEFAULT_MAX_BLIND_RATIO
) -> Visibility:
    if sys.platform.startswith("linux"):
        return _scan_linux(proc_root, max_blind_ratio)
    return _scan_psutil(max_blind_ratio)


def visibility() -> Literal["visible", "blind"]:
    return scan_visibility().state


def _status_fields(process: Path) -> tuple[dict[str, str] | None, str]:
    try:
        text = (process / "status").read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        return None, "vanished" if error.errno in _VANISHED else "unreadable"
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key] = value.strip()
    return fields, "ok"


def _real_uid(fields: dict[str, str]) -> int | None:
    try:
        return int(fields["Uid"].split()[0])
    except (KeyError, IndexError, ValueError):
        return None


def _cap_eff(fields: dict[str, str] | None) -> int | None:
    if fields is None:
        return None
    try:
        return int(fields["CapEff"], 16)
    except (KeyError, ValueError):
        return None


def _linux_pid(process: Path, caller: int, caller_caps: int | None) -> str | None:
    fields, status = _status_fields(process)
    if status == "vanished":
        return None
    if fields is None or _real_uid(fields) is None:
        return "blind"
    if _real_uid(fields) != caller:
        return None
    try:
        os.readlink(process / "cwd")
    except OSError as error:
        if error.errno in _VANISHED:
            return None
        if error.errno in _DENIED:
            try:
                if (process / "fd").stat().st_uid != caller:
                    return None
            except OSError:
                pass
            caps = _cap_eff(fields)
            if caller_caps is not None and caps is not None and caps & ~caller_caps:
                return None
        return "blind"
    return "readable"


def _scan_linux(proc_root: Path, max_blind_ratio: float) -> Visibility:
    try:
        mapping = (proc_root / "self" / "uid_map").read_text(encoding="utf-8").split()
        names = [entry.name for entry in os.scandir(proc_root) if entry.name.isdigit()]
    except OSError:
        return Visibility("blind", "proc-unreadable", 0, 0)
    caller = os.getuid()
    caller_caps = _cap_eff(_status_fields(proc_root / "self")[0])
    seen = [_linux_pid(proc_root / name, caller, caller_caps) for name in names]
    readable, blind = seen.count("readable"), seen.count("blind")
    if tuple(mapping) != IDENTITY_UID_MAP:
        return Visibility("blind", "child-user-namespace", readable, blind)
    return _verdict(readable, blind, max_blind_ratio)


def _scan_psutil(max_blind_ratio: float) -> Visibility:
    try:
        me = psutil.Process().username()
        processes = list(psutil.process_iter())
    except psutil.Error:
        return Visibility("blind", "proc-unreadable", 0, 0)
    readable = blind = 0
    for process in processes:
        try:
            if process.username() != me:
                continue
        except psutil.Error:
            continue
        try:
            process.create_time()
        except psutil.NoSuchProcess:
            continue
        except psutil.Error:
            blind += 1
            continue
        readable += 1
    return _verdict(readable, blind, max_blind_ratio)


def _inside(path: str, root: str) -> bool:
    if not path:
        return False
    if sys.platform == "win32":
        path, root = os.path.normcase(path), os.path.normcase(root)
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _holders(views: tuple[_ProcessView, ...], root: str) -> tuple[int, ...]:
    """The pids of *views* with a path at or under *root*.

    A snapshot holds tens of thousands of paths and is matched once per candidate, so the
    prefix is built once and the scan runs in C.
    """
    if sys.platform == "win32":
        return tuple(view.pid for view in views if any(_inside(p, root) for p in view.paths))
    prefix = root.rstrip(os.sep) + os.sep
    return tuple(
        view.pid
        for view in views
        if root in view.paths or any(map(str.startswith, view.paths, repeat(prefix)))
    )


def _real(path: Path) -> str:
    return os.path.realpath(path)


@dataclass(frozen=True)
class Unreadable:
    pid: int
    name: str
    exe: str
    owner_known: bool
    read: str = ""

    def as_json(self) -> dict[str, object]:
        return {
            "pid": self.pid,
            "name": self.name or "unreadable",
            "exe": self.exe,
            "owner": "same-user" if self.owner_known else "unknown",
            "denied": self.read or "unknown",
        }


CAUSE_LIMIT = 20
ALLOW_HINT = (
    "measure these processes, then declare each trusted one in [package] residency_unreadable_allow"
)


def unreadable_cause(items: Iterable[Unreadable]) -> dict[str, object]:
    found = sorted(items, key=lambda item: item.pid)
    return {
        "processes": [item.as_json() for item in found[:CAUSE_LIMIT]],
        "more": max(0, len(found) - CAUSE_LIMIT),
        "hint": ALLOW_HINT,
    }


@dataclass(frozen=True)
class ResidencyResult:
    state: Residency
    pids: tuple[int, ...] = ()
    reason: str = ""
    unreadable: tuple[Unreadable, ...] = ()


@dataclass
class _ProcessView:
    pid: int
    paths: list[str] = field(default_factory=list)


def _same_user(process: psutil.Process, me: object) -> bool | None:
    try:
        if sys.platform == "win32":
            return process.username() == me
        return process.uids().real == me
    except psutil.NoSuchProcess:
        return False
    except psutil.Error:
        return None


def _maps_linux(pid: int) -> list[str]:
    paths = []
    with open(f"/proc/{pid}/maps", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            parts = line.split(maxsplit=5)
            if len(parts) == 6 and parts[5].startswith("/"):
                paths.append(parts[5].rstrip("\n").removesuffix(" (deleted)"))
    return paths


PRIVILEGED_CHUNK = 40
PRIVILEGED_MAX_FIND_CALLS = 8
PRIVILEGED_TIMEOUT_SECONDS = 20.0
PRIVILEGED_PREFIX = ("sudo", "-n")
_FIND = "/usr/bin/find"
_CAT = "/usr/bin/cat"


def _target_path(target: str) -> str | None:
    if not target.startswith("/"):
        return None
    return target.removesuffix(" (deleted)")


def _privileged_run(argv: list[str]) -> tuple[bytes, bool]:
    try:
        done = subprocess.run(
            [*PRIVILEGED_PREFIX, *argv],
            capture_output=True,
            timeout=PRIVILEGED_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return b"", False
    return done.stdout, done.returncode == 0


def _parse_find_links(out: bytes) -> dict[int, list[tuple[str, str]]]:
    if not out:
        return {}
    last_nul = out.rfind(b"\0")
    if last_nul < 0:
        return {}
    fields = out[:last_nul].split(b"\0")
    found: dict[int, list[tuple[str, str]]] = {}
    for index in range(len(fields) // 2):
        raw = fields[2 * index]
        target = fields[2 * index + 1]
        parts = raw.decode("utf-8", "replace").split("/")
        if len(parts) < 4 or not parts[2].isdigit():
            continue
        name = "/".join(parts[3:])
        found.setdefault(int(parts[2]), []).append((name, target.decode("utf-8", "replace")))
    return found


def _privileged_find_once(
    pids: list[int], leaves: tuple[str, ...]
) -> tuple[dict[int, list[tuple[str, str]]], bool]:
    roots = [f"/proc/{pid}/{leaf}" for pid in pids for leaf in leaves]
    out, clean = _privileged_run(
        [_FIND, *roots, "-maxdepth", "1", "-type", "l", "-printf", "%p\\0%l\\0"]
    )
    return _parse_find_links(out), clean


def _privileged_find(
    pids: list[int],
    leaves: tuple[str, ...],
    *,
    allow_partial: bool = False,
    max_calls: int = PRIVILEGED_MAX_FIND_CALLS,
) -> dict[int, list[tuple[str, str]]]:
    if not pids or max_calls <= 0:
        return {}
    if allow_partial:
        found, _ = _privileged_find_once(pids, leaves)
        return found
    merged: dict[int, list[tuple[str, str]]] = {}
    queue: list[list[int]] = [list(pids)]
    calls = 0
    while queue and calls < max_calls:
        batch = queue.pop(0)
        calls += 1
        found, clean = _privileged_find_once(batch, leaves)
        if clean:
            merged.update(found)
        elif len(batch) > 1:
            mid = len(batch) // 2
            queue.append(batch[:mid])
            queue.append(batch[mid:])
    return merged


def _privileged_links(pids: list[int]) -> dict[int, list[str]]:
    found: dict[int, list[str]] = {}
    for pid, links in _privileged_find(pids, ("cwd", "fd")).items():
        paths = found.setdefault(pid, [])
        for name, target in links:
            path = target if name == "cwd" else _target_path(target)
            if path is not None:
                paths.append(path)
    return found


def privileged_pid_namespaces(pids: list[int]) -> dict[int, str]:
    found: dict[int, str] = {}
    for start in range(0, len(pids), PRIVILEGED_CHUNK):
        chunk = _privileged_find(
            pids[start : start + PRIVILEGED_CHUNK], ("ns",), allow_partial=True
        )
        for pid, links in chunk.items():
            for name, target in links:
                if name == "ns/pid":
                    found[pid] = target
    return found


def _privileged_maps(pid: int) -> list[str] | None:
    out, clean = _privileged_run([_CAT, "--", f"/proc/{pid}/maps"])
    if not clean or not out:
        return None
    paths = []
    for line in out.decode("utf-8", "replace").splitlines():
        parts = line.split(maxsplit=5)
        if len(parts) == 6 and parts[5].startswith("/"):
            paths.append(parts[5].removesuffix(" (deleted)"))
    return paths


def _privileged_linux(pids: list[int]) -> dict[int, list[str]]:
    """The cwd, open files and mapped files of *pids* read through ``sudo -n`` with two fixed
    read-only commands under ``/proc/<pid>``. A pid is answered only when its cwd and fd listing
    (one clean find) and its maps were all read; any other stays unreadable."""
    answered: dict[int, list[str]] = {}
    for start in range(0, len(pids), PRIVILEGED_CHUNK):
        chunk = pids[start : start + PRIVILEGED_CHUNK]
        links = _privileged_links(chunk)
        for pid in chunk:
            paths = links.get(pid)
            if not paths:
                continue
            maps = _privileged_maps(pid)
            if maps is None:
                continue
            answered[pid] = [*paths, *maps]
    return answered


def _privileged_none(pids: list[int]) -> dict[int, list[str]]:
    return {}


PRIVILEGED_READ: Callable[[list[int]], dict[int, list[str]]] = (
    _privileged_linux if sys.platform.startswith("linux") else _privileged_none
)


class _Denied(psutil.AccessDenied):
    """A residency read the process refused, carrying which one."""

    def __init__(self, pid: int, read: str) -> None:
        super().__init__(pid)
        self.read = read


def _read(process: psutil.Process, what: str, call: Callable[[], list[str]]) -> list[str]:
    try:
        return call()
    except psutil.NoSuchProcess:
        raise
    except psutil.Error as error:
        raise _Denied(process.pid, what) from error


def _view(process: psutil.Process) -> _ProcessView:
    view = _ProcessView(process.pid)
    view.paths.extend(_read(process, "cwd", lambda: [process.cwd()]))
    if sys.platform == "win32":
        return view
    view.paths.extend(
        _read(process, "open_files", lambda: [item.path for item in process.open_files()])
    )
    if sys.platform.startswith("linux"):
        try:
            view.paths.extend(_maps_linux(process.pid))
        except (FileNotFoundError, ProcessLookupError) as error:
            raise psutil.NoSuchProcess(process.pid) from error
        except PermissionError as error:
            raise _Denied(process.pid, "maps") from error
    return view


@dataclass(frozen=True)
class AllowEntry:
    exe: str = ""
    name: str = ""
    root_parent: str = ""
    parent_exe: str = ""
    started_within_seconds: float = 0.0
    unit: str = ""


def _read_proc_text(pid: int, name: str) -> str | None:
    try:
        return Path(f"/proc/{pid}/{name}").read_text()
    except OSError:
        return None


def _read_cgroup(pid: int) -> str | None:
    return _read_proc_text(pid, "cgroup")


CGROUP_READER: Callable[[int], str | None] = _read_cgroup


def _unit_matches(process: psutil.Process, entry: AllowEntry) -> bool:
    """A process in a declared user unit's cgroup under this user's own manager."""
    if sys.platform == "win32" or not hasattr(os, "getuid"):
        return False
    text = CGROUP_READER(process.pid)
    if text is None:
        return False
    uid = os.getuid()
    manager = f"user@{uid}.service"
    prefix = ["", "user.slice", f"user-{uid}.slice", manager]
    for line in text.splitlines():
        if not line.startswith("0::"):
            continue
        parts = line[3:].split("/")
        if parts[:4] == prefix and entry.unit in parts[4:]:
            return True
    return False


def _root_owned_unwritable(path: str) -> bool:
    try:
        info = os.stat(path)
    except OSError:
        return False
    if info.st_uid != 0 or info.st_mode & stat.S_IWOTH:
        return False
    if info.st_mode & stat.S_IWGRP and info.st_gid in {os.getgid(), *os.getgroups()}:
        return False
    return not os.access(path, os.W_OK)


def _read_exe(process: psutil.Process) -> str | None:
    try:
        exe = process.exe()
    except psutil.Error:
        return None
    return os.path.realpath(exe) if exe else None


def _exe_matches(process: psutil.Process, path: str) -> bool:
    exe = _read_exe(process)
    if exe is None:
        return False
    if sys.platform == "win32":
        from host_hygiene import winsec

        return winsec.normal(exe) == winsec.normal(path) and winsec.trusted_exe(path)
    if exe != os.path.normpath(path) or not _root_owned_unwritable(path):
        return False
    if sys.platform == "darwin":
        try:
            return bool(_file_flags(path) & SF_RESTRICTED)
        except OSError:
            return False
    return True


def _file_flags(path: str) -> int:
    return getattr(os.stat(path), "st_flags", 0)


def _named_child(
    process: psutil.Process, name: str, table: dict[int, psutil.Process]
) -> tuple[psutil.Process, float] | None:
    try:
        if process.name() != name:
            return None
        parent_pid = process.ppid()
        started = process.create_time()
    except psutil.Error:
        return None
    parent = table.get(parent_pid)
    if parent_pid in (0, 1) or parent is None:
        return None
    return parent, started


def _parent_matches(
    process: psutil.Process, entry: AllowEntry, table: dict[int, psutil.Process]
) -> bool:
    found = _named_child(process, entry.name, table)
    if found is None:
        return False
    parent, started = found
    try:
        return (
            parent.uids().real == 0
            and parent.name() == entry.root_parent
            and parent.create_time() < started
        )
    except psutil.Error:
        return False


def _parent_exe_matches(
    process: psutil.Process, entry: AllowEntry, table: dict[int, psutil.Process]
) -> bool:
    found = _named_child(process, entry.name, table)
    if found is None:
        return False
    parent, started = found
    if not _exe_matches(parent, entry.parent_exe):
        return False
    try:
        parent_started = parent.create_time()
    except psutil.Error:
        return False
    return parent_started <= started <= parent_started + entry.started_within_seconds


def _allowed(
    process: psutil.Process, allow: tuple[AllowEntry, ...], table: dict[int, psutil.Process]
) -> bool:
    for entry in allow:
        if entry.exe and _exe_matches(process, entry.exe):
            return True
        if entry.unit and _unit_matches(process, entry):
            return True
        if entry.name and entry.root_parent and _parent_matches(process, entry, table):
            return True
        if entry.name and entry.parent_exe and _parent_exe_matches(process, entry, table):
            return True
    return False


def _label(process: psutil.Process) -> str:
    try:
        return process.name()
    except psutil.Error:
        return ""


def _unreadable(process: psutil.Process, owner_known: bool, read: str) -> Unreadable:
    exe = _read_exe(process) or "unreadable"
    return Unreadable(process.pid, _label(process), exe, owner_known, read)


OWNER_UNKNOWN = "unreadable-process-owner-unknown"
SF_RESTRICTED = getattr(stat, "SF_RESTRICTED", 0x00080000)
PROCESS_SOURCE: Callable[[], Iterable[psutil.Process]] = psutil.process_iter


@dataclass(frozen=True)
class ResidencySnapshot:
    views: tuple[_ProcessView, ...]
    unreadable: tuple[Unreadable, ...]

    @classmethod
    def take(
        cls, *, allow: Iterable[AllowEntry] = (), privileged: bool = False
    ) -> ResidencySnapshot:
        allowed = tuple(allow)
        own = os.getpid()
        me: object = psutil.Process().username() if sys.platform == "win32" else os.getuid()
        views, unreadable, denied = [], [], []
        table = {process.pid: process for process in PROCESS_SOURCE()}
        for process in table.values():
            if process.pid == own:
                continue
            same = _same_user(process, me)
            if same is False:
                continue
            try:
                if same is None:
                    raise _Denied(process.pid, "owner")
                views.append(_view(process))
            except psutil.NoSuchProcess:
                continue
            except psutil.Error as error:
                if not _allowed(process, allowed, table):
                    read = getattr(error, "read", "process")
                    denied.append((process, _unreadable(process, same is True, read)))
        known = (
            PRIVILEGED_READ([process.pid for process, _ in denied]) if privileged and denied else {}
        )
        for process, item in denied:
            if process.pid in known:
                views.append(_ProcessView(process.pid, known[process.pid]))
            else:
                unreadable.append(item)
        return cls(tuple(views), tuple(unreadable))

    def residents(self, path: Path) -> ResidencyResult:
        root = _real(path)
        pids = _holders(self.views, root)
        if sys.platform == "win32":
            held = _restart_manager_holders(path)
            if held is None:
                return ResidencyResult("unknown", pids, "restart-manager-unknown")
            pids = tuple(sorted(set(pids) | set(held)))
        if pids:
            return ResidencyResult("resident", pids, "process-in-tree")
        if self.unreadable:
            same_user = any(item.owner_known for item in self.unreadable)
            reason = "unreadable-same-user-process" if same_user else OWNER_UNKNOWN
            return ResidencyResult("unknown", (), reason, self.unreadable)
        return ResidencyResult("none")


def residents(path: Path) -> ResidencyResult:
    return ResidencySnapshot.take().residents(path)


def resident(path: Path) -> Residency:
    return residents(path).state


def tree_files(path: Path, limit: int, deadline: float | None = None) -> list[Path] | None:
    found: list[Path] = []
    stack = [Path(path)]
    while stack:
        if past(deadline):
            return None
        current = stack.pop()
        try:
            entries = listing(current, deadline)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if entries is None:
            return None
        for entry in entries:
            if past(deadline):
                return None
            try:
                if _walks(entry):
                    stack.append(Path(entry.path))
                elif entry.is_file(follow_symlinks=False):
                    found.append(Path(entry.path))
            except OSError:
                return None
            if len(found) > limit:
                raise TreeOverLimit(path)
    return found


def tree_entries(path: Path, limit: int, deadline: float | None = None) -> list[Path] | None:
    found: list[Path] = []
    stack = [Path(path)]
    while stack:
        if past(deadline):
            return None
        current = stack.pop()
        try:
            entries = listing(current, deadline)
        except FileNotFoundError:
            continue
        except OSError:
            return None
        if entries is None:
            return None
        for entry in entries:
            if past(deadline):
                return None
            found.append(Path(entry.path))
            if len(found) > limit:
                return None
            try:
                if _walks(entry):
                    stack.append(Path(entry.path))
            except OSError:
                return None
    return found


def _candidate_files(path: Path, limit: int, deadline: float | None = None) -> list[Path] | None:
    try:
        info = os.lstat(path)
    except OSError:
        return None
    if real_dir(info):
        return tree_files(path, limit, deadline)
    if stat.S_ISREG(info.st_mode) and not is_reparse(info):
        return [Path(path)]
    return None


def flock_state(paths: Sequence[Path], deadline: float | None = None) -> FlockState:
    files: list[Path] = []
    for path in paths:
        try:
            found = _candidate_files(path, FLOCK_FILE_LIMIT - len(files), deadline)
        except TreeOverLimit:
            return OVER_LIMIT
        if found is None:
            return "unknown"
        files.extend(found)
        if len(files) > FLOCK_FILE_LIMIT:
            return OVER_LIMIT
    if sys.platform == "win32":
        return _windows_exclusive_open_state(files)
    import fcntl

    tops = {os.fspath(path) for path in paths}
    for file in files:
        if past(deadline):
            return "unknown"
        try:
            descriptor = os.open(file, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            continue
        except OSError:
            return "unknown"
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                if os.fspath(file) in tops:
                    return "unknown"
                continue
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return "held"
            except OSError:
                return "unknown"
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)
    return "none"


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _ERROR_SHARING_VIOLATION = 32
    _ERROR_MORE_DATA = 234
    _ERROR_FILE_NOT_FOUND = (2, 3)
    _GENERIC_READ = 0x80000000
    _OPEN_EXISTING = 3
    _FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    _INVALID_HANDLE = ctypes.c_void_p(-1).value
    _CCH_RM_SESSION_KEY = 32
    _CCH_RM_MAX_APP_NAME = 255
    _CCH_RM_MAX_SVC_NAME = 63
    _RM_LIST_ATTEMPTS = 3

    class _RmUniqueProcess(ctypes.Structure):
        _fields_ = [("dwProcessId", wintypes.DWORD), ("ProcessStartTime", wintypes.FILETIME)]

    class _RmProcessInfo(ctypes.Structure):
        _fields_ = [
            ("Process", _RmUniqueProcess),
            ("strAppName", wintypes.WCHAR * (_CCH_RM_MAX_APP_NAME + 1)),
            ("strServiceShortName", wintypes.WCHAR * (_CCH_RM_MAX_SVC_NAME + 1)),
            ("ApplicationType", ctypes.c_int),
            ("AppStatus", wintypes.ULONG),
            ("TSSessionId", wintypes.DWORD),
            ("bRestartable", wintypes.BOOL),
        ]

    def _kernel32():
        library = ctypes.WinDLL("kernel32", use_last_error=True)
        library.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        library.CreateFileW.restype = wintypes.HANDLE
        library.CloseHandle.argtypes = [wintypes.HANDLE]
        return library

    def _restart_manager():
        library = ctypes.WinDLL("rstrtmgr", use_last_error=True)
        library.RmStartSession.argtypes = [
            ctypes.POINTER(wintypes.DWORD),
            wintypes.DWORD,
            wintypes.LPWSTR,
        ]
        library.RmRegisterResources.argtypes = [
            wintypes.DWORD,
            wintypes.UINT,
            ctypes.POINTER(wintypes.LPCWSTR),
            wintypes.UINT,
            ctypes.c_void_p,
            wintypes.UINT,
            ctypes.c_void_p,
        ]
        library.RmGetList.argtypes = [
            wintypes.DWORD,
            ctypes.POINTER(wintypes.UINT),
            ctypes.POINTER(wintypes.UINT),
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD),
        ]
        library.RmEndSession.argtypes = [wintypes.DWORD]
        return library

    _DELETE = 0x00010000
    _FILE_READ_ATTRIBUTES = 0x0080
    _FILE_WRITE_ATTRIBUTES = 0x0100
    _SHARE_ALL = 0x1 | 0x2 | 0x4
    _FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
    _FILE_DISPOSITION_INFO = 4
    _FILE_DISPOSITION_INFO_EX = 21
    _DISPOSITION_FLAGS = 0x1 | 0x2 | 0x10

    class _ByHandleFileInformation(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", wintypes.DWORD),
            ("ftCreationTime", wintypes.FILETIME),
            ("ftLastAccessTime", wintypes.FILETIME),
            ("ftLastWriteTime", wintypes.FILETIME),
            ("dwVolumeSerialNumber", wintypes.DWORD),
            ("nFileSizeHigh", wintypes.DWORD),
            ("nFileSizeLow", wintypes.DWORD),
            ("nNumberOfLinks", wintypes.DWORD),
            ("nFileIndexHigh", wintypes.DWORD),
            ("nFileIndexLow", wintypes.DWORD),
        ]

    class _DispositionInfo(ctypes.Structure):
        _fields_ = [("DeleteFile", wintypes.BOOLEAN)]

    class _DispositionInfoEx(ctypes.Structure):
        _fields_ = [("Flags", wintypes.DWORD)]

    def _file_kernel32():
        library = _kernel32()
        library.GetFileInformationByHandle.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_ByHandleFileInformation),
        ]
        library.SetFileInformationByHandle.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        return library

    def _open_entry(kernel32, path: str, access: int):
        flags = _FILE_FLAG_OPEN_REPARSE_POINT | _FILE_FLAG_BACKUP_SEMANTICS
        handle = kernel32.CreateFileW(path, access, _SHARE_ALL, None, _OPEN_EXISTING, flags, None)
        if handle in (None, _INVALID_HANDLE):
            code = ctypes.get_last_error()
            if code in _ERROR_FILE_NOT_FOUND:
                raise FileNotFoundError(errno.ENOENT, "not found", path)
            if code == _ERROR_SHARING_VIOLATION:
                raise SharingViolation(errno.EACCES, "sharing-violation", path)
            raise PermissionError(errno.EACCES, f"winerror-{code}", path)
        return handle

    def _handle_identity(kernel32, handle) -> Identity:
        info = _ByHandleFileInformation()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            raise PermissionError(errno.EACCES, f"winerror-{ctypes.get_last_error()}")
        return (info.dwVolumeSerialNumber, (info.nFileIndexHigh << 32) | info.nFileIndexLow)

    def _windows_identity(path: str) -> Identity:
        kernel32 = _file_kernel32()
        handle = _open_entry(kernel32, path, _FILE_READ_ATTRIBUTES)
        try:
            return _handle_identity(kernel32, handle)
        finally:
            kernel32.CloseHandle(handle)

    def _windows_exclusive_open_state(files: list[Path]) -> FlockState:
        kernel32 = _kernel32()
        for file in files:
            handle = kernel32.CreateFileW(
                str(file),
                _GENERIC_READ,
                0,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
            if handle in (None, _INVALID_HANDLE):
                code = ctypes.get_last_error()
                if code == _ERROR_SHARING_VIOLATION:
                    return "held"
                if code in _ERROR_FILE_NOT_FOUND:
                    continue
                return "unknown"
            kernel32.CloseHandle(handle)
        return "none"

    def _restart_manager_holders(path: Path) -> tuple[int, ...] | None:
        try:
            files = _candidate_files(path, RESIDENCY_FILE_LIMIT)
        except TreeOverLimit:
            return None
        if files is None:
            return None
        if not files:
            return ()
        try:
            manager = _restart_manager()
        except OSError:
            return None
        session = wintypes.DWORD(0)
        key = ctypes.create_unicode_buffer(_CCH_RM_SESSION_KEY + 1)
        if manager.RmStartSession(ctypes.byref(session), 0, key) != 0:
            return None
        try:
            names = (wintypes.LPCWSTR * len(files))(*[str(f) for f in files])
            if manager.RmRegisterResources(session, len(files), names, 0, None, 0, None) != 0:
                return None
            count = 0
            for _ in range(_RM_LIST_ATTEMPTS):
                needed = wintypes.UINT(0)
                have = wintypes.UINT(count)
                reasons = wintypes.DWORD(0)
                buffer = (_RmProcessInfo * max(count, 1))()
                result = manager.RmGetList(
                    session,
                    ctypes.byref(needed),
                    ctypes.byref(have),
                    buffer,
                    ctypes.byref(reasons),
                )
                if result == 0:
                    own = os.getpid()
                    pids = {buffer[i].Process.dwProcessId for i in range(have.value)}
                    return tuple(sorted(pid for pid in pids if pid != own))
                if result != _ERROR_MORE_DATA:
                    return None
                count = needed.value
            return None
        finally:
            manager.RmEndSession(session)

else:

    def _windows_identity(path: str) -> Identity:
        raise OSError(errno.ENOSYS, "Windows only")

    def _windows_exclusive_open_state(files: list[Path]) -> FlockState:
        raise OSError(errno.ENOSYS, "Windows only")

    def _restart_manager_holders(path: Path) -> tuple[int, ...] | None:
        raise OSError(errno.ENOSYS, "Windows only")
