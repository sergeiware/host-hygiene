"""Owner records (schema 2) and process liveness by pid plus start token on every OS."""

from __future__ import annotations

import contextlib
import contextvars
import ctypes
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import asdict, dataclass
from enum import Enum
from pathlib import Path
from typing import Literal

import psutil

from host_hygiene import proof, state
from host_hygiene.proof import is_reparse, real_dir

SCHEMA = 2
OWNER_FILE = ".host-hygiene-owner.json"
ROOT_PREFIX = "hh-"
PROC_ROOT = Path("/proc")
LABEL_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}")
STARTTIME_FIELD = 19
INIT_PID_NS = "pid:[4026531836]"
STATE_FIELD = 0
RECORD_LIMIT = 4096
UID_FIELD = "Uid:"
DARWIN_USER_TEMP_DIR = 65537


class Liveness(Enum):
    ALIVE = "alive"
    DEAD = "dead"
    UNKNOWN = "unknown"


class OwnerError(ValueError):
    pass


@dataclass(frozen=True)
class OwnerRecord:
    schema: Literal[2]
    pid: int
    start_token: int
    boot_id: str | None
    label: str
    created_at: float
    producer: str
    sid: int | None = None
    broker_ref: dict | None = None
    pid_ns: str | None = None

    def as_json(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class ProcessProbe:
    state: Liveness
    start_token: int | None
    reason: str


def boot_id() -> str | None:
    if sys.platform == "win32":
        # PID 4 is the Windows System process, created once per kernel boot.
        # Unlike psutil.boot_time(), its creation time does not drift between calls.
        try:
            created = psutil.Process(4).create_time()
            if created <= 0:
                return None
            return f"windows-system-{int(round(created * 1_000_000))}"
        except (psutil.Error, OSError, OverflowError, ValueError):
            return None
    if sys.platform == "darwin":
        try:
            result = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "kern.bootsessionuuid"],
                capture_output=True,
                text=True,
                timeout=2,
                check=True,
            )
            return str(uuid.UUID(result.stdout.strip()))
        except (OSError, subprocess.SubprocessError, ValueError):
            return None
    if not sys.platform.startswith("linux"):
        return None
    try:
        value = (PROC_ROOT / "sys" / "kernel" / "random" / "boot_id").read_text().strip()
    except OSError:
        return None
    return value or None


def pid_namespace() -> str | None:
    if not sys.platform.startswith("linux"):
        return None
    try:
        value = os.readlink(PROC_ROOT / "self" / "ns" / "pid")
    except OSError:
        return None
    return value or None


def process_uid(pid: int) -> int | None:
    if sys.platform.startswith("linux"):
        try:
            text = (PROC_ROOT / str(pid) / "status").read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        for line in text.splitlines():
            if line.startswith(UID_FIELD):
                try:
                    return int(line.split()[1])
                except (IndexError, ValueError):
                    return None
    try:
        return psutil.Process(pid).uids().real
    except (psutil.Error, OSError, AttributeError):
        return None


def _linux_probe(pid: int) -> ProcessProbe | None:
    if not (PROC_ROOT / "self").exists():
        return None
    try:
        text = (PROC_ROOT / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ProcessProbe(Liveness.DEAD, None, "no-such-process")
    except PermissionError:
        return ProcessProbe(Liveness.UNKNOWN, None, "access-denied")
    except OSError:
        return ProcessProbe(Liveness.UNKNOWN, None, "proc-unreadable")
    try:
        fields = text[text.rindex(")") + 2 :].split()
        state, token = fields[STATE_FIELD], int(fields[STARTTIME_FIELD])
    except (ValueError, IndexError):
        return ProcessProbe(Liveness.UNKNOWN, None, "proc-malformed")
    if state in ("Z", "X", "x"):
        return ProcessProbe(Liveness.DEAD, token, "zombie")
    return ProcessProbe(Liveness.ALIVE, token, "")


def probe(pid: int) -> ProcessProbe:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return ProcessProbe(Liveness.DEAD, None, "invalid-pid")
    if sys.platform.startswith("linux"):
        found = _linux_probe(pid)
        if found is not None:
            return found
    try:
        process = psutil.Process(pid)
        token = int(round(process.create_time() * 1_000_000))
        if process.status() == psutil.STATUS_ZOMBIE:
            return ProcessProbe(Liveness.DEAD, token, "zombie")
    except psutil.ZombieProcess:
        return ProcessProbe(Liveness.DEAD, None, "zombie")
    except psutil.NoSuchProcess:
        return ProcessProbe(Liveness.DEAD, None, "no-such-process")
    except psutil.AccessDenied:
        return ProcessProbe(Liveness.UNKNOWN, None, "access-denied")
    except (psutil.Error, OSError):
        return ProcessProbe(Liveness.UNKNOWN, None, "probe-failed")
    return ProcessProbe(Liveness.ALIVE, token, "")


def start_token(pid: int) -> int | None:
    found = probe(pid)
    return found.start_token if found.state is Liveness.ALIVE else None


def boot_time() -> float | None:
    try:
        text = (PROC_ROOT / "stat").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "btime":
            try:
                return float(parts[1])
            except ValueError:
                return None
    return None


def _proc_hides_nothing() -> bool:
    try:
        text = (PROC_ROOT / "self" / "mountinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    found = False
    for line in text.splitlines():
        head, sep, tail = line.partition(" - ")
        fields, rest = head.split(), tail.split()
        if not sep or len(fields) < 5 or len(rest) < 3 or fields[4] != str(PROC_ROOT):
            continue
        if rest[0] != "proc":
            return False
        options = rest[2].split(",") + fields[5].split(",")
        for option in options:
            key, _, value = option.partition("=")
            if key == "hidepid" and value not in ("0", "off"):
                return False
            if key == "subset":
                return False
        found = True
    return found


def _raw_starttime(token: int) -> bool:
    btime = boot_time()
    try:
        ticks = os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, AttributeError):
        return False
    if btime is None or ticks <= 0 or isinstance(token, bool) or token < 0:
        return False
    return token <= (time.time() - btime + 1) * ticks


def _no_process_holds(token: int) -> bool:
    try:
        names = os.listdir(PROC_ROOT)
    except OSError:
        return False
    for name in names:
        if not name.isdigit():
            continue
        try:
            text = (PROC_ROOT / name / "stat").read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            continue
        except OSError:
            return False
        try:
            fields = text[text.rindex(")") + 2 :].split()
            found = int(fields[STARTTIME_FIELD])
        except (ValueError, IndexError):
            return False
        if found == token:
            return False
    return True


def _legacy_liveness(record: OwnerRecord, current_boot: str | None) -> Liveness:
    if record.boot_id is None:
        btime = boot_time()
        if btime is not None and record.created_at < btime:
            return Liveness.DEAD
        return Liveness.UNKNOWN
    if current_boot is None or record.boot_id != current_boot:
        return Liveness.UNKNOWN
    if pid_namespace() != INIT_PID_NS or not _proc_hides_nothing():
        return Liveness.UNKNOWN
    if not _raw_starttime(record.start_token):
        return Liveness.UNKNOWN
    if probe(record.pid).reason != "no-such-process":
        return Liveness.UNKNOWN
    return Liveness.DEAD if _no_process_holds(record.start_token) else Liveness.UNKNOWN


class NamespaceCache:
    def __init__(self) -> None:
        self._snapshots: dict[bool, tuple[frozenset[str], bool, float]] = {}

    def snapshot(self, privileged: bool) -> tuple[frozenset[str], bool, float]:
        cached = self._snapshots.get(privileged)
        if cached is not None:
            return cached
        taken_at = time.time()
        seen, complete = _scan_pid_namespaces(privileged)
        snap = (seen, complete, taken_at)
        self._snapshots[privileged] = snap
        return snap


_ACTIVE_NAMESPACE_CACHE: contextvars.ContextVar[NamespaceCache | None] = contextvars.ContextVar(
    "_ACTIVE_NAMESPACE_CACHE", default=None
)


@contextlib.contextmanager
def namespace_cache():
    cache = NamespaceCache()
    token = _ACTIVE_NAMESPACE_CACHE.set(cache)
    try:
        yield cache
    finally:
        _ACTIVE_NAMESPACE_CACHE.reset(token)


def _scan_pid_namespaces(privileged: bool) -> tuple[frozenset[str], bool]:
    try:
        names = os.listdir(PROC_ROOT)
    except OSError:
        return frozenset(), False
    pids = sorted(int(name) for name in names if name.isdigit())
    if not pids:
        return frozenset(), False
    seen: set[str] = set()
    unread: list[int] = []
    for pid in pids:
        try:
            found = os.readlink(PROC_ROOT / str(pid) / "ns" / "pid")
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            unread.append(pid)
            continue
        seen.add(found)
    if not unread:
        return frozenset(seen), True
    if not privileged:
        return frozenset(seen), False
    read = proof.privileged_pid_namespaces(unread)
    seen.update(read.values())
    complete = all(pid in read for pid in unread)
    return frozenset(seen), complete


def _no_process_in(
    namespace: str,
    privileged: bool,
    *,
    created_at: float | None = None,
) -> bool:
    cache = _ACTIVE_NAMESPACE_CACHE.get()
    if cache is not None:
        seen, complete, taken_at = cache.snapshot(privileged)
        if namespace in seen or not complete:
            return False
        if created_at is None or created_at >= taken_at:
            return False
        return True
    seen, complete = _scan_pid_namespaces(privileged)
    if namespace in seen:
        return False
    return complete


def _foreign_liveness(
    record: OwnerRecord,
    namespace: str,
    current_boot: str | None,
    privileged: bool,
) -> Liveness:
    if current_boot is None or record.boot_id != current_boot:
        return Liveness.UNKNOWN
    if pid_namespace() != INIT_PID_NS or not _proc_hides_nothing():
        return Liveness.UNKNOWN
    if not _no_process_in(namespace, privileged, created_at=record.created_at):
        return Liveness.UNKNOWN
    return Liveness.DEAD


def liveness(record: OwnerRecord, *, privileged: bool = False) -> Liveness:
    current_boot = boot_id()
    if record.boot_id and current_boot and record.boot_id != current_boot:
        return Liveness.DEAD
    if sys.platform.startswith("linux"):
        if record.pid_ns is None:
            return _legacy_liveness(record, current_boot)
        current_ns = pid_namespace()
        if current_ns is None:
            return Liveness.UNKNOWN
        if record.pid_ns != current_ns:
            return _foreign_liveness(record, record.pid_ns, current_boot, privileged)
    found = probe(record.pid)
    if found.state is not Liveness.ALIVE:
        return found.state
    return Liveness.ALIVE if found.start_token == record.start_token else Liveness.DEAD


def _encode(record: OwnerRecord) -> bytes:
    return json.dumps(record.as_json(), sort_keys=True).encode("utf-8") + b"\n"


def _write_atomic(path: Path, data: bytes) -> None:
    staging = path.with_name(f".{path.name}.{os.getpid()}.staging")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_BINARY", 0)
    descriptor = os.open(staging, flags, 0o600)
    try:
        os.write(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    state.replace_file(staging, path)


def _check_root(root: Path) -> None:
    try:
        info = os.lstat(root)
    except OSError as error:
        raise OwnerError(f"root {root} is unreadable: {error}") from error
    if not real_dir(info):
        raise OwnerError(f"root {root} is not a real directory")
    if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
        raise OwnerError(f"root {root} is not owned by the current user")
    if os.path.lexists(root / OWNER_FILE):
        raise OwnerError(f"root {root} already holds an owner record")


def _record_for(
    pid: int, label: str, producer: str, broker_ref: dict | None = None
) -> tuple[OwnerRecord, bytes]:
    if not isinstance(label, str) or LABEL_PATTERN.fullmatch(label) is None:
        raise OwnerError(f"label must match {LABEL_PATTERN.pattern}")
    if broker_ref is not None and not isinstance(broker_ref, dict):
        raise OwnerError("broker_ref must be a JSON object")
    found = probe(pid)
    if found.state is not Liveness.ALIVE or found.start_token is None:
        raise OwnerError(f"pid {pid} is not a live readable process ({found.reason})")
    if hasattr(os, "geteuid") and process_uid(pid) != os.geteuid():
        raise OwnerError(f"pid {pid} is not a process of the current user")
    record = OwnerRecord(
        SCHEMA,
        pid,
        found.start_token,
        boot_id(),
        label,
        time.time(),
        producer,
        session_id(pid),
        broker_ref,
        pid_namespace(),
    )
    data = _encode(record)
    if len(data) > RECORD_LIMIT:
        raise OwnerError(f"owner record is {len(data)} bytes, over the {RECORD_LIMIT} byte limit")
    return record, data


def session_id(pid: int) -> int | None:
    if not hasattr(os, "getsid"):
        return None
    try:
        return os.getsid(pid)
    except OSError:
        return None


def write_record(
    root: Path, *, pid: int, label: str, producer: str, broker_ref: dict | None = None
) -> OwnerRecord:
    record, data = _record_for(pid, label, producer, broker_ref)
    root = Path(root)
    _check_root(root)
    _write_atomic(root / OWNER_FILE, data)
    return record


def create_root(
    base: Path, *, label: str, pid: int, producer: str, broker_ref: dict | None = None
) -> Path:
    _, data = _record_for(pid, label, producer, broker_ref)
    root = Path(tempfile.mkdtemp(prefix=f"{ROOT_PREFIX}{label}-", dir=base))
    _check_root(root)
    _write_atomic(root / OWNER_FILE, data)
    return root


def _in_owner_root(path: Path) -> bool:
    return any(
        part.name.startswith(ROOT_PREFIX) and os.path.isfile(part / OWNER_FILE)
        for part in (path, *path.parents)
    )


def _darwin_user_temp() -> str | None:
    libc = ctypes.CDLL(None)
    libc.confstr.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t)
    libc.confstr.restype = ctypes.c_size_t
    size = libc.confstr(DARWIN_USER_TEMP_DIR, None, 0)
    if size == 0:
        return None
    buffer = ctypes.create_string_buffer(size)
    libc.confstr(DARWIN_USER_TEMP_DIR, buffer, size)
    return os.fsdecode(buffer.value) or None


def _windows_user_temp() -> str | None:
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            for name in ("TEMP", "TMP"):
                try:
                    value, _ = winreg.QueryValueEx(key, name)
                except OSError:
                    continue
                if value:
                    return winreg.ExpandEnvironmentStrings(value)
    except OSError:
        pass
    local = os.environ.get("LOCALAPPDATA")
    return os.path.join(local, "Temp") if local else None


def host_temp_dir() -> str:
    found = tempfile.gettempdir()
    if not _in_owner_root(Path(os.path.realpath(found))):
        return found
    if sys.platform == "win32":
        native = _windows_user_temp()
    elif sys.platform == "darwin":
        native = _darwin_user_temp()
    else:
        native = "/tmp"
    return native or found


def _read_bytes(path: Path) -> bytes | None:
    try:
        before = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(before.st_mode) or is_reparse(before):
        return None
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"):
        flags |= getattr(os, name, 0)
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or not os.path.samestat(before, info):
            return None
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            return None
        if info.st_size > RECORD_LIMIT:
            return None
        chunks = []
        size = 0
        while size <= RECORD_LIMIT:
            chunk = os.read(descriptor, RECORD_LIMIT + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
    except OSError:
        return None
    finally:
        os.close(descriptor)
    if size > RECORD_LIMIT:
        return None
    return b"".join(chunks)


def read_record(root: Path) -> OwnerRecord | None:
    data = _read_bytes(Path(root) / OWNER_FILE)
    if data is None:
        return None
    try:
        value = json.loads(data.decode("utf-8"))
    except ValueError:
        return None
    if not isinstance(value, dict) or value.get("schema") != SCHEMA:
        return None
    try:
        record = OwnerRecord(
            schema=SCHEMA,
            pid=value["pid"],
            start_token=value["start_token"],
            boot_id=value.get("boot_id"),
            label=value["label"],
            created_at=float(value["created_at"]),
            producer=str(value.get("producer", "")),
            sid=value.get("sid"),
            broker_ref=value.get("broker_ref"),
            pid_ns=value.get("pid_ns"),
        )
    except (KeyError, TypeError, ValueError):
        return None
    ints = (record.pid, record.start_token)
    if any(isinstance(v, bool) or not isinstance(v, int) for v in ints):
        return None
    if record.boot_id is not None and not isinstance(record.boot_id, str):
        return None
    if record.broker_ref is not None and not isinstance(record.broker_ref, dict):
        return None
    if record.pid_ns is not None and not isinstance(record.pid_ns, str):
        return None
    if record.sid is not None and (isinstance(record.sid, bool) or not isinstance(record.sid, int)):
        return None
    return record
