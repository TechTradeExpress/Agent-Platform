"""Bounded ART-04 protocol and fixed worker authority for operator export."""

import json
import os
import re
import signal
import stat
import sys
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from . import artifact_export as exporter
from . import artifact_files as files

VERSION = 1
WIRE_LIMIT = 128 * 1024
PLAN_COUNT = 128
HOST_COUNT = 16
HOST_BYTES = 2 * files.MAX_BYTES
WORKER_SECONDS = 120
POLICY = Path("/etc/agent-platform/artifact-export.json")
REMOTE_COMMAND = (
    "/usr/bin/sudo -n -u agentdev -- /usr/local/libexec/agent-platform-artifact-export"
)
STATUSES = {"PUBLISHED", "ALREADY_PUBLISHED", "FAILED", "UNKNOWN"}


@dataclass(frozen=True)
class Entry:
    host: str
    project: str
    task: str
    staging_root: str
    name: str
    size: int
    sha256: str

    @property
    def identity(self):
        return self.host, self.project, self.task, self.name


def encode(key, records):
    raw = json.dumps(
        {"version": VERSION, key: records}, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")
    if len(raw) > WIRE_LIMIT:
        raise ValueError("ART-04 message exceeds byte limit")
    return raw


def envelope(raw, key, count):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Duplicate JSON key")
        return result

    if not 0 < len(raw) <= WIRE_LIMIT:
        raise ValueError("Invalid ART-04 message length")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except RecursionError as exc:
        raise ValueError("Excessive JSON nesting") from exc
    if (
        type(value) is not dict
        or set(value) != {"version", key}
        or type(value["version"]) is not int
        or value["version"] != VERSION
        or type(value[key]) is not list
        or len(value[key]) > count
    ):
        raise ValueError("Invalid ART-04 envelope")
    return value[key]


def valid_host(host):
    return files.component(host) and host != "all"


def valid_root(raw):
    if not isinstance(raw, str) or len(raw) > 1024:
        return False
    root = Path(raw)
    return (
        str(root) == raw
        and root != exporter.SOURCE_ROOT
        and root.is_relative_to(exporter.SOURCE_ROOT)
        and all(
            part not in {".", ".."} and re.fullmatch(r"[A-Za-z0-9._-]{1,248}", part)
            for part in root.relative_to(exporter.SOURCE_ROOT).parts
        )
    )


def entry(record):
    if type(record) is not dict or set(record) != set(Entry.__annotations__):
        raise ValueError("Invalid plan entry fields")
    e = Entry(**record)
    if not (
        valid_host(e.host)
        and files.project_name(e.project)
        and files.task_name(e.task)
        and valid_root(e.staging_root)
        and files.artifact_name(e.name)
        and type(e.size) is int
        and 0 <= e.size <= files.MAX_BYTES
        and isinstance(e.sha256, str)
        and re.fullmatch("[a-f0-9]{64}", e.sha256)
    ):
        raise ValueError("Invalid artifact plan entry")
    return e


def entries(raw, *, count=PLAN_COUNT):
    plans = [entry(record) for record in envelope(raw, "entries", count)]
    if len({e.identity for e in plans}) != len(plans):
        raise ValueError("Duplicate artifact plan entry")
    return plans


def request(plans):
    if (
        not 0 < len(plans) <= HOST_COUNT
        or len({e.host for e in plans}) != 1
        or sum(e.size for e in plans) > HOST_BYTES
    ):
        raise ValueError("Invalid per-host export budget")
    return encode("entries", [asdict(e) for e in plans])


def response(raw, expected):
    pending = {e.identity: e for e in expected}
    statuses = {}
    for record in envelope(raw, "results", HOST_COUNT):
        if type(record) is not dict or "status" not in record:
            raise ValueError("Invalid export receipt")
        status = record.pop("status")
        e = entry(record)
        if (
            not isinstance(status, str)
            or status not in STATUSES
            or pending.pop(e.identity, None) != e
        ):
            raise ValueError("Unsolicited, duplicate or mismatched export receipt")
        statuses[e.identity] = status
    if pending:
        raise ValueError("Incomplete export receipts")
    return statuses


def load_plan(path, allowed_hosts):
    path = path.expanduser().absolute()
    with (
        files.directory(path.parent) as parent,
        files.regular(parent, path.name, mode=0o600) as stream,
    ):
        plans = entries(stream.read(WIRE_LIMIT + 1))
    if any(e.host not in allowed_hosts for e in plans):
        raise ValueError("Export plan contains an unapproved host")
    roots = {}
    for e in plans:
        if roots.setdefault(e.identity[:3], e.staging_root) != e.staging_root:
            raise ValueError("Conflicting staging roots for one export task")
    # Validate the complete plan before any filter can hide an invalid group.
    for host in {e.host for e in plans}:
        request([e for e in plans if e.host == host])
    return plans


@contextmanager
def root_directory(path):
    if not path.is_absolute() or path.anchor != "/" or ".." in path.parts:
        raise ValueError("Unsafe operator path")
    fd = os.open("/", files.DIR)
    try:
        for name in path.parts[1:]:
            child = os.open(name, files.DIR, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("Operator path is writable or untrusted")
        yield fd
    finally:
        os.close(fd)


def load_policy(path):
    with root_directory(path.parent) as parent:
        fd = os.open(path.name, files.READ, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != 0
                or info.st_mode & 0o7022
            ):
                raise ValueError("Unsafe export policy file")
            return policy(stream.read(WIRE_LIMIT + 1))


def policy(raw):
    result = {}
    alias = None
    for row in envelope(raw, "tasks", PLAN_COUNT):
        if (
            type(row) is not dict
            or set(row) != {"host", "project", "task", "staging_root"}
            or not valid_host(row["host"])
            or not files.project_name(row["project"])
            or not files.task_name(row["task"])
            or not valid_root(row["staging_root"])
            or (alias is not None and row["host"] != alias)
        ):
            raise ValueError("Invalid worker task policy")
        alias = row["host"]
        key = alias, row["project"], row["task"]
        root = Path(row["staging_root"])
        if key in result or any(
            root.is_relative_to(other) or other.is_relative_to(root)
            for other in result.values()
        ):
            raise ValueError("Overlapping or duplicate worker tasks")
        result[key] = root
    return result


def serve(raw, allowed, gid, *, outbox=files.OUTBOX):
    plans = entries(raw, count=HOST_COUNT)
    request(plans)
    rejected = any(allowed.get(e.identity[:3]) != Path(e.staging_root) for e in plans)
    results = []
    for e in plans:
        status = "FAILED"
        if not rejected:
            try:
                root = Path(e.staging_root)
                _, hashed, size, created = exporter.export(
                    root / e.name,
                    e.project,
                    e.task,
                    root=outbox,
                    source_root=root,
                    gid=gid,
                    limit=max(1, e.size),
                    approved=(e.sha256, e.size),
                )
                if (hashed, size) != (e.sha256, e.size):
                    raise ValueError("Export verification mismatch")
                status = "PUBLISHED" if created else "ALREADY_PUBLISHED"
            except exporter.SourceMismatch:
                pass  # source mismatch cannot have reached publication I/O
            except (OSError, ValueError):
                status = "UNKNOWN"
        results.append(dict(asdict(e), status=status))
    return encode("results", results)


class WorkerDeadline(BaseException):
    """Abort the entire batch without emitting success for an ambiguous reply."""


def run_worker(handler):
    if len(sys.argv) != 1:
        return 2

    def expired(*_):
        raise WorkerDeadline()

    previous = signal.signal(signal.SIGALRM, expired)
    signal.alarm(WORKER_SECONDS)
    try:
        gid = exporter.operator_gid()
        allowed = load_policy(POLICY)
        result = handler(sys.stdin.buffer.read(WIRE_LIMIT + 1), allowed, gid)
        sys.stdout.buffer.write(result)
        sys.stdout.buffer.flush()
        return 0
    except (OSError, ValueError, KeyError, WorkerDeadline):
        return 1
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def worker_main():
    return run_worker(serve)
