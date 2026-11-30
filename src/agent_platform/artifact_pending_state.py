"""Operator-owned interlock for uncertain ART-05 exports on one workstation."""

import fcntl
import os
from contextlib import contextmanager
from dataclasses import asdict

from . import artifact_files as files
from . import artifact_remote as remote

STATE = "pending-state.json"
MODE = "pending-mode.json"
MANAGED = b'{"version":1,"mode":"managed"}'


def _store(stream, parent, entries):
    data = remote.encode("entries", [asdict(entry) for entry in entries])
    stream.seek(0)
    if stream.write(data) != len(data):
        raise OSError("Incomplete pending state write")
    stream.truncate()
    os.fsync(stream.fileno())
    if not os.path.samestat(
        os.fstat(stream.fileno()), os.stat(STATE, dir_fd=parent, follow_symlinks=False)
    ):
        raise ValueError("Pending state was replaced")
    os.fsync(parent)


@contextmanager
def guard(config_dir, plans, *, required):
    """Record intent before export. Clear only after confirmed receipts.

    Manual ART-04 plans predate this operator-provisioned state file.
    Hold the same inode lock through the entire attempt, including fsync.
    """
    try:
        with files.directory(config_dir.absolute()) as config:
            parent = os.dup(config)
    except FileNotFoundError:
        if required:
            raise ValueError("Provision private pending state before export") from None
        yield lambda: None
        return
    try:
        has_mode = files.exists(parent, MODE)
        has_state = files.exists(parent, STATE)
        if not has_mode and not has_state and not required:
            yield lambda: None
            return
        files.check_directory(parent, 0o700)
        if not has_mode or not has_state:
            raise ValueError(
                "Incomplete managed export configuration; check mode and state"
            )
        with files.regular(parent, MODE, mode=0o600) as marker:
            if marker.read(len(MANAGED) + 1) != MANAGED:
                raise ValueError("Invalid managed export mode marker")
        with files.regular(parent, STATE, mode=0o600) as checked:
            fd = os.open(
                STATE, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
            )
            with os.fdopen(fd, "r+b", buffering=0) as state:
                if not os.path.samestat(os.fstat(fd), os.fstat(checked.fileno())):
                    raise ValueError("Pending state was replaced")
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                pending = remote.entries(state.read(remote.WIRE_LIMIT + 1))
                if pending:
                    raise ValueError(
                        "Unresolved export: reconcile pending-state.json first"
                    )
                if plans:
                    _store(state, parent, plans)

                def confirmed():
                    if plans:
                        _store(state, parent, ())

                yield confirmed
    finally:
        os.close(parent)
