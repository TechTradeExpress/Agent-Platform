"""Filesystem and checksum protocol for the operator artifact tools."""

import contextlib
import fcntl
import hashlib
import os
import re
import secrets
import stat
from pathlib import Path

OUTBOX = Path("/srv/agent-reports/outbox")
MAX_BYTES = 1024**3
SIDECAR_BYTES = 4096
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def component(value):
    return (
        isinstance(value, str)
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,247}", value) is not None
    )


def project_name(value):
    return component(value) and value == value.lower()


def task_name(value):
    return (
        component(value)
        and re.fullmatch(
            r"(?:issue-[1-9][0-9]*|task-[A-Za-z0-9][A-Za-z0-9._-]*)", value
        )
        is not None
    )


def artifact_name(value):
    return component(value) and value.endswith((".md", ".tar.gz"))


@contextlib.contextmanager
def directory(path):
    """Walk the absolute path without following links in any component."""
    path = Path(path)
    if not path.is_absolute() or path.anchor != "/" or ".." in path.parts:
        raise ValueError("Nieprawidłowa ścieżka")
    fd = os.open("/", DIR)
    try:
        for part in path.parts[1:]:
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def check_directory(fd, mode, gid=None):
    info = os.fstat(fd)
    if (
        info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != mode
        or (gid is not None and info.st_gid != gid)
    ):
        raise ValueError("Nieprawidłowy właściciel, grupa lub tryb katalogu")


@contextlib.contextmanager
def subdirectory(parent, name, mode, gid=None):
    try:
        os.mkdir(name, mode, dir_fd=parent)
        created = True
    except FileExistsError:
        created = False
    fd = os.open(name, DIR, dir_fd=parent)
    try:
        if created:
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or (gid is not None and info.st_gid != gid):
                raise ValueError("Nieprawidłowy właściciel lub grupa nowego katalogu")
            os.fchmod(fd, mode)
            os.fsync(parent)
        check_directory(fd, mode, gid)
        yield fd
    finally:
        os.close(fd)


def exists(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


@contextlib.contextmanager
def regular(parent, name, *, mode=None, gid=None):
    before = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (
        not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or before.st_uid != os.getuid()
        or (mode is not None and stat.S_IMODE(before.st_mode) != mode)
        or (gid is not None and before.st_gid != gid)
    ):
        raise ValueError("Nieprawidłowy plik, właściciel, grupa lub tryb")
    fd = os.open(name, READ, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(fd)
        if (
            not os.path.samestat(before, opened)
            or before.st_mode != opened.st_mode
            or before.st_ctime_ns != opened.st_ctime_ns
            or before.st_nlink != opened.st_nlink
            or before.st_uid != opened.st_uid
            or before.st_gid != opened.st_gid
        ):
            raise ValueError("Plik zmienił się podczas otwierania")
        yield stream


def parse_checksum(data, name):
    match = re.fullmatch(
        rb"([0-9a-fA-F]{64}) [ *]" + re.escape(name.encode("ascii")) + rb"\n?", data
    )
    if match is None:
        raise ValueError(
            "Nieprawidłowy .sha256: wymagana jedna suma dla nazwy artefaktu"
        )
    return match[1].decode("ascii").lower()


def checksum(parent, name, **metadata):
    with regular(parent, name + ".sha256", **metadata) as stream:
        return parse_checksum(stream.read(SIDECAR_BYTES + 1), name)


def digest(stream, limit, output=None):
    hashed = hashlib.sha256()
    count = 0
    while chunk := stream.read(min(65536, limit - count + 1)):
        count += len(chunk)
        if count > limit:
            raise ValueError("Przekroczono limit rozmiaru artefaktu")
        hashed.update(chunk)
        if output is not None:
            output.write(chunk)
    return hashed.hexdigest(), count


@contextlib.contextmanager
def locked(parent, name):
    fd = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
        0o600,
        dir_fd=parent,
    )
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("Nieprawidłowy plik blokady")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def verify_pair(parent, name, expected, size, limit, mode, gid):
    with regular(parent, name, mode=mode, gid=gid) as stream:
        if os.fstat(stream.fileno()).st_size != size:
            raise FileExistsError("Konflikt rozmiaru artefaktu")
        if digest(stream, limit) != (expected, size):
            raise FileExistsError("Konflikt SHA256 artefaktu")
    if checksum(parent, name, mode=mode, gid=gid) != expected:
        raise FileExistsError("Konflikt SHA256 pliku kontrolnego")


def write_pair(parent, name, expected, size, limit, mode, gid, write_payload):
    """Verify an existing pair or publish verified bytes without replacement."""
    side = name + ".sha256"
    if exists(parent, name) or exists(parent, side):
        if not (exists(parent, name) and exists(parent, side)):
            raise FileExistsError(
                "Niekompletna publikacja, wymagana kontrola operatora"
            )
        verify_pair(parent, name, expected, size, limit, mode, gid)
        return False

    tag = ".agent-artifact-" + secrets.token_hex(16)
    temporary = {}
    try:
        for suffix in ("-payload", "-checksum"):
            leaf = tag + suffix
            fd = os.open(
                leaf,
                os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
                dir_fd=parent,
            )
            temporary[suffix] = leaf
            with os.fdopen(fd, "w+b") as stream:
                if suffix == "-payload":
                    write_payload(stream)
                    stream.flush()
                    stream.seek(0)
                    if digest(stream, limit) != (expected, size):
                        raise ValueError("Rozmiar lub SHA256 NIEZGODNE")
                else:
                    stream.write(f"{expected}  {name}\n".encode("ascii"))
                    stream.flush()
                os.fchmod(fd, mode)
                if gid is not None and os.fstat(fd).st_gid != gid:
                    raise ValueError("Nieprawidłowa grupa pliku tymczasowego")
                os.fsync(fd)

        # Readers recognize only complete pairs. A final half-pair is retained
        # for operator inspection if an interrupt/collision occurs at promotion.
        for suffix, final in (("-checksum", side), ("-payload", name)):
            leaf = temporary[suffix]
            os.link(
                leaf, final, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False
            )
            os.unlink(leaf, dir_fd=parent)
            del temporary[suffix]
        os.fsync(parent)
        verify_pair(parent, name, expected, size, limit, mode, gid)
    finally:
        for leaf in temporary.values():
            os.unlink(leaf, dir_fd=parent)
    return True
