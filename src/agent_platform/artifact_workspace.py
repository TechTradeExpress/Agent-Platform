"""Trusted worker workspace layout and lexical data path checks."""

import os
import re
import stat
import tomllib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import artifact_files as files

CONFIG = Path("/etc/agent-platform-worker/paths.toml")
LEGACY_ROOT = Path("/home/agentdev/projects")
DATA = Path("/srv")
CONFIG_LIMIT = 4096


def canonical(raw):
    if not isinstance(raw, str) or not 0 < len(raw) <= 1024:
        return None
    path = Path(raw)
    if (
        path.anchor == "/"
        and str(path) == raw
        and all(
            part not in {".", ".."} and re.fullmatch(r"[A-Za-z0-9._-]{1,248}", part)
            for part in path.parts[1:]
        )
    ):
        return path
    return None


def data_root(path):
    return (
        path != DATA
        and path.is_relative_to(DATA)
        and not path.is_relative_to(files.OUTBOX.parent)
    )


@dataclass(frozen=True)
class Workspace:
    root: Path

    def project_roots(self, project):
        if not files.project_name(project):
            raise ValueError("Invalid workspace project")
        return tuple(
            self.root / label / project
            for label in ("projects", "staging", "worktrees")
        )

    def staging(self, project, task):
        if not files.task_name(task):
            raise ValueError("Invalid workspace task")
        return self.project_roots(project)[1] / task


def staging_path(path, project=None, task=None):
    """Recognize the configured shape without consulting the local filesystem."""
    return (
        len(path.parts) >= 6
        and path.parts[-3] == "staging"
        and files.project_name(path.parts[-2])
        and files.task_name(path.name)
        and (project is None or path.parts[-2] == project)
        and (task is None or path.name == task)
        and data_root(path.parents[2])
    )


@contextmanager
def root_directory(path):
    if canonical(str(path)) != path:
        raise ValueError("Unsafe operator path")
    fd = os.open("/", files.DIR)
    try:
        for name in (None, *path.parts[1:]):
            if name is not None:
                child = os.open(name, files.DIR, dir_fd=fd)
                os.close(fd)
                fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o7022:
                raise ValueError("Operator path is writable or untrusted")
        yield fd
    finally:
        os.close(fd)


def parse(raw):
    if not 0 < len(raw) <= CONFIG_LIMIT:
        raise ValueError("Invalid workspace configuration size")
    try:
        value = tomllib.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise ValueError("Invalid workspace configuration TOML") from None
    if (
        set(value) != {"version", "workspace"}
        or type(value["version"]) is not int
        or value["version"] != 1
        or type(value["workspace"]) is not dict
        or set(value["workspace"]) != {"root"}
        or (root := canonical(value["workspace"]["root"])) is None
        or not data_root(root)
    ):
        raise ValueError("Invalid workspace configuration fields")
    return Workspace(root)


def load():
    """Load the fixed host config. Only absence selects the legacy layout."""
    try:
        with root_directory(CONFIG.parent) as parent:
            fd = os.open(CONFIG.name, files.READ, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_nlink != 1
                    or info.st_uid != 0
                    or info.st_gid != 0
                    or stat.S_IMODE(info.st_mode) != 0o644
                    or not 0 < info.st_size <= CONFIG_LIMIT
                ):
                    raise ValueError("Unsafe workspace configuration file")
                raw = stream.read(CONFIG_LIMIT + 1)
                current = os.fstat(stream.fileno())
                if len(raw) != info.st_size or current.st_ctime_ns != info.st_ctime_ns:
                    raise ValueError("Workspace configuration changed during read")
    except FileNotFoundError:
        return None
    layout = parse(raw)
    with root_directory(layout.root) as fd:
        info = os.fstat(fd)
        if info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o755:
            raise ValueError("Unsafe workspace root")
    return layout
