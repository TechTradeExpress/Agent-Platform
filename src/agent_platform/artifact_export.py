"""Eksport raportu ze stagingu do outboxa (poza sandboxem, bez sudo)."""

import argparse
import grp
import os
import pwd
import sys
from pathlib import Path

from . import artifact_files as files
from . import artifact_workspace as workspace

VERSION = "0.1.0+art03"
SOURCE_ROOT = workspace.LEGACY_ROOT


class SourceMismatch(ValueError):
    """The approved source failed validation before publication I/O."""


def export(
    source,
    project,
    task,
    *,
    root=files.OUTBOX,
    source_root=SOURCE_ROOT,
    gid,
    limit=files.MAX_BYTES,
    approved=None,
):
    if not files.project_name(project) or not files.task_name(task):
        raise ValueError("Nieprawidłowa nazwa projektu lub zadania")
    if not 0 < limit <= files.MAX_BYTES:
        raise ValueError("Nieprawidłowy limit rozmiaru (maks. 1 GiB)")
    source = Path(source).expanduser().absolute()
    source_root = Path(source_root).expanduser().absolute()
    if ".." in source.parts or ".." in source_root.parts:
        raise ValueError("Ścieżka nie może zawierać ..")
    if source == source_root or not source.is_relative_to(source_root):
        raise ValueError("Źródło poza dozwolonym katalogiem stagingu")
    name = source.name
    if not files.artifact_name(name):
        raise ValueError("Obsługiwane są wyłącznie .md i .tar.gz z bezpieczną nazwą")
    with files.directory(source.parent) as src, files.regular(src, name) as incoming:
        if approved is not None and os.fstat(incoming.fileno()).st_size != approved[1]:
            raise SourceMismatch("Rozmiar źródła NIEZGODNY")
        expected = files.checksum(src, name)
        actual, size = files.digest(incoming, limit)
        if actual != expected or (approved is not None and approved != (actual, size)):
            raise SourceMismatch("SHA256 lub rozmiar źródła NIEZGODNE")
        incoming.seek(0)
        with files.directory(root) as out:
            files.check_directory(out, 0o2750, gid)
            with (
                files.locked(out, ".agent-export.lock"),
                files.subdirectory(out, project, 0o2750, gid) as project_fd,
                files.subdirectory(project_fd, task, 0o2750, gid) as task_fd,
            ):
                created = files.write_pair(
                    task_fd,
                    name,
                    expected,
                    size,
                    limit,
                    0o640,
                    gid,
                    lambda output: files.digest(incoming, limit, output),
                )
    return root / project / task / name, expected, size, created


def operator_gid():
    uid = os.getuid()
    if (
        uid == 0
        or uid != os.geteuid()
        or pwd.getpwuid(uid).pw_name != "agentdev"
        or os.getgid() != os.getegid()
    ):
        raise ValueError("Uruchom jako agentdev poza sandboxem")
    gid = grp.getgrnam("agent-reports").gr_gid
    if gid not in os.getgroups() and gid != os.getgid():
        raise ValueError("Brak grupy agent-reports w bieżącej sesji")
    return gid


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--version", action="version", version=f"agent-export {VERSION}"
    )
    parser.add_argument("--project", required=True)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--issue", type=int)
    group.add_argument("--task", help="identyfikator bez prefiksu task-")
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("artifact", type=Path, help="ścieżka z plikiem .sha256 obok")
    args = parser.parse_args(argv)
    try:
        gid = operator_gid()
        if args.issue is not None and args.issue <= 0:
            raise ValueError("Numer Issue musi być dodatni")
        task = f"issue-{args.issue}" if args.issue is not None else f"task-{args.task}"
        layout = workspace.load()
        boundary = layout.staging(args.project, task) if layout else SOURCE_ROOT
        source_root = (args.source_root or boundary).expanduser().absolute()
        if (layout and source_root != boundary) or not source_root.is_relative_to(
            boundary
        ):
            raise ValueError("Źródło poza dozwolonym katalogiem stagingu")
        dest, hashed, size, created = export(
            args.artifact,
            args.project,
            task,
            source_root=source_root,
            gid=gid,
        )
        print("PUBLISHED" if created else "ALREADY_PUBLISHED")
        print(
            f"OK SHA256: {dest}\nChecksum: {dest}.sha256\n"
            f"SHA256: {hashed}\nSize: {size} B"
        )
    except (OSError, ValueError, KeyError) as exc:
        print(f"PUBLICATION_FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
