"""Source-only, local ART-09 preparation and readiness checks."""

import argparse
import fcntl
import json
import os
import re
import socket
import stat
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from . import artifact_files as files
from . import artifact_operator as operator
from . import artifact_pending_state as state
from . import artifact_pull as pull
from . import artifact_remote as remote
from . import artifact_workspace as workspace

POLICY_NAME = remote.POLICY.name
CONFIG_NAME = "prepare-task.json"


@contextmanager
def trusted_directory(path, owners, *, anchor=Path("/")):
    if not path.is_relative_to(anchor) or ".." in path.parts:
        raise ValueError("Unsafe configured directory")
    with files.directory(anchor) as start:
        fd = os.dup(start)
        try:
            for leaf in (None, *path.relative_to(anchor).parts):
                if leaf is not None:
                    child = os.open(leaf, files.DIR, dir_fd=fd)
                    os.close(fd)
                    fd = child
                info = os.fstat(fd)
                if info.st_uid not in owners or info.st_mode & 0o022:
                    raise ValueError("Untrusted directory ownership or permissions")
            yield fd
        finally:
            os.close(fd)


@dataclass(frozen=True)
class Configuration:
    alias: str
    hostname: str
    project: str
    repository: str
    checkout: str
    staging_parent: str
    worktree_parent: str

    def roots(self, layout):
        raw_paths = (self.checkout, self.staging_parent, self.worktree_parent)
        paths = tuple(workspace.canonical(value) for value in raw_paths)
        if any(path is None for path in paths) or (
            paths != layout.project_roots(self.project)
            if layout
            else not all(remote.legacy_root(path) for path in paths)
        ):
            raise ValueError("Invalid trusted preparation roots")
        if (
            any(
                a.is_relative_to(b) or b.is_relative_to(a)
                for i, a in enumerate(paths)
                for b in paths[i + 1 :]
            )
            or not remote.valid_host(self.alias)
            or not files.component(self.hostname)
            or not files.project_name(self.project)
            or not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", self.repository)
            or not all(files.component(p) for p in self.repository.split("/"))
        ):
            raise ValueError("Invalid trusted preparation configuration")
        return paths


def candidate_policy(raw, mapping, layout=None):
    proposed = remote.worker_policy(remote.encode("tasks", [mapping]), layout)
    existing = remote.worker_policy(raw, layout)
    key, root = next(iter(proposed.items()))
    if key in existing:
        if existing[key] != root:
            raise ValueError("Conflicting enrollment requires separate review")
        return raw
    rows = remote.envelope(raw, "tasks", remote.PLAN_COUNT)
    row = {key: mapping[key] for key in ("host", "project", "task", "staging_root")}
    candidate = remote.encode("tasks", [*rows, row])
    remote.worker_policy(candidate, layout)
    return candidate


def plan_digest(plan):
    return operator.sha(
        json.dumps(plan, sort_keys=True, separators=(",", ":")).encode()
    )


def git(path, *args):
    result = subprocess.run(
        [
            "/usr/bin/git",
            "--no-replace-objects",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            *args,
        ],
        cwd=path,
        capture_output=True,
        timeout=60,
        check=False,
        umask=0o077 if args[:2] == ("worktree", "add") else -1,
        env={
            "PATH": "/usr/bin:/bin",
            "LC_ALL": "C",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_ATTR_NOSYSTEM": "1",
        },
    )
    if result.returncode:
        raise ValueError(f"Local Git {args[0]} failed; inspect before retrying")
    return result.stdout


def owned(fd, uid):
    if os.fstat(fd).st_uid != uid:
        raise ValueError("Directory must belong to the configured producer")


def directory_identity(fd):
    info = os.fstat(fd)
    return [info.st_dev, info.st_ino]


def require_empty(fd):
    with os.scandir(fd) as entries:
        if next(entries, None) is not None:
            raise ValueError("Unenrolled task staging directory contains existing data")


def prepared(plan, *, anchor, git_run, allow_absent):
    checkout = Path(plan["checkout"])
    worktree = Path(plan["worktree"])
    staging = Path(plan["mapping"]["staging_root"])
    uid = plan["producer_uid"]
    owners = {0, uid}
    present = []
    for name, path in (("staging", staging), ("worktree", worktree)):
        with trusted_directory(path.parent, owners, anchor=anchor) as parent:
            owned(parent, uid)
            if directory_identity(parent) != plan["directories"][name]:
                raise ValueError("Task parent directory changed")
            present.append(files.exists(parent, path.name))
    if not any(present) and allow_absent:
        if git_run(
            checkout,
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads/" + plan["branch"],
        ):
            raise ValueError("Dedicated branch already exists")
        return False
    if not all(present):
        raise ValueError(
            "Missing or partial task preparation; inspect original objects"
        )
    for path in (staging, worktree):
        with trusted_directory(path, owners, anchor=anchor) as fd:
            owned(fd, uid)
            if path == staging and allow_absent:
                require_empty(fd)
            if path == worktree:
                operator.read(fd, ".git", 4096)
                if os.stat(".git", dir_fd=fd, follow_symlinks=False).st_mode & 0o7022:
                    raise ValueError("Unsafe worktree Git file mode")
    common = ("rev-parse", "--path-format=absolute", "--git-common-dir")
    if (
        git_run(worktree, "rev-parse", "--show-toplevel")
        != os.fsencode(worktree) + b"\n"
        or git_run(worktree, *common) != git_run(checkout, *common)
        or git_run(worktree, "symbolic-ref", "HEAD")
        != f"refs/heads/{plan['branch']}\n".encode()
        or git_run(worktree, "rev-parse", "HEAD", "HEAD^{tree}")
        != f"{plan['base_commit']}\n{plan['base_tree']}\n".encode()
        or git_run(
            worktree, "status", "--porcelain=v1", "--untracked-files=all", "--ignored"
        )
    ):
        raise ValueError("Wrong or dirty dedicated worktree")
    listing = git_run(checkout, "worktree", "list", "--porcelain", "-z")
    record = (
        b"worktree "
        + os.fsencode(worktree)
        + b"\0HEAD "
        + plan["base_commit"].encode()
        + b"\0branch refs/heads/"
        + plan["branch"].encode()
    )
    if record not in listing.split(b"\0\0"):
        raise ValueError("Dedicated worktree must be registered and unlocked")
    return True


def require_managed_discovery(parent):
    if files.exists(parent, "export-plan.json"):
        raise ValueError("Default export-plan.json blocks managed discovery")


def coordinate(
    config,
    config_dir,
    snapshot,
    *,
    alias,
    project,
    task,
    commit,
    tree,
    action="preview",
    approval=None,
    quiescent=False,
    anchor=Path("/"),
    hostname=socket.gethostname,
    git_run=git,
):
    uid = os.getuid()
    if uid == 0:
        raise ValueError("Git preparation requires an unprivileged producer")
    layout = workspace.load()
    checkout, staging_parent, worktree_parent = config.roots(layout)
    if (
        (alias, project, hostname()) != (config.alias, config.project, config.hostname)
        or not files.task_name(task)
        or not all(re.fullmatch(r"[0-9a-f]{40}", value) for value in (commit, tree))
        or action not in {"preview", "prepare", "ready"}
    ):
        raise ValueError("Wrong host, scope, action or baseline pins")
    branch = f"feature/{task}-{project}"
    if len(branch) > 250 or ".." in branch or branch.endswith((".", ".lock")):
        raise ValueError("Invalid derived branch")
    with trusted_directory(checkout, {0, uid}, anchor=anchor) as fd:
        owned(fd, uid)
        if (
            git_run(checkout, "rev-parse", "--show-toplevel")
            != os.fsencode(checkout) + b"\n"
            or git_run(checkout, "config", "--local", "--get-all", "remote.origin.url")
            != f"https://github.com/{config.repository}.git\n".encode()
            or git_run(checkout, "cat-file", "-t", commit) != b"commit\n"
            or git_run(checkout, "rev-parse", f"{commit}^{{tree}}")
            != f"{tree}\n".encode()
        ):
            raise ValueError("Wrong repository or baseline commit/tree")
    directories = {}
    for name, path in (
        ("checkout", checkout),
        ("staging", staging_parent),
        ("worktree", worktree_parent),
    ):
        with trusted_directory(path, {0, uid}, anchor=anchor) as fd:
            owned(fd, uid)
            directories[name] = directory_identity(fd)
    mapping = dict(
        host=alias, project=project, task=task, staging_root=str(staging_parent / task)
    )
    with (
        state.guard(config_dir, (), required=True),
        files.directory(config_dir.absolute()) as managed,
    ):
        require_managed_discovery(managed)
        raw = snapshot()
        candidate = candidate_policy(raw, mapping, layout)
        plan = dict(
            version=1,
            hostname=config.hostname,
            repository=config.repository,
            producer_uid=uid,
            directories=directories,
            mapping=mapping,
            checkout=str(checkout),
            branch=branch,
            worktree=str(worktree_parent / task),
            base_commit=commit,
            base_tree=tree,
            old_policy_sha256=operator.sha(raw),
            new_policy_sha256=operator.sha(candidate),
        )
        digest = plan_digest(plan)
        if action == "ready" and candidate != raw:
            raise ValueError(
                "Task is not enrolled in the verified active policy snapshot"
            )
        if action == "prepare" and (approval != digest or not quiescent):
            raise ValueError("Exact plan approval and producer quiescence required")
        complete = prepared(
            plan,
            anchor=anchor,
            git_run=git_run,
            allow_absent=candidate != raw and action != "ready",
        )
        if snapshot() != raw:
            raise ValueError("Policy snapshot changed during verification")
        if action == "prepare" and not complete:
            require_managed_discovery(managed)
            with trusted_directory(staging_parent, {0, uid}, anchor=anchor) as fd:
                owned(fd, uid)
                if directory_identity(fd) != directories["staging"]:
                    raise ValueError("Staging parent directory changed")
                os.mkdir(task, 0o700, dir_fd=fd)
                os.fsync(fd)
            git_run(checkout, "worktree", "add", "-b", branch, plan["worktree"], commit)
            complete = prepared(
                plan, anchor=anchor, git_run=git_run, allow_absent=False
            )
            if snapshot() != raw:
                raise ValueError(
                    "Preparation completed with stale policy evidence; inspect"
                )
        require_managed_discovery(managed)
        return dict(
            plan=plan, plan_sha256=digest, prepared=complete, enrolled=candidate == raw
        )


def _active_policy(parent):
    info = os.stat(POLICY_NAME, dir_fd=parent, follow_symlinks=False)
    mode = stat.S_IMODE(info.st_mode)
    if mode not in {0o644, 0o640}:
        raise ValueError("Unsafe active policy mode")
    raw = operator.read(parent, POLICY_NAME, remote.WIRE_LIMIT, mode)
    return raw, info


def activate(
    parent, plan, approval, *, verified_quiescent_preparation, anchor=Path("/")
):
    """Administrator-only integration point. Caller supplies a trusted directory FD.

    Attestation covers exclusive administration, actual host and preparation,
    trusted producer identity, stopped writers, reconciled managed state and
    independent verification that the actual designated workstation has no
    default export-plan.json.
    No CLI or transport exposes policy activation.
    """
    info = os.fstat(parent)
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o022
        or not verified_quiescent_preparation
        or plan_digest(plan) != approval
    ):
        raise ValueError(
            "Trusted policy directory, exact approval and attestation required"
        )
    fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        raw, old = _active_policy(parent)
        if operator.sha(raw) != plan["old_policy_sha256"]:
            raise ValueError("Stale active policy")
        layout = workspace.load()
        mapping = plan["mapping"]
        candidate = candidate_policy(raw, mapping, layout)
        if layout:
            checkout, _, worktree_parent = layout.project_roots(mapping["project"])
            if plan["checkout"] != str(checkout) or plan["worktree"] != str(
                worktree_parent / mapping["task"]
            ):
                raise ValueError("Plan roots do not match the worker workspace")
        if operator.sha(candidate) != plan["new_policy_sha256"]:
            raise ValueError("Candidate differs from the approved policy")
        uid = plan["producer_uid"]
        for name, path in (
            ("staging", Path(plan["mapping"]["staging_root"])),
            ("worktree", Path(plan["worktree"])),
        ):
            with trusted_directory(path.parent, {0, uid}, anchor=anchor) as directory:
                if directory_identity(directory) != plan["directories"][name]:
                    raise ValueError("Approved task parent directory changed")
                fd = os.open(path.name, files.DIR, dir_fd=directory)
                try:
                    owned(fd, uid)
                    if os.fstat(fd).st_mode & 0o022:
                        raise ValueError("Unsafe prepared task directory")
                    if name == "staging" and candidate != raw:
                        require_empty(fd)
                finally:
                    os.close(fd)
        if candidate == raw:
            return "ALREADY_ENROLLED"
        evidence = f".art09-{approval}.previous"
        staged = f".art09-{approval}.candidate"
        operator.create(parent, evidence, raw)
        if operator.read(parent, evidence, remote.WIRE_LIMIT, 0o600) != raw:
            raise ValueError("Prior policy evidence changed")
        operator.create(parent, staged, candidate)
        fd = os.open(staged, files.READ, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            os.fchown(fd, old.st_uid, old.st_gid)
            os.fchmod(fd, stat.S_IMODE(old.st_mode))
            os.fsync(fd)
            if operator.read(
                parent, staged, remote.WIRE_LIMIT, stat.S_IMODE(old.st_mode)
            ) != candidate or not os.path.samestat(
                os.fstat(fd), os.stat(staged, dir_fd=parent, follow_symlinks=False)
            ):
                raise ValueError("Candidate changed during staging")
            current, current_info = _active_policy(parent)
            if (
                current != raw
                or not os.path.samestat(old, current_info)
                or old.st_ctime_ns != current_info.st_ctime_ns
            ):
                raise ValueError("Active policy changed before replacement")
            os.replace(staged, POLICY_NAME, src_dir_fd=parent, dst_dir_fd=parent)
            os.fsync(parent)
            installed, installed_info = _active_policy(parent)
            if (
                installed != candidate
                or not os.path.samestat(os.fstat(stream.fileno()), installed_info)
                or installed_info.st_mode != old.st_mode
                or installed_info.st_gid != old.st_gid
            ):
                raise ValueError("Uncertain activation; preserve evidence and inspect")
        return "ENROLLED"
    finally:
        fcntl.flock(parent, fcntl.LOCK_UN)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["prepare-task", "task-ready"])
    for name in ("alias", "project", "task", "commit", "tree"):
        parser.add_argument(name)
    parser.add_argument("--approve-sha256")
    parser.add_argument("--quiescent", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "task-ready" and (
        args.approve_sha256 is not None or args.quiescent
    ):
        parser.error("task-ready only accepts scope and baseline pins")
    if args.quiescent != (args.approve_sha256 is not None):
        parser.error("preparation requires both --approve-sha256 and --quiescent")
    config_dir = pull.config_dir().absolute()
    try:
        with trusted_directory(config_dir, {0, os.getuid()}) as fd:
            files.check_directory(fd, 0o700)
            raw = operator.read(fd, CONFIG_NAME, 8192, 0o600)
            rows = remote.envelope(raw, "workers", 1)
            if len(rows) != 1:
                raise ValueError("Configure exactly one trusted host/project pair")
            config = Configuration(**rows[0])

            def snapshot():
                return operator.read(fd, POLICY_NAME, remote.WIRE_LIMIT, 0o600)

            result = coordinate(
                config,
                config_dir,
                snapshot,
                alias=args.alias,
                project=args.project,
                task=args.task,
                commit=args.commit,
                tree=args.tree,
                action="ready"
                if args.command == "task-ready"
                else "prepare"
                if args.approve_sha256 is not None
                else "preview",
                approval=args.approve_sha256,
                quiescent=args.quiescent,
            )
        print(json.dumps(result, sort_keys=True))
    except (ValueError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
