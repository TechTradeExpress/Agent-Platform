"""Local ART-06 producer, policy candidate and workstation tools."""

import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from dataclasses import asdict
from pathlib import Path

from . import artifact_files as files
from . import artifact_pending as pending
from . import artifact_pending_state as state
from . import artifact_pull as pull
from . import artifact_remote as remote
from . import artifact_workspace as workspace


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(parent, name, limit, mode=None):
    before = pending._pin(parent, name)
    with files.regular(parent, name, mode=mode) as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit or before != pending._pin(parent, name):
        raise ValueError("Oversized or changing input")
    return raw


def create(parent, name, raw):
    fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_nlink != 1
        ):
            raise ValueError("Unsafe newly created file")
        os.fchmod(fd, 0o600)
        if stat.S_IMODE(os.fstat(fd).st_mode) != 0o600:
            raise ValueError("Private file mode verification failed")
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(parent)


def declare(args):
    names = sorted(args.names)
    layout = workspace.load()
    root = workspace.canonical(str(args.root))
    if (
        len(names) > remote.HOST_COUNT
        or len(names) != len(set(names))
        or not all(files.artifact_name(n) for n in names)
        or root is None
        or (
            not remote.legacy_root(root)
            if layout is None
            else not workspace.staging_path(root) or root.parents[2] != layout.root
        )
    ):
        raise ValueError("Invalid task root or artifact names")
    with files.directory(args.root) as parent:
        info = os.fstat(parent)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError(
                "Task directory requires producer ownership and safe permissions"
            )
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        manifest = pending.MANIFEST
        prior = (
            read(parent, manifest, pending.MANIFEST_BYTES)
            if files.exists(parent, manifest)
            else None
        )
        if prior is not None:
            if os.stat(manifest, dir_fd=parent, follow_symlinks=False).st_mode & 0o7022:
                raise ValueError("Unsafe existing declaration permissions")
            seen = set()
            declared_size = 0
            for row in remote.envelope(prior, "artifacts", remote.HOST_COUNT):
                if (
                    type(row) is not dict
                    or set(row) != {"name", "size", "sha256"}
                    or not files.artifact_name(row["name"])
                    or row["name"] in seen
                    or type(row["size"]) is not int
                    or not 0 <= row["size"] <= files.MAX_BYTES
                    or type(row["sha256"]) is not str
                    or not re.fullmatch("[a-f0-9]{64}", row["sha256"])
                ):
                    raise ValueError("Invalid existing declaration")
                seen.add(row["name"])
                declared_size += row["size"]
            if declared_size > remote.HOST_BYTES:
                raise ValueError("Existing declaration exceeds byte budget")
        old = sha(prior) if prior is not None else None
        if args.write and args.replace_sha256 != old:
            raise ValueError("Replacement requires exact previous digest")
        rows = []
        pins = {}
        total = 0
        for name in names:
            for leaf in (name, name + ".sha256"):
                pins[leaf] = pending._pin(parent, leaf)
            with files.regular(parent, name) as payload:
                limit = min(files.MAX_BYTES, remote.HOST_BYTES - total)
                if os.fstat(payload.fileno()).st_size > limit:
                    raise ValueError("Payload exceeds declaration budget")
                digest, size = files.digest(payload, limit)
            if files.checksum(parent, name) != digest:
                raise ValueError("Invalid payload digest")
            total += size
            rows.append(dict(name=name, size=size, sha256=digest))
        raw = remote.encode("artifacts", rows)
        if len(raw) > pending.MANIFEST_BYTES:
            raise ValueError("Declaration exceeds limit")
        if args.write:
            tmp = ".declare-" + secrets.token_hex(16)
            create(parent, tmp, raw)
            try:
                if any(pending._pin(parent, n) != pin for n, pin in pins.items()):
                    raise ValueError("Staged pair changed")
                # Coarse filesystem timestamps can hide an equal-length rewrite.
                for row in rows:
                    files.verify_pair(
                        parent,
                        row["name"],
                        row["sha256"],
                        row["size"],
                        row["size"],
                        None,
                        None,
                    )
                if prior is None:
                    os.link(tmp, manifest, src_dir_fd=parent, dst_dir_fd=parent)
                else:
                    if read(parent, manifest, pending.MANIFEST_BYTES) != prior:
                        raise ValueError("Declaration changed")
                    os.replace(tmp, manifest, src_dir_fd=parent, dst_dir_fd=parent)
            finally:
                if files.exists(parent, tmp):
                    os.unlink(tmp, dir_fd=parent)
                os.fsync(parent)
        elif any(pending._pin(parent, n) != pin for n, pin in pins.items()):
            raise ValueError("Staged pair changed")
        return dict(previous=old, sha256=sha(raw), artifacts=rows, written=args.write)


def policy(args):
    with files.directory(args.policy.parent.absolute()) as parent:
        raw = read(parent, args.policy.name, remote.WIRE_LIMIT, 0o600)
        mappings = remote.policy(raw)
        rows = remote.envelope(raw, "tasks", remote.PLAN_COUNT)
        if args.command == "policy-show":
            return dict(sha256=sha(raw), tasks=rows)
        change = dict(
            host=args.host, project=args.project, task=args.task, staging_root=args.root
        )
        remote.policy(remote.encode("tasks", [change]))
        if sha(raw) != args.expected:
            raise ValueError("Stale policy digest")
        key = args.host, args.project, args.task
        if args.command == "policy-add":
            if key in mappings:
                raise ValueError("Task already exists")
            rows.append(change)
        else:
            if change not in rows:
                raise ValueError("Unknown exact mapping")
            rows.remove(change)
        candidate = remote.encode("tasks", rows)
        remote.policy(candidate)
        if (
            args.output.absolute() == remote.POLICY
            or args.output.absolute() == args.policy.absolute()
        ):
            raise ValueError("Candidate requires a separate private output path")
        with files.directory(args.output.parent.absolute()) as dest:
            files.check_directory(dest, 0o700)
            if read(parent, args.policy.name, remote.WIRE_LIMIT, 0o600) != raw:
                raise ValueError("Policy changed")
            create(dest, args.output.name, candidate)
        return dict(
            previous=sha(raw),
            sha256=sha(candidate),
            operation=args.command,
            mapping=change,
        )


def workstation(args):
    cfg = pull.config_dir().absolute()
    with files.directory(cfg) as parent:
        files.check_directory(parent, 0o700)
        marker = files.exists(parent, state.MODE)
        record = files.exists(parent, state.STATE)
        if args.command == "init":
            if marker or record or not args.stopped_and_reconciled:
                raise ValueError("New records and reconciled, stopped writers required")
            create(parent, state.MODE, state.MANAGED)
            create(parent, state.STATE, remote.encode("entries", []))
            return dict(initialized=True)
        hosts = pull.configured_hosts(None)
        plan = files.exists(parent, "export-plan.json")
        if plan:
            remote.load_plan(cfg / "export-plan.json", hosts)
        result = dict(hosts=list(hosts), default_plan=plan, managed=marker)
        if not marker and not record and args.command == "doctor":
            return result
        if (
            not marker
            or not record
            or read(parent, state.MODE, len(state.MANAGED), 0o600) != state.MANAGED
        ):
            raise ValueError("Incomplete or invalid managed configuration")
        with files.regular(parent, state.STATE, mode=0o600) as checked:
            fcntl.flock(checked, fcntl.LOCK_EX | fcntl.LOCK_NB)
            initial = checked.read(remote.WIRE_LIMIT + 1)
            entries = remote.entries(initial)
            groups = sorted({e.host for e in entries})
            if len(groups) > pull.MAX_HOSTS:
                raise ValueError("Too many unresolved hosts")
            for host in groups:
                group = [e for e in entries if e.host == host]
                remote.request(group)
                roots = {}
                for entry in group:
                    if (
                        roots.setdefault(entry.identity[:3], entry.staging_root)
                        != entry.staging_root
                    ):
                        raise ValueError("Conflicting roots in unresolved state")
            result.update(
                state_sha256=sha(initial), unresolved=[asdict(e) for e in entries]
            )
            if args.command == "doctor":
                return result
            if (
                not entries
                or args.expected != sha(initial)
                or not args.verified_quiescent_pairs
            ):
                raise ValueError(
                    "Exact unresolved state and independent verification required"
                )
            if len(groups) != len(args.receipts):
                raise ValueError("Supply one original receipt per host in sorted order")
            receipts = {}
            for host, path in zip(groups, args.receipts, strict=True):
                batch = [e for e in entries if e.host == host]
                with files.directory(path.parent.absolute()) as directory:
                    raw = read(directory, path.name, remote.WIRE_LIMIT, 0o600)
                if any(
                    s not in {"PUBLISHED", "ALREADY_PUBLISHED"}
                    for s in remote.response(raw, batch).values()
                ):
                    raise ValueError("Receipt lacks complete success")
                receipts[host] = base64.b64encode(raw).decode()
            evidence = json.dumps(
                dict(
                    state=base64.b64encode(initial).decode(),
                    receipts=receipts,
                    disposition="recovered-success",
                    verified_quiescent_pairs=True,
                ),
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
            summary = json.dumps(
                dict(
                    action="resolve",
                    state_sha256=sha(initial),
                    evidence_sha256=sha(evidence),
                    entries=result["unresolved"],
                ),
                separators=(",", ":"),
            ).encode()
            if not pull.confirm_plan(summary, sha(summary), time.monotonic() + 300):
                raise ValueError("Resolution declined")
            fd = os.open(
                state.STATE, os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=parent
            )
            with os.fdopen(fd, "r+b", buffering=0) as writer:
                if (
                    not os.path.samestat(os.fstat(fd), os.fstat(checked.fileno()))
                    or writer.read(remote.WIRE_LIMIT + 1) != initial
                ):
                    raise ValueError("State changed during review")
                create(parent, "resolution-" + sha(evidence) + ".json", evidence)
                if (
                    read(parent, state.STATE, remote.WIRE_LIMIT, 0o600) != initial
                    or not os.path.samestat(
                        os.stat(state.STATE, dir_fd=parent, follow_symlinks=False),
                        os.fstat(fd),
                    )
                    or read(parent, state.MODE, len(state.MANAGED), 0o600)
                    != state.MANAGED
                ):
                    raise ValueError("Configuration changed during resolution")
                state._store(writer, parent, ())
            return dict(resolved=True, evidence_sha256=sha(evidence))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    p = subs.add_parser(
        "declare", help="Preview or publish the complete local declaration"
    )
    p.add_argument("root", type=Path)
    p.add_argument("names", nargs="*")
    p.add_argument("--write", action="store_true")
    p.add_argument("--replace-sha256")
    for cmd in ("policy-show", "policy-add", "policy-remove"):
        p = subs.add_parser(
            cmd, help="Inspect a private policy snapshot or prepare a candidate"
        )
        p.add_argument("policy", type=Path)
        if cmd != "policy-show":
            for arg in ("host", "project", "task", "root", "expected"):
                p.add_argument(arg)
            p.add_argument("output", type=Path)
    subs.add_parser(
        "doctor", help="Inspect designated workstation and report unresolved entries"
    )
    p = subs.add_parser("init", help="Initialize a new designated workstation")
    p.add_argument("--stopped-and-reconciled", action="store_true", required=True)
    p = subs.add_parser(
        "resolve", help="Resolve only independently verified successful receipts"
    )
    p.add_argument("expected")
    p.add_argument("receipts", type=Path, nargs="+")
    p.add_argument("--verified-quiescent-pairs", action="store_true", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "declare":
            result = declare(args)
        elif args.command.startswith("policy-"):
            result = policy(args)
        else:
            result = workstation(args)
        print(json.dumps(result, sort_keys=True))
        return int(bool(result.get("unresolved")))
    except (ValueError, OSError) as exc:
        print(json.dumps(dict(error=str(exc))), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
