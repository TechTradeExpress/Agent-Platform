"""Retrieve published artifacts, with optional operator-planned export."""

import argparse
import hashlib
import io
import json
import os
import selectors
import shlex
import subprocess
import sys
import tempfile
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from . import artifact_files as files
from . import artifact_pending as pending
from . import artifact_pending_state as pending_state
from . import artifact_remote as remote

VERSION = "0.1+art05"
DEFAULT_HOSTS = ("worker01", "worker02")
MAX_HOSTS = 32
MAX_ROWS = 1024
MAX_SCAN = 16384
MAX_INVENTORY = 1024**2
INVENTORY_TIMEOUT = 60
TRANSFER_TIMEOUT = 300
COMMAND_TIMEOUT = 1800
MAX_TOTAL_BYTES = 8 * files.MAX_BYTES

# Fixed read-only program. It opens only the outbox and takes validated
# components and numeric limits as arguments, never shell fragments.
REMOTE = r"""
import json, os, re, stat, sys
root, action, project, task, name, limit, scan_cap, row_cap = sys.argv[1:]
limit, scan_cap, row_cap = map(int, (limit, scan_cap, row_cap))
directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
component = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,247}").fullmatch
task_name = re.compile(
    r"(?:issue-[1-9][0-9]*|task-[A-Za-z0-9][A-Za-z0-9._-]*)"
).fullmatch

def child(parent, leaf):
    return os.open(leaf, directory_flags, dir_fd=parent)

def regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1

def metadata(parent, leaf):
    info = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
    if not regular(info):
        raise ValueError("unsafe artifact entry")
    return info

scanned = 0

def candidates(parent, selected):
    global scanned
    if selected:
        yield selected
        return
    with os.scandir(parent) as entries:
        for entry in entries:
            scanned += 1
            if scanned > scan_cap:
                raise ValueError("scan limit")
            yield entry.name

def artifact(leaf):
    return component(leaf) and leaf.endswith((".md", ".tar.gz"))

if (project and (not component(project) or project != project.lower())
    or task and (not component(task) or not task_name(task))):
    raise ValueError("invalid filter")
if root != "/srv/agent-reports/outbox":
    raise ValueError("invalid outbox")
fd = os.open("/", directory_flags)
for part in root.strip("/").split("/"):
    next_fd = child(fd, part)
    os.close(fd)
    fd = next_fd

if action == "get":
    base = name.removesuffix(".sha256")
    if not project or not task or not artifact(base) or limit < 0:
        raise ValueError("invalid transfer")
    p = child(fd, project)
    t = child(p, task)
    payload = metadata(t, base)
    sidecar = metadata(t, base + ".sha256")
    expected = payload if name == base else sidecar
    with os.fdopen(os.open(name, file_flags, dir_fd=t), "rb") as src:
        info = os.fstat(src.fileno())
        if (not regular(info) or not os.path.samestat(expected, info)
            or info.st_size > limit):
            raise ValueError("unsafe transfer or size limit")
        count = 0
        while chunk := src.read(min(65536, limit - count + 1)):
            count += len(chunk)
            if count > limit:
                raise ValueError("size limit")
            sys.stdout.buffer.write(chunk)
        after = os.fstat(src.fileno())
        if (count != info.st_size or not regular(after)
            or (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("entry changed")
elif action == "list":
    rows = []
    for pn in candidates(fd, project):
        if not component(pn) or pn != pn.lower():
            continue
        try:
            p = child(fd, pn)
        except (NotADirectoryError, FileNotFoundError):
            continue
        try:
            for tn in candidates(p, task):
                if not component(tn) or not task_name(tn):
                    continue
                try:
                    t = child(p, tn)
                except (NotADirectoryError, FileNotFoundError):
                    continue
                try:
                    for leaf in candidates(t, name):
                        if not artifact(leaf):
                            continue
                        try:
                            obj = metadata(t, leaf)
                            side = metadata(t, leaf + ".sha256")
                        except FileNotFoundError:
                            continue
                        if side.st_size > 4096 or len(rows) >= row_cap:
                            raise ValueError("inventory limit")
                        rows.append([pn, tn, leaf, obj.st_mtime_ns, obj.st_size])
                finally:
                    os.close(t)
        finally:
            os.close(p)
    print(json.dumps(rows, separators=(",", ":")))
else:
    raise ValueError("invalid action")
"""


def ssh(host, action, project="", task="", name="", limit=0):
    if not files.component(host) or host == "all":
        raise ValueError("Nieprawidłowy alias SSH")
    command = shlex.join(
        [
            "python3",
            "-I",
            "-S",
            "-c",
            REMOTE,
            str(files.OUTBOX),
            action,
            project,
            task,
            name,
            str(limit),
            str(MAX_SCAN),
            str(MAX_ROWS),
        ]
    )
    return ssh_command(host, command)


def ssh_command(host, command):
    if not remote.valid_host(host):
        raise ValueError("Nieprawidłowy alias SSH")
    return [
        "ssh",
        "-T",
        "-a",
        "-x",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ControlPath=none",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "--",
        f"devops@{host}",
        command,
    ]


def transfer(argv, output, limit, timeout, *, stdin=subprocess.DEVNULL):
    deadline = time.monotonic() + timeout
    with subprocess.Popen(
        argv,
        stdin=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as process:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                total = 0
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise subprocess.TimeoutExpired(argv[0], timeout)
                    chunk = os.read(
                        process.stdout.fileno(), min(65536, limit - total + 1)
                    )
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > limit:
                        raise ValueError("Przekroczono limit transferu")
                    output.write(chunk)
            if process.wait(timeout=max(0, deadline - time.monotonic())):
                raise ValueError("Nieudany transfer SSH")
        except BaseException:
            process.kill()
            raise


def time_left(deadline, cap):
    remaining = min(cap, deadline - time.monotonic())
    if remaining <= 0:
        raise TimeoutError("Przekroczono czas polecenia")
    return remaining


def exchange(host, command, raw, deadline):
    output = io.BytesIO()
    with tempfile.TemporaryFile() as stdin:
        stdin.write(raw)
        stdin.seek(0)
        transfer(
            ssh_command(host, command),
            output,
            remote.WIRE_LIMIT,
            time_left(deadline, remote.WORKER_SECONDS + 15),
            stdin=stdin,
        )
    return output.getvalue()


def export_planned(plans, selected, deadline):
    counts = Counter()
    for host in selected:
        batch = [e for e in plans if e.host == host]
        if not batch:
            continue
        try:
            reply = exchange(
                host, remote.REMOTE_COMMAND, remote.request(batch), deadline
            )
            statuses = remote.response(reply, batch)
        except (OSError, ValueError, subprocess.SubprocessError):
            # A lost, untrusted or incomplete receipt cannot authorize retry.
            statuses = dict.fromkeys((e.identity for e in batch), "UNKNOWN")
        for e in batch:
            status = statuses[e.identity]
            print(f"Export receipt {status} {host}:{e.project}/{e.task}/{e.name}")
            counts[status] += 1
    print(
        "Export summary "
        + " ".join(f"{status}={counts[status]}" for status in sorted(remote.STATUSES))
    )
    return bool(counts["FAILED"] or counts["UNKNOWN"])


def config_dir():
    return (
        Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
        / "agent-pull"
    )


def selected_plan(args, hosts, selected):
    path = args.export_plan
    if path is None:
        path = config_dir().expanduser().absolute() / "export-plan.json"
        # A disappeared or invalid observed plan must fail in load_plan.
        try:
            with files.directory(path.parent) as parent:
                if not files.exists(parent, path.name):
                    return None
        except FileNotFoundError:
            return None
    plans = remote.load_plan(path, hosts)
    matching = [
        e
        for e in plans
        if e.host in selected
        and (not args.project or e.project == args.project)
        and (not args.task or e.task == args.task)
        and (not args.file or e.name == args.file)
    ]
    if any(e.size > args.max_bytes for e in matching):
        raise ValueError("Approved artifact exceeds the pull size limit")
    return matching


def discover(args, selected, deadline):
    candidates = []
    failed = False
    for host in selected:
        try:
            query = pending.request(host, args.project, args.task, args.file)
            reply = exchange(host, pending.DISCOVER_COMMAND, query, deadline)
            group = pending.response(reply, query)
            if len(candidates) + len(group) > remote.PLAN_COUNT or any(
                e.size > args.max_bytes for e, _ in group
            ):
                raise ValueError("Discovery exceeds plan count or per-file size limit")
            candidates.extend(group)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            detail = (
                str(exc)
                if isinstance(exc, pending.DiscoveryError)
                else "incomplete or invalid response"
            )
            print(f"Pending discovery failed on {host}: {detail}", file=sys.stderr)
            failed = True
    candidates.sort(key=lambda pair: pair[0].identity)
    if sum(e.size for e, _ in candidates) > MAX_TOTAL_BYTES:
        print("Pending artifacts exceed total byte budget", file=sys.stderr)
        failed = True
    return candidates, failed


def confirm_plan(raw, digest, deadline):
    """Show the batch and accept one digest-bound line on the controlling TTY."""
    if not os.isatty(0):
        return False
    fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        if os.tcgetpgrp(fd) != os.getpgrp() or os.tcgetpgrp(0) != os.getpgrp():
            return False
        expected = f"APPROVE {digest}\n".encode("ascii")
        prompt = (
            raw
            + b"\nCheck the exact task, size and SHA256 against independent handoff "
            b"evidence. Type this line to authorize this batch:\n" + expected
        )
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_WRITE)
            remaining = memoryview(prompt)
            while remaining:
                if not selector.select(time_left(deadline, COMMAND_TIMEOUT)):
                    return False
                count = os.write(fd, remaining)
                if not count:
                    return False
                remaining = remaining[count:]
            selector.modify(fd, selectors.EVENT_READ)
            answer = bytearray()
            while len(answer) <= len(expected):
                if not selector.select(time_left(deadline, COMMAND_TIMEOUT)):
                    return False
                data = os.read(fd, len(expected) + 1 - len(answer))
                if not data:
                    return False
                answer.extend(data)
                if b"\n" in answer:
                    return answer == expected
        return False
    finally:
        os.close(fd)


def run_exports(args, hosts, selected, deadline):
    manual = None if args.pending else selected_plan(args, hosts, selected)
    discovered = manual is None
    if discovered:
        candidates, failed = discover(args, selected, deadline)
        pins = {e.identity: e for e, _ in candidates}
        plans = tuple(e for e, status in candidates if status == "PENDING")
        for e, status in candidates:
            if status == "VERIFIED_EXISTING":
                print(
                    f"VERIFIED_EXISTING {e.host}:{e.project}/{e.task}/{e.name} "
                    f"{e.sha256}"
                )
        if failed:
            return pins, True
        try:
            raw = remote.encode("entries", [asdict(e) for e in plans])
            digest = hashlib.sha256(raw).hexdigest()
            print(raw.decode("ascii"))
            print(f"Batch SHA256 {digest}", flush=True)
            if args.pending:
                return pins, False
            if plans and not confirm_plan(raw, digest, deadline):
                print("Pending export was not approved", file=sys.stderr)
                return pins, True
        except (OSError, ValueError):
            print("Cannot present or approve the pending batch", file=sys.stderr)
            return pins, True
    else:
        plans = manual
        pins = {e.identity: e for e in plans}

    try:
        with pending_state.guard(config_dir(), plans, required=discovered) as complete:
            if plans:
                if export_planned(plans, selected, deadline):
                    return pins, True
                complete()
            else:
                print("No matching export entries; using read-only pull")
    except (OSError, ValueError) as exc:
        print(f"Export blocked: {exc}", file=sys.stderr)
        return pins, True
    return pins, False


def inventory(host, project, task, name="", *, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + INVENTORY_TIMEOUT
    output = io.BytesIO()
    transfer(
        ssh(host, "list", project, task, name),
        output,
        MAX_INVENTORY,
        time_left(deadline, INVENTORY_TIMEOUT),
    )
    try:
        rows = json.loads(output.getvalue())
    except RecursionError as exc:
        raise ValueError("Zbyt złożona odpowiedź serwera") from exc
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError("Nieprawidłowa odpowiedź serwera")
    checked = []
    seen = set()
    for row in rows:
        if not isinstance(row, list) or len(row) != 5:
            raise ValueError("Nieprawidłowy wpis serwera")
        p, t, n, modified, size = row
        if not (
            files.project_name(p)
            and files.task_name(t)
            and files.artifact_name(n)
            and type(modified) is int
            and -(2**63) <= modified < 2**63
            and type(size) is int
            and 0 <= size < 2**63
            and (not project or p == project)
            and (not task or t == task)
            and (not name or n == name)
            and (p, t, n) not in seen
        ):
            raise ValueError("Nieprawidłowa odpowiedź serwera")
        seen.add((p, t, n))
        checked.append((modified, host, p, t, n, size))
    return checked


def publish(row, root, root_fd, limit, deadline, reserve, *, approved=None):
    _, host, project, task, name, size = row
    if approved is not None and size != approved.size:
        raise ValueError("Published size does not match the export plan")
    if size > limit:
        raise ValueError("Przekroczono limit rozmiaru artefaktu")
    side = io.BytesIO()
    transfer(
        ssh(host, "get", project, task, name + ".sha256", files.SIDECAR_BYTES),
        side,
        files.SIDECAR_BYTES,
        time_left(deadline, TRANSFER_TIMEOUT),
    )
    expected = files.parse_checksum(side.getvalue(), name)
    if approved is not None and expected != approved.sha256:
        raise ValueError("Published SHA256 does not match the export plan")

    def fetch_payload(output):
        timeout = time_left(deadline, TRANSFER_TIMEOUT)
        reserve(size)
        transfer(ssh(host, "get", project, task, name, size), output, size, timeout)

    with (
        files.subdirectory(root_fd, project, 0o700) as project_fd,
        files.subdirectory(project_fd, task, 0o700) as task_fd,
        files.subdirectory(task_fd, host, 0o700) as host_fd,
    ):
        created = files.write_pair(
            host_fd,
            name,
            expected,
            size,
            limit,
            0o600,
            None,
            fetch_payload,
        )
    label = "OK SHA256" if created else "Już pobrano, SHA256 OK"
    print(f"{label}: {root / project / task / host / name}")


def configured_hosts(path):
    if path is None:
        config = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
        path = config / "agent-pull/hosts.conf"
        optional = True
    else:
        optional = False
    path = path.expanduser().absolute()
    try:
        with (
            files.directory(path.parent) as parent,
            files.regular(parent, path.name) as src,
        ):
            data = src.read(16385)
    except FileNotFoundError:
        if optional:
            return DEFAULT_HOSTS
        raise
    if len(data) > 16384:
        raise ValueError("Przekroczono limit pliku hostów")
    values = (
        line.split("#", 1)[0].strip() for line in data.decode("utf-8").splitlines()
    )
    hosts = tuple(dict.fromkeys(value for value in values if value))
    if not 0 < len(hosts) <= MAX_HOSTS or any(
        not files.component(host) or host == "all" for host in hosts
    ):
        raise ValueError("Nieprawidłowa lub pusta lista hostów")
    return hosts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"agent-pull {VERSION}")
    parser.add_argument("hosts", nargs="*", metavar="HOST")
    parser.add_argument("--hosts-file", type=Path)
    parser.add_argument("--hosts", dest="show_hosts", action="store_true")
    parser.add_argument("--project", default="")
    tasks = parser.add_mutually_exclusive_group()
    tasks.add_argument("--task", default="")
    tasks.add_argument("--issue", type=int)
    parser.add_argument("--file", default="")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--pending", action="store_true", help="preview pending exports")
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--all", action="store_true")
    mode.add_argument("--latest", action="store_true")
    parser.add_argument(
        "--archive-dir", type=Path, default=Path.home() / "agent-reports"
    )
    parser.add_argument("--max-bytes", type=int, default=files.MAX_BYTES)
    parser.add_argument("--export", action="store_true")
    parser.add_argument("--export-plan", type=Path)
    args = parser.parse_args(argv)
    if args.pending and args.show_hosts:
        parser.error("--pending excludes --hosts")
    if args.export and (not args.all or args.show_hosts):
        parser.error("--export requires --all and excludes --hosts")
    if args.export_plan is not None and not args.export:
        parser.error("--export-plan requires --export")
    if args.issue is not None:
        if args.issue <= 0:
            parser.error("Numer Issue musi być dodatni")
        args.task = f"issue-{args.issue}"
    if (
        (args.project and not files.project_name(args.project))
        or (args.task and not files.task_name(args.task))
        or (args.file and not files.artifact_name(args.file))
    ):
        parser.error("Nieprawidłowa nazwa")
    if not 0 < args.max_bytes <= files.MAX_BYTES:
        parser.error("Nieprawidłowy limit rozmiaru (maks. 1 GiB)")
    try:
        hosts = configured_hosts(args.hosts_file)
        if args.show_hosts:
            print("\n".join(hosts))
            return 0
        selected = (
            hosts
            if not args.hosts or args.hosts == ["all"]
            else dict.fromkeys(args.hosts)
        )
        if any(host not in hosts for host in selected):
            raise ValueError("Nieznany host; użyj --hosts")
        deadline = time.monotonic() + COMMAND_TIMEOUT
        rows = []
        failed = False
        approved = {}
        if args.export or args.pending:
            approved, failed = run_exports(args, hosts, selected, deadline)
            if args.pending:
                return int(failed)
        for host in selected:
            try:
                rows.extend(
                    inventory(
                        host, args.project, args.task, args.file, deadline=deadline
                    )
                )
            except (OSError, ValueError, subprocess.SubprocessError):
                print(
                    f"Błąd hosta {host}: niepełna lub nieprawidłowa inwentaryzacja",
                    file=sys.stderr,
                )
                failed = True
        for host, project, task, name in sorted(
            approved.keys() - {r[1:5] for r in rows}
        ):
            print(
                f"Missing approved output {host}:{project}/{task}/{name}",
                file=sys.stderr,
            )
            failed = True
        rows.sort(reverse=True)
        empty = "Brak pasujących artefaktów z plikiem .sha256"
        if args.list:
            for _, host, project, task, name, size in rows:
                print(f"{host}\t{project}/{task}/{name}\t{size} B")
            if not rows:
                print(empty)
            return int(failed)
        if failed and not args.all:
            raise ValueError(
                "Nie można ustalić najnowszego raportu: niepełna lista hostów"
            )
        if not rows:
            if args.all and not failed:
                print(empty)
                return 0
            raise ValueError("Brak pasujących artefaktów z plikiem .sha256")
        chosen = rows if args.all else rows[:1]
        remaining = MAX_TOTAL_BYTES

        def reserve(size):
            nonlocal remaining
            if size > remaining:
                raise ValueError("Przekroczono łączny limit nowych transferów (8 GiB)")
            # Keep the reservation even if the transfer fails partway through.
            remaining -= size

        root = args.archive_dir.expanduser().absolute()
        if not root.name or root.name == "..":
            raise ValueError("Nieprawidłowy katalog archiwum")
        with (
            files.directory(root.parent) as parent,
            files.subdirectory(parent, root.name, 0o700) as root_fd,
            files.locked(root_fd, ".agent-pull.lock"),
        ):
            for row in chosen:
                time_left(deadline, TRANSFER_TIMEOUT)
                try:
                    publish(
                        row,
                        root,
                        root_fd,
                        args.max_bytes,
                        deadline,
                        reserve,
                        approved=approved.get(row[1:5]),
                    )
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    _, host, project, task, name, _ = row
                    detail = (
                        str(exc)
                        if isinstance(exc, (FileExistsError, ValueError))
                        else "transfer lub konflikt"
                    )
                    print(
                        f"Błąd {host}:{project}/{task}/{name}: {detail}",
                        file=sys.stderr,
                    )
                    failed = True
        return int(failed)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"Błąd: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
