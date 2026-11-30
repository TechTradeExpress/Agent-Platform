"""ART-05 read-only discovery in operator-authorized worker task roots."""

import hashlib
import os
import re
import secrets
from contextlib import ExitStack
from dataclasses import asdict

from . import artifact_files as files
from . import artifact_remote as remote

DISCOVER_COMMAND = (
    "/usr/bin/sudo -n -u agentdev -- "
    "/usr/local/libexec/agent-platform-artifact-discover"
)
MANIFEST = "pending-artifacts.json"
MANIFEST_BYTES = 32 * 1024
SCAN_BYTES = remote.WIRE_LIMIT
STATUSES = ("PENDING", "VERIFIED_EXISTING")


def _query(raw):
    rows = remote.envelope(raw, "query", 1)
    if len(rows) != 1 or type(q := rows[0]) is not dict:
        raise ValueError("Expected one discovery query")
    if (
        set(q) != {"host", "project", "task", "name", "nonce"}
        or any(type(v) is not str for v in q.values())
        or not remote.valid_host(q["host"])
        or (q["project"] and not files.project_name(q["project"]))
        or (q["task"] and not files.task_name(q["task"]))
        or (q["name"] and not files.artifact_name(q["name"]))
        or not re.fullmatch("[0-9a-f]{32}", q["nonce"])
    ):
        raise ValueError("Invalid discovery query")
    return q


def request(host, project="", task="", name=""):
    q = dict(
        host=host, project=project, task=task, name=name, nonce=secrets.token_hex(16)
    )
    raw = remote.encode("query", [q])
    _query(raw)
    return raw


def _pin(parent, name):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size


def _pair(parent, e, mode=None, gid=None):
    names = (e.name, e.name + ".sha256")
    before = [_pin(parent, n) for n in names]
    files.verify_pair(parent, e.name, e.sha256, e.size, e.size, mode, gid)
    if before != [_pin(parent, n) for n in names]:
        raise ValueError("Artifact pair changed during discovery")


def _destination(out, e, gid):
    parent = out
    with ExitStack() as stack:
        for component in (e.project, e.task):
            try:
                parent = os.open(component, files.DIR, dir_fd=parent)
            except FileNotFoundError:
                return "PENDING"
            stack.callback(os.close, parent)
            files.check_directory(parent, 0o2750, gid)
        payload = files.exists(parent, e.name)
        side = files.exists(parent, e.name + ".sha256")
        if payload != side:
            raise ValueError("Incomplete outbox pair")
        if payload:
            _pair(parent, e, mode=0o640, gid=gid)
            return "VERIFIED_EXISTING"
        return "PENDING"


def _declarations(src, scope, root, budget):
    if not files.exists(src, MANIFEST):
        return [], 0
    initial = _pin(src, MANIFEST)
    with files.regular(src, MANIFEST) as stream:
        cap = min(MANIFEST_BYTES, budget)
        raw = stream.read(cap + 1)
    if len(raw) > cap or _pin(src, MANIFEST) != initial:
        raise ValueError("Oversize or changing pending manifest")
    result = []
    names = set()
    host, project, task = scope
    for item in remote.envelope(raw, "artifacts", remote.HOST_COUNT):
        if type(item) is not dict or set(item) != {"name", "size", "sha256"}:
            raise ValueError("Invalid pending declaration")
        e = remote.entry(
            dict(item, host=host, project=project, task=task, staging_root=str(root))
        )
        if e.name in names:
            raise ValueError("Duplicate pending artifact")
        names.add(e.name)
        result.append(e)
    return result, len(raw)


def _items_digest(items):
    return hashlib.sha256(remote.encode("items", items)).hexdigest()


def _scan(q, allowed, gid, outbox):
    if len(allowed) > remote.PLAN_COUNT or any(s[0] != q["host"] for s in allowed):
        raise DiscoveryError("POLICY_SCOPE")
    count = size = scanned = 0
    items = []
    with files.directory(outbox) as out:
        files.check_directory(out, 0o2750, gid)
        for scope, root in sorted(allowed.items()):
            _, project, task = scope
            if (q["project"] and q["project"] != project) or (
                q["task"] and q["task"] != task
            ):
                continue
            with files.directory(root) as src:
                try:
                    declared, used = _declarations(
                        src, scope, root, SCAN_BYTES - scanned
                    )
                except (ValueError, OSError) as exc:
                    raise DiscoveryError("INVALID_MANIFEST") from exc
                scanned += used
                count += len(declared)
                size += sum(e.size for e in declared)
                if count > remote.HOST_COUNT or size > remote.HOST_BYTES:
                    raise DiscoveryError("DISCOVERY_BUDGET")
                for e in sorted(declared, key=lambda obj: obj.name):
                    if q["name"] and q["name"] != e.name:
                        continue
                    try:
                        _pair(src, e)
                    except (ValueError, OSError) as exc:
                        raise DiscoveryError("INVALID_SOURCE_PAIR") from exc
                    try:
                        status = _destination(out, e, gid)
                    except (ValueError, OSError) as exc:
                        raise DiscoveryError("OUTBOX_CONFLICT_OR_UNCERTAIN") from exc
                    items.append(dict(asdict(e), status=status))
    return items


ERRORS = {
    "POLICY_SCOPE",
    "INVALID_MANIFEST",
    "DISCOVERY_BUDGET",
    "INVALID_SOURCE_PAIR",
    "OUTBOX_CONFLICT_OR_UNCERTAIN",
    "DISCOVERY_UNAVAILABLE",
}


class DiscoveryError(ValueError):
    """A bounded, nonsecret diagnostic safe for the operator."""


def serve(raw, allowed, gid, *, outbox=files.OUTBOX):
    q = _query(raw)
    try:
        items = _scan(q, allowed, gid, outbox)
    except DiscoveryError as exc:
        return remote.encode("discovery", [dict(query=q, error=str(exc))])
    except (OSError, ValueError):
        return remote.encode(
            "discovery", [dict(query=q, error="DISCOVERY_UNAVAILABLE")]
        )
    return remote.encode(
        "discovery",
        [dict(query=q, items=items, count=len(items), sha256=_items_digest(items))],
    )


def response(raw, original_request):
    q = _query(original_request)
    rows = remote.envelope(raw, "discovery", 1)
    if len(rows) != 1 or type(r := rows[0]) is not dict:
        raise ValueError("Incomplete discovery")
    if set(r) == {"query", "error"} and r["query"] == q:
        if isinstance(r["error"], str) and r["error"] in ERRORS:
            raise DiscoveryError(r["error"])
        raise ValueError("Unknown discovery error")
    if (
        set(r) != {"query", "count", "items", "sha256"}
        or r["query"] != q
        or type(r["items"]) is not list
        or type(r["count"]) is not int
        or not 0 <= r["count"] == len(r["items"]) <= remote.HOST_COUNT
        or r["sha256"] != _items_digest(r["items"])
    ):
        raise ValueError("Invalid discovery receipt")
    results = []
    scopes = {}
    for record in r["items"]:
        if type(record) is not dict or record.get("status") not in STATUSES:
            raise ValueError("Unknown discovery status")
        status = record.pop("status")
        e = remote.entry(record)
        if (
            e.host != q["host"]
            or (q["project"] and e.project != q["project"])
            or (q["task"] and e.task != q["task"])
            or (q["name"] and e.name != q["name"])
            or (results and results[-1][0].identity >= e.identity)
            or scopes.setdefault(e.identity[:3], e.staging_root) != e.staging_root
        ):
            raise ValueError("Unsolicited, duplicate or conflicting discovery entry")
        results.append((e, status))
    # Apply the worker's independent scope/overlap rules and the ART-04 batch cap.
    remote.policy(
        remote.encode(
            "tasks",
            [
                dict(host=h, project=p, task=t, staging_root=root)
                for (h, p, t), root in scopes.items()
            ],
        )
    )
    if results:
        remote.request([e for e, _ in results])
    return tuple(results)


def worker_main():
    return remote.run_worker(serve)
