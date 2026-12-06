"""Standalone STD-04 laboratory runner. Run directly with Python on WSL."""

import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import signal
import socket
import ssl
import stat
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

HOST = "api.github.com"
API = "2026-03-10"
REPO = "TechTradeExpress/agent-platform-publisher-lab"
ROOT = "/repos/" + REPO
REPOSITORY = {
    "id": 1485697669,
    "node_id": "R_kgDOWI3yhQ",
    "full_name": REPO,
    "private": False,
    "visibility": "public",
    "default_branch": "main",
}
OWNER = 276109898
APP = 6084079
SLUG = "tte-agent-publisher-lab"
INSTALLATION = 189665450
SEED = "d6baf54b949214b6da059ec95b5ed81f5297926a"
SEED_TREE = "e81cf98fc58b4585ac6984536a7f374975d7fb44"
PERMISSIONS = {"contents": "write", "pull_requests": "write", "metadata": "read"}
CONTROLS = {
    "actions_enabled": False,
    "main_protected": True,
    "enforce_admins": True,
    "main_update_users": ["su-17"],
    "main_update_teams": [],
    "main_update_apps": [],
    "force_push": False,
    "branch_deletion": False,
    "classic_protection_effective": True,
    "installation_only_lab": True,
    "observer_read_only_lab": True,
    "seed_synthetic": True,
}
VERSION = 1
LIMIT = 256 * 1024
WINDOW = (2, 10, 30)
FORMATS = {"100644": "blob", "100755": "blob", "040000": "tree"}
AUTH = "/app/installations/189665450"
MINT = AUTH + "/access_tokens"
REVOKE = "/installation/token"
IDENTITY = {
    "name": "STD-04 Synthetic",
    "email": "std04@example.invalid",
    "date": "2026-01-01T00:00:00Z",
}
CHANNELS = (("writer", "fixed"), ("observer", "fixed"), ("writer", "ordinary"))


class Stop(Exception):
    """Fixed diagnostic codes only. No server text or exception details."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def need(condition, reason):
    if not condition:
        raise Stop(reason)


def utc():
    return datetime.now(UTC).isoformat()


def encode(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def strict_json(data):
    def pairs(items):
        result = dict(items)
        need(len(result) == len(items), "duplicate_json_key")
        return result

    def invalid(_value):
        raise Stop("invalid_json_constant")

    def number(value):
        result = float(value)
        need(math.isfinite(result), "invalid_json_number")
        return result

    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_constant=invalid,
            parse_float=number,
        )
    except (ValueError, RecursionError):
        raise Stop("invalid_json") from None


def oid(kind, data):
    return hashlib.sha1(
        f"{kind} {len(data)}\0".encode() + data, usedforsecurity=False
    ).hexdigest()


def sha(value):
    return isinstance(value, str) and re.fullmatch(r"[a-f0-9]{40}", value) is not None


def matches(actual, expected):
    return isinstance(actual, dict) and all(
        type(actual.get(key)) is type(value) and actual[key] == value
        for key, value in expected.items()
    )


def entry(path, mode, object_sha):
    return {"path": path, "mode": mode, "type": FORMATS[mode], "sha": object_sha}


def entries(values):
    need(isinstance(values, list) and 0 < len(values) <= 512, "invalid_tree_entries")
    paths = set()
    result = []
    for value in values:
        need(isinstance(value, dict), "invalid_tree_entry")
        path, mode = value.get("path"), value.get("mode")
        need(
            isinstance(path, str)
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", path)
            and path not in {".", ".."}
            and path.lower() != ".git"
            and path not in paths
            and isinstance(mode, str)
            and mode in FORMATS
            and sha(value.get("sha")),
            "invalid_tree_entry",
        )
        normalized = entry(path, mode, value["sha"])
        need(matches(value, normalized), "invalid_tree_entry")
        paths.add(path)
        result.append(normalized)
    return result


def ordered(items):
    return sorted(items, key=lambda e: e["path"] + ("/" if e["type"] == "tree" else ""))


def tree_sha(items):
    raw = b"".join(
        f"{e['mode'].lstrip('0')} {e['path']}\0".encode() + bytes.fromhex(e["sha"])
        for e in ordered(items)
    )
    return oid("tree", raw)


@dataclass(frozen=True)
class Object:
    kind: str
    sha: str
    payload: dict
    content: object

    @property
    def collection(self):
        return ROOT + "/git/" + self.kind + "s"

    @property
    def route(self):
        return self.collection + "/" + self.sha

    def verify(self, value):
        need(matches(value, {"sha": self.sha}), "readback_sha_mismatch")
        if self.kind == "blob":
            need(
                value.get("encoding") == "base64"
                and isinstance(value.get("content"), str),
                "content_mismatch",
            )
            try:
                raw = base64.b64decode(
                    value["content"].replace("\n", ""), validate=True
                )
            except ValueError:
                raise Stop("content_mismatch") from None
            need(raw == self.content, "content_mismatch")
        elif self.kind == "tree":
            need(
                value.get("truncated", False) is False
                and entries(value.get("tree")) == self.content,
                "content_mismatch",
            )
        else:
            need(
                matches(value.get("tree"), {"sha": self.content["tree"]})
                and isinstance(value.get("parents"), list)
                and len(value["parents"]) == 1
                and matches(value["parents"][0], {"sha": self.content["parents"][0]})
                and matches(value.get("author"), IDENTITY)
                and matches(value.get("committer"), IDENTITY)
                and value.get("message")
                in (self.content["message"], self.content["message"] + "\n")
                and matches(
                    value.get("verification"), {"verified": False, "reason": "unsigned"}
                )
                and value["verification"].get("signature") is None,
                "content_mismatch",
            )


def blob(raw):
    return Object(
        "blob",
        oid("blob", raw),
        {"content": base64.b64encode(raw).decode(), "encoding": "base64"},
        raw,
    )


def tree(items, *, base=None, overlay=None):
    items = ordered(items)
    payload = {"tree": items if overlay is None else ordered(overlay)}
    if base is not None:
        payload["base_tree"] = base
    return Object("tree", tree_sha(items), payload, items)


def commit(root, parent, label):
    message = "STD-04 synthetic " + label
    person = "STD-04 Synthetic <std04@example.invalid> 1767225600 +0000"
    raw = (
        f"tree {root}\nparent {parent}\nauthor {person}\n"
        f"committer {person}\n\n{message}\n"
    )
    payload = {
        "tree": root,
        "parents": [parent],
        "author": IDENTITY,
        "committer": IDENTITY,
        "message": message + "\n",
    }
    return Object(
        "commit", oid("commit", raw.encode()), payload, {**payload, "message": message}
    )


def variant_trees(control_tree, control_blob_sha, label):
    variants = []
    for suffix in ("b", "c"):
        additions = [
            entry(f"std04-{label}-{suffix}-{n:03}.txt", "100644", control_blob_sha)
            for n in range(125)
        ] + [
            entry(f"std04-{label}-{suffix}-{n}", "040000", control_tree.sha)
            for n in ("sub-a", "sub-b")
        ]
        complete = entries(control_tree.content + additions)
        variants.append(
            tree(complete)
            if suffix == "b"
            else tree(complete, base=control_tree.sha, overlay=additions)
        )
    return variants


def graph(seed, label, *, live=False):
    need(
        isinstance(seed, dict)
        and sha(seed.get("commit"))
        and sha(seed.get("tree"))
        and isinstance(seed.get("blob"), str),
        "invalid_seed",
    )
    needs_label(label)
    try:
        control_blob = blob(base64.b64decode(seed["blob"], validate=True))
    except ValueError:
        raise Stop("invalid_seed_blob") from None
    seed_entries = entries(seed.get("entries"))
    control_tree = tree(seed_entries)
    need(
        control_tree.sha == seed["tree"]
        and any(
            item["sha"] == control_blob.sha and item["type"] == "blob"
            for item in seed_entries
        ),
        "seed_content_mismatch",
    )
    need(
        not live or (seed["commit"], seed["tree"]) == (SEED, SEED_TREE),
        "seed_identity_mismatch",
    )
    test_blob = blob(f"STD-04 synthetic blob {label}\n".encode())
    nested = tree([entry("synthetic.txt", "100644", test_blob.sha)])
    root = tree(
        [
            entry("synthetic", "040000", nested.sha),
            entry("seed-control.txt", "100644", control_blob.sha),
        ]
    )
    variants = variant_trees(control_tree, control_blob.sha, label)
    trials = {
        "A": [test_blob, nested, root, commit(root.sha, seed["commit"], label)],
        "B": [variants[0]],
        "C": [variants[1]],
    }
    return (control_blob, control_tree), trials


def needs_label(label):
    need(
        isinstance(label, str) and re.fullmatch(r"[a-z0-9]{8,24}", label),
        "invalid_run_label",
    )


def fixture_seed():
    control = blob(b"STD-04 offline seed fixture\n")
    root = tree([entry("seed.txt", "100644", control.sha)])
    return {
        "commit": commit(root.sha, "0" * 40, "offline").sha,
        "tree": root.sha,
        "entries": root.content,
        "blob": control.payload["content"],
    }


def plan(seed, label):
    controls, trials = graph(seed, label)
    ref_route, pull_query = inventory_routes(label)
    return {
        "version": VERSION,
        "repository": REPOSITORY,
        "owner": OWNER,
        "app": APP,
        "app_slug": SLUG,
        "installation": INSTALLATION,
        "permissions": PERMISSIONS,
        "api_version": API,
        "label": label,
        "seed_commit": seed["commit"],
        "seed_tree": seed["tree"],
        "controls": [obj.route for obj in controls],
        "preflight": [
            ["GET", "/app"],
            ["GET", AUTH],
            ["GET", "/user"],
            ["GET", ROOT],
            ["GET", ROOT + "/branches/main"],
            ["GET", ROOT + "/git/commits/" + seed["commit"]],
            *[["GET", obj.route] for obj in controls],
            ["POST", MINT],
            ["GET", "/installation/repositories"],
            ["GET", ROOT],
            ["GET", ROOT + "/branches/main"],
            ["GET", ROOT + "/git/commits/" + seed["commit"]],
            *[["GET", obj.route] for obj in controls],
            *[["GET", obj.route, "writer ordinary TLS"] for obj in controls],
            ["GET", ref_route, "observer"],
            ["GET", pull_query, "observer"],
            *[
                ["GET", obj.route, "observer"]
                for group in trials.values()
                for obj in group
            ],
        ],
        "operations": [
            {
                "trial": trial,
                "kind": obj.kind,
                "sha": obj.sha,
                "payload_sha256": digest(encode(obj.payload)),
                "payload_bytes": len(encode(obj.payload)),
                "entries": obj.content if obj.kind == "tree" else None,
                "sequence": [
                    ["GET", obj.route, "probe", "writer/observer/ordinary TLS"],
                    ["POST", obj.collection, "create", "writer"],
                    ["GET", obj.route, "immediate", "writer/observer/ordinary TLS"],
                ],
                "conditional_read_offsets_seconds": WINDOW,
            }
            for trial, objects in trials.items()
            for obj in objects
        ],
        "channels": CHANNELS,
        "after_404_controls": [obj.route for obj in controls],
        "optional": {
            "branch": "std04-" + label,
            "sequence": [
                ["GET", ROOT + "/branches/main"],
                ["GET", ref_route],
                ["GET", pull_query],
                ["POST", ROOT + "/git/refs"],
                ["GET", ref_route],
                *[["GET", obj.route] for obj in trials["A"][1:]],
                ["POST", ROOT + "/pulls"],
                ["GET", pull_query],
            ],
        },
        "finally": [
            ["DELETE", REVOKE, "writer"],
            ["GET", ROOT + "/branches/main", "observer when safe"],
            ["GET", ref_route, "observer when safe and object-only"],
            ["GET", pull_query, "observer when safe and object-only"],
        ],
    }


def inventory_routes(label):
    branch = "std04-" + label
    return (
        ROOT + "/git/ref/heads/" + branch,
        ROOT + "/pulls?state=all&head=TechTradeExpress%3A" + branch + "&per_page=100",
    )


def load(path):
    with open(path, "rb") as stream:
        raw = stream.read(LIMIT + 1)
    need(len(raw) <= LIMIT, "input_too_large")
    return strict_json(raw)


def checked_approval(approval, evidence, manifest, now):
    need(
        isinstance(evidence, dict)
        and matches(evidence.get("controls"), CONTROLS)
        and matches(evidence.get("repository"), REPOSITORY)
        and matches(
            evidence,
            {
                "owner": OWNER,
                "app": APP,
                "app_slug": SLUG,
                "installation": INSTALLATION,
                "permissions": PERMISSIONS,
                "seed_commit": SEED,
                "seed_tree": SEED_TREE,
            },
        )
        and type(evidence.get("observer_id")) is int
        and evidence["observer_id"] > 0
        and isinstance(evidence.get("admin_snapshot_sha256"), str)
        and re.fullmatch(r"[a-f0-9]{64}", evidence["admin_snapshot_sha256"])
        and type(evidence.get("checked_at")) is int
        and 0 <= now - evidence["checked_at"] <= 900,
        "missing_or_stale_operator_evidence",
    )
    need(
        matches(
            approval,
            {
                "version": VERSION,
                "authorize": "one live STD-04 laboratory run",
                "plan_sha256": digest(encode(manifest)),
                "evidence_sha256": digest(encode(evidence)),
            },
        )
        and type(approval.get("expires")) is int
        and now < approval["expires"] <= now + 600
        and approval["expires"] <= evidence["checked_at"] + 900
        and type(approval.get("ref")) is bool
        and type(approval.get("draft")) is bool
        and (approval["ref"] or not approval["draft"]),
        "missing_or_invalid_live_approval",
    )
    try:
        address = ipaddress.IPv4Address(approval.get("peer"))
    except (ValueError, TypeError):
        raise Stop("invalid_fixed_peer") from None
    need(address.is_global and not address.is_multicast, "invalid_fixed_peer")
    return str(address)


def credential(path, filename, home=None):
    directory = (Path.home() if home is None else home) / ".std04-lab"
    path = Path(path)
    need(
        path == directory / filename
        and path.resolve() == path
        and directory.stat().st_uid == os.getuid()
        and stat.S_IMODE(directory.stat().st_mode) == 0o700,
        "credential_path_denied",
    )
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as stream:
        st = os.fstat(stream.fileno())
        need(
            stat.S_ISREG(st.st_mode)
            and st.st_uid == os.getuid()
            and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o600,
            "credential_permissions_denied",
        )
        raw = stream.read(8193).rstrip(b"\n")
    need(
        re.fullmatch(rb"[A-Za-z0-9_.-]{1,8192}", raw) is not None, "invalid_credential"
    )
    return raw.decode("ascii")


class Budget:
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.start = clock()
        self.end = self.start + 600
        self.counts = dict(read=0, object=0, mint=0, ref=0, draft=0, revoke=0)

    def remaining(self, category):
        return self.end - self.clock() - (0 if category == "revoke" else 10)

    def exchange(self, category):
        maximum = 120 if category == "read" else 12 if category == "object" else 1
        need(self.counts[category] < maximum, "request_budget_exhausted")
        left = self.remaining(category)
        need(left > 0, "deadline_exhausted")
        self.counts[category] += 1
        return min(left, 5)


def alarm(_signum, _frame):
    raise Stop("exchange_timeout")


def response_body(response, event):
    headers = response.getheaders()
    event["status"] = response.status
    request_ids = response.headers.get_all("X-GitHub-Request-Id", [])
    if len(request_ids) == 1 and re.fullmatch(r"[A-Fa-f0-9:]{1,80}", request_ids[0]):
        event["github_request_id"] = request_ids[0]
    event["metadata"] = {
        "link_present": response.getheader("Link") is not None,
        "location_present": response.getheader("Location") is not None,
    }
    for name in ("Age", "X-RateLimit-Remaining", "X-RateLimit-Reset", "Retry-After"):
        value = response.getheader(name, "")
        if re.fullmatch(r"[0-9]{1,12}", value):
            event["metadata"][name.lower()] = int(value)
    date = response.getheader("Date", "")
    if re.fullmatch(r"[A-Za-z]{3}, [0-9]{2} [A-Za-z]{3} [0-9]{4} [0-9:]{8} GMT", date):
        event["metadata"]["date"] = date
    need(not 300 <= response.status < 400, "redirect_denied")
    need(
        sum(len(k) + len(v) for k, v in headers) <= 32768
        and not response.headers.defects
        and response.getheader("Link") is None
        and response.getheader("Content-Encoding", "identity") == "identity",
        "unexpected_headers",
    )
    lengths = response.headers.get_all("Content-Length", [])
    transfers = response.headers.get_all("Transfer-Encoding", [])
    need(
        not lengths or len(lengths) == 1 and re.fullmatch(r"[0-9]{1,16}", lengths[0]),
        "invalid_framing",
    )
    need(
        not transfers
        or not lengths
        and len(transfers) == 1
        and transfers[0].lower() == "chunked",
        "invalid_framing",
    )
    length = int(lengths[0]) if lengths else None
    need(length is None or length <= LIMIT, "response_too_large")
    if length is not None:
        event["metadata"]["content_length"] = length
    if transfers:
        event["metadata"]["chunked"] = True
    need(
        response.status != 204 or not transfers and length in (None, 0),
        "invalid_framing",
    )
    raw = response.read(LIMIT + 1)
    need(len(raw) <= LIMIT, "response_too_large")
    need(length is None or len(raw) == length, "incomplete_framing")
    return raw


class HTTPS:
    def __init__(self, peer):
        self.peer = peer
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.load_default_certs()

    def __call__(self, method, route, body, secret, timeout, event):
        connection = http.client.HTTPSConnection(
            HOST, context=self.context, timeout=timeout
        )
        timer = signal.signal(signal.SIGALRM, alarm)
        try:
            signal.setitimer(signal.ITIMER_REAL, timeout)
            if event["transport"] == "fixed":
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                    raw.settimeout(timeout)
                    raw.connect((self.peer, 443))
                    need(raw.getpeername() == (self.peer, 443), "peer_mismatch")
                    connection.sock = self.context.wrap_socket(
                        raw, server_hostname=HOST
                    )
            else:
                connection.connect()
            event["metadata_peer"] = str(
                ipaddress.ip_address(connection.sock.getpeername()[0])
            )
            event["tls_verified"] = True
            headers = {
                "Accept": "application/vnd.github+json",
                "User-Agent": "Agent-Platform-PUB-02",
                "X-GitHub-Api-Version": API,
                "Connection": "close",
                "Authorization": "Bearer " + secret,
            }
            if body is not None:
                headers["Content-Type"] = "application/json"
            connection.request(method, route, body=body, headers=headers)
            with connection.getresponse() as response:
                raw = response_body(response, event)
                if route != MINT:
                    event["response_sha256"] = digest(raw)
                value = strict_json(raw) if raw else None
                if response.status != 204:
                    need(value is not None, "missing_json_response")
                locations = response.headers.get_all("Location", [])
                if locations and route != MINT:
                    need(
                        method == "POST" and response.status == 201 and route != MINT,
                        "invalid_location",
                    )
                    if route.endswith("/git/refs"):
                        suffix = "heads/" + event["branch"]
                        location_route = ROOT + "/git/refs"
                    else:
                        identity = (
                            value.get("sha" if event.get("kind") else "number")
                            if isinstance(value, dict)
                            else None
                        )
                        need(
                            sha(identity)
                            if event.get("kind")
                            else type(identity) is int and identity > 0,
                            "invalid_location",
                        )
                        suffix = str(identity)
                        location_route = route
                    need(
                        locations
                        == ["https://" + HOST + location_route + "/" + suffix],
                        "invalid_location",
                    )
                return response.status, value
        except (OSError, http.client.HTTPException, UnicodeError, ValueError):
            raise Stop("transport_or_framing_failure") from None
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, timer)
            connection.close()


def failure_reason(error):
    if isinstance(error, Stop):
        return error.code
    if isinstance(error, KeyboardInterrupt):
        return "interrupted"
    if isinstance(error, (OSError, ValueError, RecursionError)):
        return "local_failure"
    return "unexpected_exception"


class Session:
    def __init__(
        self,
        wire,
        seed,
        label,
        evidence,
        *,
        budget=None,
        sleep=time.sleep,
        allow_ref=False,
        allow_draft=False,
        journal=None,
    ):
        self.wire = wire
        self.seed = seed
        self.label = label
        self.controls, self.trials = graph(seed, label)
        self.evidence = evidence
        self.budget = budget if budget is not None else Budget()
        self.sleep = sleep
        self.allow_ref, self.allow_draft = allow_ref, allow_draft
        self.journal = journal
        self.interrupted = False
        self.branch = "std04-" + label
        self.ref = "refs/heads/" + self.branch
        self.ref_route, self.pull_query = inventory_routes(label)
        self.main_route = ROOT + "/branches/main"
        self.routes = {
            "GET": {
                "/app",
                AUTH,
                "/user",
                "/installation/repositories",
                ROOT,
                self.main_route,
                ROOT + "/git/commits/" + seed["commit"],
                self.ref_route,
                self.pull_query,
            }
            | {obj.route for obj in self.controls}
            | {obj.route for objects in self.trials.values() for obj in objects},
            "POST": {MINT, ROOT + "/git/refs", ROOT + "/pulls"}
            | {obj.collection for objects in self.trials.values() for obj in objects},
            "DELETE": {REVOKE},
        }
        self.secrets = {}
        self.report = {
            "version": VERSION,
            "repository": REPOSITORY,
            "api_version": API,
            "plan_sha256": digest(encode(plan(seed, label))),
            "label": label,
            "observer_id": evidence["observer_id"],
            "operator_evidence_sha256": digest(encode(evidence)),
            "app_id": APP,
            "installation_id": INSTALLATION,
            "events": [],
            "trials": {},
            "failure": None,
            "revocation": "not_minted",
        }
        self.stage = "preflight"
        self.trial = None
        self.mint_started = False

    def interrupt(self, _signum, _frame):
        # Defer termination across exchange completion and token assignment.
        self.interrupted = True

    def checkpoint(self, record):
        if self.journal is not None:
            try:
                preserve(self.journal, encode(record) + b"\n")
            except (Exception, KeyboardInterrupt) as error:
                self.journal = None
                self.report["evidence_failure"] = "journal_write_failed"
                if isinstance(error, KeyboardInterrupt):
                    self.interrupted = True

    def safe_writer(self, token):
        return (
            isinstance(token, str)
            and token not in (self.secrets["app"], self.secrets["observer"])
            # Bound and validate the Bearer header value, leaving the token opaque.
            and 0 < len(token) <= 8192
            and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token) is not None
        )

    def request(
        self,
        method,
        route,
        actor,
        *,
        transport="fixed",
        payload=None,
        statuses=(200,),
        obj=None,
    ):
        need(route in self.routes[method], "route_denied")
        category = {"GET": "read", "DELETE": "revoke"}.get(method)
        if method == "POST":
            category = {
                MINT: "mint",
                ROOT + "/git/refs": "ref",
                ROOT + "/pulls": "draft",
            }.get(route, "object")
        if category in ("object", "ref", "draft", "revoke") or actor == "writer":
            need(
                actor == "writer" and self.safe_writer(self.secrets.get("writer")),
                "unsafe_writer_credential",
            )
        need(category != "ref" or self.allow_ref, "ref_approval_required")
        need(
            category != "draft" or self.allow_ref and self.allow_draft,
            "draft_approval_required",
        )
        body = encode(payload) if payload is not None else None
        need(body is None or len(body) <= LIMIT, "request_too_large")
        event = {
            "trial": self.trial,
            "stage": self.stage,
            "utc": utc(),
            "elapsed_seconds": round(self.budget.clock() - self.budget.start, 3),
            "method": method,
            "route": route,
            "actor": actor,
            "transport": transport,
            "payload_sha256": digest(body) if body is not None else None,
            "payload_bytes": len(body) if body is not None else 0,
            "kind": obj.kind if obj else None,
            "expected_sha": obj.sha if obj else None,
        }
        if category == "ref":
            event["branch"] = self.branch
        index = len(self.report["events"])
        self.report["events"].append(event)
        started = self.budget.clock()
        try:
            self.checkpoint(
                {"record": "request_intent", "index": index, "event": event}
            )
            if category != "revoke":
                need(not self.interrupted, "interrupted")
                need("evidence_failure" not in self.report, "journal_write_failed")
            timeout = self.budget.exchange(category)
            event["attempted"] = True
            if category == "mint":
                self.mint_started = True
            status, value = self.wire(
                method, route, body, self.secrets[actor], timeout, event
            )
            event["status"] = status
            # Retain the minted token even if subsequent scope checks fail.
            if category == "mint" and status == 201 and isinstance(value, dict):
                token = value.get("token")
                event["safe_writer_token_recovered"] = self.safe_writer(token)
                if event["safe_writer_token_recovered"]:
                    self.secrets["writer"] = token
            need(status in statuses, "unexpected_status")
            metadata = event.get("metadata", {})
            need(
                category == "revoke"
                or metadata.get("x-ratelimit-remaining") != 0
                and "retry-after" not in metadata,
                "rate_limit_signal",
            )
            need(status != 404 or isinstance(value, dict), "invalid_error_response")
            need(
                category != "mint"
                or not event.get("metadata", {}).get("location_present"),
                "invalid_location",
            )
            if category == "object" or obj and status == 200:
                returned = value.get("sha") if isinstance(value, dict) else None
                event["returned_sha"] = (
                    returned
                    if sha(returned) and returned not in self.secrets.values()
                    else None
                )
            if obj:
                if isinstance(value, dict) and obj.kind == "tree":
                    event["tree_count"] = (
                        len(value["tree"])
                        if isinstance(value.get("tree"), list)
                        else None
                    )
                    event["tree_truncated"] = (
                        value["truncated"]
                        if type(value.get("truncated")) is bool
                        else None
                    )
                if method == "POST":
                    need(matches(value, {"sha": obj.sha}), "creation_sha_mismatch")
                elif status == 200:
                    event["exact_content"] = False
                    obj.verify(value)
                    event["exact_content"] = True
            return status, value
        except (Exception, KeyboardInterrupt) as error:
            event["failure"] = failure_reason(error)
            raise
        finally:
            event.setdefault("attempted", False)
            event["duration_seconds"] = round(self.budget.clock() - started, 3)
            self.checkpoint(
                {
                    "record": "request_outcome",
                    "index": index,
                    "event": event,
                    "budget": dict(self.budget.counts),
                }
            )

    def main(self, actor):
        _, main = self.request("GET", self.main_route, actor)
        need(
            matches(main, {"name": "main", "protected": True})
            and matches(main.get("commit"), {"sha": self.seed["commit"]}),
            "main_identity_mismatch",
        )

    def verify_controls(self, actor):
        _, value = self.request("GET", ROOT, actor)
        need(
            matches(value, REPOSITORY) and matches(value.get("owner"), {"id": OWNER}),
            "repository_identity_mismatch",
        )
        self.main(actor)
        _, value = self.request(
            "GET", ROOT + "/git/commits/" + self.seed["commit"], actor
        )
        need(
            matches(value, {"sha": self.seed["commit"]})
            and matches(value.get("tree"), {"sha": self.seed["tree"]}),
            "seed_identity_mismatch",
        )
        for obj in self.controls:
            self.request("GET", obj.route, actor, obj=obj)

    def preflight(self):
        _, value = self.request("GET", "/app", "app")
        need(
            matches(value, {"id": APP, "slug": SLUG})
            and matches(value.get("owner"), {"id": OWNER}),
            "app_identity_mismatch",
        )
        _, value = self.request("GET", AUTH, "app")
        need(
            matches(
                value,
                {
                    "id": INSTALLATION,
                    "app_id": APP,
                    "app_slug": SLUG,
                    "repository_selection": "selected",
                    "permissions": PERMISSIONS,
                },
            )
            and matches(value.get("account"), {"id": OWNER})
            and "suspended_at" in value
            and value["suspended_at"] is None,
            "installation_mismatch",
        )
        _, value = self.request("GET", "/user", "observer")
        need(
            matches(value, {"id": self.evidence["observer_id"]}),
            "observer_identity_mismatch",
        )
        self.verify_controls("observer")
        _, value = self.request(
            "POST",
            MINT,
            "app",
            statuses=(201,),
            payload={"repository_ids": [REPOSITORY["id"]], "permissions": PERMISSIONS},
        )
        need("writer" in self.secrets, "mint_token_unrecoverable")
        need(matches(value, {"permissions": PERMISSIONS}), "mint_scope_mismatch")
        expires = value.get("expires_at")
        try:
            expiry = datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=UTC
            )
        except (TypeError, ValueError):
            raise Stop("invalid_token_expiry") from None
        need(
            expiry.timestamp() >= time.time() + self.budget.remaining("revoke"),
            "short_token_expiry",
        )
        self.report["writer_expires_at"] = expiry.isoformat()
        _, value = self.request("GET", "/installation/repositories", "writer")
        need(
            matches(value, {"total_count": 1})
            and isinstance(value.get("repositories"), list)
            and len(value["repositories"]) == 1
            and matches(value["repositories"][0], REPOSITORY),
            "token_repository_mismatch",
        )
        self.verify_controls("writer")
        # No writes yet. Verify that every read channel can see the exact seed objects.
        for obj in self.controls:
            self.request("GET", obj.route, "writer", transport="ordinary", obj=obj)

        self.absent_inventory("observer")
        for group in self.trials.values():
            for obj in group:
                need(
                    self.observe(obj, ("observer", "fixed")) == 404, "preexisting_exact"
                )

    def absent_inventory(self, actor):
        self.request("GET", self.ref_route, actor, statuses=(404,))
        _, value = self.request("GET", self.pull_query, actor)
        need(value == [], "existing_pull_request")

    def observe(self, obj, channel):
        actor, transport = channel
        status, _ = self.request(
            "GET", obj.route, actor, transport=transport, statuses=(200, 404), obj=obj
        )
        return status

    def trial_objects(self, objects):
        for obj in objects:
            self.stage = "probe"
            present = [self.observe(obj, channel) for channel in CHANNELS]
            need(200 not in present, "preexisting_exact")
            self.stage = "create"
            self.request(
                "POST",
                obj.collection,
                "writer",
                payload=obj.payload,
                statuses=(201,),
                obj=obj,
            )
            self.stage = "immediate"
            missing = {}
            for channel in CHANNELS:
                started = self.budget.clock()
                if self.observe(obj, channel) == 404:
                    missing[channel] = started
            if not missing:
                continue
            self.stage = "delayed"
            for offset in WINDOW:
                for channel, started in sorted(
                    missing.items(), key=lambda item: item[1]
                ):
                    delay = max(0, started + offset - self.budget.clock())
                    need(delay < self.budget.remaining("read"), "deadline_exhausted")
                    while delay > 0:
                        need(not self.interrupted, "interrupted")
                        self.sleep(min(delay, 1))
                        delay = started + offset - self.budget.clock()
                    if self.observe(obj, channel) == 200:
                        del missing[channel]
                if not missing:
                    break
            self.stage = "read_controls_after_404"
            for channel in CHANNELS:
                for control in self.controls:
                    need(
                        self.observe(control, channel) == 200, "lost_seed_read_control"
                    )
            return "persistent_404" if missing else "delayed_visibility"
        return "immediate_visibility"

    def optional(self):
        if not self.allow_ref:
            return
        need(
            all(
                value == "immediate_visibility"
                for value in self.report["trials"].values()
            ),
            "optional_dependencies_unverified",
        )
        self.stage = "optional_preflight"
        head = self.trials["A"][-1]
        self.main("writer")
        self.absent_inventory("writer")
        self.stage = "ref"
        _, value = self.request(
            "POST",
            ROOT + "/git/refs",
            "writer",
            statuses=(201,),
            payload={"ref": self.ref, "sha": head.sha},
        )
        self.verify_ref(value, head.sha)
        _, value = self.request("GET", self.ref_route, "observer")
        self.verify_ref(value, head.sha)
        self.report["verified_ref"] = self.ref
        for obj in self.trials["A"][1:]:
            self.request("GET", obj.route, "observer", obj=obj)
        if self.allow_draft:
            self.stage = "draft"
            _, value = self.request(
                "POST",
                ROOT + "/pulls",
                "writer",
                statuses=(201,),
                payload={
                    "title": "STD-04 synthetic " + self.label,
                    "head": self.branch,
                    "base": "main",
                    "draft": True,
                    "body": "Synthetic laboratory experiment.",
                },
            )
            number = self.verify_pull(value, head.sha)
            self.report["draft_number"] = number
            _, value = self.request("GET", self.pull_query, "observer")
            need(
                isinstance(value, list)
                and len(value) == 1
                and self.verify_pull(value[0], head.sha) == number,
                "draft_inventory_mismatch",
            )

    def verify_ref(self, value, head):
        need(
            matches(value, {"ref": self.ref})
            and matches(value.get("object"), {"sha": head, "type": "commit"}),
            "ref_identity_mismatch",
        )

    def verify_pull(self, value, head):
        need(
            matches(value, {"draft": True, "state": "open"})
            and type(value.get("number")) is int
            and value["number"] > 0
            and matches(value.get("user"), {"login": SLUG + "[bot]", "type": "Bot"})
            and matches(value.get("head"), {"ref": self.branch, "sha": head})
            and matches(value.get("base"), {"ref": "main", "sha": self.seed["commit"]})
            and all(
                matches(value[side].get("repo"), REPOSITORY)
                for side in ("base", "head")
            ),
            "draft_identity_mismatch",
        )
        return value["number"]

    def failure(self, reason):
        if self.report["failure"] is None:
            self.report["failure"] = {
                "trial": self.trial,
                "stage": self.stage,
                "reason": reason,
            }

    def record_stop(self, reason):
        self.failure(reason)
        self.report["stop"] = {
            "trial": self.trial,
            "stage": self.stage,
            "reason": reason,
        }
        self.checkpoint({"record": "session_stop", **self.report["stop"]})

    def run(self, jwt, observer):
        self.secrets = {"app": jwt, "observer": observer}
        try:
            self.checkpoint(
                {
                    "record": "session_start",
                    **{k: v for k, v in self.report.items() if k != "events"},
                }
            )
            self.preflight()
            for trial, objects in self.trials.items():
                self.trial = trial
                try:
                    result = self.trial_objects(objects)
                except (Exception, KeyboardInterrupt):
                    self.report["trials"][trial] = "stopped"
                    raise
                self.report["trials"][trial] = result
                self.checkpoint(
                    {"record": "trial_outcome", "trial": trial, "result": result}
                )
                if result != "immediate_visibility":
                    self.failure(result)
            self.trial = None
            self.optional()
        except (Exception, KeyboardInterrupt) as error:
            self.record_stop(failure_reason(error))
        finally:
            self.trial = None
            self.stage = "revoke"
            if self.interrupted and "stop" not in self.report:
                self.record_stop("interrupted")
            if "writer" in self.secrets:
                try:
                    self.request("DELETE", REVOKE, "writer", statuses=(204,))
                    self.report["revocation"] = "confirmed"
                except (Exception, KeyboardInterrupt) as error:
                    self.report["revocation"] = "uncertain"
                    self.report["cleanup_failure"] = failure_reason(error)
                    self.failure("revocation_uncertain")
            elif self.mint_started:
                self.report["revocation"] = "uncertain_no_token"
                self.report["cleanup_failure"] = "no_safe_writer_token"
                self.failure("mint_outcome_uncertain")
            self.checkpoint(
                {
                    "record": "cleanup_outcome",
                    "revocation": self.report["revocation"],
                    "failure": self.report.get("cleanup_failure"),
                }
            )
            try:
                if (
                    "stop" not in self.report
                    and self.report["revocation"] == "confirmed"
                ):
                    self.stage = "final_main"
                    self.main("observer")
                    self.report["final_main"] = "verified"
                    if not self.allow_ref:
                        self.stage = "final_inventory"
                        self.absent_inventory("observer")
                        self.report["final_inventory"] = "absent"
            except (Exception, KeyboardInterrupt) as error:
                self.report[self.stage] = "uncertain"
                self.record_stop(failure_reason(error))
            finally:
                self.secrets.clear()
                if self.interrupted and "stop" not in self.report:
                    self.record_stop("interrupted")
                self.report["budget"] = dict(self.budget.counts)
                self.report["elapsed_seconds"] = round(
                    self.budget.clock() - self.budget.start, 3
                )
                self.checkpoint(
                    {
                        "record": "session_end",
                        **{k: v for k, v in self.report.items() if k != "events"},
                    }
                )
                if "evidence_failure" in self.report:
                    self.failure("journal_write_failed")
        return self.report


def summary(report):
    main_state = report.get("final_main", "operator verification required")
    lines = [
        f"STD-04 laboratory run {report['label']}",
        f"Writer token revocation: {report['revocation']}",
        f"Final main verification: {main_state}",
    ]
    lines.extend(f"Trial {key}: {value}" for key, value in report["trials"].items())
    if report["failure"]:
        failure = report["failure"]
        lines.append(
            f"First failure: {failure['trial'] or 'session'} / "
            f"{failure['stage']} / {failure['reason']}"
        )
    if report.get("stop"):
        lines.append("Global stop: " + report["stop"]["reason"])
    if report.get("cleanup_failure"):
        lines.append("Cleanup failure: " + report["cleanup_failure"])
    if report.get("evidence_failure"):
        lines.append("Evidence failure: " + report["evidence_failure"])
    if report["revocation"].startswith("uncertain"):
        lines.append(
            "Operator action required: investigate issuance and revoke access."
        )
    lines.append(
        "Requests: "
        + ", ".join(f"{key}={value}" for key, value in report["budget"].items())
    )
    return "\n".join(lines) + "\n"


def exclusive(path):
    return os.fdopen(
        os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "wb"
    )


def preserve(stream, data):
    stream.write(data)
    stream.flush()
    os.fsync(stream.fileno())


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("dry-run", "live"))
    parser.add_argument("--label", default="offlinefixture")
    parser.add_argument("--seed", type=Path)
    parser.add_argument("--approval", type=Path)
    parser.add_argument("--operator-evidence", type=Path)
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--writer-jwt", type=Path)
    parser.add_argument("--observer-token", type=Path)
    args = parser.parse_args()
    try:
        seed = load(args.seed) if args.seed else fixture_seed()
        manifest = plan(seed, args.label)
        if args.mode == "dry-run":
            print(
                json.dumps(
                    {"plan_sha256": digest(encode(manifest)), "plan": manifest},
                    indent=2,
                )
            )
            return 0
        need(
            all(
                (
                    args.seed,
                    args.approval,
                    args.operator_evidence,
                    args.evidence_dir,
                    args.writer_jwt,
                    args.observer_token,
                )
            ),
            "live_inputs_required",
        )
        graph(seed, args.label, live=True)
        evidence = load(args.operator_evidence)
        approval = load(args.approval)
        peer = checked_approval(approval, evidence, manifest, int(time.time()))
        jwt = credential(args.writer_jwt, "writer.jwt")
        observer = credential(args.observer_token, "observer.token")
        need(jwt != observer and jwt.count(".") == 2, "authentication_context_mismatch")
        args.evidence_dir.mkdir(mode=0o700)
        with (
            exclusive(args.evidence_dir / "report.json") as report_file,
            exclusive(args.evidence_dir / "summary.txt") as summary_file,
            exclusive(args.evidence_dir / "progress.jsonl") as journal,
        ):
            # Burn the label across evidence directories.
            marker = args.writer_jwt.parent / ("spent-" + args.label)
            with exclusive(marker) as spent:
                preserve(spent, (digest(encode(approval)) + "\n").encode())
            sync_directory(marker.parent)
            sync_directory(args.evidence_dir)
            sync_directory(args.evidence_dir.parent)
            # Recheck freshness immediately before starting the bounded session.
            checked_approval(approval, evidence, manifest, int(time.time()))
            session = Session(
                HTTPS(peer),
                seed,
                args.label,
                evidence,
                allow_ref=approval["ref"],
                allow_draft=approval["draft"],
                journal=journal,
            )
            signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
            previous = {sig: signal.signal(sig, session.interrupt) for sig in signals}
            try:
                report = session.run(jwt, observer)
                preserve(report_file, encode(report) + b"\n")
                preserve(summary_file, summary(report).encode())
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
        print(summary(report), end="")
        return int(report["failure"] is not None)
    except Stop as error:
        parser.exit(2, f"STD-04 stopped: {error.code}\n")
    except (OSError, ValueError, RecursionError):
        parser.exit(2, "STD-04 stopped: local input or evidence I/O failed\n")


if __name__ == "__main__":
    raise SystemExit(main())
