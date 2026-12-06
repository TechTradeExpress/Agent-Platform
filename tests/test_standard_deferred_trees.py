"""Offline-only Standard candidate graph, transport, and journal regressions."""

import base64
import time

import pytest
from test_worker_publisher import Wire, job_for

from agent_platform import standard_publisher as s
from agent_platform import worker_publish_artifact as a
from agent_platform import worker_publish_io as io
from agent_platform import worker_publisher as p


@pytest.fixture
def candidate():
    objects = {}

    def add(kind, raw):
        oid = a.oid(kind, raw)
        objects[oid] = (kind, raw)
        return oid

    def tree(*entries):
        return add(
            "tree",
            b"".join(
                f"{mode} {name}\0".encode() + bytes.fromhex(oid)
                for mode, name, oid in entries
            ),
        )

    parent = "a" * 40
    blob = add("blob", b"synthetic R4-like document\n")
    executable = add("blob", b"#!/bin/sh\n")
    shared = tree(("100644", "memo.md", blob))
    depth = tree(("40000", "shared", shared), ("100755", "tool.sh", executable))
    root = tree(("40000", "docs", depth), ("40000", "mirror", shared))
    head = add(
        "commit",
        (
            f"tree {root}\nparent {parent}\nauthor Fixture <a@example.test> 1 +0000\n"
            "committer Fixture <a@example.test> 1 +0000\n\n"
            "Synthetic multilevel candidate\n"
        ).encode(),
    )
    data = a.encoded(
        {
            "version": a.VERSION,
            "head": head,
            "objects": [
                {"oid": oid, "kind": kind, "data": base64.b64encode(raw).decode()}
                for oid, (kind, raw) in objects.items()
            ],
        }
    )
    values = job_for(data, head, root) | {
        "contract": s.CONTRACT,
        "repository": p.REPOSITORY,
        "main_app_update_denied": True,
    }
    approval = {key: values[key] for key in s.FIELDS}
    return s.validate_job(approval, int(time.time())), data


@pytest.fixture
def transaction(candidate, tmp_path, monkeypatch):
    job, data = candidate
    objects, order, inventory, _ = a.validate(
        data, job["head"], job["tree"], job["base"]
    )
    journal_path = tmp_path / "synthetic-standard"
    journal_path.touch(mode=0o600)
    monkeypatch.setattr(io, "read_file", lambda *args, **kwargs: b"")
    journal = s.StandardJournal(str(journal_path), a.digest(b""))
    wire = Wire(journal, job)
    client = s.StandardClient(job, objects, wire)
    graph_route = p.ROOT + "/git/trees/" + job["head"] + "?recursive=1"

    def run(authorize=lambda: None):
        return s.publish(job, order, inventory, client, "JWT_FAKE", journal, authorize)

    try:
        yield job, objects, order, journal, journal_path, wire, client, graph_route, run
    finally:
        journal.close()


def records(journal):
    return [event["record"] for event in journal.events]


def install_readback(wire, job, graph_route, *, fault=None):
    original = wire.exchange
    first_tree = None

    def exchange(method, path, body, secret, limit=256 * 1024):
        nonlocal first_tree
        if method == "POST" and path == p.ROOT + "/git/trees":
            for entry in body["tree"]:
                if entry["type"] == "tree":
                    assert any(
                        record.get("oid") == entry["sha"]
                        and record["phase"] == s.DEFERRED_TREE
                        for record in records(wire.journal)
                    )
        if path == graph_route:
            assert wire.tip is None and wire.pr_number is None
            assert not any(
                record.get("operation") in ("ref", "draft")
                for record in records(wire.journal)
            )
        status, value = original(method, path, body, secret, limit)
        if path == p.ROOT + "/git/trees" and method == "POST" and first_tree is None:
            first_tree = value["sha"]
            if fault == "wrong_post_sha":
                return 201, {"sha": "1" * 40}
            if fault == "uncertain_post":
                raise TimeoutError("synthetic transport loss")
        kind = next(
            (name for name in ("blobs", "trees", "commits") if f"/git/{name}/" in path),
            None,
        )
        if path == graph_route:
            entries = value["tree"]
            if fault == "oversized":
                raise io.ExchangeFailure(
                    io.FailureReason.RESPONSE, status=200, detail="size"
                )
            if fault == "malformed":
                return 200, []
            if fault == "truncated":
                value["truncated"] = True
            if fault == "wrong_graph_sha":
                value["sha"] = job["tree"]
            if fault == "missing":
                entries.pop()
            if fault == "extra":
                entries.append(entries[0] | {"path": "extra"})
            if fault == "duplicate":
                entries[1] = dict(entries[0])
            changes = {
                "path": {"path": "./" + entries[0]["path"]},
                "mode": {"mode": "100644"},
                "type": {"type": "blob"},
                "oid": {"sha": "1" * 40},
                "malformed_entry": {"sha": []},
            }
            if fault in changes:
                entries[0].update(changes[fault])
        elif (
            kind == "trees"
            and status == 200
            and path.rsplit("/", 1)[-1] in wire.objects
        ):
            if fault == "readback_403":
                return 403, {"message": "Forbidden"}
            if fault == "readback_malformed_404":
                return 404, {"message": None}
            if fault == "wrong_tree_readback":
                return 200, value | {"tree": []}
            return 404, {"message": "Not Found"}
        elif (
            kind == "blobs"
            and path.rsplit("/", 1)[-1] in wire.objects
            and fault == "blob_404"
        ):
            return 404, {"message": "Not Found"}
        elif kind == "commits" and path.endswith(job["head"]) and status == 200:
            if fault == "wrong_commit":
                return 200, value | {"tree": {"sha": "1" * 40}}
            if fault == "wrong_commit_sha":
                return 200, value | {"sha": "1" * 40}
            if fault == "commit_404":
                return 404, {"message": "Not Found"}
        return status, value

    wire.exchange = exchange


@pytest.mark.parametrize("existing_commit", [False, True])
def test_multilevel_graph_closes_every_deferred_tree(transaction, existing_commit):
    job, objects, order, journal, path, wire, _, route, run = transaction
    if existing_commit:
        wire.objects[job["head"]] = objects[job["head"]]
    install_readback(wire, job, route)
    assert run()["status"] == "PUBLISHED"
    history = records(journal)
    deferred = [entry for entry in history if entry["phase"] == s.DEFERRED_TREE]
    assert [entry["oid"] for entry in deferred] == [
        oid for oid in order if objects[oid][0] == "tree"
    ]
    assert deferred[-1]["oid"] == job["tree"] and len(deferred) == 3
    assert len({entry["ordinal"] for entry in deferred}) == 3
    barrier = history[-8]
    assert barrier["phase"] == s.GRAPH_VERIFIED
    assert history[-1]["graph_sha256"] == a.digest(a.encoded(barrier))
    assert history[-7]["operation"] == "ref"
    assert wire.calls.count(("GET", route)) == 1
    assert wire.calls.count(("POST", p.ROOT + "/git/commits")) == (not existing_commit)
    assert wire.calls.count(("POST", p.ROOT + "/git/trees")) == 3
    assert wire.calls.count(("DELETE", "/installation/token")) == 1
    assert not wire.token and wire.tip == job["head"] and wire.pr_number
    assert s.terminal_history(path.read_bytes()) == (
        {job["id"]},
        {job["ref"]},
        {job["issue"]},
    )


@pytest.mark.parametrize(
    ("fault", "stage"),
    [
        ("wrong_post_sha", p.FailureStage.POST_RESPONSE),
        ("uncertain_post", p.FailureStage.POST),
        ("readback_403", p.FailureStage.READBACK),
        ("readback_malformed_404", p.FailureStage.READBACK),
        ("wrong_tree_readback", p.FailureStage.READBACK),
        ("blob_404", p.FailureStage.READBACK),
        ("commit_404", p.FailureStage.READBACK),
        ("wrong_commit", p.FailureStage.READBACK),
        ("wrong_commit_sha", p.FailureStage.READBACK),
        *[
            (fault, p.FailureStage.GRAPH)
            for fault in (
                "oversized",
                "truncated",
                "malformed",
                "wrong_graph_sha",
                "missing",
                "extra",
                "duplicate",
                "path",
                "mode",
                "type",
                "oid",
                "malformed_entry",
            )
        ],
    ],
)
def test_blocking_deferred_failures(transaction, fault, stage):
    job, _, _, journal, path, wire, _, route, run = transaction
    install_readback(wire, job, route, fault=fault)
    with pytest.raises(p.PublicationFailure) as error:
        run()
    assert error.value.stage == stage
    history = records(journal)
    assert all(record["phase"] != s.GRAPH_VERIFIED for record in history)
    assert all(record.get("operation") not in {"ref", "draft"} for record in history)
    assert wire.tip is wire.pr_number is None and not wire.token
    assert wire.calls.count(("DELETE", "/installation/token")) == 1
    assert history[-2:] == s.revoke_records(job["id"])
    with pytest.raises(a.Blocked):
        s.terminal_history(path.read_bytes())
    if fault in {
        "wrong_post_sha",
        "uncertain_post",
        "readback_403",
        "readback_malformed_404",
        "wrong_tree_readback",
    }:
        assert wire.calls.count(("POST", p.ROOT + "/git/trees")) == 1
        assert all(record["phase"] != s.DEFERRED_TREE for record in history)


def chain(history):
    lines, previous = [], a.digest(b"")
    for record in history:
        line = a.encoded({"previous": previous, "record": record})
        lines.append(line + b"\n")
        previous = a.digest(line)
    return b"".join(lines)


def test_terminal_journal_rejects_bad_deferred_sequences(transaction):
    job, _, _, journal, _, wire, _, route, run = transaction
    install_readback(wire, job, route)
    run()
    history = records(journal)
    first, second, third = [
        i for i, record in enumerate(history) if record["phase"] == s.DEFERRED_TREE
    ]
    barrier = len(history) - 8
    for altered in (
        history[:barrier] + history[barrier + 1 :],
        history[:barrier]
        + history[barrier + 1 : barrier + 2]
        + [history[barrier]]
        + history[barrier + 2 :],
        history[: second - 1]
        + history[third - 1 : third + 1]
        + history[second + 1 : third - 1]
        + history[second - 1 : second + 1]
        + history[third + 1 :],
        history[:first]
        + [history[first] | {"candidate_sha256": "0" * 64}]
        + history[first + 1 :],
        history[:first]
        + [history[first] | {"oid": job["head"]}]
        + history[first + 1 :],
        history[:first]
        + [
            s.effect_record(
                job["id"], "CONFIRMED", "object", bytes.fromhex(history[first]["oid"])
            )
        ]
        + history[first + 1 :],
        history[: second - 1] + history[first - 1 : first + 1] + history[second + 1 :],
        history[:barrier]
        + [history[barrier] | {"tree": "1" * 40}]
        + history[barrier + 1 :],
    ):
        with pytest.raises(a.Blocked):
            s.terminal_history(chain(altered))
    for end in range(1, len(history)):
        with pytest.raises(a.Blocked):
            s.terminal_history(chain(history[:end]))


def test_historical_completed_and_r4_like_suffix(transaction, candidate):
    job, objects, _, journal, _, wire, _, _, run = transaction
    run()
    history = records(journal)
    assert history[-8]["phase"] == s.GRAPH_VERIFIED
    legacy = (
        [s.historical_claim(job)]
        + history[1:-8]
        + history[-7:-1]
        + [{key: val for key, val in history[-1].items() if key != "graph_sha256"}]
    )
    assert s.terminal_history(chain(legacy))[0] == {job["id"]}
    pending_tree = next(oid for oid, (kind, _) in objects.items() if kind == "tree")
    raw_journal = chain(s.pre_ref_records(s.historical_claim(job), pending_tree))
    with pytest.raises(a.Blocked):
        s.terminal_history(raw_journal)

    _, data = candidate
    raw_job = a.encoded({key: job[key] for key in s.FIELDS})
    observation = a.encoded(
        {
            "object": {"sha": pending_tree, "tree": a.tree(objects[pending_tree][1])},
            "object_status": 200,
            "object_route": p.ROOT + "/git/trees/" + pending_tree,
            "ref_route": p.ROOT + "/git/ref/" + job["ref"][5:],
            "ref_status": 404,
            "pulls": [],
            "pulls_route": p.head_pulls(job),
            "pulls_status": 200,
            "repo_id": p.REPO_ID,
        }
    )
    with pytest.raises(a.Blocked):
        s.reconcile_pre_ref(
            raw_job,
            data,
            raw_journal,
            observation,
            job_sha=a.digest(raw_job),
            journal_sha=a.digest(raw_journal),
        )
    assert not wire.token


@pytest.mark.parametrize(
    "boundary",
    [
        "tree_intent",
        "deferred",
        "commit_intent",
        "commit_confirm",
        "graph",
        "ref_intent",
    ],
)
@pytest.mark.parametrize("interrupt", [False, True])
def test_failure_at_deferred_boundaries(transaction, monkeypatch, boundary, interrupt):
    job, objects, order, journal, path, wire, _, route, run = transaction
    install_readback(wire, job, route)
    append = journal.append
    exception = KeyboardInterrupt if interrupt else OSError
    first = next(oid for oid in order if objects[oid][0] == "tree")
    expected = {
        "tree_intent": s.effect_record(
            job["id"], "UNKNOWN", "object", a.encoded(first)
        ),
        "commit_intent": s.effect_record(
            job["id"], "UNKNOWN", "object", a.encoded(job["head"])
        ),
        "commit_confirm": s.effect_record(
            job["id"], "CONFIRMED", "object", bytes.fromhex(job["head"])
        ),
        "ref_intent": s.effect_record(
            job["id"], "UNKNOWN", "ref", a.encoded(job["ref"])
        ),
    }

    def stop(record):
        if record == expected.get(boundary) or (
            (boundary, record["phase"])
            in {("deferred", s.DEFERRED_TREE), ("graph", s.GRAPH_VERIFIED)}
        ):
            raise exception("synthetic failure before durable write")
        append(record)

    monkeypatch.setattr(journal, "append", stop)
    with pytest.raises(exception):
        run()
    assert wire.tip is wire.pr_number is None and not wire.token
    assert records(journal)[-2:] == s.revoke_records(job["id"])
    with pytest.raises(a.Blocked):
        s.terminal_history(path.read_bytes())


def test_recursive_graph_rehashes_every_nested_tree(transaction):
    job, objects, _, _, _, _, _, _, _ = transaction
    expected, trees = s.graph_inventory(objects, job["tree"])
    assert trees["docs/shared"] == trees["mirror"]
    assert expected["docs/shared/memo.md"]["sha"] == expected["mirror/memo.md"]["sha"]
    response = {
        "sha": job["head"],
        "truncated": False,
        "tree": list(reversed(expected.values())),
    }
    assert a.sha(trees["docs"])
    assert s.verify_graph(response, job["head"], objects, expected, trees)
    for oid in set(trees.values()):
        corrupt = objects | {oid: ("tree", b"malformed local bytes")}
        with pytest.raises(a.Blocked):
            s.verify_graph(response, job["head"], corrupt, expected, trees)


def test_recursive_route_is_standard_only(transaction):
    job, objects, _, _, _, wire, client, route, _ = transaction
    hardened = p.Client(job, objects, wire)
    for facade, path in (
        (hardened, route),
        (client, route.replace(job["head"], job["tree"])),
        (client, route.replace("recursive=1", "recursive=0")),
        (client, route + "&extra=1"),
    ):
        with pytest.raises(a.Blocked):
            facade._call("GET", path)
    assert wire.calls == []


def test_graph_failure_preserves_uncertain_revoke(transaction):
    job, _, _, journal, path, wire, _, route, run = transaction
    install_readback(wire, job, route, fault="truncated")
    wire.fail = "/installation/token"
    with pytest.raises(p.PublicationFailure) as error:
        run()
    assert error.value.stage == p.FailureStage.GRAPH
    cleanup = error.value.__cause__
    assert cleanup.stage == p.FailureStage.REVOKE
    assert cleanup.reason == io.FailureReason.TIMEOUT
    assert records(journal)[-1:] == s.revoke_records(job["id"])[:1]
    assert wire.calls.count(("DELETE", "/installation/token")) == 1
    assert wire.tip is wire.pr_number is None
    with pytest.raises(a.Blocked):
        s.terminal_history(path.read_bytes())


@pytest.mark.parametrize(
    "stage", ["tree_creation", "tree_readback", "commit_readback", "graph_read"]
)
def test_wire_interruption_stops_before_ref(transaction, stage):
    job, _, _, journal, _, wire, _, route, run = transaction
    install_readback(wire, job, route)
    exchange = wire.exchange

    def stop(method, path, *args):
        status, value = exchange(method, path, *args)
        if (
            stage == "tree_creation"
            and method == "POST"
            and path.endswith("/git/trees")
            or stage == "tree_readback"
            and method == "GET"
            and "/git/trees/" in path
            and path.rsplit("/", 1)[-1] in wire.objects
            or stage == "commit_readback"
            and path.endswith("/git/commits/" + job["head"])
            and status == 200
            or stage == "graph_read"
            and path == route
        ):
            raise KeyboardInterrupt
        return status, value

    wire.exchange = stop
    with pytest.raises(KeyboardInterrupt):
        run()
    assert all(
        record.get("operation") not in {"ref", "draft"} for record in records(journal)
    )
    assert wire.tip is wire.pr_number is None and not wire.token
    assert records(journal)[-2:] == s.revoke_records(job["id"])


@pytest.mark.parametrize("defer", [False, True])
def test_versioned_claim_requires_barrier_and_terminal_digest(transaction, defer):
    job, _, _, journal, path, wire, _, route, run = transaction
    if defer:
        install_readback(wire, job, route)
    run()
    history = records(journal)
    assert history[0] == s.graph_claim(job)
    assert s.terminal_history(path.read_bytes())[0] == {job["id"]}
    barrier = history[-8]
    assert barrier["phase"] == s.GRAPH_VERIFIED
    assert (barrier["deferred_sha256"] != a.digest(a.encoded([]))) is defer
    legacy_terminal = {
        key: value for key, value in history[-1].items() if key != "graph_sha256"
    }
    old_objects = [
        s.effect_record(job["id"], "CONFIRMED", "object", bytes.fromhex(record["oid"]))
        if record["phase"] == s.DEFERRED_TREE
        else record
        for record in history[:-8]
    ]
    for altered in (
        history[:-8] + history[-7:],
        history[:-1] + [legacy_terminal],
        old_objects + history[-7:-1] + [legacy_terminal],
        history[:-8] + [barrier] + history[-8:],
    ):
        with pytest.raises(a.Blocked):
            s.terminal_history(chain(altered))


@pytest.mark.parametrize("field", ["candidate_sha256", "tree"])
def test_claim_rejects_consistently_rebound_later_records(transaction, field):
    job, _, _, journal, _, wire, _, route, run = transaction
    install_readback(wire, job, route)
    run()
    history = records(journal)
    altered = [
        record | {field: "3" * len(record[field])}
        if record["phase"] in {s.DEFERRED_TREE, s.GRAPH_VERIFIED}
        else record
        for record in history
    ]
    altered[-1] |= {"graph_sha256": a.digest(a.encoded(altered[-8]))}
    with pytest.raises(a.Blocked):
        s.terminal_history(chain(altered))


@pytest.mark.parametrize("version", [None, True, 1.0, "1", 0, 2])
def test_claim_rejects_unsupported_or_malformed_version(transaction, version):
    _, _, _, journal, _, _, _, _, run = transaction
    run()
    history = records(journal)
    with pytest.raises(a.Blocked):
        s.terminal_history(
            chain([history[0] | {"graph_version": version}, *history[1:]])
        )
