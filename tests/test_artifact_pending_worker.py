"""Source-only worker discovery under synthetic ART-04 task policies."""

import hashlib
import io
import json
import os
import runpy
import signal
import sys
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_platform import artifact_export as exporter
from agent_platform import artifact_pending as pending
from agent_platform import artifact_remote as remote


@pytest.fixture
def fixture(tmp_path, monkeypatch):
    monkeypatch.setattr(exporter, "SOURCE_ROOT", tmp_path)
    src = tmp_path / "staging"
    src.mkdir()
    out = tmp_path / "outbox"
    out.mkdir()
    out.chmod(0o2750)
    data = b"synthetic"
    row = dict(
        name="review.md", size=len(data), sha256=hashlib.sha256(data).hexdigest()
    )
    leaf = src / row["name"]
    leaf.write_bytes(data)
    side = src / (leaf.name + ".sha256")
    side.write_text(f"{row['sha256']}  {leaf.name}\n")
    manifest = src / pending.MANIFEST
    manifest.write_bytes(remote.encode("artifacts", [row]))
    scope = ("lab-east", "demo", "issue-42")
    allowed = {scope: src}
    raw = pending.request(scope[0])

    def observe(query=raw):
        reply = pending.serve(query, allowed, os.getgid(), outbox=out)
        return pending.response(reply, query)

    return SimpleNamespace(
        src=src,
        out=out,
        manifest=manifest,
        leaf=leaf,
        side=side,
        row=row,
        scope=scope,
        raw=raw,
        observe=observe,
        allowed=allowed,
    )


def test_discovery_and_verified_replay_retain_all_bytes(fixture):
    f = fixture
    initial = {p: p.read_bytes() for p in f.src.iterdir()}
    ((e, status),) = f.observe()
    assert status == "PENDING" and list(f.out.iterdir()) == []
    assert e.identity == (*f.scope, f.row["name"])
    assert dict(asdict(e), **f.row) == asdict(e)
    dest, _, _, _ = exporter.export(
        f.leaf,
        *f.scope[1:],
        root=f.out,
        gid=os.getgid(),
        source_root=f.src,
        approved=(e.sha256, e.size),
    )
    assert dest.read_bytes() == initial[f.leaf]
    assert f.observe() == ((e, "VERIFIED_EXISTING"),)
    assert initial == {p: p.read_bytes() for p in f.src.iterdir()}


@pytest.mark.parametrize(
    "reason", ["missing-manifest", "empty", "unapproved", "filter"]
)
def test_absence_is_an_empty_scoped_scan(fixture, reason):
    f = fixture
    query = f.raw
    if reason == "missing-manifest":
        f.manifest.unlink()
    elif reason == "empty":
        f.manifest.write_bytes(remote.encode("artifacts", []))
    elif reason == "unapproved":
        f.allowed.clear()
    else:
        query = pending.request("lab-east", name="other.md")
    assert f.observe(query) == ()
    assert not list(f.out.iterdir())


@pytest.mark.parametrize(
    "mutation",
    [
        "duplicate-name",
        "wrong-size-type",
        "unknown-key",
        "duplicate-key",
        "absolute",
        "traversal",
        "truncated",
        "large",
        "arbitrary-root",
        "over-count",
        "manifest-symlink",
        "manifest-hardlink",
        "manifest-fifo",
    ],
)
def test_invalid_manifest_fails_entire_host(fixture, mutation):
    f = fixture
    row = dict(f.row)
    if mutation.startswith("manifest-"):
        f.manifest.unlink()
        if mutation == "manifest-symlink":
            f.manifest.symlink_to(f.side)
        elif mutation == "manifest-fifo":
            os.mkfifo(f.manifest)
        else:
            os.link(f.side, f.manifest)
    else:
        raw = {
            "duplicate-name": remote.encode("artifacts", [row, row]),
            "wrong-size-type": remote.encode("artifacts", [dict(row, size=True)]),
            "unknown-key": remote.encode("artifacts", [dict(row, task="issue-9")]),
            "duplicate-key": b'{"version":1,"version":1,"artifacts":[]}',
            "absolute": remote.encode("artifacts", [dict(row, name="/tmp/x.md")]),
            "traversal": remote.encode("artifacts", [dict(row, name="../x.md")]),
            "truncated": b"{",
            "large": b" " * (pending.MANIFEST_BYTES + 1),
            "arbitrary-root": remote.encode("artifacts", [dict(row, staging_root="/")]),
            "over-count": remote.encode("artifacts", [row] * (remote.HOST_COUNT + 1)),
        }[mutation]
        f.manifest.write_bytes(raw)
    with pytest.raises(pending.DiscoveryError, match="INVALID_MANIFEST"):
        f.observe()
    assert not list(f.out.iterdir())


@pytest.mark.parametrize("part", ["payload", "side"])
@pytest.mark.parametrize("mutation", ["symlink", "hardlink", "fifo", "missing", "bad"])
def test_invalid_source_pair_blocks(fixture, part, mutation):
    f = fixture
    target = f.leaf if part == "payload" else f.side
    original = target.with_name("other")
    target.rename(original)
    if mutation == "symlink":
        target.symlink_to(original)
    elif mutation == "hardlink":
        os.link(original, target)
    elif mutation == "fifo":
        os.mkfifo(target)
    elif mutation == "bad":
        target.write_bytes(b"x" * original.stat().st_size)
    with pytest.raises(pending.DiscoveryError, match="INVALID_SOURCE_PAIR"):
        f.observe()
    assert not list(f.out.iterdir())


@pytest.mark.parametrize("case", ["payload-only", "side-only", "drift", "side-drift"])
def test_destination_conflict_blocks_discovery_without_mutation(fixture, case):
    f = fixture
    dest, _, _, _ = exporter.export(
        f.leaf, *f.scope[1:], root=f.out, source_root=f.src, gid=os.getgid()
    )
    side = dest.with_name(dest.name + ".sha256")
    if case == "payload-only":
        side.unlink()
    elif case == "side-only":
        dest.unlink()
    else:
        (dest if case == "drift" else side).write_bytes(b"other")
    initial = {p: p.read_bytes() for p in dest.parent.iterdir()}
    with pytest.raises(pending.DiscoveryError, match="OUTBOX_CONFLICT_OR_UNCERTAIN"):
        f.observe()
    assert {p: p.read_bytes() for p in dest.parent.iterdir()} == initial


def test_worker_scans_only_policy_roots_and_applies_aggregate_budget(
    fixture, monkeypatch
):
    f = fixture
    other = f.src.parent / "other"
    other.mkdir()
    (other / pending.MANIFEST).write_text("malformed")
    assert len(f.observe()) == 1
    f.allowed[("lab-east", "demo", "issue-43")] = other
    with pytest.raises(pending.DiscoveryError, match="INVALID_MANIFEST"):
        f.observe()
    assert len(f.observe(pending.request("lab-east", task="issue-42"))) == 1
    with pytest.raises(pending.DiscoveryError, match="POLICY_SCOPE"):
        f.observe(pending.request("lab-west"))
    (other / pending.MANIFEST).write_bytes(remote.encode("artifacts", []))
    monkeypatch.setattr(pending, "SCAN_BYTES", f.manifest.stat().st_size)
    with pytest.raises(pending.DiscoveryError, match="INVALID_MANIFEST"):
        f.observe()
    monkeypatch.setattr(remote, "HOST_BYTES", f.row["size"] - 1)
    with pytest.raises(pending.DiscoveryError, match="DISCOVERY_BUDGET"):
        f.observe()


def test_changed_staging_root_is_an_error(fixture):
    f = fixture
    f.src.rename(f.src.with_name("moved"))
    with pytest.raises(pending.DiscoveryError, match="DISCOVERY_UNAVAILABLE"):
        f.observe()
    f.src.symlink_to(f.src.with_name("moved"))
    with pytest.raises(pending.DiscoveryError, match="DISCOVERY_UNAVAILABLE"):
        f.observe()


@pytest.mark.parametrize(
    "change",
    [
        "query",
        "count",
        "digest",
        "missing",
        "status",
        "host",
        "duplicate",
        "different-root",
        "scope",
    ],
)
def test_worker_receipt_exact_bounds_and_scope(fixture, change):
    f = fixture
    query = pending.request("lab-east", "demo", "issue-42")
    raw = pending.serve(query, f.allowed, os.getgid(), outbox=f.out)
    record = json.loads(raw)["discovery"][0]
    items = record["items"]
    if change == "missing":
        items.clear()
    elif change == "count":
        record["count"] = True
    elif change == "digest":
        record["sha256"] = "0" * 64
    elif change == "query":
        query = pending.request("lab-east", "demo", "issue-42")
    else:
        if change == "status":
            items[0]["status"] = "PUBLISHED"
        elif change == "host":
            items[0]["host"] = "lab-west"
        elif change == "scope":
            items[0]["task"] = "issue-57"
        else:
            items.append(dict(items[0]))
            if change == "different-root":
                items[-1].update(name="z.md", staging_root=str(f.src / "other"))
        record.update(count=len(items), sha256=pending._items_digest(items))
    with pytest.raises(ValueError):
        pending.response(remote.encode("discovery", [record]), query)


def test_worker_timeout_finalizes_without_a_partial_reply(monkeypatch):
    output = io.BytesIO()
    monkeypatch.setattr(sys, "argv", ["wrapper"])
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(b"request")))
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(buffer=output))
    monkeypatch.setattr(exporter, "operator_gid", os.getgid)
    monkeypatch.setattr(remote, "load_policy", lambda _: {})

    def expired(*args):
        signal.raise_signal(signal.SIGALRM)
        pytest.fail("worker continued after deadline")

    previous = signal.getsignal(signal.SIGALRM)
    monkeypatch.setattr(pending, "serve", expired)
    assert pending.worker_main() == 1
    assert signal.getsignal(signal.SIGALRM) == previous and output.getvalue() == b""


def test_discovery_wrapper_has_separate_pinned_runtime():
    source = (
        Path(__file__).resolve().parents[1] / "tools/agent-platform-artifact-export"
    )
    wrapper = runpy.run_path(str(source))
    assert pending.DISCOVER_COMMAND.endswith(" -- " + wrapper["DISCOVER_WRAPPER"])
    assert wrapper["DISCOVER_RUNTIME"] != wrapper["EXPORT_RUNTIME"]
    assert wrapper["main"]() == 2  # development path cannot activate either command
