"""Offline role commands against private synthetic directories."""

import hashlib
import json
import os
from dataclasses import asdict

import pytest

from agent_platform import artifact_export as exporter
from agent_platform import artifact_operator as op
from agent_platform import artifact_pending_state as state
from agent_platform import artifact_remote as remote


@pytest.fixture
def local(tmp_path, monkeypatch):
    cfg = tmp_path / "agent-pull"
    cfg.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    monkeypatch.setattr(exporter, "SOURCE_ROOT", tmp_path)
    root = tmp_path / "task"
    root.mkdir()
    return root, cfg


def pair(root, name):
    (root / name).write_bytes(b"abc")
    (root / (name + ".sha256")).write_text(
        hashlib.sha256(b"abc").hexdigest() + "  " + name + "\n"
    )


def test_declaration(local):
    root, _ = local
    for name in ("b.md", "a.md"):
        pair(root, name)
    args = ["declare", str(root), "b.md", "a.md"]
    assert op.main(args) == 0
    manifest = root / op.pending.MANIFEST
    assert not manifest.exists()
    assert op.main(args + ["--write"]) == 0
    old = manifest.read_bytes()
    assert [r["name"] for r in json.loads(old)["artifacts"]] == ["a.md", "b.md"]
    assert op.main(["declare", str(root), "a.md", "--write"]) == 1
    assert manifest.read_bytes() == old
    assert (
        op.main(
            ["declare", str(root), "a.md", "--write", "--replace-sha256", op.sha(old)]
        )
        == 0
    )


@pytest.mark.parametrize(
    "damage",
    ["duplicate", "missing", "wrong", "link", "fifo", "oversize", "race", "promote"],
)
def test_failed_declaration_preserves_prior(local, damage, monkeypatch):
    root, _ = local
    pair(root, "a.md")
    args = ["declare", str(root), "a.md"]
    assert op.main(args + ["--write"]) == 0
    target = root / op.pending.MANIFEST
    old = target.read_bytes()
    side = root / "a.md.sha256"
    if damage == "duplicate":
        args.append("a.md")
    elif damage == "missing":
        side.unlink()
    elif damage == "wrong":
        side.write_text("0" * 64 + "  a.md\n")
    elif damage == "link":
        os.link(side, root / "other")
    elif damage == "fifo":
        side.unlink()
        os.mkfifo(side)
    elif damage == "oversize":
        monkeypatch.setattr(op.files, "MAX_BYTES", 1)
    elif damage == "race":
        original = op.create

        def change(*args):
            original(*args)
            (root / "a.md").write_bytes(b"new")

        monkeypatch.setattr(op, "create", change)
    else:

        def fail(*args, **kwargs):
            raise OSError("promotion interrupted")

        monkeypatch.setattr(os, "replace", fail)
    assert op.main(args + ["--write", "--replace-sha256", op.sha(old)]) == 1
    assert target.read_bytes() == old


def test_candidates(local):
    root, cfg = local
    source = cfg / "base"
    raw = remote.encode("tasks", [])
    source.write_bytes(raw)
    source.chmod(0o600)
    target = cfg / "candidate"
    scope = ["lab", "demo", "issue-1", str(root)]
    assert op.main(["policy-add", str(source), *scope, op.sha(raw), str(target)]) == 0
    candidate = target.read_bytes()
    for change in [
        scope,
        ["lab", "demo", "issue-2", str(root / "sub")],
        ["other", "demo", "issue-3", str(root.parent / "other")],
    ]:
        assert (
            op.main(
                [
                    "policy-add",
                    str(target),
                    *change,
                    op.sha(candidate),
                    str(cfg / "unused"),
                ]
            )
            == 1
        )
    assert (
        op.main(["policy-remove", str(target), *scope, op.sha(raw), str(cfg / "new")])
        == 1
    )
    assert (
        op.main(
            ["policy-remove", str(target), *scope, op.sha(candidate), str(cfg / "new")]
        )
        == 0
    )
    assert source.read_bytes() == (cfg / "new").read_bytes() == raw
    assert target.read_bytes() == candidate


@pytest.mark.parametrize(
    "failure",
    [
        "success",
        "missing",
        "partial",
        "duplicate",
        "unknown",
        "decline",
        "stale",
        "busy",
        "interrupted",
        "modified",
        "evidence-interrupt",
        "no-tty",
    ],
)
def test_resolution(local, monkeypatch, failure):
    root, cfg = local
    init = ["init", "--stopped-and-reconciled"]
    assert op.main(init) == 0 and op.main(init) == 1
    entries = [
        remote.Entry("lab", "demo", "issue-1", str(root), n, 3, "a" * 64)
        for n in ("a.md", "b.md")
    ]
    path = cfg / state.STATE
    raw = remote.encode("entries", [asdict(e) for e in entries])
    path.write_bytes(raw)
    assert op.main(["doctor"]) == 1 and path.read_bytes() == raw
    rows = [dict(asdict(e), status="PUBLISHED") for e in entries]
    if failure == "partial":
        rows.pop()
    if failure == "duplicate":
        rows[1] = rows[0]
    if failure == "unknown":
        rows[0]["status"] = "UNKNOWN"
    receipts = cfg / "receipts"
    if failure != "missing":
        receipts.write_bytes(remote.encode("results", rows))
        receipts.chmod(0o600)

    def confirm(*_):
        if failure == "modified":
            path.write_bytes(raw + b" ")
        return failure != "decline"

    if failure == "no-tty":
        monkeypatch.setattr(os, "isatty", lambda fd: False)
    else:
        monkeypatch.setattr(op.pull, "confirm_plan", confirm)
    if failure == "evidence-interrupt":

        def interrupted(*args):
            raise OSError("Evidence sync failed")

        monkeypatch.setattr(op, "create", interrupted)
    args = [
        "resolve",
        op.sha(raw) if failure != "stale" else "0" * 64,
        str(receipts),
        "--verified-quiescent-pairs",
    ]
    with path.open() as lock:
        if failure == "busy":
            op.fcntl.flock(lock, op.fcntl.LOCK_EX)
        if failure == "interrupted":

            def stop(*args):
                raise OSError("interrupted")

            monkeypatch.setattr(state, "_store", stop)
        assert op.main(args) == int(failure != "success")
    assert (cfg / state.MODE).read_bytes() == state.MANAGED
    assert bool(list(cfg.glob("resolution-*.json"))) == (
        failure in {"success", "interrupted"}
    )
    assert remote.entries(path.read_bytes()) == (
        [] if failure == "success" else entries
    )


def test_partial_init(local, monkeypatch):
    _, cfg = local
    original = op.create

    def interrupt(parent, name, raw):
        if name == state.STATE:
            raise OSError("interrupted")
        original(parent, name, raw)

    monkeypatch.setattr(op, "create", interrupt)
    assert op.main(["init", "--stopped-and-reconciled"]) == 1
    assert (cfg / state.MODE).exists() and not (cfg / state.STATE).exists()
    assert op.main(["doctor"]) == 1
    assert op.main(["init", "--stopped-and-reconciled"]) == 1


@pytest.mark.parametrize("damage", ["marker", "state", "default-plan", "half"])
def test_doctor_blocks_without_modification(local, damage):
    _, cfg = local
    assert op.main(["init", "--stopped-and-reconciled"]) == 0
    if damage == "marker":
        (cfg / state.MODE).chmod(0o644)
    elif damage == "state":
        (cfg / state.STATE).write_bytes(b"malformed")
    elif damage == "default-plan":
        (cfg / "export-plan.json").symlink_to("absent")
    else:
        (cfg / state.STATE).unlink()
    snapshot = [(p.name, p.lstat().st_ctime_ns) for p in cfg.iterdir()]
    assert op.main(["doctor"]) == 1
    assert [(p.name, p.lstat().st_ctime_ns) for p in cfg.iterdir()] == snapshot


@pytest.mark.parametrize("unsafe", ["foreign-owner", "group-write", "other-write"])
@pytest.mark.parametrize("flags", [[], ["--write"]])
def test_unsafe_root_rejected_before_lock(local, monkeypatch, flags, unsafe):
    root, _ = local
    if unsafe == "foreign-owner":
        monkeypatch.setattr(os, "getuid", lambda: root.stat().st_uid + 1)
    else:
        root.chmod(0o720 if unsafe == "group-write" else 0o702)
    monkeypatch.setattr(op.fcntl, "flock", lambda *_: pytest.fail("unsafe root locked"))
    assert op.main(["declare", str(root), *flags]) == 1
    assert not list(root.iterdir())


def test_private_outputs_with_restrictive_umask(local, monkeypatch):
    root, cfg = local
    pair(root, "a.md")
    policy = cfg / "policy"
    policy.write_bytes(remote.encode("tasks", []))
    policy.chmod(0o600)
    receipts = cfg / "receipts"
    entry = remote.Entry("lab", "demo", "issue-1", str(root), "a.md", 3, op.sha(b"abc"))
    receipts.write_bytes(
        remote.encode("results", [dict(asdict(entry), status="PUBLISHED")])
    )
    receipts.chmod(0o600)
    monkeypatch.setattr(op.pull, "confirm_plan", lambda *_: True)
    previous = os.umask(0o777)
    try:
        assert op.main(["init", "--stopped-and-reconciled"]) == 0
        assert op.main(["doctor"]) == 0
        assert op.main(["declare", str(root), "a.md", "--write"]) == 0
        candidate = cfg / "candidate"
        assert (
            op.main(
                [
                    "policy-add",
                    str(policy),
                    entry.host,
                    entry.project,
                    entry.task,
                    str(root),
                    op.sha(policy.read_bytes()),
                    str(candidate),
                ]
            )
            == 0
        )
        raw = remote.encode("entries", [asdict(entry)])
        (cfg / state.STATE).write_bytes(raw)
        assert (
            op.main(
                ["resolve", op.sha(raw), str(receipts), "--verified-quiescent-pairs"]
            )
            == 0
        )
        (evidence,) = cfg.glob("resolution-*.json")
        for path in (
            root / op.pending.MANIFEST,
            candidate,
            evidence,
            cfg / state.MODE,
            cfg / state.STATE,
        ):
            assert path.stat().st_mode & 0o7777 == 0o600
    finally:
        os.umask(previous)
