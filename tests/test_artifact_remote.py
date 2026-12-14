"""ART-04 protocol and fake SSH. No remote login or sudo execution."""

import hashlib
import io
import os
import runpy
import shlex
import stat
import subprocess
import sys
import tempfile
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_artifact_tools import fake_ssh, source_pair  # noqa: F401

from agent_platform import artifact_export as exporter
from agent_platform import artifact_files as files
from agent_platform import artifact_pull as pull
from agent_platform import artifact_remote as remote
from agent_platform import artifact_workspace as workspace


def digest(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def scenario(fake_ssh, tmp_path, monkeypatch):  # noqa: F811
    args, archive = fake_ssh
    staging = tmp_path / "projects"
    staging.mkdir()
    monkeypatch.setattr(exporter, "SOURCE_ROOT", staging)
    paths = [staging / name for name in ("incoming-a", "incoming-b", "other")]
    plans = [
        remote.Entry(host, "demo", task, str(root), name, len(data), digest(data))
        for host, task, root, name, data in (
            ("lab-a", "issue-207", paths[0], "review.md", b"first"),
            ("lab-b", "task-other", paths[1], "review.md", b"second"),
            ("lab-a", "task-third", paths[2], "different.tar.gz", b"third"),
        )
    ]
    for e, data in zip(plans, (b"first", b"second", b"third"), strict=True):
        source_pair(Path(e.staging_root), e.name, data)
    path = tmp_path / "export-plan.json"

    def configure(records):
        path.write_bytes(remote.encode("entries", [asdict(e) for e in records]))
        path.chmod(0o600)

    configure(plans)
    return SimpleNamespace(
        args=args,
        archive=archive,
        plans=plans,
        path=path,
        configure=configure,
        tmp=tmp_path,
    )


def install_fake_export(scenario, monkeypatch, failure=None, layouts=None):
    real = pull.transfer
    calls = []

    def transfer(argv, output, limit, timeout, *, stdin=subprocess.DEVNULL):
        host = argv[-2].split("@", 1)[1]
        if stdin == subprocess.DEVNULL:
            calls.append(("read", host))
            if (
                failure == "download"
                and host == "lab-a"
                and shlex.split(argv[-1])[-4] == "review.md"
            ):
                raise subprocess.TimeoutExpired("ssh", timeout)
            return real(argv, output, limit, timeout)
        assert argv[-1] == remote.REMOTE_COMMAND
        assert sum("sudo" in part for part in argv) == 1
        assert "-a" in argv and "-T" in argv and "-x" in argv
        assert "StrictHostKeyChecking=yes" in argv and "BatchMode=yes" in argv
        assert "ClearAllForwardings=yes" in argv and "ControlPath=none" in argv
        calls.append(("export", host))
        box = scenario.tmp / host
        raw = stdin.read()
        rows = [
            {key: asdict(e)[key] for key in ("host", "project", "task", "staging_root")}
            for e in scenario.plans
            if e.host == host
        ]
        allowed = remote.worker_policy(
            remote.encode("tasks", rows), layouts[host] if layouts else None
        )
        injected = failure if host == "lab-a" else None
        if injected == "unapproved":
            allowed = {}
        if injected == "missing":
            fake = [dict(asdict(e), status="PUBLISHED") for e in remote.entries(raw)]
            output.write(remote.encode("results", fake))
            return
        result = remote.serve(raw, allowed, box.stat().st_gid, outbox=box)
        if injected == "timeout":
            raise subprocess.TimeoutExpired("ssh", timeout)
        if injected == "lost":
            return
        if injected == "read-drift":
            (e,) = remote.entries(raw)
            leaf = box / e.project / e.task / e.name
            leaf.write_bytes(b"wrong")
            leaf.with_suffix(".md.sha256").write_text(
                f"{digest(b'wrong')}  {leaf.name}\n"
            )
        output.write(result)

    monkeypatch.setattr(pull, "transfer", transfer)
    return calls


@pytest.mark.parametrize("mixed", [False, True])
def test_export_multi_host_then_pull_and_exact_replay(
    scenario, monkeypatch, capsys, mixed
):
    layouts = None
    if mixed:
        data = scenario.tmp / "data"
        monkeypatch.setattr(workspace, "DATA", data)
        layout = workspace.Workspace(data / "agent-platform")
        layouts = {"lab-a": layout, "lab-b": None}
        for index, e in enumerate(scenario.plans):
            if e.host == "lab-a":
                root = layout.staging(e.project, e.task)
                root.parent.mkdir(parents=True, exist_ok=True)
                source_pair(root, e.name, (Path(e.staging_root) / e.name).read_bytes())
                scenario.plans[index] = replace(e, staging_root=str(root))
        scenario.configure(scenario.plans)
    calls = install_fake_export(scenario, monkeypatch, layouts=layouts)
    args = scenario.args + ["--export-plan", str(scenario.path), "--all", "--export"]
    assert pull.main(args) == 0
    assert calls[:2] == [("export", "lab-a"), ("export", "lab-b")]
    assert all(kind == "read" for kind, _ in calls[2:])
    out = capsys.readouterr().out
    assert "PUBLISHED lab-a:demo/issue-207/review.md" in out
    assert "PUBLISHED lab-b:demo/task-other/review.md" in out
    assert "Export summary" in out
    assert pull.main(args) == 0
    assert "ALREADY_PUBLISHED lab-a:demo/issue-207/review.md" in capsys.readouterr().out
    for e in scenario.plans:
        dest = scenario.archive / e.project / e.task / e.host / e.name
        assert digest(dest.read_bytes()) == e.sha256
        assert (Path(e.staging_root) / e.name).read_bytes() == dest.read_bytes()


@pytest.mark.parametrize(
    "filters",
    [["--issue", "207"], ["--task", "issue-207", "--file", "review.md"]],
)
def test_default_plan_filters_and_direct_only_host(
    scenario, tmp_path, monkeypatch, filters
):
    cfg = tmp_path / "config/agent-pull"
    cfg.mkdir(parents=True)
    leaf = cfg / "export-plan.json"
    leaf.write_bytes(scenario.path.read_bytes())
    leaf.chmod(0o600)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg.parent))
    direct = source_pair(tmp_path / "direct", "review.md", b"previously published")
    box = tmp_path / "lab-b"
    exporter.export(
        direct,
        "demo",
        "issue-207",
        root=box,
        source_root=direct.parent,
        gid=box.stat().st_gid,
    )
    calls = install_fake_export(scenario, monkeypatch)
    assert (
        pull.main(scenario.args + ["--all", "--export", "--project", "demo"] + filters)
        == 0
    )
    assert [host for action, host in calls if action == "export"] == ["lab-a"]
    assert not (tmp_path / "lab-a/demo/task-third").exists()
    assert not (tmp_path / "lab-b/demo/task-other").exists()
    assert (scenario.archive / "demo/issue-207/lab-b/review.md").is_file()


@pytest.mark.parametrize(
    ("failure", "status"),
    [
        ("timeout", "UNKNOWN"),
        ("lost", "UNKNOWN"),
        ("unapproved", "FAILED"),
        ("missing", "PUBLISHED"),
        ("read-drift", "PUBLISHED"),
        ("download", "PUBLISHED"),
    ],
)
def test_partial_exports_preserve_failure_and_never_retry(
    scenario,
    monkeypatch,
    capsys,
    failure,
    status,
):
    scenario.configure(scenario.plans[:2])
    calls = install_fake_export(scenario, monkeypatch, failure)
    args = scenario.args + ["--export-plan", str(scenario.path), "--export", "--all"]
    assert pull.main(args) == 1
    assert calls.count(("export", "lab-a")) == 1
    assert calls.count(("export", "lab-b")) == 1
    out = capsys.readouterr()
    assert f"{status} lab-a:demo/issue-207/review.md" in out.out
    assert "PUBLISHED lab-b:demo/task-other/review.md" in out.out
    assert (
        scenario.archive / "demo/task-other/lab-b/review.md"
    ).read_bytes() == b"second"
    a = scenario.archive / "demo/issue-207/lab-a/review.md"
    if failure in {"timeout", "lost"}:
        assert (
            a.read_bytes() == b"first"
        )  # compatible read-only retrieval, error remains
    else:
        assert not a.exists()
        assert any(
            word in out.err
            for word in (
                "Missing approved output",
                "does not match",
                "transfer lub konflikt",
            )
        )


def test_read_only_and_empty_plan_do_not_export(scenario, monkeypatch):
    calls = install_fake_export(scenario, monkeypatch)
    scenario.path.write_bytes(b"malformed")
    assert pull.main(scenario.args + ["--all"]) == 0
    scenario.configure([])
    prefix = scenario.args + ["--export-plan", str(scenario.path), "--export", "--all"]
    assert pull.main(prefix) == 0
    scenario.configure(scenario.plans)
    assert pull.main(prefix + ["--task", "task-none"]) == 0
    assert not any(kind == "export" for kind, _ in calls)


@pytest.mark.parametrize("extra", [[], ["--list"], ["--latest"], ["--all", "--hosts"]])
def test_invalid_export_modes_reject_before_ssh(scenario, monkeypatch, extra):
    monkeypatch.setattr(
        pull, "transfer", lambda *a, **kw: pytest.fail("unexpected SSH")
    )
    with pytest.raises(SystemExit, match="2"):
        pull.main(scenario.args + ["--export", *extra])


@pytest.mark.parametrize(
    "kind", ["unknown-host", "duplicate", "root", "oversize", "missing"]
)
def test_complete_plan_validated_before_any_ssh(scenario, monkeypatch, kind):
    monkeypatch.setattr(
        pull, "transfer", lambda *a, **kw: pytest.fail("unexpected SSH")
    )
    a, b, _ = scenario.plans
    if kind == "unknown-host":
        scenario.configure([a, replace(b, host="unlisted")])
    elif kind == "duplicate":
        scenario.configure([a, a])
    elif kind == "root":
        scenario.configure([a, replace(b, staging_root=b.staging_root + "/../x")])
    elif kind == "oversize":
        scenario.path.write_bytes(b" " * (remote.WIRE_LIMIT + 1))
    else:
        scenario.path.unlink()
    assert (
        pull.main(
            scenario.args
            + ["lab-a", "--export-plan", str(scenario.path), "--all", "--export"]
        )
        == 1
    )


def test_policy_exact_root_task_and_bounds(scenario):
    e = scenario.plans[0]
    scope = {
        k: v
        for k, v in asdict(e).items()
        if k in {"host", "project", "task", "staging_root"}
    }
    assert remote.policy(remote.encode("tasks", [scope])) == {
        e.identity[:3]: Path(e.staging_root)
    }
    with pytest.raises(ValueError):
        remote.policy(remote.encode("tasks", [scope, dict(scope, task="issue-55")]))
    with pytest.raises(ValueError):
        remote.request([e] * (remote.HOST_COUNT + 1))
    with pytest.raises(ValueError):
        remote.request([replace(e, size=files.MAX_BYTES)] * 3)
    with pytest.raises(ValueError):
        remote.policy(remote.encode("tasks", [dict(scope, host="lab-a; touch /tmp/x")]))


@pytest.mark.parametrize(
    "kind", ["bad", "oversize", "duplicate", "unasked", "digest", "size"]
)
def test_worker_receipts_exact_and_bounded(scenario, kind):
    e = scenario.plans[0]
    ok = dict(asdict(e), status="PUBLISHED")
    raw = {
        "bad": b'{"version":1,"version":1,"results":[]}',
        "oversize": b" " * (remote.WIRE_LIMIT + 1),
        "duplicate": remote.encode("results", [ok, ok]),
        "unasked": remote.encode("results", [dict(ok, name="else.md")]),
        "digest": remote.encode("results", [dict(ok, sha256="0" * 64)]),
        "size": remote.encode("results", [dict(ok, size=e.size + 1)]),
    }[kind]
    with pytest.raises(ValueError):
        remote.response(raw, [e])
    assert remote.response(remote.encode("results", [ok]), [e]) == {
        e.identity: "PUBLISHED"
    }


@pytest.mark.parametrize(
    "kind",
    [
        "size",
        "digest",
        "symlink",
        "hardlink",
        "fifo",
        "root-link",
        "conflict",
        "root",
    ],
)
def test_worker_rejects_unsafe_sources_and_preserves_state(scenario, kind):
    e = scenario.plans[0]
    box = scenario.tmp / e.host
    allowed = {e.identity[:3]: Path(e.staging_root)}
    source = Path(e.staging_root) / e.name
    dest = box / e.project / e.task / e.name
    original = source.read_bytes()
    if kind == "size":
        e = replace(e, size=e.size + 1)
    elif kind == "digest":
        e = replace(e, sha256="0" * 64)
    elif kind in {"symlink", "hardlink", "fifo"}:
        tail = source.with_name("backup")
        source.rename(tail)
        if kind == "symlink":
            source.symlink_to(tail)
        elif kind == "hardlink":
            os.link(tail, source)
        else:
            os.mkfifo(source)
    elif kind == "root-link":
        root = source.parent
        tail = root.with_name("moved")
        root.rename(tail)
        root.symlink_to(tail, target_is_directory=True)
    elif kind == "root":
        e = replace(e, staging_root=e.staging_root + "/wrong")
    else:
        source_pair(Path(e.staging_root), e.name, b"old!!")
        exporter.export(
            source,
            e.project,
            e.task,
            root=box,
            source_root=source.parent,
            gid=box.stat().st_gid,
        )
        source_pair(Path(e.staging_root), e.name, original)
    result = remote.serve(remote.request([e]), allowed, box.stat().st_gid, outbox=box)
    assert remote.response(result, [e])[e.identity] in {"FAILED", "UNKNOWN"}
    assert dest.read_bytes() == b"old!!" if kind == "conflict" else not dest.exists()
    assert source.exists()


def test_descriptor_binding_rejects_mutation_after_validation(scenario, monkeypatch):
    e = scenario.plans[0]
    box = scenario.tmp / e.host
    leaf = Path(e.staging_root) / e.name
    write = files.write_pair

    def mutate(*args, **kwargs):
        leaf.write_bytes(b"wrong")
        return write(*args, **kwargs)

    monkeypatch.setattr(files, "write_pair", mutate)
    result = remote.serve(
        remote.request([e]),
        {e.identity[:3]: leaf.parent},
        box.stat().st_gid,
        outbox=box,
    )
    assert remote.response(result, [e]) == {e.identity: "UNKNOWN"}
    assert not (box / e.project / e.task / e.name).exists()
    assert not list(box.rglob(".agent-artifact-*"))
    assert leaf.read_bytes() == b"wrong"


@pytest.mark.parametrize("raw", [b"not json", b"[" * (remote.WIRE_LIMIT + 1), b"{}"])
def test_worker_rejects_malformed_requests(scenario, raw):
    box = scenario.tmp / "lab-a"
    with pytest.raises(ValueError):
        remote.serve(raw, {}, box.stat().st_gid, outbox=box)
    assert set(n.name for n in box.iterdir()) == {".agent-export.lock", "demo"}


def test_worker_requires_unprivileged_agent_and_no_arguments(monkeypatch):
    with monkeypatch.context() as patch:
        patch.setattr(sys, "argv", ["wrapper", "--untrusted"])
        assert remote.worker_main() == 2
    monkeypatch.setattr(sys, "argv", ["wrapper"])
    monkeypatch.setattr(os, "getuid", lambda: 0)
    monkeypatch.setattr(
        remote, "load_policy", lambda *_: pytest.fail("read policy as root")
    )
    assert remote.worker_main() == 1


def test_wrapper_rejects_unsafe_installation(monkeypatch):
    wrapper = (
        Path(__file__).resolve().parents[1] / "tools/agent-platform-artifact-export"
    )
    tool = runpy.run_path(str(wrapper))
    trusted = tool["trusted"]
    with monkeypatch.context() as patch:
        for uid, mode, links in (
            (1000, stat.S_IFREG | 0o644, 1),
            (0, stat.S_IFREG | 0o666, 1),
            (0, stat.S_IFLNK | 0o777, 1),
            (0, stat.S_IFREG | 0o644, 2),
        ):
            metadata = SimpleNamespace(st_uid=uid, st_mode=mode, st_nlink=links)
            patch.setattr(os, "lstat", lambda *a, value=metadata: value)
            with pytest.raises(ValueError):
                trusted("/fixed", directory=False)


def test_bounded_worker_stdin_transport():
    with tempfile.TemporaryFile() as stdin:
        stdin.write(b"fixture")
        stdin.seek(0)
        output = io.BytesIO()
        pull.transfer(
            [
                sys.executable,
                "-c",
                "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())",
            ],
            output,
            7,
            5,
            stdin=stdin,
        )
    assert output.getvalue() == b"fixture"


def test_remote_policy_refuses_untrusted_ancestor(tmp_path):
    with pytest.raises(ValueError):
        remote.load_policy(tmp_path / "config.json")


def test_worker_full_request_validated_before_writes(scenario):
    a, _, other = scenario.plans
    box = scenario.tmp / "lab-a"
    allowed = {a.identity[:3]: Path(a.staging_root)}
    reply = remote.serve(
        remote.request([a, other]), allowed, box.stat().st_gid, outbox=box
    )
    assert set(remote.response(reply, [a, other]).values()) == {"FAILED"}
    assert not (box / a.project / a.task / a.name).exists()


def test_worker_entrypoint_roundtrip_with_offline_dependencies(scenario, monkeypatch):
    e = scenario.plans[0]
    box = scenario.tmp / e.host
    allowed = {e.identity[:3]: Path(e.staging_root)}
    serve = remote.serve
    output = io.BytesIO()
    monkeypatch.setattr(sys, "argv", ["wrapper"])
    monkeypatch.setattr(
        sys, "stdin", SimpleNamespace(buffer=io.BytesIO(remote.request([e])))
    )
    monkeypatch.setattr(sys, "stdout", SimpleNamespace(buffer=output))
    monkeypatch.setattr(exporter, "operator_gid", lambda: box.stat().st_gid)
    monkeypatch.setattr(remote, "load_policy", lambda path: allowed)
    monkeypatch.setattr(
        remote,
        "serve",
        lambda raw, rules, gid: serve(raw, rules, gid, outbox=box),
    )
    assert remote.worker_main() == 0
    assert remote.response(output.getvalue(), [e]) == {e.identity: "PUBLISHED"}


def test_verified_archive_is_retained_when_remote_replay_drifts(scenario, monkeypatch):
    scenario.configure(scenario.plans[:2])
    args = scenario.args + ["--export-plan", str(scenario.path), "--export", "--all"]
    with monkeypatch.context() as patch:
        install_fake_export(scenario, patch)
        assert pull.main(args) == 0
    original = scenario.archive / "demo/issue-207/lab-a/review.md"
    with monkeypatch.context() as patch:
        install_fake_export(scenario, patch, "read-drift")
        assert pull.main(args) == 1
    assert original.read_bytes() == b"first"
