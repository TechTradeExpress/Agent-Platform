"""Synthetic filesystem and worker admission tests for the workspace contract."""

import os
import stat
from contextlib import contextmanager
from types import SimpleNamespace

import pytest
from test_artifact_tools import source_pair

from agent_platform import artifact_export as exporter
from agent_platform import artifact_operator as operator
from agent_platform import artifact_pending as pending
from agent_platform import artifact_remote as remote
from agent_platform import artifact_workspace as workspace


def toml(root):
    return f'version = 1\n[workspace]\nroot = "{root}"\n'.encode()


@pytest.mark.parametrize(
    "root",
    [
        "/",
        "/srv",
        "/srv/agent-reports",
        "/srv/agent-reports/outbox/extra",
        "/etc/agent-platform-worker",
        "/var/lib/ap-standard-publisher",
        "/home/agentdev/.codex",
        "srv/work",
        "//srv/work",
        "/srv//work",
        "/srv/work/",
        "/srv/./work",
        "/srv/work/../alternate",
    ],
)
def test_workspace_rejects_unsafe_paths(root):
    with pytest.raises(ValueError):
        workspace.parse(toml(root))


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"?" * 4097,
        b"\xff",
        b"version=1\nversion=1\n",
        b'version=true\n[workspace]\nroot="/srv/work"',
        b'version=2\n[workspace]\nroot="/srv/work"',
        b'version=1\n[workspace]\nroot="/srv/work"\ncache="/srv/cache"',
        toml("/srv/work") + b'[artifacts]\noutbox="/srv/agent-reports/outbox"',
    ],
)
def test_workspace_rejects_invalid_config(raw):
    with pytest.raises(ValueError):
        workspace.parse(raw)


def test_contract_paths():
    layout = workspace.parse(toml("/srv/worker-data"))
    assert tuple(map(str, layout.project_roots("demo"))) == (
        "/srv/worker-data/projects/demo",
        "/srv/worker-data/staging/demo",
        "/srv/worker-data/worktrees/demo",
    )
    assert (
        str(layout.staging("demo", "issue-1"))
        == "/srv/worker-data/staging/demo/issue-1"
    )


@pytest.fixture
def host(tmp_path, monkeypatch):
    config = tmp_path / "etc/paths.toml"
    config.parent.mkdir()
    root = tmp_path / "data/worker"
    root.mkdir(parents=True)
    root.chmod(0o755)
    monkeypatch.setattr(workspace, "CONFIG", config)
    monkeypatch.setattr(workspace, "DATA", root.parent)
    original_stat = os.fstat
    simulated_root = {
        config.parent.stat().st_ino,
        root.stat().st_ino,
        root.parent.stat().st_ino,
    }

    def root_stat(fd):
        st = original_stat(fd)
        if st.st_ino in simulated_root or (
            config.exists() and config.stat().st_ino == st.st_ino
        ):
            return SimpleNamespace(
                st_uid=0,
                st_gid=0,
                st_mode=st.st_mode,
                st_nlink=st.st_nlink,
                st_size=st.st_size,
                st_ctime_ns=st.st_ctime_ns,
            )
        return st

    @contextmanager
    def trusted(path):
        # Model trusted system ancestors above this private synthetic host.
        with workspace.files.directory(path) as fd:
            info = root_stat(fd)
            if info.st_uid != 0 or info.st_mode & 0o7022:
                raise ValueError("Untrusted synthetic host directory")
            yield fd

    monkeypatch.setattr(workspace, "root_directory", trusted)
    monkeypatch.setattr(workspace.os, "fstat", root_stat)
    return config, root


def test_load_missing_config_and_reject_bad_present_config(host):
    config, root = host
    assert workspace.load() is None
    config.write_bytes(toml(root))
    config.chmod(0o644)
    assert workspace.load() == workspace.Workspace(root)
    config.chmod(0o666)
    with pytest.raises(ValueError, match="Unsafe workspace configuration file"):
        workspace.load()
    config.chmod(0o644)
    hardlink = config.with_name("hardlink")
    hardlink.hardlink_to(config)
    with pytest.raises(ValueError, match="Unsafe workspace configuration file"):
        workspace.load()
    config.unlink()
    config.symlink_to(hardlink)
    with pytest.raises(OSError):
        workspace.load()
    config.unlink()
    config.write_bytes(b"invalid TOML")
    config.chmod(0o644)
    with pytest.raises(ValueError, match="Invalid workspace configuration"):
        workspace.load()


def test_config_rejects_nonroot_file_ownership(host, monkeypatch):
    config, root = host
    config.write_bytes(toml(root))
    config.chmod(0o644)
    fstat = os.fstat

    def untrusted_file(fd):
        info = fstat(fd)
        if isinstance(info, SimpleNamespace) and stat.S_ISREG(info.st_mode):
            info.st_uid = 1000
        return info

    monkeypatch.setattr(workspace.os, "fstat", untrusted_file)
    with pytest.raises(ValueError, match="Unsafe workspace configuration file"):
        workspace.load()


def test_missing_or_symlink_workspace_does_not_select_legacy(host):
    config, root = host
    config.write_bytes(toml(root))
    config.chmod(0o644)
    root.rmdir()
    with pytest.raises(FileNotFoundError):
        workspace.load()
    root.symlink_to(config.parent, target_is_directory=True)
    with pytest.raises(OSError):
        workspace.load()


def test_untrusted_config_ancestry_fails_closed(host):
    config, _ = host
    config.parent.chmod(0o777)
    with pytest.raises(ValueError, match="Untrusted"):
        workspace.load()


def test_policy_checks_worker_root_independently_of_wire_syntax():
    row = dict(
        host="worker01",
        project="demo",
        task="issue-42",
        staging_root="/srv/worker01-data/staging/demo/issue-42",
    )
    raw = remote.encode("tasks", [row])
    lexical = remote.policy(raw)
    assert (
        remote.worker_policy(raw, workspace.parse(toml("/srv/worker01-data")))
        == lexical
    )
    for layout in (None, workspace.parse(toml("/srv/worker02-data"))):
        with pytest.raises(ValueError, match="outside the configured layout"):
            remote.worker_policy(raw, layout)
    for changed in ({"task": "issue-43"}, {"project": "other"}):
        with pytest.raises(ValueError, match="Invalid worker task policy"):
            remote.policy(remote.encode("tasks", [dict(row, **changed)]))


def test_configured_staging_declare_discover_and_export(tmp_path, monkeypatch, capsys):
    layout = workspace.Workspace(tmp_path / "data/worker")
    monkeypatch.setattr(workspace, "DATA", layout.root.parent)
    monkeypatch.setattr(workspace, "load", lambda: layout)
    stage = layout.staging("demo", "issue-42")
    stage.parent.mkdir(parents=True)
    source = source_pair(stage)
    box = tmp_path / "outbox"
    box.mkdir(mode=0o2750)
    box.chmod(0o2750)
    gid = box.stat().st_gid
    result = operator.declare(
        SimpleNamespace(
            root=stage, names=[source.name], write=True, replace_sha256=None
        )
    )
    row = dict(
        host="worker01", project="demo", task="issue-42", staging_root=str(stage)
    )
    allowed = remote.worker_policy(remote.encode("tasks", [row]), layout)
    discovery = pending.request("worker01", "demo", "issue-42")
    receipt = pending.serve(discovery, allowed, gid, outbox=box)
    ((entry, status),) = pending.response(receipt, discovery)
    assert status == "PENDING" and entry.sha256 == result["artifacts"][0]["sha256"]

    monkeypatch.setattr(exporter, "operator_gid", lambda: gid)
    wrong = remote.entry(
        dict(
            row, host="worker02", name=entry.name, size=entry.size, sha256=entry.sha256
        )
    )
    denied = remote.serve(remote.request([wrong]), allowed, gid, outbox=box)
    assert remote.response(denied, [wrong]) == {wrong.identity: "FAILED"}
    real_export = exporter.export
    monkeypatch.setattr(
        exporter,
        "export",
        lambda *args, **kwargs: real_export(*args, root=box, **kwargs),
    )
    args = ["--project", "demo", "--issue", "42", str(source)]
    assert exporter.main([*args, "--source-root", str(stage.parent)]) == 1
    assert not (box / "demo").exists()
    assert exporter.main(args) == 0
    assert "PUBLISHED" in capsys.readouterr().out
    assert (box / "demo/issue-42" / source.name).read_bytes() == source.read_bytes()
