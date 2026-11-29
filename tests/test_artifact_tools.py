"""Artifact protocol and fake-SSH integration, without worker or host access."""

import hashlib
import io
import json
import os
import stat
import subprocess
import sys

import pytest

from agent_platform import artifact_export, artifact_files, artifact_pull


def source_pair(root, name="summary.md", data=b"report"):
    root.mkdir(exist_ok=True)
    artifact = root / name
    artifact.write_bytes(data)
    artifact.with_suffix(artifact.suffix + ".sha256").write_text(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
    )
    return artifact


@pytest.fixture
def setup(tmp_path):
    src = tmp_path / "staging"
    box = tmp_path / "outbox"
    box.mkdir()
    box.chmod(0o2750)
    return src, box


def export(source, root, **kwargs):
    return artifact_export.export(
        source,
        "demo",
        "issue-207",
        root=root,
        source_root=source.parent,
        gid=root.stat().st_gid,
        **kwargs,
    )


def test_export_replay_modes_and_conflict(setup):
    src, box = setup
    source = source_pair(src)
    dest, _, _, created = export(source, box)
    assert created and source.read_bytes() == b"report"
    assert not export(source, box)[-1]
    assert stat.S_IMODE(dest.parent.stat().st_mode) == 0o2750
    assert stat.S_IMODE(dest.parent.parent.stat().st_mode) == 0o2750
    for leaf in (dest, dest.with_suffix(".md.sha256")):
        assert leaf.stat().st_nlink == 1
        assert leaf.stat().st_gid == box.stat().st_gid
        assert stat.S_IMODE(leaf.stat().st_mode) == 0o640
    source_pair(src, data=b"replacement")
    with pytest.raises(FileExistsError):
        export(source, box)
    assert dest.read_bytes() == b"report"
    assert source.read_bytes() == b"replacement"


@pytest.mark.parametrize(
    "case", ["missing", "bad", "wrong", "symlink", "hardlink", "fifo"]
)
def test_export_rejects_unsafe_source(setup, case):
    src, box = setup
    source = source_pair(src)
    side = source.with_suffix(".md.sha256")
    if case == "missing":
        side.unlink()
    elif case == "bad":
        side.write_text(f"{'0' * 64}  ../summary.md\n")
    elif case == "wrong":
        side.write_text(f"{'0' * 64}  summary.md\n")
    else:
        source.rename(src / "other")
        if case == "symlink":
            source.symlink_to(src / "other")
        elif case == "hardlink":
            os.link(src / "other", source)
        else:
            os.mkfifo(source)
    with pytest.raises((OSError, ValueError)):
        export(source, box)
    assert not (box / "demo").exists()


def test_export_root_and_limits(setup, tmp_path):
    src, box = setup
    source = source_pair(src)
    with pytest.raises(ValueError):
        export(source, box, limit=2)
    with pytest.raises(ValueError):
        artifact_export.export(
            source,
            "demo",
            "issue-207",
            root=box,
            source_root=tmp_path / "other",
            gid=box.stat().st_gid,
        )
    (box / "demo").symlink_to(src)
    with pytest.raises(OSError):
        export(source, box)
    assert source.is_file()


def test_export_partial_and_hardlinked_destination(setup):
    src, box = setup
    source = source_pair(src)
    dest, *_ = export(source, box)
    side = dest.with_suffix(".md.sha256")
    side.unlink()
    with pytest.raises(FileExistsError):
        export(source, box)
    assert dest.read_bytes() == b"report"
    dest.unlink()
    dest, *_ = export(source, box)
    os.link(dest, box / "extra")
    with pytest.raises(ValueError):
        export(source, box)


def test_export_cli_compatibility(setup, monkeypatch, capsys):
    src, box = setup
    source = source_pair(src)
    gid = box.stat().st_gid
    real_export = artifact_export.export
    monkeypatch.setattr(artifact_export, "SOURCE_ROOT", src)
    monkeypatch.setattr(
        artifact_export.pwd,
        "getpwuid",
        lambda uid: type(
            "User",
            (),
            {"pw_name": "agentdev"},
        )(),
    )
    monkeypatch.setattr(
        artifact_export.grp,
        "getgrnam",
        lambda name: type(
            "Group",
            (),
            {"gr_gid": gid},
        )(),
    )
    monkeypatch.setattr(
        artifact_export,
        "export",
        lambda *a, **kw: real_export(*a, root=box, **kw),
    )
    if os.getuid() == 0:
        pytest.skip("operator identity must be unprivileged")
    args = ["--project", "demo", "--issue", "207", str(source)]
    assert artifact_export.main(args) == 0
    assert "PUBLISHED\n" in capsys.readouterr().out
    assert artifact_export.main(args) == 0
    assert "ALREADY_PUBLISHED\n" in capsys.readouterr().out


@pytest.fixture
def fake_ssh(tmp_path, monkeypatch):
    binary = tmp_path / "ssh"
    binary.write_text(
        f"#!{sys.executable}\n"
        "import os, pathlib, shlex, subprocess, sys\n"
        "host = sys.argv[-2].split('@', 1)[1]\n"
        "if host == os.getenv('FAKE_FAIL'): sys.exit(1)\n"
        "assert 'StrictHostKeyChecking=yes' in sys.argv and '-T' in sys.argv\n"
        "args = shlex.split(sys.argv[-1])\n"
        "assert args[:4] == ['python3', '-I', '-S', '-c']\n"
        "root = str(pathlib.Path(os.environ['FAKE_HOSTS']) / host)\n"
        "args[4] = args[4].replace(repr(args[5]), repr(root)).replace(\n"
        "    chr(34) + args[5] + chr(34), repr(root))\n"
        "args[5] = root\n"
        "assert args[6] in ('get', 'list')\n"
        "sys.exit(subprocess.call([sys.executable, *args[1:]]))\n"
    )
    binary.chmod(0o700)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    monkeypatch.setenv("FAKE_HOSTS", str(tmp_path))
    hosts = tmp_path / "hosts.conf"
    hosts.write_text("lab-a # first\nlab-b\n")
    archive = tmp_path / "archive"
    for i, host in enumerate(("lab-a", "lab-b"), start=1):
        worker = tmp_path / host
        worker.mkdir()
        worker.chmod(0o2750)
        out, *_ = export(source_pair(tmp_path / "stage", data=host.encode()), worker)
        os.utime(out, ns=(i, i))
    args = ["--hosts-file", str(hosts), "--archive-dir", str(archive)]
    return args, archive


def test_multi_host_export_pull(fake_ssh, capsys):
    args, archive = fake_ssh
    filters = ["--project", "demo", "--issue", "207", "--file", "summary.md"]
    assert artifact_pull.main(args + filters + ["--list"]) == 0
    listing = capsys.readouterr().out
    assert listing.splitlines()[0].startswith("lab-b\t")
    assert "\nlab-a\t" in listing and not archive.exists()
    assert artifact_pull.main(args + filters + ["--latest"]) == 0
    task = archive / "demo/issue-207"
    assert (task / "lab-b/summary.md").read_bytes() == b"lab-b"
    assert not (task / "lab-a").exists()
    assert artifact_pull.main(args + filters + ["all", "--all"]) == 0
    assert (task / "lab-a/summary.md").read_bytes() == b"lab-a"
    assert "Już pobrano, SHA256 OK" in capsys.readouterr().out
    assert artifact_pull.main(args + filters + ["--all", "lab-a"]) == 0


def test_host_failure_keeps_partial_status(fake_ssh, capsys, monkeypatch):
    args, archive = fake_ssh
    monkeypatch.setenv("FAKE_FAIL", "lab-b")
    assert artifact_pull.main(args + ["--latest"]) == 1
    assert not archive.exists()
    assert artifact_pull.main(args + ["--all"]) == 1
    assert (archive / "demo/issue-207/lab-a/summary.md").read_bytes() == b"lab-a"
    assert "Błąd hosta lab-b" in capsys.readouterr().err


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "partial", "wrong", "parent"])
def test_pull_local_conflicts(fake_ssh, tmp_path, kind):
    args, archive = fake_ssh
    outsider = tmp_path / "outside"
    outsider.mkdir()
    root = archive / "demo/issue-207/lab-a"
    root.mkdir(parents=True, mode=0o700)
    for parent in root.parents:
        if parent == tmp_path:
            break
        parent.chmod(0o700)
    dest = root / "summary.md"
    side = root / "summary.md.sha256"
    other = outsider / "summary.md"
    other.write_bytes(b"lab-a")
    other.chmod(0o600)
    if kind == "parent":
        root.rmdir()
        root.symlink_to(outsider, target_is_directory=True)
    elif kind == "symlink":
        dest.symlink_to(other)
    elif kind == "hardlink":
        os.link(other, dest)
    else:
        dest.write_bytes(b"wrong")
        dest.chmod(0o600)
    if kind not in {"parent", "partial"}:
        side.write_text(f"{hashlib.sha256(b'lab-a').hexdigest()}  summary.md\n")
        side.chmod(0o600)
    assert artifact_pull.main(args + ["lab-a"]) == 1
    assert other.read_bytes() == b"lab-a"
    assert not list(archive.rglob(".agent-artifact-*"))


@pytest.mark.parametrize(
    "kind", ["bad-checksum", "wrong-digest", "missing", "hardlink"]
)
def test_pull_bad_remote_pairs(fake_ssh, tmp_path, kind):
    args, archive = fake_ssh
    remote = tmp_path / "lab-a/demo/issue-207/summary.md"
    side = remote.with_suffix(".md.sha256")
    if kind == "bad-checksum":
        side.write_text(f"{'0' * 64}  ../../summary.md\n")
    elif kind == "wrong-digest":
        remote.write_bytes(b"wrong")
    elif kind == "missing":
        side.unlink()
    else:
        os.link(remote, tmp_path / "extra")
    assert artifact_pull.main(args + ["lab-a"]) == 1
    assert not list(archive.rglob("summary.md*"))
    assert not list(archive.rglob(".agent-artifact-*"))


def test_reject_injection_and_inventory_traversal(fake_ssh, monkeypatch, tmp_path):
    args, _ = fake_ssh
    assert artifact_pull.main(args + ["lab-a;echo injected"]) == 1
    with pytest.raises(SystemExit, match="2"):
        artifact_pull.main(args + ["--file", "../summary.md"])
    with pytest.raises(ValueError):
        artifact_pull.ssh("-oProxyCommand=bad", "list")
    hosts = tmp_path / "hosts.conf"
    hosts.write_text("lab-a;echo injected\n")
    assert artifact_pull.main(args) == 1

    def fake_output(argv, output, limit, timeout):
        output.write(json.dumps([["demo", "../../other", "summary.md", 0, 5]]).encode())

    monkeypatch.setattr(artifact_pull, "transfer", fake_output)
    with pytest.raises(ValueError):
        artifact_pull.inventory("lab-a", "", "")


def test_transfer_bounds_and_timeout():
    with pytest.raises(ValueError):
        artifact_pull.transfer(
            [sys.executable, "-c", "print('too much')"], io.BytesIO(), 1, 3
        )
    with pytest.raises(subprocess.TimeoutExpired):
        artifact_pull.transfer(
            [sys.executable, "-c", "import time; time.sleep(5)"], io.BytesIO(), 10, 0.1
        )


def test_partial_transfer_cleans_temporary_files(fake_ssh, monkeypatch):
    args, archive = fake_ssh
    original = artifact_pull.transfer

    def interrupted(argv, output, limit, timeout):
        if limit == 5:
            output.write(b"la")
            raise subprocess.TimeoutExpired("ssh", timeout)
        original(argv, output, limit, timeout)

    monkeypatch.setattr(artifact_pull, "transfer", interrupted)
    assert artifact_pull.main(args + ["lab-a"]) == 1
    assert not list(archive.rglob("summary.md*"))
    assert not list(archive.rglob(".agent-artifact-*"))


def test_versions(capsys):
    for main, name in (
        (artifact_export.main, "agent-export 0.1.0+art03"),
        (artifact_pull.main, "agent-pull 0.1+art03"),
    ):
        with pytest.raises(SystemExit, match="0"):
            main(["--version"])
        assert capsys.readouterr().out == name + "\n"


def test_sidecar_exact_basename():
    valid = b"A" * 64 + b" *summary.md"
    assert artifact_files.parse_checksum(valid, "summary.md") == "a" * 64
    with pytest.raises(ValueError):
        artifact_files.parse_checksum(valid + b"\n" + valid, "summary.md")


def test_task_archive_is_opaque(fake_ssh, tmp_path):
    args, archive = fake_ssh
    box = tmp_path / "lab-a"
    source = source_pair(
        tmp_path / "stage",
        name="review.tar.gz",
        data=b"opaque archive bytes",
    )
    published, *_ = artifact_export.export(
        source,
        "demo",
        "task-sample",
        root=box,
        source_root=source.parent,
        gid=box.stat().st_gid,
    )
    assert (
        artifact_pull.main(
            args + ["lab-a", "--task", "task-sample", "--file", source.name, "--all"]
        )
        == 0
    )
    pulled = archive / "demo/task-sample/lab-a/review.tar.gz"
    assert pulled.read_bytes() == source.read_bytes() == published.read_bytes()
    assert {p.name for p in pulled.parent.iterdir()} == {
        "review.tar.gz",
        "review.tar.gz.sha256",
    }


def test_inventory_scan_budget(fake_ssh, monkeypatch):
    args, archive = fake_ssh
    monkeypatch.setattr(artifact_pull, "MAX_SCAN", 1)
    assert artifact_pull.main(args + ["lab-a", "--list"]) == 1
    assert not archive.exists()


def test_remote_symlink_pair_is_rejected(fake_ssh, tmp_path):
    args, archive = fake_ssh
    remote = tmp_path / "lab-a/demo/issue-207/summary.md"
    outsider = tmp_path / "unrelated"
    outsider.write_bytes(remote.read_bytes())
    remote.unlink()
    remote.symlink_to(outsider)
    assert artifact_pull.main(args + ["lab-a"]) == 1
    assert not archive.exists()


def test_new_payloads_share_budget(fake_ssh, monkeypatch):
    args, archive = fake_ssh
    monkeypatch.setattr(artifact_pull, "MAX_TOTAL_BYTES", 9)
    assert artifact_pull.main(args + ["--all"]) == 1
    assert (archive / "demo/issue-207/lab-b/summary.md").read_bytes() == b"lab-b"
    assert not (archive / "demo/issue-207/lab-a/summary.md").exists()
    assert not list(archive.rglob(".agent-artifact-*"))


def test_incremental_pull_budget(fake_ssh, monkeypatch, tmp_path):
    args, archive = fake_ssh
    assert artifact_pull.main(args + ["--all"]) == 0
    monkeypatch.setattr(artifact_pull, "MAX_TOTAL_BYTES", 1)
    assert artifact_pull.main(args + ["--all"]) == 0
    box = tmp_path / "lab-a"
    export(source_pair(tmp_path / "stage", "new.md", b"x"), box)
    assert artifact_pull.main(args + ["--all"]) == 0
    assert (archive / "demo/issue-207/lab-a/new.md").read_bytes() == b"x"


def test_corrupt_replay_and_partial_host_stay_visible(fake_ssh, monkeypatch, capsys):
    args, archive = fake_ssh
    assert artifact_pull.main(args + ["--all"]) == 0
    dest = archive / "demo/issue-207/lab-a/summary.md"
    dest.write_bytes(b"wrong")
    monkeypatch.setattr(artifact_pull, "MAX_TOTAL_BYTES", 0)
    monkeypatch.setenv("FAKE_FAIL", "lab-b")
    assert artifact_pull.main(args + ["--all"]) == 1
    err = capsys.readouterr().err
    assert "Błąd hosta lab-b" in err
    assert "Błąd lab-a:demo/issue-207/summary.md" in err
    assert dest.read_bytes() == b"wrong"


def test_failed_payload_attempt_retains_reservation(fake_ssh, monkeypatch):
    args, archive = fake_ssh
    monkeypatch.setattr(artifact_pull, "MAX_TOTAL_BYTES", 5)
    transfer = artifact_pull.transfer
    attempted = []

    def interrupted(argv, output, limit, timeout):
        if limit == 5:
            attempted.append(argv[-2])
            output.write(b"la")
            raise subprocess.TimeoutExpired("ssh", timeout)
        transfer(argv, output, limit, timeout)

    monkeypatch.setattr(artifact_pull, "transfer", interrupted)
    assert artifact_pull.main(args + ["--all"]) == 1
    assert attempted == ["devops@lab-b"]
    assert not list(archive.rglob("summary.md"))
    assert not list(archive.rglob(".agent-artifact-*"))
