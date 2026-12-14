"""Offline distribution contract over synthetic source and install roots."""

import hashlib
import importlib.util
import io
import os
import subprocess
import tarfile
import tempfile
import zlib
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "tools/artifact_distribution.py"
spec = importlib.util.spec_from_file_location("artifact_distribution", SCRIPT)
dist = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dist)
COMMIT = "a" * 40
TREE = "b" * 40


def payload(role):
    return {
        name: (mode, b"# synthetic module\n")
        for name, (_, mode) in dist.inventory(role).items()
    }


def sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def pinned_source(tmp_path, monkeypatch):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path).strip().decode()

    git("init", "--quiet")
    for role in dist.ROLES:
        for path, _ in dist.inventory(role).values():
            if path:
                source = tmp_path / path
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text(f"# {path}\n")
    (tmp_path / dist.BUILDER).parent.mkdir(exist_ok=True)
    (tmp_path / dist.BUILDER).write_bytes(SCRIPT.read_bytes())
    git("add", ".")
    git(
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "--quiet",
        "-m",
        "Fixture",
    )
    monkeypatch.chdir(tmp_path)
    return git("rev-parse", "HEAD"), git("rev-parse", "HEAD^{tree}")


@pytest.mark.parametrize("role", dist.ROLES)
def test_build_uses_pinned_objects(pinned_source, role):
    commit, tree = pinned_source
    first = dist.build(role, commit, tree)
    (Path(dist.SOURCE) / "artifact_export.py").write_text("mutable worktree")
    assert dist.build(role, commit, tree) == first
    verified = dist.verify(first, role, commit, tree, sha(first))
    assert verified.keys() == dist.inventory(role).keys()
    assert all(b"mutable worktree" not in data for _, data in verified.values())
    with pytest.raises(ValueError, match="pinned tree"):
        dist.build(role, commit, TREE)


@pytest.mark.parametrize(
    ("target", "damage"),
    [
        ("module", "misaddressed"),
        ("builder", "misaddressed"),
        ("root tree", "misaddressed"),
        ("nested tree", "misaddressed"),
        ("commit", "misaddressed"),
        ("module", "corrupt"),
        ("nested tree", "corrupt"),
        ("commit", "corrupt"),
    ],
)
def test_build_rejects_bad_loose_objects(pinned_source, target, damage, capsys):
    commit, tree = pinned_source
    role = "worker-export"
    oid, kind = {
        "module": (f"{tree}:src/agent_platform/artifact_export.py", "blob"),
        "builder": (f"{tree}:{dist.BUILDER}", "blob"),
        "root tree": (tree, "tree"),
        "nested tree": (f"{tree}:src/agent_platform", "tree"),
        "commit": (commit, "commit"),
    }[target]
    oid = subprocess.check_output(["git", "rev-parse", oid], text=True).strip()
    loose = Path(".git/objects") / oid[:2] / oid[2:]
    original = zlib.decompress(loose.read_bytes()).split(b"\0", 1)[1]
    loose.unlink()
    if damage == "misaddressed":
        if kind == "tree":
            # Keep the tree syntax and all reviewed entries intact.
            changed = original + b"100644 z-extra\0" + bytes.fromhex("1" * 40)
        else:
            changed = original + b"\nchanged object bytes\n"
        header = f"{kind} {len(changed)}\0".encode()
        loose.write_bytes(zlib.compress(header + changed))
    else:
        loose.write_bytes(b"not a Git object")

    bundle = Path("blocked.tar")
    assert dist.main(["build", role, commit, tree, str(bundle)]) == 1
    assert not bundle.exists()
    if damage == "misaddressed":
        assert f"Git {kind} object integrity mismatch" in capsys.readouterr().err


@pytest.mark.skipif(
    os.getuid() == 0, reason="prepare requires a local unprivileged user"
)
def test_prepare_rejects_real_sticky_ancestry_before_mutation():
    with tempfile.TemporaryDirectory(dir="/tmp") as private:
        candidate = Path(private) / "candidate"
        assert Path("/tmp").stat().st_mode & 0o1000
        files = payload("workstation")
        with pytest.raises(ValueError, match="Untrusted directory") as prepare_error:
            dist.prepare(candidate, files)
        with pytest.raises(ValueError, match="Untrusted directory") as verify_error:
            dist.verify_installation(candidate, "workstation", files)
        assert str(prepare_error.value) == str(verify_error.value)
        assert not candidate.exists()


@pytest.mark.parametrize(
    "change",
    [
        "path",
        "duplicate",
        "link",
        "hardlink",
        "fifo",
        "mode",
        "owner",
        "missing",
        "version",
    ],
)
def test_rejects_malformed_inventory_even_with_matching_digest(change):
    role = "worker-export"
    original = dist.encode(role, COMMIT, TREE, payload(role))
    buffer = io.BytesIO()
    with (
        tarfile.open(fileobj=io.BytesIO(original), mode="r:") as source,
        tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as target,
    ):
        for index, member in enumerate(source):
            data = source.extractfile(member).read()
            if index == 1:
                if change == "path":
                    member.name = "../escape"
                elif change == "link":
                    member.type = tarfile.SYMTYPE
                elif change == "hardlink":
                    member.type = tarfile.LNKTYPE
                elif change == "fifo":
                    member.type = tarfile.FIFOTYPE
                elif change == "mode":
                    member.mode = 0o777
                elif change == "owner":
                    member.uid = 99
                elif change == "missing":
                    continue
                elif change == "duplicate":
                    target.addfile(member, io.BytesIO(data))
            if member.name == dist.MANIFEST and change == "version":
                data = data.replace(b"AP-ART-DIST/1", b"AP-ART-DIST/9")
            target.addfile(member, io.BytesIO(data))
    with pytest.raises(ValueError):
        dist.verify(buffer.getvalue(), role, COMMIT, TREE, sha(buffer.getvalue()))


def test_rejects_wrong_pins_and_trailing_content():
    role = "worker-discovery"
    data = dist.encode(role, COMMIT, TREE, payload(role))
    with pytest.raises(ValueError, match="digest"):
        dist.verify(data, role, COMMIT, TREE, "0" * 64)
    with pytest.raises(ValueError, match="identity"):
        dist.verify(data, role, "c" * 40, TREE, sha(data))
    with pytest.raises(ValueError):
        dist.verify(data, "worker-export", COMMIT, TREE, sha(data))
    appended = data + b"hidden"
    with pytest.raises(ValueError, match="Noncanonical"):
        dist.verify(appended, role, COMMIT, TREE, sha(appended))


@pytest.fixture
def synthetic_ancestry(tmp_path, monkeypatch):
    # The sandbox can project a writable host root. Model the ancestry above
    # pytest's temporary directories without weakening checks inside the fixture.
    original = dist.trusted_directory

    def trusted(path, owners, mode=None):
        if path not in tmp_path.parents:
            original(path, owners, mode)

    monkeypatch.setattr(dist, "trusted_directory", trusted)


@pytest.mark.skipif(
    os.getuid() == 0, reason="prepare requires a local unprivileged user"
)
def test_conflicting_candidate_preserved_after_partial_write(
    tmp_path, monkeypatch, synthetic_ancestry
):
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    destination = parent / "candidate"
    state = parent / "managed-state"
    state.write_bytes(b"preserved")
    policy = parent / "policy"
    policy.write_bytes(b"preserved")

    def fail(*args):
        raise OSError("simulated write failure")

    with monkeypatch.context() as patch:
        patch.setattr(dist, "write_new", fail)
        with pytest.raises(OSError, match="simulated"):
            dist.prepare(destination, payload("worker-discovery"))
    assert destination.is_dir()
    with pytest.raises(FileExistsError):
        dist.prepare(destination, payload("worker-export"))
    assert state.read_bytes() == policy.read_bytes() == b"preserved"
    fresh = parent / "fresh"
    files = payload("worker-discovery")
    dist.prepare(fresh, files)
    assert {
        str(p.relative_to(fresh)) for p in fresh.rglob("*") if p.is_file()
    } == files.keys()
    assert all((fresh / name).read_bytes() == data for name, (_, data) in files.items())


def test_regular_file_checks(tmp_path):
    original = tmp_path / "original"
    original.write_bytes(b"payload")
    original.chmod(0o644)
    assert dist.read_regular(original, owner=os.geteuid(), mode=0o644) == b"payload"
    with pytest.raises(ValueError, match="Unsafe file"):
        dist.read_regular(original, owner=os.geteuid() + 1)
    original.chmod(0o666)
    with pytest.raises(ValueError, match="Unsafe file"):
        dist.read_regular(original)
    original.chmod(0o644)
    link = tmp_path / "link"
    link.symlink_to(original)
    with pytest.raises(OSError):
        dist.read_regular(link)
    os.link(original, tmp_path / "hardlink")
    with pytest.raises(ValueError, match="Unsafe file"):
        dist.read_regular(original)
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="Unsafe file"):
        dist.read_regular(fifo)


def test_workspace_module_and_local_export_launcher_inventories():
    for role in dist.ROLES:
        entries = dist.inventory(role)
        assert [name for name in entries if name.endswith("/artifact_workspace.py")]
        assert ("agent-export" in entries) == (role == "producer")
    launcher = dist.launcher("producer", "agent-export")
    assert b'"agent_platform.artifact_export"' in launcher
    assert b'"declare"' not in launcher
    assert b'"declare"' in dist.launcher("producer", "agent-artifact")


@pytest.mark.skipif(
    os.getuid() == 0, reason="prepare requires a local unprivileged user"
)
def test_verify_client_installation(tmp_path, synthetic_ancestry):
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    install = parent / "client"
    old = payload("workstation")
    dist.prepare(install, old)
    dist.verify_installation(install, "workstation", old)
    changed = {**old, "agent-pull": (0o755, b"# newer bytes")}
    with pytest.raises(ValueError, match="differs"):
        dist.verify_installation(install, "workstation", changed)
    assert (install / "agent-pull").read_bytes() == old["agent-pull"][1]
    (install / "agent_platform" / "__init__.py").unlink()
    with pytest.raises(ValueError, match="Partial"):
        dist.verify_installation(install, "workstation", old)


@pytest.mark.skipif(
    os.getuid() == 0, reason="prepare requires a local unprivileged user"
)
def test_staged_worker_cannot_pass_activation_verification(
    tmp_path, synthetic_ancestry
):
    parent = tmp_path / "private"
    parent.mkdir(mode=0o700)
    install = parent / "worker"
    files = payload("worker-export")
    dist.prepare(install, files)
    with pytest.raises(ValueError, match="Untrusted directory"):
        dist.verify_installation(install, "worker-export", files)
