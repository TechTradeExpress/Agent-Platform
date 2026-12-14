"""Build and verify offline, role-specific artifact tool distributions."""

import argparse
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
from pathlib import Path

FORMAT = "AP-ART-DIST/1"
LIMIT = 1024 * 1024
MANIFEST = "MANIFEST.json"
SOURCE = "src/agent_platform/"
WRAPPER = "tools/agent-platform-artifact-export"
BUILDER = "tools/artifact_distribution.py"
COMMON = (
    "__init__.py",
    "artifact_export.py",
    "artifact_files.py",
    "artifact_remote.py",
    "artifact_workspace.py",
)
CLIENT = COMMON + (
    "artifact_operator.py",
    "artifact_pending.py",
    "artifact_pending_state.py",
    "artifact_pull.py",
)
ROLES = ("workstation", "producer", "worker-export", "worker-discovery")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require_hex(value, length):
    if not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
        raise argparse.ArgumentTypeError(
            f"Expected a lowercase {length}-digit hexadecimal identity"
        )
    return value


def inventory(role):
    """Map destination to reviewed Git path and install mode."""
    if role.startswith("worker-"):
        discovery = role == "worker-discovery"
        suffix = "discover" if discovery else "export"
        runtime = "artifact-discovery-runtime" if discovery else "artifact-runtime"
        package = f"usr/local/lib/agent-platform-{runtime}/agent_platform"
        entries = {
            f"usr/local/libexec/agent-platform-artifact-{suffix}": (WRAPPER, 0o755)
        }
        modules = COMMON + ("artifact_pending.py",) if discovery else COMMON
    else:
        package = "agent_platform"
        entries = {"agent-artifact": (None, 0o755)}
        if role == "workstation":
            entries["agent-pull"] = (None, 0o755)
        else:
            entries["agent-export"] = (None, 0o755)
        modules = CLIENT
    entries.update({f"{package}/{name}": (SOURCE + name, 0o644) for name in modules})
    return entries


def launcher(role, name):
    module = {
        "agent-pull": "artifact_pull",
        "agent-artifact": "artifact_operator",
        "agent-export": "artifact_export",
    }[name]
    restriction = ""
    if role == "producer" and name == "agent-artifact":
        restriction = (
            'if sys.argv[1:2] != ["declare"]:\n'
            '    sys.exit("Usage: agent-artifact declare ...")\n'
        )
    return (
        "#!/usr/bin/python3 -ISB\n"
        "import runpy\n"
        "import sys\n"
        "from pathlib import Path\n\n"
        "if sys.version_info < (3, 12) or not "
        "(sys.flags.isolated and sys.flags.no_site):\n"
        '    sys.exit("Requires isolated Python 3.12 or newer")\n'
        + restriction
        + "sys.path.insert(0, str(Path(__file__).resolve().parent))\n"
        + f'runpy.run_module("agent_platform.{module}", run_name="__main__")\n'
    ).encode()


def git(*args, request=None):
    return subprocess.check_output(
        ["git", "--no-replace-objects", *args],
        input=request,
        env={
            **os.environ,
            "GIT_ALLOW_PROTOCOL": "",
            "GIT_NO_LAZY_FETCH": "1",
            "GIT_TERMINAL_PROMPT": "0",
        },
        timeout=15,
    )


def verified_object(oid, kind):
    size = int(git("cat-file", "-s", oid))
    if not 0 <= size <= LIMIT:
        raise ValueError(f"Git object exceeds size limit: {oid}")
    raw = git("cat-file", "--batch", request=f"{oid}\n".encode("ascii"))
    header, separator, body = raw.partition(b"\n")
    expected = f"{oid} {kind} {size}".encode("ascii")
    object_header = f"{kind} {size}\0".encode("ascii")
    if (
        not separator
        or header != expected
        or len(body) != size + 1
        or not body.endswith(b"\n")
        or hashlib.sha1(object_header + body[:-1]).hexdigest() != oid
    ):
        raise ValueError(f"Git {kind} object integrity mismatch: {oid}")
    return body[:-1]


def tree_entries(tree):
    data = verified_object(tree, "tree")
    entries = {}
    offset = 0
    while offset < len(data):
        end = data.find(b"\0", offset)
        if end == -1 or end + 21 > len(data):
            raise ValueError(f"Malformed Git tree: {tree}")
        mode, sep, name = data[offset:end].partition(b" ")
        if (
            not sep
            or mode not in {b"40000", b"100644", b"100755", b"120000", b"160000"}
            or not name
            or name in (b".", b"..")
            or b"/" in name
            or name in entries
        ):
            raise ValueError(f"Invalid or duplicate Git tree entry: {tree}")
        entries[name] = (mode, data[end + 1 : end + 21].hex())
        offset = end + 21
    return entries


def source_blob(tree, path, trees):
    *directories, leaf = path.encode("ascii").split(b"/")

    for directory in directories:
        if tree not in trees:
            trees[tree] = tree_entries(tree)
        mode, tree = trees[tree].get(directory, (None, None))
        if mode != b"40000":
            raise ValueError(f"Missing regular Git tree on source path: {path}")

    if tree not in trees:
        trees[tree] = tree_entries(tree)
    mode, oid = trees[tree].get(leaf, (None, None))
    if mode not in (b"100644", b"100755"):
        raise ValueError(f"Missing regular Git blob on source path: {path}")
    return verified_object(oid, "blob")


def manifest(role, commit, tree, payload):
    return {
        "format": FORMAT,
        "role": role,
        "commit": commit,
        "tree": tree,
        "files": [
            {
                "path": name,
                "mode": f"{mode:04o}",
                "size": len(data),
                "sha256": digest(data),
            }
            for name, (mode, data) in sorted(payload.items())
        ],
    }


def encode(role, commit, tree, payload):
    record = json.dumps(manifest(role, commit, tree, payload), sort_keys=True) + "\n"
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, (mode, data) in sorted(
            {**payload, MANIFEST: (0o644, record.encode())}.items()
        ):
            member = tarfile.TarInfo(name)
            member.size = len(data)
            member.mode = mode
            archive.addfile(member, io.BytesIO(data))
    result = output.getvalue()
    if len(result) > LIMIT:
        raise ValueError("Bundle exceeds size limit")
    return result


def build(role, commit, tree):
    commit_data = verified_object(commit, "commit")
    headers, separator, _ = commit_data.partition(b"\n\n")
    expected = f"tree {tree}".encode("ascii")
    first, *rest = headers.split(b"\n")
    if (
        not separator
        or first != expected
        or any(line.startswith(b"tree ") for line in rest)
    ):
        raise ValueError("Commit does not match the pinned tree")
    trees = {}
    if source_blob(tree, BUILDER, trees) != read_regular(Path(__file__)):
        raise ValueError("This builder differs from the reviewed source")
    payload = {
        name: (mode, source_blob(tree, path, trees) if path else launcher(role, name))
        for name, (path, mode) in inventory(role).items()
    }
    return encode(role, commit, tree, payload)


def verify(data, role, commit, tree, expected):
    if len(data) > LIMIT or digest(data) != expected:
        raise ValueError("Bundle size or independently pinned digest mismatch")
    allowed = inventory(role) | {MANIFEST: (None, 0o644)}
    contents = {}
    offset = 0
    while data[offset : offset + 512] != bytes(512):
        member = tarfile.TarInfo.frombuf(data[offset : offset + 512], "ascii", "strict")
        name = member.name
        if name not in allowed or name in contents:
            raise ValueError(f"Unexpected or duplicate archive path: {name!r}")
        mode = allowed[name][1]
        start = offset + 512
        end = start + member.size
        if (
            member.type != tarfile.REGTYPE
            or member.mode != mode
            or member.uid != 0
            or member.gid != 0
            or not 0 <= member.size <= LIMIT
            or end > len(data)
        ):
            raise ValueError(f"Invalid archive member: {name!r}")
        contents[name] = (mode, data[start:end])
        offset = (end + 511) // 512 * 512
    if contents.keys() != allowed.keys():
        raise ValueError("Incomplete bundle inventory")
    contents.pop(MANIFEST)
    if encode(role, commit, tree, contents) != data:
        raise ValueError("Noncanonical archive or incorrect manifest/version/identity")
    return contents


def trusted_directory(path, owners, mode=None):
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid not in owners
        or info.st_mode & 0o7022
        or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
    ):
        raise ValueError(f"Untrusted directory: {path}")


def absolute_path(path):
    if not path.is_absolute() or ".." in path.parts or path.anchor != "/":
        raise ValueError("Use an absolute path without parent traversal")
    return path


def verify_ancestors(path, owners):
    for directory in reversed((path, *path.parents)):
        trusted_directory(directory, owners)


def read_regular(path, *, owner=None, mode=None):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_size > LIMIT
            or info.st_mode & 0o7022
            or (owner is not None and info.st_uid != owner)
            or (mode is not None and stat.S_IMODE(info.st_mode) != mode)
        ):
            raise ValueError(f"Unsafe file: {path}")
        data = stream.read(LIMIT + 1)
        if len(data) != info.st_size:
            raise ValueError(f"File size changed during read: {path}")
        return data


def write_new(path, data, mode):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare(destination, payload):
    """Create review material only, under an existing private staging parent."""
    uid = os.geteuid()
    if uid == 0 or uid != os.getuid() or os.getegid() != os.getgid():
        raise ValueError("Preparation requires an unprivileged local identity")
    absolute_path(destination)
    verify_ancestors(destination.parent, {0, uid})
    trusted_directory(destination.parent, {uid}, 0o700)
    destination.mkdir(mode=0o700)
    directories = {destination}
    for name, (mode, data) in payload.items():
        path = destination / name
        current = destination
        for component in Path(name).parts[:-1]:
            current /= component
            if current not in directories:
                current.mkdir(mode=0o755)
                current.chmod(0o755)
                directories.add(current)
        write_new(path, data, mode)
    for directory in sorted(directories, key=lambda path: -len(path.parts)):
        sync_directory(directory)
    sync_directory(destination.parent)


def verify_installation(root, role, payload):
    """Check a quiescent installation against an independently pinned bundle."""
    absolute_path(root)
    worker = role.startswith("worker-")
    uid = 0 if worker else os.geteuid()
    verify_ancestors(root, {0, uid})
    if worker:
        module_dir = root / next(
            str(Path(name).parent) for name in payload if name.endswith("/__init__.py")
        )
        expected_dirs = {
            module_dir.parent: {"agent_platform"},
            module_dir: {Path(name).name for name in payload if name.endswith(".py")},
        }
    else:
        expected_dirs = {
            root: {"agent_platform"} | {name for name in payload if "/" not in name},
            root / "agent_platform": {
                Path(name).name
                for name in payload
                if name.startswith("agent_platform/")
            },
        }
    for directory, expected in expected_dirs.items():
        verify_ancestors(directory, {0, uid})
        trusted_directory(directory, {uid})
        if {path.name for path in directory.iterdir()} != expected:
            raise ValueError(
                f"Partial or unexpected installation inventory: {directory}"
            )
    for name, (mode, data) in payload.items():
        path = root / name
        verify_ancestors(path.parent, {0, uid})
        if read_regular(path, owner=uid, mode=mode) != data:
            raise ValueError(f"Installed file differs from pinned bundle: {path}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("build", "verify", "prepare", "verify-installed"):
        command = commands.add_parser(name)
        command.add_argument("role", choices=ROLES)
        command.add_argument("commit", type=lambda value: require_hex(value, 40))
        command.add_argument("tree", type=lambda value: require_hex(value, 40))
        command.add_argument("bundle", type=Path)
        if name != "build":
            command.add_argument("sha256", type=lambda value: require_hex(value, 64))
        if name in ("prepare", "verify-installed"):
            command.add_argument("directory", type=Path)
    args = parser.parse_args(argv)
    try:
        identity = (args.role, args.commit, args.tree)
        if args.command == "build":
            data = build(*identity)
            write_new(args.bundle, data, 0o600)
        else:
            data = read_regular(args.bundle, owner=os.geteuid())
            payload = verify(data, *identity, args.sha256)
            if args.command == "prepare":
                prepare(args.directory, payload)
            elif args.command == "verify-installed":
                verify_installation(args.directory, args.role, payload)
        print(f"{args.command}: {args.role} {args.commit} {args.tree} {digest(data)}")
        return 0
    except (OSError, ValueError, tarfile.TarError, subprocess.SubprocessError) as error:
        print(f"{args.command} blocked: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
