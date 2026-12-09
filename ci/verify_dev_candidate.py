#!/usr/bin/env python3
"""Verify the closed DEV-01 artifact and the maintainer's explicit identity pins."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def verify(root, source, tree, checksum_digest=None):
    if not all(re.fullmatch(r"[a-f0-9]{40}", value) for value in (source, tree)):
        raise ValueError("invalid source or tree pin")
    sums = root / "SHA256SUMS"
    files = list(root.iterdir())
    if not all(not path.is_symlink() and path.is_file() for path in files):
        raise ValueError("candidate contains a non-file")
    names = {path.name for path in files}
    if checksum_digest and digest(sums) != checksum_digest:
        raise ValueError("candidate checksum manifest does not match approval")
    roles = ("agent-platform-control", "agent-platform-worker")
    expected = {"SHA256SUMS"}
    lines = []
    versions = set()
    for role in roles:
        metadata = role + ".provenance.json"
        value = json.loads((root / metadata).read_text())
        version = value["debian_version"]
        if not re.fullmatch(rf"0\.1\.0-10~dev[1-9][0-9]*\+git{source}", version):
            raise ValueError("unexpected development version")
        filename_version = version.replace("~", "-").replace("+", "-")
        filename = f"{role}_{filename_version}_amd64.deb"
        package = root / filename
        if (
            value["package"] != role
            or value["source_commit"] != source
            or value["source_tree"] != tree
            or value["artifact"] != filename
            or value["build_kind"] != "candidate"
            or value["ci_only"] is not False
            or value["release_authorized"] is not False
            or value["sha256"] != digest(package)
            or value["size"] != package.stat().st_size
        ):
            raise ValueError("invalid candidate provenance")
        for field, expected_value in (
            ("Package", role),
            ("Architecture", "amd64"),
            ("Version", version),
        ):
            actual = subprocess.check_output(
                ["dpkg-deb", "-f", str(package), field],
                text=True,
                timeout=10,
            ).strip()
            if actual != expected_value:
                raise ValueError("candidate package identity mismatch")
        expected.update((filename, metadata))
        lines.append(f"{value['sha256']}  {filename}\n")
        versions.add(version)
    lines.extend(
        f"{digest(root / role)}  {role}\n"
        for role in (
            "agent-platform-control.provenance.json",
            "agent-platform-worker.provenance.json",
        )
    )
    if names != expected or len(versions) != 1 or sums.read_text() != "".join(lines):
        raise ValueError("candidate inventory or checksum manifest mismatch")
    (version,) = versions
    return version


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("source")
    parser.add_argument("tree")
    parser.add_argument("--checksum-digest")
    args = parser.parse_args()
    print(
        verify(args.directory.resolve(), args.source, args.tree, args.checksum_digest)
    )


if __name__ == "__main__":
    main()
