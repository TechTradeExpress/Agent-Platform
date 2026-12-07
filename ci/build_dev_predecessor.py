#!/usr/bin/env python3
"""Build DEV-01's reviewed revision 9 predecessor with its original recipe."""

import hashlib
import importlib.util
import subprocess
import sys
from pathlib import Path

commit, root = sys.argv[1], Path(sys.argv[2])
source = root / "predecessor-source"
spec = importlib.util.spec_from_file_location(
    "predecessor", source / "packaging/build_deb.py"
)
builder = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(builder)
epoch = int(subprocess.check_output(["git", "show", "-s", "--format=%ct", commit]))
tree = subprocess.check_output(
    ["git", "rev-parse", commit + "^{tree}"], text=True
).strip()
if (
    commit != "7b5f0506998341bd3b2bf8524d6240a78033fa23"
    or tree != "fdb1218e0bc15fbfe0b63656c9bf42eaabeb0cc4"
):
    raise SystemExit("DEV-01 predecessor identity mismatch")
archives = builder.build(
    source, root / "predecessor", 9, commit, epoch, source_tree=tree, candidate=True
)

with archives["worker"].open("rb") as file:
    digest = hashlib.file_digest(file, "sha256").hexdigest()
    if digest != "13477bf9782aa4899440b9c98dedfbfda6f64f06b650315685c346d157e8f292":
        raise SystemExit("DEV-01 predecessor archive digest mismatch")
