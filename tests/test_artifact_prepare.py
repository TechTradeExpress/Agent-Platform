import json
import os
import stat
from dataclasses import replace
from types import SimpleNamespace

import pytest

from agent_platform import artifact_export as exporter
from agent_platform import artifact_operator as operator
from agent_platform import artifact_pending_state as state
from agent_platform import artifact_prepare as preparation
from agent_platform import artifact_remote as remote
from agent_platform import artifact_workspace as workspace

pytestmark = pytest.mark.skipif(
    os.getuid() == 0, reason="producer must be unprivileged"
)


@pytest.fixture
def lab(tmp_path, monkeypatch, request):
    monkeypatch.setattr(exporter, "SOURCE_ROOT", tmp_path)
    cfg, admin = tmp_path / "cfg", tmp_path / "admin"
    if getattr(request, "param", False):
        layout = workspace.Workspace(tmp_path / "data")
        monkeypatch.setattr(workspace, "DATA", tmp_path)
        monkeypatch.setattr(workspace, "load", lambda: layout)
        checkout, staging, worktrees = layout.project_roots("demo")
    else:
        checkout, staging, worktrees = (
            tmp_path / name for name in ("repo", "staging", "worktrees")
        )
    for path in (checkout, staging, worktrees, cfg, admin):
        path.mkdir(mode=0o700, parents=True)
    git = preparation.git
    git(checkout, "init")
    git(checkout, "remote", "add", "origin", "https://github.com/Test/Demo.git")
    (checkout / ".gitignore").write_text("ignored\n")
    git(checkout, "add", ".gitignore")
    git(
        checkout,
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "baseline",
    )
    commit, tree = (
        git(checkout, "rev-parse", "HEAD", "HEAD^{tree}").decode().splitlines()
    )
    current = admin / preparation.POLICY_NAME
    old_row = dict(
        host="lab",
        project="demo",
        task="issue-1",
        staging_root=str(staging / "issue-1"),
    )
    prior = b"  " + remote.encode("tasks", [old_row]) + b"\n"
    current.write_bytes(prior)
    current.chmod(0o640)
    (cfg / state.MODE).write_bytes(state.MANAGED)
    (cfg / state.STATE).write_bytes(remote.encode("entries", []))
    for leaf in (state.MODE, state.STATE):
        (cfg / leaf).chmod(0o600)
    config = preparation.Configuration(
        "lab",
        "lab.example",
        "demo",
        "Test/Demo",
        str(checkout),
        str(staging),
        str(worktrees),
    )

    def run(**overrides):
        args = dict(
            alias="lab",
            project="demo",
            task="issue-42",
            commit=commit,
            tree=tree,
            anchor=tmp_path,
            hostname=lambda: "lab.example",
        )
        args.update(overrides)
        return preparation.coordinate(
            args.pop("config", config), cfg, current.read_bytes, **args
        )

    def activate(preview, **overrides):
        args = dict(
            approval=preview["plan_sha256"],
            verified_quiescent_preparation=True,
            anchor=tmp_path,
        )
        args.update(overrides)
        with preparation.trusted_directory(admin, {os.getuid()}, anchor=tmp_path) as fd:
            return preparation.activate(fd, preview["plan"], **args)

    return SimpleNamespace(
        run=run,
        activate=activate,
        config=config,
        prior=prior,
        current=current,
        old_row=old_row,
        staging=staging / "issue-42",
        worktree=worktrees / "issue-42",
        cfg=cfg,
        admin=admin,
    )


@pytest.mark.parametrize("lab", [False, True], indirect=True)
def test_review_prepare_activate_declare_and_verify(lab):
    preview = lab.run()
    assert lab.run() == preview
    assert not preview["prepared"] and not preview["enrolled"]
    assert not lab.staging.exists() and not lab.worktree.exists()
    with pytest.raises(FileNotFoundError):
        lab.activate(preview)
    assert list(lab.admin.iterdir()) == [lab.current]
    with pytest.raises(ValueError, match="not enrolled"):
        lab.run(action="ready")
    prepared = lab.run(
        action="prepare", approval=preview["plan_sha256"], quiescent=True
    )
    assert prepared["plan"] == preview["plan"]
    assert prepared["prepared"] and not prepared["enrolled"]
    assert lab.current.read_bytes() == lab.prior
    with pytest.raises(ValueError, match="not enrolled"):
        lab.run(action="ready")
    transported = json.loads(json.dumps(prepared, sort_keys=True))
    assert tuple(transported["plan"]["mapping"]) != tuple(prepared["plan"]["mapping"])
    assert preparation.plan_digest(transported["plan"]) == prepared["plan_sha256"]
    assert lab.activate(transported) == "ENROLLED"
    assert (
        operator.sha(lab.current.read_bytes()) == preview["plan"]["new_policy_sha256"]
    )
    assert (
        lab.admin / f".art09-{prepared['plan_sha256']}.previous"
    ).read_bytes() == lab.prior
    assert remote.envelope(lab.current.read_bytes(), "tasks", remote.PLAN_COUNT) == [
        lab.old_row,
        prepared["plan"]["mapping"],
    ]
    assert lab.current.stat().st_mode & 0o777 == 0o640
    ready = lab.run(action="ready")
    assert ready["enrolled"] and ready["prepared"]
    inode = lab.current.stat().st_ino
    assert lab.activate(ready) == "ALREADY_ENROLLED"
    assert lab.current.stat().st_ino == inode
    with pytest.raises(ValueError, match="Stale"):
        lab.activate(prepared)
    report = b"review\n"
    (lab.staging / "review.md").write_bytes(report)
    (lab.staging / "review.md.sha256").write_text(
        f"{operator.sha(report)}  review.md\n"
    )
    args = SimpleNamespace(
        root=lab.staging, names=["review.md"], write=False, replace_sha256=None
    )
    declared = operator.declare(args)
    args.write = True
    assert operator.declare(args)["sha256"] == declared["sha256"]
    assert len(list(lab.staging.iterdir())) == 3


@pytest.mark.parametrize(
    "overrides",
    [
        {"alias": "other"},
        {"project": "other"},
        {"hostname": lambda: "other"},
        {"commit": "f" * 40},
        {"tree": "f" * 40},
        {"task": "issue-../42"},
    ],
)
def test_wrong_scope_or_baseline(lab, overrides):
    with pytest.raises(ValueError):
        lab.run(**overrides)
    assert lab.current.read_bytes() == lab.prior
    assert not lab.staging.exists() and not lab.worktree.exists()


def test_wrong_repository(lab):
    with pytest.raises(ValueError, match="repository"):
        lab.run(config=replace(lab.config, repository="Different/Demo"))


def test_stale_approval_does_not_prepare_or_activate(lab):
    preview = lab.run()
    with pytest.raises(ValueError, match="approval"):
        lab.activate(preview, approval="0" * 64)
    with pytest.raises(ValueError, match="attestation"):
        lab.activate(preview, verified_quiescent_preparation=False)
    lab.current.write_bytes(lab.prior + b"\n")
    with pytest.raises(ValueError, match="approval"):
        lab.run(action="prepare", approval=preview["plan_sha256"], quiescent=True)
    with pytest.raises(ValueError, match="Stale"):
        lab.activate(preview)
    assert not lab.staging.exists() and not lab.worktree.exists()
    assert list(lab.admin.iterdir()) == [lab.current]


def test_conflicting_mapping_and_capacity(lab):
    mapping = lab.run()["plan"]["mapping"]
    lab.current.write_bytes(
        remote.encode(
            "tasks", [dict(mapping, staging_root=str(lab.staging.parent / "other"))]
        )
    )
    with pytest.raises(ValueError, match="Conflicting"):
        lab.run()
    lab.current.write_bytes(
        remote.encode(
            "tasks",
            [
                dict(
                    mapping,
                    task=f"issue-{n}",
                    staging_root=str(lab.staging.parent / f"issue-{n}"),
                )
                for n in range(1000, 1000 + remote.PLAN_COUNT)
            ],
        )
    )
    with pytest.raises(ValueError):
        lab.run()
    assert not lab.staging.exists()


@pytest.mark.parametrize("kind", ["symlink", "unsafe-mode", "untrusted-owner"])
def test_unsafe_staging_parent(lab, kind, monkeypatch):
    parent = lab.staging.parent
    if kind == "symlink":
        target = parent.with_name("target")
        parent.rename(target)
        parent.symlink_to(target, target_is_directory=True)
    elif kind == "unsafe-mode":
        parent.chmod(0o777)
    else:
        directory = preparation.trusted_directory

        def fake(path, owners, *, anchor):
            if path == parent:
                owners = {-1}
            return directory(path, owners, anchor=anchor)

        monkeypatch.setattr(preparation, "trusted_directory", fake)
    with pytest.raises((OSError, ValueError)):
        lab.run()
    assert not lab.worktree.exists()


def test_candidate_mapping_order_leaves_existing_rows_and_enrollment_exact(lab):
    mapping = lab.run()["plan"]["mapping"]
    old = dict(reversed(list(lab.old_row.items())))
    prior = remote.encode("tasks", [old])
    expected = remote.encode("tasks", [old, mapping])
    reordered = dict(reversed(list(mapping.items())))
    assert preparation.candidate_policy(prior, mapping) == expected
    assert preparation.candidate_policy(prior, reordered) == expected
    enrolled = b"  " + expected + b"\n"
    assert preparation.candidate_policy(enrolled, reordered) == enrolled


@pytest.mark.parametrize("change", ["extra", "missing", "invalid"])
def test_candidate_rejects_invalid_mapping_before_constructing_row(lab, change):
    mapping = lab.run()["plan"]["mapping"]
    if change == "extra":
        mapping["extra"] = "value"
    elif change == "missing":
        del mapping["host"]
    else:
        mapping["task"] = "../issue-42"
    with pytest.raises(ValueError, match="Invalid worker task policy"):
        preparation.candidate_policy(lab.prior, mapping)


def test_real_git_worktree_is_private_with_inherited_group_write(lab):
    preview = lab.run()
    original = os.umask(0o002)
    try:
        prepared = lab.run(
            action="prepare", approval=preview["plan_sha256"], quiescent=True
        )
    finally:
        inherited = os.umask(original)

    assert inherited == 0o002
    assert prepared["prepared"]
    assert stat.S_IMODE(lab.worktree.stat().st_mode) == 0o700
    assert stat.S_IMODE((lab.worktree / ".git").stat().st_mode) == 0o600
    assert stat.S_IMODE(lab.staging.stat().st_mode) == 0o700
    assert lab.current.read_bytes() == lab.prior


def test_partial_preparation_is_preserved(lab):
    preview = lab.run()

    def interrupt(path, *args):
        if args[:2] == ("worktree", "add"):
            raise OSError("injected interruption")
        return preparation.git(path, *args)

    options = dict(action="prepare", approval=preview["plan_sha256"], quiescent=True)
    with pytest.raises(OSError, match="interruption"):
        lab.run(git_run=interrupt, **options)
    with pytest.raises(ValueError, match="partial"):
        lab.run(**options)
    assert lab.staging.is_dir() and not lab.worktree.exists()
    assert lab.current.read_bytes() == lab.prior


def test_activation_failure_keeps_evidence_and_blocks_replay(lab, monkeypatch):
    preview = lab.run()
    prepared = lab.run(
        action="prepare", approval=preview["plan_sha256"], quiescent=True
    )

    def interrupt(*args, **kwargs):
        raise OSError("injected replace failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", interrupt)
        with pytest.raises(OSError, match="replace failure"):
            lab.activate(prepared)
    assert lab.current.read_bytes() == lab.prior
    with pytest.raises(FileExistsError):
        lab.activate(prepared)
    assert len(list(lab.admin.iterdir())) == 3


def test_reject_ignored_data_and_unresolved_managed_state(lab):
    preview = lab.run()
    lab.run(action="prepare", approval=preview["plan_sha256"], quiescent=True)
    (lab.worktree / "ignored").touch()
    with pytest.raises(ValueError, match="dirty"):
        lab.run()
    entry = dict(preview["plan"]["mapping"], name="review.md", sha256="0" * 64, size=1)
    (lab.cfg / state.STATE).write_bytes(remote.encode("entries", [entry]))
    with pytest.raises(ValueError, match="Unresolved"):
        lab.run()


def test_reject_linked_active_policy(lab):
    preview = lab.run()
    os.link(lab.current, lab.admin / "second-link")
    with pytest.raises(ValueError):
        lab.activate(preview)
    assert lab.current.read_bytes() == lab.prior
    assert len(list(lab.admin.iterdir())) == 2


def test_post_replace_failure_requires_stale_approval_reconciliation(lab, monkeypatch):
    preview = lab.run()
    prepared = lab.run(
        action="prepare", approval=preview["plan_sha256"], quiescent=True
    )
    replace_policy = os.replace

    def replace_and_interrupt(*args, **kwargs):
        replace_policy(*args, **kwargs)
        raise OSError("injected post-replace failure")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", replace_and_interrupt)
        with pytest.raises(OSError, match="post-replace"):
            lab.activate(prepared)
    assert (
        operator.sha(lab.current.read_bytes()) == prepared["plan"]["new_policy_sha256"]
    )
    assert (
        lab.admin / f".art09-{prepared['plan_sha256']}.previous"
    ).read_bytes() == lab.prior
    with pytest.raises(ValueError, match="Stale"):
        lab.activate(prepared)


def test_parent_replacement_invalidates_approval(lab):
    preview = lab.run()
    parent = lab.staging.parent
    parent.rename(parent.with_name("prior-staging"))
    parent.mkdir(mode=0o700)
    assert lab.run()["plan_sha256"] != preview["plan_sha256"]
    with pytest.raises(ValueError, match="approval"):
        lab.run(action="prepare", approval=preview["plan_sha256"], quiescent=True)


def test_unenrolled_staging_with_existing_data_requires_review(lab):
    preview = lab.run()
    prepared = lab.run(
        action="prepare", approval=preview["plan_sha256"], quiescent=True
    )
    (lab.staging / "existing.md").write_text("preserve")
    with pytest.raises(ValueError, match="existing data"):
        lab.run()
    with pytest.raises(ValueError, match="existing data"):
        lab.activate(prepared)
    assert (lab.staging / "existing.md").read_text() == "preserve"
    assert lab.current.read_bytes() == lab.prior


@pytest.mark.parametrize("kind", ["empty", "unrelated", "malformed", "dangling"])
def test_any_default_plan_blocks_preview_prepare_and_readiness(lab, kind):
    preview = lab.run()
    options = dict(action="prepare", approval=preview["plan_sha256"], quiescent=True)
    plan = lab.cfg / "export-plan.json"
    if kind == "dangling":
        plan.symlink_to("missing-plan.json")
    else:
        entries = (
            [dict(lab.old_row, name="other.md", sha256="0" * 64, size=1)]
            if kind == "unrelated"
            else []
        )
        raw = (
            b"invalid JSON"
            if kind == "malformed"
            else remote.encode("entries", entries)
        )
        plan.write_bytes(raw)
        plan.chmod(0o600)

    for args in ({}, options, {"action": "ready"}):
        with pytest.raises(
            ValueError, match="Default export-plan.json blocks managed discovery"
        ):
            lab.run(**args)

    assert not lab.staging.exists() and not lab.worktree.exists()
    assert lab.current.read_bytes() == lab.prior
    if kind == "dangling":
        assert os.readlink(plan) == "missing-plan.json"
    else:
        assert plan.read_bytes() == raw


def test_enrollment_cannot_report_ready_with_default_plan(lab):
    preview = lab.run()
    prepared = lab.run(
        action="prepare", approval=preview["plan_sha256"], quiescent=True
    )
    assert lab.activate(prepared) == "ENROLLED"
    assert lab.run(action="ready")["enrolled"]
    plan = lab.cfg / "export-plan.json"
    raw = remote.encode("entries", [])
    plan.write_bytes(raw)
    plan.chmod(0o600)
    with pytest.raises(
        ValueError, match="Default export-plan.json blocks managed discovery"
    ):
        lab.run(action="ready")
    assert plan.read_bytes() == raw
    assert (
        operator.sha(lab.current.read_bytes()) == prepared["plan"]["new_policy_sha256"]
    )


@pytest.mark.parametrize("during", ["verification", "creation"])
def test_plan_appearing_during_prepare_blocks_success(lab, during):
    preview = lab.run()
    default_plan = lab.cfg / "export-plan.json"
    raw = remote.encode("entries", [])

    def git_with_plan(path, *args):
        result = preparation.git(path, *args)
        if (during == "verification" and args[0] == "for-each-ref") or (
            during == "creation" and args[:2] == ("worktree", "add")
        ):
            default_plan.write_bytes(raw)
            default_plan.chmod(0o600)
        return result

    with pytest.raises(
        ValueError, match="Default export-plan.json blocks managed discovery"
    ):
        lab.run(
            action="prepare",
            approval=preview["plan_sha256"],
            quiescent=True,
            git_run=git_with_plan,
        )
    assert default_plan.read_bytes() == raw
    assert lab.current.read_bytes() == lab.prior
    assert lab.staging.exists() == lab.worktree.exists() == (during == "creation")
