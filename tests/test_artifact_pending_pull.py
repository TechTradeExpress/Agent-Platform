"""Offline discovery, frozen operator intent and ART-04 export/retrieval."""

import hashlib
import json
import os
import pty
import subprocess
import time
from dataclasses import asdict
from pathlib import Path

import pytest
from test_artifact_remote import scenario  # noqa: F401
from test_artifact_tools import fake_ssh, source_pair  # noqa: F401

from agent_platform import artifact_pending as pending
from agent_platform import artifact_pending_state as pending_state
from agent_platform import artifact_pull as pull
from agent_platform import artifact_remote as remote


@pytest.fixture
def pending_cli(scenario, monkeypatch):  # noqa: F811
    cfg = scenario.tmp / "config/agent-pull"
    cfg.mkdir(parents=True, mode=0o700)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(cfg.parent))
    marker = cfg / pending_state.MODE
    marker.write_bytes(pending_state.MANAGED)
    marker.chmod(0o600)
    state = cfg / pending_state.STATE
    state.write_bytes(remote.encode("entries", []))
    state.chmod(0o600)
    for e in scenario.plans:
        item = {k: getattr(e, k) for k in ("name", "size", "sha256")}
        manifest = Path(e.staging_root) / pending.MANIFEST
        manifest.write_bytes(remote.encode("artifacts", [item]))
        manifest.chmod(0o600)

    events = []
    raw_transfer = pull.transfer
    scenario.events = events
    scenario.state = state
    scenario.cfg = cfg
    scenario.discovery_fault = None
    scenario.approval_action = None
    scenario.lose_receipt = False

    def transfer(args, output, limit, timeout, *, stdin=subprocess.DEVNULL):
        host = args[-2].removeprefix("devops@")
        command = args[-1]
        if stdin == subprocess.DEVNULL:
            events.append(("read", host))
            return raw_transfer(args, output, limit, timeout)
        assert "StrictHostKeyChecking=yes" in args and "-T" in args
        assert "BatchMode=yes" in args and "ClearAllForwardings=yes" in args
        assert 0 < timeout <= remote.WORKER_SECONDS + 15
        assert limit == remote.WIRE_LIMIT
        raw = stdin.read()
        allowed = {
            e.identity[:3]: Path(e.staging_root)
            for e in scenario.plans
            if e.host == host
        }
        box = scenario.tmp / host
        gid = box.stat().st_gid
        if command == pending.DISCOVER_COMMAND:
            events.append(("discover", host))
            reply = pending.serve(raw, allowed, gid, outbox=box)
            if host == "lab-b" and scenario.discovery_fault:
                reply = scenario.discovery_fault(reply)
        else:
            assert command == remote.REMOTE_COMMAND
            events.append(("export", tuple(remote.entries(raw))))
            reply = remote.serve(raw, allowed, gid, outbox=box)
            if scenario.lose_receipt:
                raise subprocess.TimeoutExpired("ssh", timeout)
        output.write(reply)

    def approve(raw, digest, deadline):
        assert hashlib.sha256(raw).hexdigest() == digest
        events.append(("approve", raw))
        if scenario.approval_action:
            scenario.approval_action()
        return True

    monkeypatch.setattr(pull, "transfer", transfer)
    monkeypatch.setattr(pull, "confirm_plan", approve)
    return scenario


def selected_events(cli, kind):
    return [value for event, value in cli.events if event == kind]


def expected_plan(entries):
    ordered = sorted(entries, key=lambda e: e.identity)
    return remote.encode("entries", [asdict(e) for e in ordered])


def test_approved_plan_frozen_and_selected_on_multiple_hosts(pending_cli):
    cli = pending_cli
    args = cli.args + ["lab-b", "lab-a", "--all", "--export", "--file", "review.md"]
    assert pull.main(args) == 0
    wanted = cli.plans[:2]
    assert selected_events(cli, "approve") == [expected_plan(wanted)]
    assert sorted(selected_events(cli, "discover")) == ["lab-a", "lab-b"]
    events = [event for event, _ in cli.events]
    assert max(
        i for i, event in enumerate(events) if event == "discover"
    ) < events.index("approve")
    assert events.index("approve") < events.index("export")
    exported = [e for batch in selected_events(cli, "export") for e in batch]
    assert set(exported) == set(wanted)
    for e in wanted:
        archived = cli.archive / e.project / e.task / e.host / e.name
        source = Path(e.staging_root) / e.name
        assert hashlib.sha256(archived.read_bytes()).hexdigest() == e.sha256
        assert archived.read_bytes() == source.read_bytes()
        assert (source.parent / pending.MANIFEST).is_file()
    cli.events.clear()
    assert pull.main(args) == 0
    assert not selected_events(cli, "approve")
    assert not selected_events(cli, "export")
    assert len(selected_events(cli, "discover")) == 2


def test_preview_canonical_across_discovery_order_and_no_side_effects(
    pending_cli, capsys
):
    cli = pending_cli
    state_before = cli.state.read_bytes()
    wanted = cli.plans[:2]
    plan = expected_plan(wanted)
    for hosts in (["lab-b", "lab-a"], ["lab-a", "lab-b"]):
        assert pull.main(cli.args + hosts + ["--pending", "--file", "review.md"]) == 0
        out = capsys.readouterr().out
        assert hashlib.sha256(plan).hexdigest() in out
        for e in wanted:
            for field in (e.project, e.host, e.task, e.staging_root, e.name, e.sha256):
                assert field in out
        assert cli.state.read_bytes() == state_before
    assert {kind for kind, _ in cli.events} == {"discover"}
    assert not cli.archive.exists()


@pytest.mark.parametrize(
    "fault", ["timeout", "truncated", "duplicate", "query", "count", "forged-host"]
)
def test_one_untrusted_response_blocks_whole_batch_but_pulls_independent_host(
    pending_cli, fault
):
    cli = pending_cli

    def damage(reply):
        if fault == "timeout":
            raise subprocess.TimeoutExpired("ssh", 1)
        if fault == "truncated":
            return reply[:-1]
        envelope = json.loads(reply)
        (row,) = envelope["discovery"]
        if fault == "duplicate":
            row["items"] *= 2
        if fault == "query":
            row["query"]["host"] = "lab-a"
        if fault == "forged-host":
            row["items"][0]["host"] = "lab-a"
            row["sha256"] = hashlib.sha256(
                remote.encode("items", row["items"])
            ).hexdigest()
        if fault == "count":
            row["count"] += 1
        return json.dumps(envelope).encode()

    cli.discovery_fault = damage
    assert pull.main(cli.args + ["--all", "--export"]) == 1
    assert sorted(selected_events(cli, "discover")) == ["lab-a", "lab-b"]
    assert not selected_events(cli, "approve")
    assert not selected_events(cli, "export")
    assert (cli.archive / "demo/issue-207/lab-a/summary.md").read_bytes() == b"lab-a"


@pytest.mark.parametrize("kind", ["corrupt", "unsafe-mode", "dangling", "unknown-host"])
def test_invalid_existing_default_never_discovers(pending_cli, kind):
    cli = pending_cli
    path = cli.cfg / "export-plan.json"
    if kind == "dangling":
        path.symlink_to("absent.json")
    else:
        raw = expected_plan(cli.plans)
        if kind == "corrupt":
            raw = b"not json"
        if kind == "unknown-host":
            raw = raw.replace(b"lab-a", b"unlisted")
        path.write_bytes(raw)
        path.chmod(0o644 if kind == "unsafe-mode" else 0o600)
    assert pull.main(cli.args + ["--all", "--export"]) == 1
    assert not cli.events


@pytest.mark.parametrize("explicit", [False, True])
def test_manual_plan_does_not_discover_or_prompt(pending_cli, explicit):
    cli = pending_cli
    path = cli.path if explicit else cli.cfg / "export-plan.json"
    path.write_bytes(expected_plan(cli.plans[:1]))
    path.chmod(0o600)
    args = cli.args + ["--all", "--export"]
    if explicit:
        args.extend(["--export-plan", str(path)])
    assert pull.main(args) == 0
    assert not selected_events(cli, "discover")
    assert not selected_events(cli, "approve")
    assert selected_events(cli, "export") == [(cli.plans[0],)]


@pytest.mark.parametrize("mode", ["--list", "--latest", "--all", "--hosts"])
def test_ordinary_modes_never_request_discovery(pending_cli, mode):
    cli = pending_cli
    assert pull.main(cli.args + [mode]) == 0
    assert all(kind == "read" for kind, _ in cli.events)


def test_digest_drift_after_confirmation_rejected_without_refresh(pending_cli):
    cli = pending_cli
    e = cli.plans[0]
    cli.approval_action = lambda: source_pair(Path(e.staging_root), e.name, b"drift")
    args = cli.args + ["lab-a", "--issue", "207", "--file", e.name, "--all", "--export"]
    assert pull.main(args) == 1
    assert selected_events(cli, "discover") == ["lab-a"]
    assert selected_events(cli, "approve") == [expected_plan([e])]
    assert selected_events(cli, "export") == [(e,)]
    assert not (cli.tmp / e.host / e.project / e.task / e.name).exists()


def test_unknown_receipt_remains_blocked_across_discovery_runs(pending_cli):
    cli = pending_cli
    e, _, _ = cli.plans
    cli.lose_receipt = True
    args = cli.args + ["lab-a", "--issue", "207", "--file", e.name, "--export", "--all"]
    assert pull.main(args) == 1
    assert selected_events(cli, "export") == [(e,)]
    archived = cli.archive / e.project / e.task / e.host / e.name
    assert archived.read_bytes() == b"first"
    uncertain = cli.state.read_bytes()
    cli.events.clear()
    cli.lose_receipt = False
    assert pull.main(args) == 1
    assert not selected_events(cli, "export")
    assert cli.state.read_bytes() == uncertain
    cli.events.clear()
    assert pull.main(args + ["--export-plan", str(cli.path)]) == 1
    assert not selected_events(cli, "export")
    assert cli.state.read_bytes() == uncertain


@pytest.mark.parametrize("bad", [None, b"corrupt"])
def test_discovered_write_requires_trusted_state(pending_cli, bad):
    cli = pending_cli
    if bad is None:
        cli.state.unlink()
    else:
        cli.state.write_bytes(bad)
    assert pull.main(cli.args + ["lab-a", "--all", "--export"]) == 1
    assert not selected_events(cli, "export")


@pytest.mark.parametrize(
    ("reply", "approved"),
    [
        ("APPROVE {}", True),
        ("APPROVE " + "0" * 64, False),
        ("yes", False),
        ("", False),
        ("EOF", False),
        ("X" * 1000, False),
    ],
)
def test_tty_answers_are_bound_to_exact_batch(monkeypatch, reply, approved):
    raw = remote.encode("entries", [])
    digest = hashlib.sha256(raw).hexdigest()
    master, slave = pty.openpty()
    try:

        def open_tty(path, flags):
            assert path == "/dev/tty" and flags & os.O_NONBLOCK
            return os.dup(slave)

        monkeypatch.setattr(os, "isatty", lambda _: True)
        monkeypatch.setattr(os, "tcgetpgrp", lambda _: os.getpgrp())
        monkeypatch.setattr(os, "open", open_tty)
        data = b"\x04" if reply == "EOF" else (reply.format(digest) + "\n").encode()
        os.write(master, data)
        assert pull.confirm_plan(raw, digest, time.monotonic() + 2) is approved
    finally:
        os.close(master)
        os.close(slave)


def test_noninteractive_input_never_opens_confirmation_terminal(monkeypatch):
    raw = remote.encode("entries", [])
    monkeypatch.setattr(os, "isatty", lambda _: False)
    monkeypatch.setattr(os, "open", lambda *args: pytest.fail("read piped approval"))
    assert not pull.confirm_plan(
        raw, hashlib.sha256(raw).hexdigest(), time.monotonic() + 2
    )


def test_declined_batch_performs_only_retrieval(pending_cli, monkeypatch):
    cli = pending_cli
    monkeypatch.setattr(pull, "confirm_plan", lambda *args: False)
    unchanged = cli.state.read_bytes()
    assert pull.main(cli.args + ["--all", "--export"]) == 1
    assert not selected_events(cli, "export")
    assert cli.state.read_bytes() == unchanged
    assert (cli.archive / "demo/issue-207/lab-a/summary.md").is_file()


@pytest.mark.parametrize("cap", ["bytes", "count", "file"])
def test_oversize_discovery_suppresses_entire_batch(pending_cli, monkeypatch, cap):
    cli = pending_cli
    args = cli.args + ["--all", "--export"]
    if cap == "bytes":
        monkeypatch.setattr(pull, "MAX_TOTAL_BYTES", 6)
    elif cap == "count":
        monkeypatch.setattr(remote, "PLAN_COUNT", 2)
    else:
        args.extend(["--max-bytes", "3"])
    assert pull.main(args) == 1
    assert not selected_events(cli, "approve")
    assert not selected_events(cli, "export")


def test_manifest_edit_after_approval_cannot_expand_or_replace_frozen_plan(pending_cli):
    cli = pending_cli
    e = cli.plans[0]
    new = source_pair(Path(e.staging_root), "new.md", b"new")

    def change_manifest():
        item = dict(name="new.md", size=3, sha256=hashlib.sha256(b"new").hexdigest())
        (new.parent / pending.MANIFEST).write_bytes(remote.encode("artifacts", [item]))

    cli.approval_action = change_manifest
    assert pull.main(cli.args + ["lab-a", "--issue", "207", "--all", "--export"]) == 0
    assert selected_events(cli, "approve") == [expected_plan([e])]
    assert selected_events(cli, "export") == [(e,)]
    assert not (cli.tmp / e.host / e.project / e.task / new.name).exists()


@pytest.mark.parametrize("plan_mode", ["explicit", "default", "discovery"])
def test_state_loss_after_unknown_blocks_every_export(pending_cli, plan_mode):
    cli = pending_cli
    e = cli.plans[0]
    args = cli.args + ["lab-a", "--issue", "207", "--all", "--export"]
    cli.lose_receipt = True
    assert pull.main(args) == 1
    assert selected_events(cli, "export") == [(e,)]
    assert remote.entries(cli.state.read_bytes()) == [e]
    cli.state.unlink()
    cli.lose_receipt = False
    cli.events.clear()
    local = cli.archive / e.project / e.task / e.host / e.name
    local.unlink()
    local.with_name(e.name + ".sha256").unlink()
    if plan_mode == "explicit":
        args += ["--export-plan", str(cli.path)]
    elif plan_mode == "default":
        path = cli.cfg / "export-plan.json"
        path.write_bytes(expected_plan([e]))
        path.chmod(0o600)
    assert pull.main(args) == 1
    assert not selected_events(cli, "export")
    assert selected_events(cli, "read")
    assert local.read_bytes() == b"first"


@pytest.mark.parametrize(
    "damage", ["state-only", "invalid-mode", "linked-mode", "unsafe-mode"]
)
def test_invalid_managed_config_blocks_manual_rpc_and_preserves_pull(
    pending_cli, damage
):
    cli = pending_cli
    marker = cli.cfg / pending_state.MODE
    if damage == "state-only":
        marker.unlink()
    elif damage == "invalid-mode":
        marker.write_bytes(b'{"version":2,"mode":"managed"}')
    elif damage == "linked-mode":
        marker.rename(cli.cfg / "other-marker")
        marker.symlink_to("other-marker")
    else:
        marker.chmod(0o644)
    assert (
        pull.main(cli.args + ["--all", "--export", "--export-plan", str(cli.path)]) == 1
    )
    assert not selected_events(cli, "export")
    assert selected_events(cli, "read")


def test_genuine_legacy_manual_config_needs_no_managed_files(pending_cli):
    cli = pending_cli
    (cli.cfg / pending_state.MODE).unlink()
    cli.state.unlink()
    assert (
        pull.main(cli.args + ["--all", "--export", "--export-plan", str(cli.path)]) == 0
    )
    assert selected_events(cli, "export")
    assert not selected_events(cli, "approve")
    assert not cli.state.exists()


def test_concurrent_export_does_not_send_rpc(pending_cli):
    cli = pending_cli
    with pending_state.guard(cli.cfg, cli.plans[:1], required=True) as confirmed:
        args = cli.args + ["--all", "--export", "--export-plan", str(cli.path)]
        assert pull.main(args) == 1
        assert not selected_events(cli, "export")
        assert selected_events(cli, "read")
        assert remote.entries(cli.state.read_bytes()) == cli.plans[:1]
        confirmed()
