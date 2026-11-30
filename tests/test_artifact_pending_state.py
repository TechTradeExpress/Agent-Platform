"""Verify operator-managed export interlock with private temporary files."""

import os
from dataclasses import asdict

import pytest

from agent_platform import artifact_pending_state as state
from agent_platform import artifact_remote as remote


@pytest.fixture
def provision(tmp_path):
    marker = tmp_path / state.MODE
    marker.write_bytes(state.MANAGED)
    marker.chmod(0o600)
    path = tmp_path / state.STATE
    path.write_bytes(remote.encode("entries", []))
    path.chmod(0o600)
    return path


ENTRY = remote.Entry(
    "lab-east",
    "demo",
    "issue-42",
    "/home/agentdev/projects/demo/issue-42",
    "review.md",
    0,
    "a" * 64,
)


def test_unknown_precedes_attempt_and_survives_interruption(provision):
    with pytest.raises(InterruptedError):
        with state.guard(provision.parent, [ENTRY], required=True):
            assert remote.entries(provision.read_bytes()) == [ENTRY]
            with pytest.raises(BlockingIOError):
                with state.guard(provision.parent, [ENTRY], required=False):
                    pytest.fail("concurrent export")
            raise InterruptedError()
    for required in (True, False):
        with pytest.raises(ValueError, match="reconcile"):
            with state.guard(provision.parent, [], required=required):
                pytest.fail("uncertain attempt forgotten")


def test_confirmed_receipt_clears_exact_attempt(provision):
    with state.guard(provision.parent, [ENTRY], required=True) as confirmed:
        assert provision.read_bytes() == remote.encode("entries", [asdict(ENTRY)])
        confirmed()
    assert remote.entries(provision.read_bytes()) == []


@pytest.mark.parametrize(
    "invalid", ["missing", "truncated", "mode", "hardlink", "symlink"]
)
def test_state_continuity_failure_blocks_attempt(provision, invalid):
    if invalid == "missing":
        provision.unlink()
    elif invalid == "truncated":
        provision.write_bytes(b'{"version":1')
    elif invalid == "mode":
        provision.chmod(0o644)
    elif invalid == "hardlink":
        os.link(provision, provision.with_name("other"))
    else:
        provision.rename(provision.with_name("other"))
        provision.symlink_to("other")
    with pytest.raises((OSError, ValueError)):
        with state.guard(provision.parent, [ENTRY], required=True):
            pytest.fail("broken state admitted")


def test_legacy_manual_mode_does_not_create_state(tmp_path):
    with state.guard(tmp_path / "absent", [ENTRY], required=False) as confirmed:
        confirmed()
    assert not list(tmp_path.iterdir())
