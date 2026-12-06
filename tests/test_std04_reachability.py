"""Offline regression for the separate STD-04 Phase B.2 laboratory runner."""

import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest
from test_std04_lifecycle import Fixture, lab, readback

SCRIPT = Path(__file__).resolve().parents[1] / "tools/std04_reachability.py"
SPEC = importlib.util.spec_from_file_location("std04_reachability", SCRIPT)
b2 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(b2)
LABEL = "std04b2fixture"


@pytest.fixture
def seed(monkeypatch):
    seed = lab.fixture_seed()
    controls, trials = lab.graph(seed, b2.PREVIOUS_LABEL)
    target = trials["B"][0]
    # Exercise reconstruction with deterministic synthetic object bytes.
    monkeypatch.setattr(lab, "SEED", seed["commit"])
    monkeypatch.setattr(lab, "SEED_TREE", seed["tree"])
    monkeypatch.setattr(b2, "SEED_BLOB", controls[0].sha)
    monkeypatch.setattr(b2, "TARGET", target.sha)
    monkeypatch.setitem(
        b2.HISTORY["creation"], "payload_sha256", lab.digest(lab.encode(target.payload))
    )
    return seed


@pytest.mark.parametrize("change", [None, "digest", "label", "tree", "marker"])
def test_historical_evidence(seed, monkeypatch, tmp_path, change):
    evidence = {
        "repository": lab.REPOSITORY,
        "label": b2.PREVIOUS_LABEL,
        "plan_sha256": b2.HISTORY["plan_sha256"],
        "revocation": "confirmed",
        "final_main": "verified",
        "trials": {"B": "persistent_404"},
        "events": [dict(b2.HISTORY["creation"])],
        "budget": dict(read=96, object=4, mint=1, ref=0, draft=0, revoke=1),
    }
    if change == "label":
        evidence["label"] = LABEL
    if change == "tree":
        evidence["events"][0]["returned_sha"] = "0" * 40
    report = tmp_path / "report.json"
    raw = lab.encode(evidence) + b"\n"
    report.write_bytes(raw)
    monkeypatch.setitem(b2.HISTORY, "report_sha256", lab.digest(raw))
    if change == "digest":
        report.write_bytes(raw + b" ")
    marker = tmp_path / "spent"
    marker.write_text(("invalid" if change == "marker" else "1" * 64) + "\n")
    marker.chmod(0o600)
    if change:
        with pytest.raises(lab.Stop, match="historical_"):
            b2.verify_history(report, marker)
    else:
        b2.verify_history(report, marker)
        target = b2.reconstruct(seed)
        assert target.sha == b2.TARGET
        assert len(target.content) == 128


def test_reconstruction_rejects_seed_tree_and_historical_label(seed, monkeypatch):
    with pytest.raises(lab.Stop, match="seed_identity_mismatch"):
        b2.reconstruct({**seed, "commit": "1" * 40})
    monkeypatch.setattr(b2, "TARGET", "2" * 40)
    with pytest.raises(lab.Stop, match="historical_tree_mismatch"):
        b2.reconstruct(seed)
    with pytest.raises(lab.Stop, match="historical_label_reuse"):
        b2.plan(b2.PREVIOUS_LABEL)


def test_pinned_offline_plan_and_commit_oid():
    command = [sys.executable, str(SCRIPT), "dry-run", "--label", LABEL]
    output = subprocess.check_output(command)
    assert output == subprocess.check_output(command)
    wrapper = json.loads(output)
    plan = wrapper["plan"]
    assert wrapper["plan_sha256"] == lab.digest(lab.encode(plan))
    commit = plan["commit"]
    payload = commit["payload"]
    assert payload["tree"] == "52ee95a63b545b4de67a44015d81d13fd5ff7e90"
    assert payload["parents"] == ["d6baf54b949214b6da059ec95b5ed81f5297926a"]
    entries = plan["target_tree_entries"]
    raw_tree = b"".join(
        item["mode"].lstrip("0").encode()
        + b" "
        + item["path"].encode()
        + b"\0"
        + bytes.fromhex(item["sha"])
        for item in sorted(
            entries,
            key=lambda item: item["path"] + ("/" if item["type"] == "tree" else ""),
        )
    )
    assert len(entries) == 128
    assert (
        subprocess.check_output(
            ["git", "hash-object", "-t", "tree", "--stdin"], input=raw_tree
        )
        .decode()
        .strip()
        == payload["tree"]
    )
    person = "STD-04 Synthetic <std04@example.invalid> 1767225600 +0000"
    raw = (
        f"tree {payload['tree']}\nparent {payload['parents'][0]}\n"
        f"author {person}\ncommitter {person}\n\n{payload['message']}"
    )
    assert (
        subprocess.check_output(
            ["git", "hash-object", "-t", "commit", "--stdin"], input=raw.encode()
        )
        .decode()
        .strip()
        == commit["sha"]
    )


@pytest.mark.parametrize(
    ("scenario", "expected", "posts"),
    [
        ("baseline", "BASELINE_CHANGED_TREE_READABLE", 0),
        ("collision", "CONTROL_FAILURE", 0),
        ("persistent", "COMMIT_VERIFIED_TREE_PERSISTENT_404", 1),
        ("visible", "COMMIT_VERIFIED_TREE_READABLE", 1),
        ("rejected", "COMMIT_CREATE_REJECTED", 1),
        ("unknown", "COMMIT_CREATE_UNKNOWN", 1),
        ("readback", "COMMIT_READBACK_UNVERIFIED", 1),
        ("wrong_commit", "CONTENT_MISMATCH", 1),
        ("wrong_tree", "CONTENT_MISMATCH", 0),
        ("control", "CONTROL_FAILURE", 0),
        ("budget", "CONTROL_FAILURE", 0),
        ("interrupt", "COMMIT_CREATE_UNKNOWN", 1),
        ("cleanup", "CLEANUP_UNCERTAIN", 1),
    ],
)
def test_outcomes(seed, scenario, expected, posts, tmp_path):
    fixture = Fixture(faults={"revoke": scenario == "cleanup"})
    cap = b2.Budget(fixture.clock)
    journal = tmp_path / "progress.jsonl"
    committed = False

    def wire(method, route, body, secret, timeout, event):
        nonlocal committed
        if scenario == "budget" and event["stage"] == "tree_baseline":
            cap.counts["read"] = 45
        if scenario == "control" and event["stage"] == "baseline_controls":
            return 404, {}
        if route == session.target.route:
            if scenario == "wrong_tree":
                return 200, {**readback(session.target), "tree": []}
            if scenario == "baseline" or (
                scenario == "visible" and committed and fixture.clock() >= 4
            ):
                return 200, readback(session.target)
            return 404, {"message": fixture.writer}
        if route == session.head.collection and method == "POST":
            assert not committed
            assert secret == fixture.writer
            assert json.loads(body) == session.head.payload
            committed = True
            if scenario == "unknown":
                raise OSError(fixture.writer)
            if scenario == "interrupt":
                raise KeyboardInterrupt
            if scenario == "rejected":
                return 422, {"message": fixture.observer}
            return 201, {"sha": session.head.sha}
        if route == session.head.route:
            if scenario == "collision" or committed and scenario != "readback":
                value = readback(session.head)
                if scenario == "wrong_commit":
                    value["parents"] = []
                return 200, value
            return 404, {}
        return fixture.wire(method, route, body, secret, timeout, event)

    with journal.open("wb") as stream:
        session = b2.Session(
            wire,
            seed,
            LABEL,
            {"observer_id": 42},
            budget=cap,
            sleep=fixture.clock.sleep,
            journal=stream,
        )
        fixture.session = session
        report = fixture.run()
    assert report["outcome"] == expected
    assert report["budget"]["object"] == posts
    assert report["budget"]["mint"] == report["budget"]["revoke"] == 1
    assert report["budget"]["ref"] == report["budget"]["draft"] == 0
    assert report["final_main"] == "verified"
    assert report["final_inventory"] == "absent"
    assert report["revocation"] == (
        "uncertain" if scenario == "cleanup" else "confirmed"
    )
    if scenario == "persistent":
        assert report["budget"]["read"] == 48
    if scenario in {"readback", "rejected", "unknown", "interrupt", "wrong_commit"}:
        assert all(event["stage"] != "tree_after_commit" for event in report["events"])
    if scenario == "cleanup":
        assert report["experiment_outcome"] == "COMMIT_VERIFIED_TREE_PERSISTENT_404"
    serialized = journal.read_bytes() + lab.encode(report)
    for secret in (fixture.writer, fixture.observer, fixture.jwt):
        assert secret.encode() not in serialized


def test_mutation_allowlist(seed):
    session = b2.Session(None, seed, LABEL, {"observer_id": 42}, journal=io.BytesIO())
    for method, route in [
        ("POST", lab.ROOT + "/git/refs"),
        ("POST", lab.ROOT + "/pulls"),
        ("POST", lab.ROOT + "/git/trees"),
        ("DELETE", session.ref_route),
    ]:
        with pytest.raises(lab.Stop, match="route_denied"):
            session.request(method, route, "writer")
    with pytest.raises(lab.Stop, match="commit_mutation_denied"):
        session.request(
            "POST", session.head.collection, "writer", payload=session.head.payload
        )
    for category in ("ref", "draft"):
        with pytest.raises(lab.Stop, match="request_budget_exhausted"):
            session.budget.exchange(category)
