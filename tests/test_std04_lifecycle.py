"""Offline-only STD-04 fixtures. No credential or network access."""

import base64
import importlib.util
import io
import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "tools/std04_lifecycle.py"
spec = importlib.util.spec_from_file_location("std04_lifecycle", SCRIPT)
lab = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = lab
spec.loader.exec_module(lab)
LABEL = "offlinefixture"


def readback(obj):
    if obj.kind == "commit":
        return {
            **obj.content,
            "tree": {"sha": obj.content["tree"]},
            "parents": [{"sha": obj.content["parents"][0]}],
            "verification": {
                "verified": False,
                "reason": "unsigned",
                "signature": None,
            },
            "sha": obj.sha,
        }
    return {
        "sha": obj.sha,
        **({"tree": obj.content} if obj.kind == "tree" else obj.payload),
    }


class Clock:
    def __init__(self):
        self.now = 0

    def __call__(self):
        return self.now

    def sleep(self, delay):
        self.now += delay


class Fixture:
    def __init__(self, *, faults=None, ref=False, draft=False):
        self.seed = lab.fixture_seed()
        self.clock = Clock()
        self.faults = faults or {}
        self.writer = "ghs_synthetic_writer_test_only"
        self.observer = "github_pat_synthetic_observer_test_only"
        self.jwt = "synthetic.app.jwt"
        self.created = {}
        self.posts = []
        self.session = lab.Session(
            self.wire,
            self.seed,
            LABEL,
            {"observer_id": 42},
            budget=lab.Budget(self.clock),
            sleep=self.clock.sleep,
            allow_ref=ref,
            allow_draft=draft,
        )
        self.objects = {
            obj.route: obj
            for obj in [*self.session.controls, *sum(self.session.trials.values(), [])]
        }
        self.controls = {obj.route for obj in self.session.controls}
        self.repository = {**lab.REPOSITORY, "owner": {"id": lab.OWNER}}
        self.pr = {
            "draft": True,
            "state": "open",
            "number": 7,
            "user": {"login": lab.SLUG + "[bot]", "type": "Bot"},
            "head": {
                "repo": self.repository,
                "ref": self.session.branch,
                "sha": self.session.trials["A"][-1].sha,
            },
            "base": {
                "repo": self.repository,
                "ref": "main",
                "sha": self.seed["commit"],
            },
        }
        self.pr_created = False
        self.ref = {
            "ref": self.session.ref,
            "object": {"type": "commit", "sha": self.session.trials["A"][-1].sha},
        }

    def wire(self, method, route, body, secret, timeout, event):
        assert (
            secret
            == {"writer": self.writer, "app": self.jwt, "observer": self.observer}[
                event["actor"]
            ]
        )
        assert 0 < timeout <= 5
        event["github_request_id"] = "D00D:ABCD"
        if method == "POST":
            self.posts.append((route, body))
        if route == "/app":
            return 200, {
                "id": self.faults.get("app", lab.APP),
                "slug": lab.SLUG,
                "owner": {"id": lab.OWNER},
            }
        if route == lab.AUTH:
            return 200, {
                "id": self.faults.get("installation", lab.INSTALLATION),
                "app_id": lab.APP,
                "app_slug": lab.SLUG,
                "repository_selection": "selected",
                "account": {"id": lab.OWNER},
                "permissions": lab.PERMISSIONS,
                "suspended_at": None,
            }
        if route == "/user":
            return 200, {"id": 42}
        if route == lab.ROOT:
            return 200, {**self.repository, **self.faults.get("repo", {})}
        if route == self.session.main_route:
            return 200, {
                "name": "main",
                "protected": True,
                "commit": {"sha": self.seed["commit"]},
            }
        if route == lab.ROOT + "/git/commits/" + self.seed["commit"]:
            return 200, {"sha": self.seed["commit"], "tree": {"sha": self.seed["tree"]}}
        if route == lab.MINT:
            return 201, {
                "token": self.writer,
                "permissions": lab.PERMISSIONS,
                "expires_at": datetime.fromtimestamp(time.time() + 3500, UTC).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            }
        if route == "/installation/repositories":
            return 200, {"total_count": 1, "repositories": [self.repository]}
        if route == lab.REVOKE:
            return (
                (500, {"message": self.writer})
                if self.faults.get("revoke")
                else (204, None)
            )
        if route == self.session.ref_route:
            created = any(url.endswith("/git/refs") for url, _ in self.posts)
            return (200, self.ref) if created else (404, {})
        if route == self.session.pull_query:
            return 200, [self.pr] if self.pr_created else []
        if route == lab.ROOT + "/git/refs":
            assert json.loads(body) == {
                "ref": self.session.ref,
                "sha": self.session.trials["A"][-1].sha,
            }
            return 201, self.ref
        if route == lab.ROOT + "/pulls":
            assert json.loads(body)["draft"] is True
            self.pr_created = True
            return 201, self.pr
        if method == "POST":
            obj = next(
                obj
                for obj in self.objects.values()
                if obj.collection == route and lab.encode(obj.payload) == body
            )
            assert obj.route not in self.created
            self.created[obj.route] = self.clock()
            return 201, {"sha": "1" * 40 if self.faults.get("wrong_sha") else obj.sha}
        obj = self.objects[route]
        if route in self.controls:
            return 200, readback(obj)
        if route not in self.created:
            return 404, {"message": self.writer}
        if obj.kind == "blob" and self.clock() - self.created[route] < self.faults.get(
            "delay", 0
        ):
            return 404, {"message": self.writer}
        value = readback(obj)
        if self.faults.get("wrong_content") and obj.kind == "blob":
            value["content"] = base64.b64encode(self.observer.encode()).decode()
        return 200, value

    def run(self):
        return self.session.run(self.jwt, self.observer)


@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ({"repo": {"id": 1}}, "repository_identity_mismatch"),
        ({"repo": {"owner": {"id": 1}}}, "repository_identity_mismatch"),
        ({"repo": {"private": True}}, "repository_identity_mismatch"),
        ({"repo": {"visibility": "private"}}, "repository_identity_mismatch"),
        ({"repo": {"default_branch": "other"}}, "repository_identity_mismatch"),
        ({"app": 1}, "app_identity_mismatch"),
        ({"installation": 1}, "installation_mismatch"),
    ],
)
def test_preflight_mismatch(fault, reason):
    f = Fixture(faults=fault)
    assert f.run()["failure"]["reason"] == reason
    assert not f.posts


def test_production_denial(tmp_path):
    with pytest.raises(lab.Stop, match="credential_path_denied"):
        lab.credential(tmp_path / "production.pem", "writer.jwt", home=tmp_path)
    f = Fixture()
    with pytest.raises(lab.Stop, match="route_denied"):
        f.session.request("GET", "/repos/TechTradeExpress/Agent-Platform", "observer")
    with pytest.raises(lab.Stop, match="seed_identity_mismatch"):
        lab.graph(f.seed, LABEL, live=True)


def test_required_approval_and_control_evidence():
    now = 1234567
    evidence = {
        "controls": lab.CONTROLS,
        "repository": lab.REPOSITORY,
        "owner": lab.OWNER,
        "app": lab.APP,
        "app_slug": lab.SLUG,
        "installation": lab.INSTALLATION,
        "permissions": lab.PERMISSIONS,
        "seed_commit": lab.SEED,
        "seed_tree": lab.SEED_TREE,
        "checked_at": now,
        "observer_id": 42,
        "admin_snapshot_sha256": "0" * 64,
    }
    manifest = lab.plan(lab.fixture_seed(), LABEL)
    approval = {
        "authorize": "one live STD-04 laboratory run",
        "version": 1,
        "plan_sha256": lab.digest(lab.encode(manifest)),
        "evidence_sha256": lab.digest(lab.encode(evidence)),
        "expires": now + 30,
        "peer": "8.8.8.8",
        "ref": False,
        "draft": False,
    }
    assert lab.checked_approval(approval, evidence, manifest, now) == "8.8.8.8"
    for invalid in (
        None,
        {},
        {**approval, "expires": now},
        {**approval, "draft": True},
        {**approval, "plan_sha256": "0" * 64},
    ):
        with pytest.raises(lab.Stop, match="invalid_live_approval"):
            lab.checked_approval(invalid, evidence, manifest, now)
    controls = {**lab.CONTROLS, "main_update_apps": [lab.SLUG]}
    with pytest.raises(lab.Stop, match="operator_evidence"):
        lab.checked_approval(
            approval, {**evidence, "controls": controls}, manifest, now
        )


def test_offline_cli_and_git_hashes(tmp_path):
    command = [sys.executable, str(SCRIPT), "dry-run"]
    env = {"HOME": str(tmp_path), "PATH": os.defpath}
    first = subprocess.check_output(command, cwd=tmp_path, env=env)
    assert first == subprocess.check_output(command, cwd=tmp_path, env=env)
    plan = json.loads(first)
    assert plan["plan_sha256"] == lab.digest(lab.encode(plan["plan"]))
    f = Fixture()
    for obj in (value for group in f.session.trials.values() for value in group):
        if obj.kind == "tree":
            raw = b"".join(
                f"{e['mode'].lstrip('0')} {e['path']}\0".encode()
                + bytes.fromhex(e["sha"])
                for e in obj.content
            )
        elif obj.kind == "commit":
            raw = (
                f"tree {obj.content['tree']}\nparent {f.seed['commit']}\n"
                "author STD-04 Synthetic <std04@example.invalid> 1767225600 +0000\n"
                "committer STD-04 Synthetic <std04@example.invalid> 1767225600 +0000\n"
                f"\nSTD-04 synthetic {LABEL}\n"
            ).encode()
        else:
            raw = obj.content
        expected = (
            subprocess.check_output(
                ["git", "hash-object", "-t", obj.kind, "--stdin"],
                input=raw,
            )
            .decode()
            .strip()
        )
        assert obj.sha == expected


def test_budgets_and_deadlines():
    clock = Clock()
    budget = lab.Budget(clock)
    for category, count in (
        ("read", 120),
        ("object", 12),
        ("mint", 1),
        ("ref", 1),
        ("draft", 1),
    ):
        assert all(budget.exchange(category) == 5 for _ in range(count))
        with pytest.raises(lab.Stop, match="request_budget_exhausted"):
            budget.exchange(category)
    clock.sleep(595)
    assert budget.exchange("revoke") == 5
    with pytest.raises(lab.Stop, match="request_budget_exhausted"):
        budget.exchange("revoke")
    budget = lab.Budget(clock)
    clock.sleep(590)
    with pytest.raises(lab.Stop, match="deadline_exhausted"):
        budget.exchange("read")
    clock.sleep(10)
    with pytest.raises(lab.Stop, match="deadline_exhausted"):
        budget.exchange("revoke")


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (
            b"HTTP/1.1 302 Found\r\nLocation: https://example.invalid/\r\n\r\n",
            "redirect_denied",
        ),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 262145\r\n\r\n", "response_too_large"),
        (b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * (lab.LIMIT + 1), "response_too_large"),
        (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 1\r\n\r\n",
            "invalid_framing",
        ),
    ],
)
def test_bounded_http_parser(raw, reason):
    with patch.object(lab.socket, "socket") as socket_class:
        socket_class.return_value.makefile.return_value = io.BytesIO(raw)
        response = lab.http.client.HTTPResponse(socket_class.return_value)
        response.begin()
        with pytest.raises(lab.Stop, match=reason):
            lab.response_body(response, {})


@pytest.mark.parametrize(
    ("delay", "result"), [(3, "delayed_visibility"), (60, "persistent_404")]
)
def test_201_then_404_stops_chain_but_allows_independent_trees(delay, result):
    f = Fixture(faults={"delay": delay})
    report = f.run()
    assert report["trials"] == {
        "A": result,
        "B": "immediate_visibility",
        "C": "immediate_visibility",
    }
    assert report["revocation"] == "confirmed"
    assert report["budget"]["object"] == 3
    assert report["budget"]["revoke"] == 1
    assert [
        event["status"]
        for event in report["events"]
        if event["trial"] == "A" and event["method"] == "POST"
    ] == [201]
    assert [
        event["status"]
        for event in report["events"]
        if event["trial"] == "A" and event["stage"] == "immediate"
    ] == [404, 404, 404]
    assert f.session.trials["A"][1].route not in f.created
    for secret in (f.writer, f.observer, f.jwt):
        assert secret not in json.dumps(report)


@pytest.mark.parametrize(
    ("fault", "reason"),
    [
        ("wrong_sha", "creation_sha_mismatch"),
        ("wrong_content", "content_mismatch"),
    ],
)
def test_conflicting_object_is_global_stop_and_revoke_preserves_original(fault, reason):
    f = Fixture(faults={fault: True, "revoke": True})
    report = f.run()
    assert report["failure"]["reason"] == reason
    assert report["trials"] == {"A": "stopped"}
    assert report["budget"]["object"] == report["budget"]["revoke"] == 1
    assert report["revocation"] == "uncertain"
    assert f.writer not in json.dumps(report)
    assert f.observer not in json.dumps(report)
    assert f.jwt not in json.dumps(report)


@pytest.mark.parametrize(
    ("ref", "draft", "expected"),
    [
        (False, False, (0, 0)),
        (True, False, (1, 0)),
        (True, True, (1, 1)),
    ],
)
def test_overlay_and_gates(ref, draft, expected):
    f = Fixture(ref=ref, draft=draft)
    report = f.run()
    assert report["failure"] is None
    assert (report["budget"]["ref"], report["budget"]["draft"]) == expected
    assert report["budget"]["object"] == 6
    direct, overlay = (f.session.trials[key][0] for key in ("B", "C"))
    assert direct.sha != overlay.sha
    assert "base_tree" not in direct.payload
    assert overlay.payload["base_tree"] == f.seed["tree"]
    assert len(direct.payload["tree"]) == len(overlay.content)
    assert len(overlay.payload["tree"]) == 127


def test_optional_write_denied_after_delayed_readback():
    f = Fixture(faults={"delay": 3}, ref=True, draft=True)
    report = f.run()
    assert report["failure"]["reason"] == "delayed_visibility"
    assert report["stop"]["reason"] == "optional_dependencies_unverified"
    assert report["budget"]["ref"] == report["budget"]["draft"] == 0


def test_tree_failure_differs_by_transport_and_observer():
    f = Fixture()
    nested = f.session.trials["A"][1]
    root = f.session.trials["A"][2]

    def wire(method, route, body, secret, timeout, event):
        if route == nested.route and route in f.created:
            if (event["actor"], event["transport"]) == ("writer", "fixed"):
                return 404, {}
        return f.wire(method, route, body, secret, timeout, event)

    f.session.wire = wire
    report = f.run()
    assert report["trials"] == {
        "A": "persistent_404",
        "B": "immediate_visibility",
        "C": "immediate_visibility",
    }
    assert [
        (e["actor"], e["transport"], e["status"])
        for e in report["events"]
        if e["stage"] == "immediate" and e["route"] == nested.route
    ] == [
        ("writer", "fixed", 404),
        ("observer", "fixed", 200),
        ("writer", "ordinary", 200),
    ]
    assert root.route not in f.created


def test_lost_control_stops_independent_trials():
    f = Fixture(faults={"delay": 60})

    def wire(method, route, body, secret, timeout, event):
        if route in f.controls and event["stage"] == "read_controls_after_404":
            return 404, {}
        return f.wire(method, route, body, secret, timeout, event)

    f.session.wire = wire
    report = f.run()
    assert report["failure"]["reason"] == "lost_seed_read_control"
    assert report["budget"]["object"] == report["budget"]["revoke"] == 1


@pytest.mark.parametrize(
    "writer",
    [
        "ghs_" + "z" * 36,
        "ghs_0000000_synthetic-"
        + "x" * 100
        + ".fixture_"
        + "y" * 300
        + ".signature-"
        + "z" * 71,
    ],
    ids=["legacy", "stateless"],
)
@pytest.mark.parametrize("scope_mismatch", [False, True])
def test_minted_token_formats_and_revocation(tmp_path, writer, scope_mismatch):
    f = Fixture()
    f.writer = writer
    path = tmp_path / "progress.jsonl"

    def wire(method, route, body, secret, timeout, event):
        status, value = f.wire(method, route, body, secret, timeout, event)
        if route == lab.MINT and scope_mismatch:
            value["permissions"] = {"contents": "write"}
        return status, value

    f.session.wire = wire
    with lab.exclusive(path) as output:
        f.session.journal = output
        report = f.run()
    if scope_mismatch:
        assert report["failure"]["reason"] == "mint_scope_mismatch"
        assert report["budget"]["object"] == 0
    else:
        assert report["failure"] is None
        assert report["budget"]["object"] == 6
    mint = next(event for event in report["events"] if event["route"] == lab.MINT)
    assert mint["safe_writer_token_recovered"] is True
    assert report["revocation"] == "confirmed"
    assert report["budget"]["revoke"] == 1
    for secret in (f.writer, f.observer, f.jwt):
        assert secret not in json.dumps(report)
        assert secret not in lab.summary(report)
        assert secret.encode() not in path.read_bytes()


def test_unrecoverable_mint_does_not_claim_cleanup():
    f = Fixture()

    def wire(method, route, body, secret, timeout, event):
        if route == lab.MINT:
            raise lab.Stop("exchange_timeout")
        return f.wire(method, route, body, secret, timeout, event)

    f.session.wire = wire
    report = f.run()
    assert report["failure"]["reason"] == "exchange_timeout"
    assert report["revocation"] == "uncertain_no_token"
    assert report["budget"]["revoke"] == 0


def test_restrictive_evidence_files(tmp_path):
    path = tmp_path / "report.json"
    with lab.exclusive(path) as output:
        lab.preserve(output, b"{}\n")
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.read_bytes() == b"{}\n"
    with pytest.raises(FileExistsError):
        lab.exclusive(path)


@pytest.mark.parametrize(
    "token",
    [
        None,
        123,
        "",
        " ",
        "ghs_a b",
        "ghs_a\t",
        "ghs_a\r\nInjected: value",
        "ghs_a\x00",
        "ghs_a\x7f",
        "ghs_a\xa0",
        "ghs_a,ghs_b",
        'ghs_a"b',
        "a" * 8193,
    ],
    ids=[
        "missing",
        "number",
        "empty",
        "space",
        "embedded-space",
        "tab",
        "crlf",
        "nul",
        "delete",
        "unicode-space",
        "comma",
        "quote",
        "oversize",
    ],
)
def test_mint_rejects_malformed_writer_token(token):
    assert_mint_token_unrecoverable(Fixture(), token)


@pytest.mark.parametrize("credential", ["observer", "jwt"])
def test_mint_must_not_reuse_another_authentication_context(credential):
    f = Fixture()
    assert_mint_token_unrecoverable(f, getattr(f, credential))


def assert_mint_token_unrecoverable(f, token):

    def wire(method, route, body, secret, timeout, event):
        assert route != lab.REVOKE
        status, value = f.wire(method, route, body, secret, timeout, event)
        if route == lab.MINT:
            value["token"] = token
        return status, value

    f.session.wire = wire
    report = f.run()
    assert report["failure"]["reason"] == "mint_token_unrecoverable"
    mint = next(event for event in report["events"] if event["route"] == lab.MINT)
    assert mint["safe_writer_token_recovered"] is False
    assert report["cleanup_failure"] == "no_safe_writer_token"
    assert report["revocation"] == "uncertain_no_token"
    assert report["budget"] == {
        "read": 8,
        "object": 0,
        "mint": 1,
        "ref": 0,
        "draft": 0,
        "revoke": 0,
    }


@pytest.mark.parametrize("cleanup_raises", [False, True])
def test_unexpected_readback_failure_preserves_evidence(tmp_path, cleanup_raises):
    f = Fixture()
    path = tmp_path / "progress.jsonl"

    def journal():
        return [json.loads(line) for line in path.read_bytes().splitlines()]

    def wire(method, route, body, secret, timeout, event):
        # The intent is readable from disk before any side effect is attempted.
        records = journal()
        assert records[-1]["record"] == "request_intent"
        assert records[-1]["event"]["route"] == route
        if event["stage"] == "immediate":
            raise RuntimeError(f.observer)
        if route == lab.REVOKE:
            assert records[-2]["record"] == "session_stop"
            assert records[-2]["reason"] == "unexpected_exception"
            if cleanup_raises:
                raise RuntimeError(f.writer)
        return f.wire(method, route, body, secret, timeout, event)

    f.session.wire = wire
    with lab.exclusive(path) as output:
        f.session.journal = output
        report = f.run()
    records = journal()
    assert records[-1]["record"] == "session_end"
    assert report["failure"] == {
        "trial": "A",
        "stage": "immediate",
        "reason": "unexpected_exception",
    }
    assert report["revocation"] == ("uncertain" if cleanup_raises else "confirmed")
    assert report.get("cleanup_failure") == (
        "unexpected_exception" if cleanup_raises else None
    )
    assert report["budget"]["object"] == report["budget"]["revoke"] == 1
    assert any(
        line["event"].get("status") == 201
        for line in records
        if line["record"] == "request_outcome"
    )
    for secret in (f.writer, f.observer, f.jwt):
        assert secret not in json.dumps(report)
        assert secret.encode() not in path.read_bytes()


def test_keyboard_interrupt_during_revoke_is_uncertain():
    f = Fixture()

    def wire(method, route, body, secret, timeout, event):
        if route == lab.REVOKE:
            raise KeyboardInterrupt
        return f.wire(method, route, body, secret, timeout, event)

    f.session.wire = wire
    report = f.run()
    assert report["revocation"] == "uncertain"
    assert report["cleanup_failure"] == "interrupted"
    assert report["budget"]["revoke"] == 1


def test_cli_persists_report_on_sigterm_during_mint(monkeypatch, tmp_path):
    f = Fixture()
    directory = tmp_path / "evidence"
    credentials = tmp_path / "lab"
    credentials.mkdir()

    def wire(method, route, body, secret, timeout, event):
        if route == lab.MINT:
            lab.signal.raise_signal(lab.signal.SIGTERM)
        return f.wire(method, route, body, secret, timeout, event)

    f.session.wire = wire
    monkeypatch.setattr(lab, "SEED", f.seed["commit"])
    monkeypatch.setattr(lab, "SEED_TREE", f.seed["tree"])
    monkeypatch.setattr(
        lab,
        "load",
        lambda path: {
            "seed": f.seed,
            "evidence": {"observer_id": 42},
            "approval": {"ref": False, "draft": False},
        }[path.name],
    )
    monkeypatch.setattr(lab, "checked_approval", lambda *_args: "8.8.8.8")
    monkeypatch.setattr(
        lab,
        "credential",
        lambda _path, name: {
            "writer.jwt": f.jwt,
            "observer.token": f.observer,
        }[name],
    )
    monkeypatch.setattr(lab, "HTTPS", lambda _peer: wire)

    def session(*_args, journal, **_kwargs):
        f.session.journal = journal
        return f.session

    monkeypatch.setattr(lab, "Session", session)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            str(SCRIPT),
            "live",
            "--seed",
            "seed",
            "--approval",
            "approval",
            "--operator-evidence",
            "evidence",
            "--evidence-dir",
            str(directory),
            "--writer-jwt",
            str(credentials / "writer.jwt"),
            "--observer-token",
            str(credentials / "observer.token"),
        ],
    )
    previous = lab.signal.getsignal(lab.signal.SIGTERM)
    assert lab.main() == 1
    assert lab.signal.getsignal(lab.signal.SIGTERM) == previous
    report = json.loads((directory / "report.json").read_bytes())
    assert report["failure"]["reason"] == "interrupted"
    assert report["revocation"] == "confirmed"
    assert report["budget"]["object"] == 0
    assert report["budget"]["mint"] == report["budget"]["revoke"] == 1
    assert "interrupted" in (directory / "summary.txt").read_text()
    assert (directory / "progress.jsonl").stat().st_mode & 0o777 == 0o600


def test_failed_journal_blocks_new_effects_but_allows_one_revoke(tmp_path):
    f = Fixture()
    with lab.exclusive(tmp_path / "progress.jsonl") as stream:

        def wire(method, route, body, secret, timeout, event):
            if route == lab.MINT:
                stream.close()
            return f.wire(method, route, body, secret, timeout, event)

        f.session.wire = wire
        f.session.journal = stream
        report = f.run()
    assert (
        report["evidence_failure"]
        == report["failure"]["reason"]
        == "journal_write_failed"
    )
    assert report["revocation"] == "confirmed"
    assert report["budget"]["object"] == 0
    assert report["budget"]["revoke"] == 1
