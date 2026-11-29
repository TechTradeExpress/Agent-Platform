"""Source simulation only. Never enters operating-system rehearsal paths."""

import base64
import importlib.util
import os
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_platform import worker_publish_artifact as art
from agent_platform import worker_publish_case as frozen
from agent_platform import worker_publish_io as io
from agent_platform import worker_publish_observer as observer
from agent_platform import worker_publish_pre_spend as prespend
from agent_platform import worker_publish_recovery_paths as paths
from agent_platform import worker_publish_signer as signer
from agent_platform import worker_publisher as publisher

TOOLS = Path(__file__).resolve().parents[1] / "tools"


def load_tool(name, **imports):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    with pytest.MonkeyPatch.context() as patch:
        patch.setitem(sys.modules, name, module)
        for dependency, value in imports.items():
            patch.setitem(sys.modules, dependency, value)
        spec.loader.exec_module(module)
    return module


synthetic = load_tool("pub12_fixture")
# The harness imports its sibling through the source-tree tools namespace.
tools_package = ModuleType("tools")
tools_package.pub12_fixture = synthetic
tool_imports = {"tools": tools_package}
harness = load_tool("pub12_rehearsal", **tool_imports)

NOW = 202000
IDENTITIES = dict(
    publisher_uid=1101,
    publisher_gid=1101,
    signer_uid=1102,
    signer_gid=1102,
    worker_uid=1103,
)
CASE = "a" * 64


@pytest.fixture
def fixture():
    return synthetic.build("b" * 64, NOW, IDENTITIES)


class Simulated:
    def __init__(self, root, patch, fixture, capsys, fault):
        self.root = root
        self.patch = patch
        self.fixture = fixture
        self.capsys = capsys
        self.fault = fault
        self.keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
        self.public = tuple(k.public_key().public_bytes_raw() for k in self.keys)
        self.live = False
        self.liveness_checks = 0
        self.appliance = None
        self.calls = []
        self.role = None
        self.packets = {}
        self.now = NOW
        self.app_key = synthetic.app_key()

    def stage(self, fixture, pin):
        assert fixture == self.fixture and pin == art.digest(self.public[0])
        (self.root / "stage").mkdir(mode=0o700)
        for role in harness.ROLES:
            (self.root / role).touch(mode=0o600)
        (self.root / "output").mkdir(mode=0o700)
        return [7, 9]

    def exchange(self, phase, fields):
        self.calls.append(phase)
        with self.open_ledger() as directory:
            if phase == "observe":
                value = synthetic.observe(
                    self.fixture,
                    self.keys[1],
                    self.keys[0],
                    directory,
                    self.now,
                )
                if self.fault == "wrong-observer":
                    value["report_signature"] = "0" * 128
                return value
            grant = fields["grant"]
            signed = prespend.sign_grant(
                directory,
                phase,
                art.encoded(grant),
                self.keys[0],
                self.now,
            )
            if self.fault == "bad-grant" and phase == "publisher":
                signed = bytes(64)
            if self.fault == "expired":
                self.now = self.fixture.expires
            return {"signature": signed.hex()}

    @contextmanager
    def open_ledger(self):
        directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            yield directory
        finally:
            os.close(directory)

    @contextmanager
    def liveness(self, launch):
        assert launch == self.fixture.launch
        self.live = self.fault != "lost-before-claim"
        try:
            yield
        finally:
            self.live = False

    def stage_grant(self, role, packet):
        assert role not in self.packets
        self.packets[role] = packet
        self.patch.setenv(
            "CREDENTIALS_DIRECTORY", f"/run/credentials/{paths.role_unit(role)}"
        )

    def live_check(self, launch):
        self.liveness_checks += 1
        art.need(launch == self.fixture.launch and self.live)
        if self.fault == "lost-after-unknown" and self.liveness_checks == 2:
            raise art.Blocked()

    def read_artifact(self, job, identity):
        art.need(job == self.fixture.task and identity == [7, 9])
        art.need(self.fault not in {"acl", "missing-acl", "artifact-identity"})
        return self.fixture.artifact

    def credential(self, role, name, limit, *, live=False):
        assert not live and role == self.role
        credentials = {
            "handoff": self.packets[role],
            "approval-pin": art.digest(self.public[0]).encode(),
        }
        if role == "signer":
            credentials["app-key"] = self.app_key
        assert len(credentials[name]) <= limit
        return credentials[name]

    def start(self, role):
        self.role = role
        self.calls.append("start-" + role)
        with self.patch.context() as patch:
            patch.setattr(paths, "read_role_credential", self.credential)
            patch.setattr(paths, "read_role_artifact", self.read_artifact)
            patch.setattr(paths, "require_live_controller", self.live_check)
            patch.setattr(publisher, "confinement", lambda *a, **kw: None)
            # Only the production path/identity verifier is adapted here.
            # Journal bytes, flock, append, and role control flow are real.
            patch.setattr(io, "read_file", lambda *a, **kw: b"")
            patch.setattr(paths, "SIGNER_JOURNAL", self.root / "signer")
            patch.setattr(paths, "PUBLISHER_JOURNAL", self.root / "publisher")
            patch.setattr(paths, "SIGNER_OUTPUT", self.root / "output/jwt")
            patch.setattr(paths, "SIGNER_RESULT", self.root / "output/result")
            patch.setattr(paths.time, "time", lambda: self.now)
            if self.fault == "fsync-unknown":
                original = io.Journal.append

                def append(journal, record):
                    if record["phase"] == "UNKNOWN":
                        with patch.context() as force:
                            force.setattr(os, "fsync", self.failed_fsync)
                            return original(journal, record)
                    return original(journal, record)

                patch.setattr(io.Journal, "append", append)

            status = (
                signer.recovery_main()
                if role == "signer"
                else publisher.recovery_main()
            )
            self.appliance = self.capsys.readouterr().out
            art.need(status == 0)

    @staticmethod
    def failed_fsync(fd):
        raise OSError("fabricated persistence failure")

    def signer_handoff(self, fixture):
        assert fixture is self.fixture and self.live
        art.need(self.fault != "lost-after-complete")
        handoff = tuple(
            (self.root / name).read_bytes()
            for name in ("output/jwt", "output/result", "signer")
        )
        if self.fault == "changed-handoff":
            handoff = (handoff[0], b"invalid", handoff[2])
        return handoff

    def publisher_outcome(self, fixture):
        assert self.live and fixture is self.fixture
        assert self.records("publisher") == synthetic.publisher_records(fixture)
        assert (
            self.appliance == '{"status":"HANDOFF_VERIFIED","publication":"DISABLED"}\n'
        )

    def records(self, role):
        return [
            art.decode(line)["record"]
            for line in (self.root / role).read_bytes().splitlines()
        ]

    def execute(self):
        return harness.run(
            self.fixture,
            self,
            self.public,
            tuple(map(art.digest, self.public)),
            lambda: self.now,
        )


def test_positive_contract_and_replay(tmp_path, monkeypatch, fixture, capsys):
    ops = Simulated(tmp_path, monkeypatch, fixture, capsys, None)
    assert ops.execute() == {"status": "HANDOFF_VERIFIED", "publication": "DISABLED"}
    assert ops.calls == [
        "observe",
        "signer",
        "start-signer",
        "publisher",
        "start-publisher",
    ]
    assert not ops.live
    records = tuple(ops.records(role) for role in harness.ROLES)
    assert [r["phase"] for r in records[0]] == ["CLAIM", "UNKNOWN", "COMPLETE"]
    assert [r["phase"] for r in records[1]] == ["CLAIM", "HANDOFF_VERIFIED"]
    with pytest.raises(FileExistsError):
        ops.execute()
    assert tuple(ops.records(role) for role in harness.ROLES) == records
    with ops.open_ledger() as directory, pytest.raises(FileExistsError):
        synthetic.observe(fixture, ops.keys[1], ops.keys[0], directory, NOW)


@pytest.mark.parametrize(
    ("fault", "signer_phases", "publisher_staged"),
    [
        ("wrong-observer", [], False),
        ("acl", [], False),
        ("missing-acl", [], False),
        ("artifact-identity", [], False),
        ("expired", [], False),
        ("lost-before-claim", [], False),
        ("lost-after-unknown", ["CLAIM", "UNKNOWN"], False),
        ("fsync-unknown", ["CLAIM", "UNKNOWN"], False),
        ("lost-after-complete", ["CLAIM", "UNKNOWN", "COMPLETE"], False),
        ("changed-handoff", ["CLAIM", "UNKNOWN", "COMPLETE"], False),
        ("bad-grant", ["CLAIM", "UNKNOWN", "COMPLETE"], False),
    ],
)
def test_fault_retains_state(
    tmp_path, monkeypatch, fixture, capsys, fault, signer_phases, publisher_staged
):
    ops = Simulated(tmp_path, monkeypatch, fixture, capsys, fault)
    with pytest.raises((art.Blocked, ValueError)):
        ops.execute()
    assert not ops.live
    assert [r["phase"] for r in ops.records("signer")] == signer_phases
    assert not ops.records("publisher")
    assert ("publisher" in ops.packets) is publisher_staged
    assert (tmp_path / prespend.RECORD).is_file()


def test_artifact_and_role_identity(tmp_path, fixture):
    keys = (Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate())
    public = keys[0].public_key().public_bytes_raw()
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        observation = synthetic.observe(fixture, keys[1], keys[0], fd, NOW)
    finally:
        os.close(fd)
    fields = synthetic.grant(fixture, observation, "signer", [7, 9])
    sign = observer.sign(keys[0], "recovery-signer", fields)
    packet = synthetic.packet(
        fixture,
        observation,
        fields,
        sign,
        public,
        art.digest(public),
        [7, 9],
        NOW,
    )
    assert base64.b64decode(art.decode(packet)["job"]) == fixture.job
    with pytest.raises(art.Blocked):
        synthetic.packet(
            fixture,
            observation,
            fields,
            sign,
            public,
            art.digest(public),
            [1, 2],
            NOW,
        )
    with pytest.raises(art.Blocked):
        synthetic.grant(fixture, observation, "publisher-live", [7, 9])


def plan():
    return {
        "vmid": 104,
        "target": "rehearsal01",
        "case": CASE,
        "expires": NOW + 300,
        "boot": "boot",
        "machine": "machine",
        "dmi": "dmi",
        "candidate_sha256": "c" * 64,
        "mounts_sha256": "d" * 64,
        "package_version": harness.PACKAGE_VERSION,
        "keys": {"approval": "e" * 64, "observer": "f" * 64},
        "payload": dict.fromkeys(harness.PAYLOAD, "5" * 64),
        "review": dict.fromkeys(harness.OBSERVATIONS, "6" * 64),
    }


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("vmid", 103),
        ("target", "worker01"),
        ("case", "../case"),
        ("candidate_sha256", "bad"),
        ("expires", NOW),
        ("payload", {}),
        ("keys", {"approval": "a" * 64, "observer": "a" * 64}),
    ],
)
def test_plan_refuses_unsafe_fields(field, value):
    p = plan()
    harness.plan_check(p, NOW)
    p[field] = value
    with pytest.raises(art.Blocked):
        harness.plan_check(p, NOW)


def test_default_import_and_dry_run_are_inert(monkeypatch, capsys):
    def unexpected(*args, **kwargs):
        raise AssertionError("unexpected I/O")

    with monkeypatch.context() as patch:
        patch.setattr(os, "open", unexpected)
        patch.setattr(operator := harness.operator, "systemctl", unexpected)
        fresh = load_tool("pub12_rehearsal", **tool_imports)
        assert fresh.operator is operator
        assert fresh.main([]) == 0
        assert fresh.main(["dry-run"]) == 0
    assert "STOP" in capsys.readouterr().out


def test_preflight_stops_on_collision_or_candidate_mismatch(tmp_path, monkeypatch):
    p = plan()
    keys = (b"p" * 32, b"r" * 32)
    for name, data in (
        ("plan.json", b"{}"),
        ("candidate.deb", b"synthetic"),
        ("approval.pub", keys[0]),
        ("observer.pub", keys[1]),
    ):
        (tmp_path / name).write_bytes(data)
        (tmp_path / name).chmod(0o600)
    collision = tmp_path / "known-v4"
    monkeypatch.setattr(harness.time, "time", lambda: NOW)
    monkeypatch.setattr(harness, "check_host", lambda plan: None)
    monkeypatch.setattr(
        harness, "_unit", lambda role: harness.UnitRun("success", "0", "0", "0", "")
    )
    monkeypatch.setattr(harness, "ABSENT", (collision,))
    monkeypatch.setattr(paths, "_show", lambda *a: {"LoadState": "not-found"})
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(art.Blocked):  # candidate digest mismatch
            harness.preflight(p, fd)
        collision.symlink_to(tmp_path / "missing")
        p["candidate_sha256"] = art.digest(b"synthetic")
        with pytest.raises(art.Blocked):  # dangling existing alias
            harness.preflight(p, fd)
    finally:
        os.close(fd)
    assert stat.S_ISLNK(collision.lstat().st_mode)


def test_failure_output_is_fixed_and_redacted(monkeypatch, capsys):
    def failed():
        raise ValueError("synthetic credential bytes must not appear")

    monkeypatch.setattr(harness, "_root", failed)
    assert harness.main(["execute", "--plan-sha256", CASE]) == 1
    assert capsys.readouterr().out == (
        '{"status":"STOP","publication":"DISABLED","reconcile":"OPERATOR"}\n'
    )


def test_root_refuses_credential_environment(monkeypatch):
    for name in ("getuid", "geteuid", "getgid", "getegid"):
        monkeypatch.setattr(os, name, lambda: 0)
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", "/synthetic")
    with pytest.raises(art.Blocked):
        harness._root()


def test_host_refuses_unexpected_interface(monkeypatch):
    p = plan()
    table = {
        "/proc/1/comm": b"systemd\n",
        "/etc/debian_version": b"13.0",
        "/etc/machine-id": b"machine\n",
        "/sys/class/dmi/id/product_uuid": b"dmi\n",
        "/proc/1/mountinfo": b"fixture mounts",
    }
    p["mounts_sha256"] = art.digest(table["/proc/1/mountinfo"])
    monkeypatch.setattr(harness, "_root", lambda: None)
    monkeypatch.setattr(harness, "_kernel", lambda path, *a: table[path])
    monkeypatch.setattr(paths, "boot_id", lambda: "boot")
    monkeypatch.setattr(
        os,
        "uname",
        lambda: type(
            "Host",
            (),
            {
                "nodename": "rehearsal01",
                "machine": "x86_64",
            },
        )(),
    )
    stat_at = os.stat(Path(__file__))
    monkeypatch.setattr(os, "stat", lambda *a: stat_at)
    monkeypatch.setattr(os, "listdir", lambda path: ["lo", "eth0"])
    with pytest.raises(art.Blocked):
        harness.check_host(p)


def test_external_custody_consumes_each_response(tmp_path, monkeypatch, fixture):
    @contextmanager
    def scratch_directory(path):
        # Adapt only the /tmp ancestor. All ledger and leaf checks still run.
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            yield fd
        finally:
            os.close(fd)

    if os.getuid() == 0:
        pytest.skip("external custody requires an unprivileged identity")
    for name in harness.BANNED_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(prespend, "private_directory", scratch_directory)
    monkeypatch.setattr(harness.time, "time", lambda: NOW)
    path = tmp_path / "vault"
    harness.custody_init(path, CASE)
    with harness.private(path) as fd:
        harness._save(
            fd,
            "observe.request",
            {
                "case": CASE,
                "launch": fixture.launch,
                "issued": NOW,
                "identities": IDENTITIES,
                "identity": [7, 9],
            },
        )

    def respond(phase):
        raw = (path / (phase + ".request")).read_bytes()
        harness.custody_respond(path, phase, art.digest(raw))

    def reject_substitution(phase):
        leaf = path / (phase + ".request")
        original = leaf.read_bytes()
        pin = art.digest(original)
        with pytest.raises(art.Blocked):
            harness.custody_respond(path, phase, "0" * 64)
        substitute = art.decode(original)
        if phase == "observe":
            substitute["launch"] = "c" * 64
        elif phase == "signer":
            substitute["grant"]["launch_id"] = "c" * 64
        else:
            substitute["grant"]["signer_journal_sha256"] = "c" * 64
        leaf.write_bytes(art.encoded(substitute))
        with pytest.raises(art.Blocked):
            harness.custody_respond(path, phase, pin)
        assert not (path / (phase + ".approved")).exists()
        assert not (path / (phase + ".issued")).exists()
        assert not (path / (phase + ".response")).exists()
        leaf.write_bytes(original)

    reject_substitution("observe")
    assert not (path / prespend.RECORD).exists()
    respond("observe")
    with pytest.raises(FileExistsError):
        respond("observe")
    with harness.private(path) as fd:
        retained = art.decode(harness._read(fd, "observe.response"))
        for role, binding in (("signer", ()), ("publisher", ("a" * 64, "b" * 64))):
            harness._save(
                fd,
                role + ".request",
                {
                    "case": CASE,
                    "grant": synthetic.grant(fixture, retained, role, [7, 9], *binding),
                },
            )
    with pytest.raises(FileNotFoundError):
        respond("publisher")
    reject_substitution("signer")
    respond("signer")
    drop = (path / "signer.response").read_bytes()
    with pytest.raises(FileExistsError):
        respond("signer")
    assert (path / "signer.response").read_bytes() == drop
    missing = path / "signer.response"
    saved = path / "withheld"
    missing.rename(saved)
    with pytest.raises(FileNotFoundError):
        respond("publisher")
    assert not (path / "publisher.issued").exists()
    saved.rename(missing)
    reject_substitution("publisher")
    observe_leaf = path / "observe.request"
    initial = observe_leaf.read_bytes()
    observe_leaf.write_bytes(initial + b" ")
    with pytest.raises(art.Blocked):
        respond("publisher")
    assert not (path / "publisher.issued").exists()
    observe_leaf.write_bytes(initial)
    respond("publisher")
    with pytest.raises(FileExistsError):
        respond("publisher")
    assert (path / "publisher.issued").is_file()


def test_wrong_host_stops_before_opening_plan(monkeypatch, capsys):
    monkeypatch.setattr(harness, "_root", lambda: None)
    monkeypatch.setattr(
        os, "uname", lambda: type("Host", (), {"nodename": "worker01"})()
    )
    monkeypatch.setattr(harness, "private", lambda *a: pytest.fail("opened VM plan"))
    assert harness.main(["execute", "--plan-sha256", CASE]) == 1
    assert "STOP" in capsys.readouterr().out


def test_synthetic_fixture_cannot_admit_stock_frozen_case(fixture, monkeypatch):
    def fake_read(path, *args, **kwargs):
        assert path == publisher.JOB_PATH
        return fixture.job

    def forbidden(*args, **kwargs):
        pytest.fail("frozen-v4 guard continued past immutable job identity")

    monkeypatch.setattr(frozen, "read_file", fake_read)
    operator = SimpleNamespace(host_identity=lambda: IDENTITIES, journal=forbidden)
    with pytest.raises(art.Blocked):
        frozen.frozen_snapshot(operator, None)


def test_installed_payload_allows_exact_empty_package_init(monkeypatch):
    p = plan()
    init = str(harness.MODULE_DIR / "__init__.py")
    p["payload"] = {
        path: art.digest(b"" if path == init else b"package bytes")
        for path in harness.PAYLOAD
    }

    def command(argv):
        return p["package_version"] + " install ok installed" if "-W" in argv else ""

    def read(path, owner, limit, *, allow_empty=False):
        if path.endswith("/build.json"):
            return art.encoded(
                {
                    "source_commit": harness.PACKAGE_COMMIT,
                    "source_tree": harness.PACKAGE_TREE,
                    "build_kind": "candidate",
                    "release_authorized": False,
                }
            )
        assert allow_empty is (path == init)
        return b"" if path == init else b"package bytes"

    monkeypatch.setattr(harness.operator, "command", command)
    monkeypatch.setattr(harness, "read_file", read)
    with monkeypatch.context() as patch:
        patch.setattr(os, "listdir", lambda path: sorted(harness.MODULES))
        harness._package(p)


@pytest.mark.parametrize("role", harness.ROLES)
@pytest.mark.parametrize(
    ("property_name", "replacement"),
    [
        ("UnitFileState", "enabled"),
        ("IPAddressAllow", "192.0.2.1/32"),
        ("NetworkNamespacePath", "/run/netns/foreign"),
        ("JoinsNamespaceOf", "foreign.service"),
        ("CapabilityBoundingSet", "cap_net_admin"),
        ("AmbientCapabilities", "cap_net_admin"),
        ("SocketBindDeny", ""),
        ("ProtectSystem", "no"),
        ("ProtectHome", "no"),
        ("PrivateDevices", "no"),
        ("ProtectProc", "default"),
        ("ProcSubset", "all"),
        ("RestrictNamespaces", "no"),
        ("IPAddressDeny", "0.0.0.0/0 ::/0 ::/0"),
    ],
)
def test_unit_refuses_effective_property_drift(
    monkeypatch, role, property_name, replacement
):
    values = {
        **harness._unit_expected(role),
        "IPAddressDeny": "::/0 0.0.0.0/0",
        "Result": "success",
        "ExecMainCode": "0",
        "ExecMainStatus": "0",
        "ExecMainStartTimestampMonotonic": "0",
        "InvocationID": "0" * 32,
    }

    def show(_systemctl, unit, requested):
        assert unit == paths.role_unit(role) and set(requested) == set(values)
        return values

    calls = []
    monkeypatch.setattr(paths, "_show", show)
    monkeypatch.setattr(
        paths, "check_role_exec", lambda operator, name: calls.append(name)
    )
    assert harness._unused(harness._unit(role))
    values[property_name] = replacement
    with pytest.raises(art.Blocked):
        harness._unit(role)
    assert calls == [role]


@pytest.mark.parametrize("phase", harness.PHASES)
def test_concrete_console_exchange(tmp_path, monkeypatch, phase):
    vm = tmp_path / "vm"
    vault = tmp_path / "vault"
    for directory in (vm, vault):
        directory.mkdir(mode=0o700)
    monkeypatch.setattr(harness.time, "time", lambda: NOW)
    fd, custody = [os.open(path, os.O_RDONLY | os.O_DIRECTORY) for path in (vm, vault)]
    try:
        p = plan()
        plan_bytes = art.encoded(p)
        harness._exchange_file(
            fd, "plan.json", art.digest(plan_bytes), harness.frame(plan_bytes)
        )
        console = harness.Console(p, fd)
        fields = (
            {
                "launch": "b" * 64,
                "issued": NOW,
                "identity": [7, 9],
                "identities": IDENTITIES,
            }
            if phase == "observe"
            else {"grant": {}}
        )
        reply = (
            dict.fromkeys(
                {
                    "selection",
                    "report",
                    "decision",
                    "selection_signature",
                    "report_signature",
                    "decision_signature",
                    "receipt",
                },
                {},
            )
            if phase == "observe"
            else {"signature": "a" * 128}
        )

        def transfer(text, *, field=None):
            assert field == "response" and phase in text
            leaf = phase + ".request"
            raw = (vm / leaf).read_bytes()
            pin = art.digest(raw)
            wire = harness._exchange_file(fd, leaf, pin)
            with pytest.raises(art.Blocked):
                harness._exchange_file(custody, leaf, "0" * 64, wire)
            assert not (vault / leaf).exists()
            harness._exchange_file(custody, leaf, pin, wire)
            with pytest.raises(FileExistsError):
                harness._exchange_file(custody, leaf, pin, wire)
            assert (vault / leaf).read_bytes() == raw
            leaf = phase + ".response"
            harness._save(custody, leaf, reply)
            pin = art.digest(art.encoded(reply))
            wire = harness._exchange_file(custody, leaf, pin)
            harness._exchange_file(fd, leaf, pin, wire)
            return pin

        monkeypatch.setattr(console, "wait", transfer)
        assert console.exchange(phase, fields) == reply
        assert harness._read(fd, "plan.json") == plan_bytes
        with pytest.raises(art.Blocked):
            harness._exchange_file(fd, "approval.key", "a" * 64, harness.frame(b"test"))
    finally:
        os.close(fd)
        os.close(custody)


def test_receive_frame_bound_and_canonicality(monkeypatch):
    wire = harness.frame(b"x" * 600)
    reader, writer = os.pipe()
    try:
        os.write(writer, wire)
        assert harness.unframe(harness._receive_frame(reader)) == b"x" * 600
        with pytest.raises(art.Blocked):
            harness.unframe(wire.replace(b"\n.", b"\n\n."))
        with pytest.raises(art.Blocked):
            harness.unframe(b"x" * (harness.FRAME_LIMIT + 1))
        monkeypatch.setattr(harness.select, "select", lambda *a: ([], [], []))
        with pytest.raises(art.Blocked):
            harness._receive_frame(reader)
    finally:
        os.close(reader)
        os.close(writer)


@pytest.mark.parametrize("available", [True, False])
def test_console_start_binds_pid1_or_independent_invocation(
    monkeypatch, fixture, available
):
    monkeypatch.setattr(harness.time, "time", lambda: NOW)
    console = harness.Console(plan(), None)
    console.fixture = fixture
    console.artifact_identity = [7, 9]
    identity = "a" * 32
    states = iter(
        (
            harness.UnitRun("success", "0", "0", "0", ""),
            harness.UnitRun("success", "1", "0", "50", identity if available else ""),
        )
    )
    monkeypatch.setattr(harness, "_unit", lambda role: next(states))
    monkeypatch.setattr(harness, "check_host", lambda plan: None)
    monkeypatch.setattr(harness, "_package", lambda plan: None)
    monkeypatch.setattr(paths, "read_role_artifact", lambda *a: fixture.artifact)
    prompts = []

    def wait(message, *, field=None):
        prompts.append(field)
        if field:
            return identity
        assert message.count("/usr/bin/systemctl start ") == 1
        assert paths.role_unit("publisher") in message

    monkeypatch.setattr(console, "wait", wait)
    console.start("publisher")
    assert console.publisher_invocation == identity
    assert console.publisher_stamp == 50
    assert prompts == ([None] if available else [None, "invocation"])


@pytest.mark.parametrize(
    "mutation", [None, "missing", "invocation", "boot", "unit", "time"]
)
def test_console_publisher_log_correlation(monkeypatch, fixture, mutation):
    console = harness.Console(plan(), None)
    console.identity["publisher"] = (7, 9)
    console.publisher_invocation = "a" * 32
    console.publisher_stamp = 50
    console.publisher_started = NOW
    monkeypatch.setattr(harness, "_journal", lambda *a: (7, 9))
    monkeypatch.setattr(harness, "check_host", lambda plan: None)
    monkeypatch.setattr(harness, "_unit", lambda role: None)
    monkeypatch.setattr(console, "wait", lambda msg: None)
    data = {
        "MESSAGE": '{"status":"HANDOFF_VERIFIED","publication":"DISABLED"}',
        "_BOOT_ID": console.plan["boot"],
        "_SYSTEMD_UNIT": paths.role_unit("publisher"),
        "_SYSTEMD_INVOCATION_ID": console.publisher_invocation,
        "__MONOTONIC_TIMESTAMP": "50",
    }
    if mutation == "missing":
        console.publisher_invocation = None
    elif mutation is not None:
        key, value = {
            "invocation": ("_SYSTEMD_INVOCATION_ID", "b" * 32),
            "boot": ("_BOOT_ID", "another"),
            "unit": ("_SYSTEMD_UNIT", "wrong.service"),
            "time": ("__MONOTONIC_TIMESTAMP", "49"),
        }[mutation]
        data[key] = value
    monkeypatch.setattr(
        harness.operator, "command", lambda args: art.encoded(data).decode()
    )
    if mutation is None:
        console.publisher_outcome(fixture)
    else:
        with pytest.raises(art.Blocked):
            console.publisher_outcome(fixture)


def test_console_rejects_response_digest_before_parsing(tmp_path, monkeypatch):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        console = harness.Console(plan(), fd)
        harness._save(fd, "signer.response", {"signature": "a" * 128})
        monkeypatch.setattr(console, "wait", lambda *a, **kw: "b" * 64)
        with pytest.raises(art.Blocked):
            console.exchange("signer", {"grant": {}})
    finally:
        os.close(fd)
