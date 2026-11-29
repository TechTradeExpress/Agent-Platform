"""Explicit operator workflow for PUB-12. The default invocation is inert."""

import argparse
import base64
import fcntl
import os
import pwd
import re
import secrets
import select
import stat
import sys
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import NamedTuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agent_platform import worker_publish_artifact as art
from agent_platform import worker_publish_case as state
from agent_platform import worker_publish_observer as observer
from agent_platform import worker_publish_operator as operator
from agent_platform import worker_publish_pre_spend as prespend
from agent_platform import worker_publish_reconciliation as rec
from agent_platform import worker_publish_recovery_paths as role_paths
from agent_platform.worker_publish_io import Journal, read_file
from tools import pub12_fixture as synthetic

ROOT = Path("/root/pub12-209")
APP_KEY = Path("/etc/ap-publisher-keys/worker.pem")
PIN = role_paths.INPUT / "approval-pin"
PACKAGE_COMMIT = "7f92fef50cb3befebe8a9795951cc9d05001dd44"
PACKAGE_TREE = "7a5a3be2137327b619698843a5684bb264215015"
PACKAGE_VERSION = "0.1.0-9~git" + PACKAGE_COMMIT
CASE_LIMIT = 600
LIMIT = 32768
ROLES = ("signer", "publisher")
PHASES = ("observe", *ROLES)
TO_VM = {
    "plan.json",
    "approval.pub",
    "observer.pub",
    *(p + ".response" for p in PHASES),
}
TO_CUSTODY = {p + ".request" for p in PHASES}
FRAME_PREFIX = b"PUB12/1\n"
FRAME_END = b".\n"
FRAME_WIDTH = 256
FRAME_LIMIT = 45000
FRAME_TIMEOUT = 15
MODULE_DIR = Path("/usr/lib/ap-worker-publisher/agent_platform")
MODULES = {
    name + ".py"
    for name in """
    __init__ worker_publisher worker_publish_artifact worker_publish_io
    worker_publish_signer
    worker_publish_export worker_publish_operator worker_publish_reconciliation
    worker_publish_case worker_publish_observer worker_publish_recovery_paths
    worker_publish_generation
    """.split()
}
PAYLOAD = {str(MODULE_DIR / name) for name in MODULES} | {
    directory + role_paths.role_unit(role).removesuffix(".service") + suffix
    for role in ROLES
    for directory, suffix in (
        ("/usr/libexec/", ""),
        ("/etc/apparmor.d/", ""),
        ("/usr/lib/systemd/system/", ".service"),
    )
}
BANNED_ENV = {
    "CREDENTIALS_DIRECTORY",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GIT_ASKPASS",
    "SSH_AUTH_SOCK",
    "SSLKEYLOGFILE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "DBUS_SYSTEM_BUS_ADDRESS",
    "SYSTEMD_BUS_ADDRESS",
}
OBSERVATIONS = {"hypervisor", "clean_install", "maintenance", "resources", "kernel"}
ACL_NAMES = {"system.posix_acl_access", "system.posix_acl_default"}
ABSENT = (
    APP_KEY.parent,
    role_paths.INPUT,
    Path(state.CASE_DIRECTORY),
    role_paths.SIGNER_JOURNAL.parent,
    role_paths.PUBLISHER_JOURNAL.parent,
    role_paths.ARTIFACT_CHANNEL.parent,
    Path(role_paths.GRANT_DIRECTORY),
    Path(role_paths.LIVE_PATH),
    role_paths.SIGNER_OUTPUT.parent,
    role_paths.PUBLISHER_RUNTIME,
    Path("/run/ap-publisher-signer"),
    Path("/etc/ap-publisher"),
    Path("/var/lib/ap-publisher"),
    Path("/var/lib/ap-publisher-signer"),
    Path(role_paths.LIVE_NAMESPACE),
    *(Path("/run/credentials") / role_paths.role_unit(role) for role in ROLES),
)


def _root():
    art.need(os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 0)
    art.need(not BANNED_ENV.intersection(os.environ))


def _read(directory, name, limit=LIMIT):
    # The external custody owner need not be root. Check the same private
    # singly-linked bounded leaf and confirm it has not changed during the read.
    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        dir_fd=directory,
    )
    try:
        before = os.fstat(fd)
        art.need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1)
        art.need(before.st_uid == os.getuid() and before.st_gid == os.getgid())
        art.need(stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= limit)
        raw = os.pread(fd, limit + 1, 0)
        after = os.stat(name, dir_fd=directory, follow_symlinks=False)
        art.need(os.path.samestat(before, after) and len(raw) == before.st_size)
        for check in (after, os.fstat(fd)):
            art.need(
                (
                    before.st_mode,
                    before.st_uid,
                    before.st_gid,
                    before.st_nlink,
                    before.st_size,
                    before.st_mtime_ns,
                    before.st_ctime_ns,
                )
                == (
                    check.st_mode,
                    check.st_uid,
                    check.st_gid,
                    check.st_nlink,
                    check.st_size,
                    check.st_mtime_ns,
                    check.st_ctime_ns,
                )
            )
        return raw
    finally:
        os.close(fd)


@contextmanager
def private(path):
    with prespend.private_directory(path) as directory:
        st = os.fstat(directory)
        art.need(stat.S_IMODE(st.st_mode) == 0o700)
        art.need(st.st_uid == os.getuid() and st.st_gid == os.getgid())
        yield directory


def _save(directory, leaf, value):
    prespend.retain(directory, leaf, art.encoded(value))


def _public(directory):
    return tuple(
        _read(directory, name + ".pub", 32) for name in ("approval", "observer")
    )


def custody_init(path, case_id):
    art.need(os.getuid() == os.geteuid() != 0 and observer._sha256(case_id))
    art.need(not BANNED_ENV.intersection(os.environ))
    with prespend.private_directory(path.parent) as parent:
        art.need(path.name not in {"", ".", ".."})
        os.mkdir(path.name, 0o700, dir_fd=parent)
        os.fsync(parent)
    with private(path) as ledger:
        pins = {}
        for name in ("approval", "observer"):
            private_key = Ed25519PrivateKey.generate()
            public_key = private_key.public_key().public_bytes_raw()
            prespend.retain(ledger, name + ".key", private_key.private_bytes_raw())
            prespend.retain(ledger, name + ".pub", public_key)
            pins[name] = art.digest(public_key)
        _save(
            ledger,
            "case.json",
            {"case": case_id, "kind": "PUB12_SYNTHETIC", "keys": pins},
        )


@contextmanager
def _custody_lock(directory):
    fd = os.open(
        "case.json",
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        dir_fd=directory,
    )
    try:
        info = os.fstat(fd)
        art.need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        art.need(stat.S_IMODE(info.st_mode) == 0o600)
        art.need(info.st_uid == os.getuid() and info.st_gid == os.getgid())
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        art.need(
            os.path.samestat(
                info,
                os.stat("case.json", dir_fd=directory, follow_symlinks=False),
            )
        )
        yield
    finally:
        os.close(fd)


def _retain_approval(ledger, phase, raw, digest, observe_raw):
    art.need(_read(ledger, phase + ".request") == raw)
    if phase != "observe":
        art.need(_read(ledger, "observe.request") == observe_raw)
    prespend.retain(ledger, phase + ".approved", digest.encode())


def custody_respond(path, phase, request_sha256):
    art.need(phase in {"observe", *ROLES} and observer._sha256(request_sha256))
    art.need(
        os.getuid() == os.geteuid() != 0 and not BANNED_ENV.intersection(os.environ)
    )
    with private(path) as ledger, _custody_lock(ledger):
        marker = rec._canonical(_read(ledger, "case.json"))
        art.need(
            set(marker) == {"case", "kind", "keys"}
            and marker["kind"] == "PUB12_SYNTHETIC"
        )
        keys = _public(ledger)
        art.need(
            marker["keys"]
            == dict(zip(("approval", "observer"), map(art.digest, keys), strict=True))
        )
        case_id = marker["case"]
        art.need(observer._sha256(case_id))
        raw = _read(ledger, phase + ".request")
        art.need(art.digest(raw) == request_sha256)
        request = rec._canonical(raw)
        art.need(request["case"] == case_id)
        initial = request
        observe_raw = raw
        if phase != "observe":
            observe_raw = _read(ledger, "observe.request")
            art.need(
                _read(ledger, "observe.approved", 64)
                == art.digest(observe_raw).encode()
            )
            initial = rec._canonical(observe_raw)
        art.need(set(initial) == {"case", "launch", "issued", "identities", "identity"})
        fixture = synthetic.build(
            initial["launch"], initial["issued"], initial["identities"]
        )
        art.need(initial["case"] == case_id)
        now = int(time.time())
        art.need(fixture.issued <= now < fixture.expires)
        # Check the staged artifact binding shape before spending.
        identity = initial["identity"]
        art.need(
            type(identity) is list
            and len(identity) == 2
            and all(type(n) is int and 0 < n < 2**64 for n in identity)
        )
        approval = Ed25519PrivateKey.from_private_bytes(
            _read(ledger, "approval.key", 32)
        )
        witness = Ed25519PrivateKey.from_private_bytes(
            _read(ledger, "observer.key", 32)
        )
        art.need(
            tuple(k.public_key().public_bytes_raw() for k in (approval, witness))
            == keys
        )
        if phase == "observe":
            _retain_approval(ledger, phase, raw, request_sha256, observe_raw)
            reply = synthetic.observe(fixture, witness, approval, ledger, now)
        else:
            art.need(set(request) == {"case", "grant"})
            retained = rec._canonical(_read(ledger, "observe.response"))
            synthetic.verify_observation(
                fixture,
                retained,
                keys[1],
                keys[0],
                tuple(map(art.digest, keys)),
                now,
            )
            field = request["grant"]
            expected = synthetic.grant(
                fixture,
                retained,
                phase,
                identity,
                field.get("signer_result_sha256"),
                field.get("signer_journal_sha256"),
            )
            art.need(field == expected)
            if phase == "publisher":
                signer_raw = art.encoded(
                    synthetic.grant(fixture, retained, "signer", identity)
                )
                art.need(
                    _read(ledger, "signer.issued", 64)
                    == art.digest(signer_raw).encode()
                )
                signer_reply = rec._canonical(_read(ledger, "signer.response"))
                art.need(set(signer_reply) == {"signature"})
                observer.verify(
                    keys[0],
                    marker["keys"]["approval"],
                    "recovery-signer",
                    signer_raw,
                    bytes.fromhex(signer_reply["signature"]),
                )
            # Even a lost response leaves a consumed role receipt. Do not retry.
            _retain_approval(ledger, phase, raw, request_sha256, observe_raw)
            prespend.retain(
                ledger, phase + ".issued", art.digest(art.encoded(field)).encode()
            )
            reply = {
                "signature": prespend.sign_grant(
                    ledger,
                    phase,
                    art.encoded(field),
                    approval,
                    now,
                ).hex()
            }
        _save(ledger, phase + ".response", reply)


def _kernel(path, max_bytes=65536):
    with Path(path).open("rb") as fd:
        raw = fd.read(max_bytes + 1)
    art.need(len(raw) <= max_bytes)
    return raw


def plan_check(plan, now):
    art.need(
        set(plan)
        == {
            "case",
            "target",
            "vmid",
            "boot",
            "machine",
            "dmi",
            "mounts_sha256",
            "candidate_sha256",
            "package_version",
            "keys",
            "payload",
            "review",
            "expires",
        }
    )
    art.need(
        plan["target"] == "rehearsal01"
        and type(plan["vmid"]) is int
        and plan["vmid"] == 104
    )
    art.need(plan["package_version"] == PACKAGE_VERSION)
    art.need(type(plan["expires"]) is int and now < plan["expires"] <= now + CASE_LIMIT)
    art.need(
        set(plan["keys"]) == {"approval", "observer"}
        and len(set(plan["keys"].values())) == 2
    )
    art.need(set(plan["payload"]) == PAYLOAD and set(plan["review"]) == OBSERVATIONS)
    art.need(
        all(
            observer._sha256(item)
            for item in (
                plan["case"],
                plan["mounts_sha256"],
                plan["candidate_sha256"],
                *plan["keys"].values(),
                *plan["payload"].values(),
                *plan["review"].values(),
            )
        )
    )


def check_host(plan):
    _root()
    art.need(os.uname().nodename == plan["target"] and os.uname().machine == "x86_64")
    art.need(_kernel("/proc/1/comm", 64) == b"systemd\n")
    for namespace in ("pid", "mnt", "net", "user", "cgroup"):
        art.need(
            os.path.samestat(
                os.stat(f"/proc/self/ns/{namespace}"),
                os.stat(f"/proc/1/ns/{namespace}"),
            )
        )
    art.need(_kernel("/etc/debian_version", 128).split(b".")[0] == b"13")
    art.need(role_paths.boot_id() == plan["boot"])
    art.need(_kernel("/etc/machine-id", 128).decode().strip() == plan["machine"])
    art.need(
        _kernel("/sys/class/dmi/id/product_uuid", 128).decode().strip() == plan["dmi"]
    )
    art.need(art.digest(_kernel("/proc/1/mountinfo")) == plan["mounts_sha256"])
    # The signed-off mount inventory also covers integrations invisible here.
    art.need(set(os.listdir("/sys/class/net")) == {"lo"})
    art.need(len(_kernel("/proc/net/route").splitlines()) == 1)
    art.need(
        all(
            line.split()[-1] == b"lo"
            for line in _kernel("/proc/net/ipv6_route").splitlines()
        )
    )
    art.need(_kernel("/sys/module/apparmor/parameters/enabled", 16) == b"Y\n")
    art.need(bool(_kernel("/sys/fs/cgroup/cgroup.controllers", 256).split()))
    art.need(operator.systemctl("--version").splitlines()[0].startswith("systemd 257 "))
    art.need(operator.systemctl("list-jobs", "--no-legend") in {"", "No jobs running."})


class UnitRun(NamedTuple):
    result: str
    code: str
    status: str
    stamp: str
    invocation: str


def invocation_id(value):
    return (
        isinstance(value, str)
        and re.fullmatch("[0-9a-f]{32}", value)
        and value != "0" * 32
    )


def _unit_expected(role):
    unit = role_paths.role_unit(role)
    account = operator.ROLES[role]
    return {
        "Id": unit,
        "Names": unit,
        "UnitFileState": "static",
        "LoadState": "loaded",
        "FragmentPath": "/usr/lib/systemd/system/" + unit,
        "DropInPaths": "",
        "NeedDaemonReload": "no",
        "ActiveState": "inactive",
        "SubState": "dead",
        "MainPID": "0",
        "ControlPID": "0",
        "Job": "",
        "Transient": "no",
        "Type": "oneshot",
        "User": account,
        "Group": account,
        "PrivateNetwork": "yes",
        "IPAddressAllow": "",
        "NetworkNamespacePath": "",
        "JoinsNamespaceOf": "",
        "CapabilityBoundingSet": "",
        "AmbientCapabilities": "",
        "SocketBindDeny": "any",
        "ProtectSystem": "strict",
        "ProtectHome": "yes",
        "PrivateDevices": "yes",
        "ProtectProc": "invisible",
        "ProcSubset": "pid",
        "RestrictNamespaces": "yes",
        "Restart": "no",
        "NoNewPrivileges": "yes",
        "RestrictAddressFamilies": "AF_UNIX",
        "AppArmorProfile": unit.removesuffix(".service"),
        "ControlGroup": "",
    }


def _unit(role):
    expected = _unit_expected(role)
    state_fields = (
        "Result",
        "ExecMainCode",
        "ExecMainStatus",
        "ExecMainStartTimestampMonotonic",
        "InvocationID",
    )
    value = role_paths._show(
        operator.systemctl,
        expected["Id"],
        (*expected, "IPAddressDeny", *state_fields),
    )
    art.need({k: value[k] for k in expected} == expected)
    art.need(sorted(value["IPAddressDeny"].split()) == ["0.0.0.0/0", "::/0"])
    role_paths.check_role_exec(operator, role)
    current = value["InvocationID"]
    art.need(current in {"", "0" * 32} or invocation_id(current))
    return UnitRun(
        *(value[k] for k in state_fields[:-1]),
        current if invocation_id(current) else "",
    )


def _unused(state):
    return state.code == state.status == state.stamp == "0" and not state.invocation


def _package(plan):
    checkout = operator.command(
        [
            "/usr/bin/dpkg-query",
            "-W",
            "-f=${Version} ${Status}",
            "agent-platform-worker",
        ]
    )
    art.need(checkout == PACKAGE_VERSION + " install ok installed")
    art.need(
        operator.command(["/usr/bin/dpkg", "--verify", "agent-platform-worker"]) == ""
    )
    metadata = art.decode(
        read_file(
            "/usr/share/doc/agent-platform-worker/build.json",
            0,
            LIMIT,
        )
    )
    art.need(
        metadata["source_commit"] == PACKAGE_COMMIT
        and metadata["source_tree"] == PACKAGE_TREE
    )
    art.need(
        metadata["build_kind"] == "candidate"
        and metadata["release_authorized"] is False
    )
    art.need(set(os.listdir(MODULE_DIR)) == MODULES)
    for path, digest in plan["payload"].items():
        raw = read_file(
            path,
            0,
            256 * 1024,
            allow_empty=path == str(MODULE_DIR / "__init__.py"),
        )
        art.need(art.digest(raw) == digest)


def preflight(plan, directory):
    plan_check(plan, int(time.time()))
    check_host(plan)
    art.need(
        set(os.listdir(directory))
        == {
            "plan.json",
            "candidate.deb",
            "approval.pub",
            "observer.pub",
        }
    )
    before = tuple(_unit(role) for role in ROLES)
    art.need(all(_unused(state) for state in before))
    art.need(not any(os.path.lexists(path) for path in ABSENT))
    live = role_paths._show(operator.systemctl, role_paths.LIVE_UNIT, ("LoadState",))
    art.need(live == {"LoadState": "not-found"})
    artifact = _read(directory, "candidate.deb", 8 * 1024 * 1024)
    art.need(art.digest(artifact) == plan["candidate_sha256"])
    for role in ROLES:
        unit = operator.unit(role)
        expected = {
            "Id": unit,
            "Names": unit,
            "LoadState": "loaded",
            "FragmentPath": "/usr/lib/systemd/system/" + unit,
            "DropInPaths": "",
            "ActiveState": "inactive",
            "SubState": "dead",
            "MainPID": "0",
            "ControlPID": "0",
            "Job": "",
            "Transient": "no",
            "ExecMainStartTimestampMonotonic": "0",
        }
        art.need(role_paths._show(operator.systemctl, unit, expected) == expected)
    _package(plan)
    public = _public(directory)
    art.need(
        tuple(map(art.digest, public))
        == tuple(plan["keys"][name] for name in ("approval", "observer"))
    )
    profiles = _kernel("/sys/kernel/security/apparmor/profiles")
    for role in ROLES:
        name = role_paths.role_unit(role).removesuffix(".service").encode()
        art.need(
            [line for line in profiles.splitlines() if line.startswith(name + b" ")]
            == [name + b" (enforce)"]
        )
    identities = {"worker_uid": pwd.getpwnam("agentdev").pw_uid}
    for role in ROLES:
        account = operator.ROLES[role]
        user = pwd.getpwnam(account)
        art.need(os.getgrouplist(account, user.pw_gid) == [user.pw_gid])
        identities.update({role + "_uid": user.pw_uid, role + "_gid": user.pw_gid})
    return public, identities


def _new_dir(path, mode, owner=0, group=0):
    with prespend.private_directory(path.parent) as parent:
        os.mkdir(path.name, 0o700, dir_fd=parent)
        fd = os.open(
            path.name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=parent,
        )
        try:
            os.fchown(fd, owner, group)
            os.fchmod(fd, mode)
            art.need(not ACL_NAMES.intersection(os.listxattr(fd)))
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)


def _new_journal(path, uid, gid):
    _new_dir(path.parent, 0o700, uid, gid)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(
            path.name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=directory,
        )
        try:
            os.fchown(fd, uid, gid)
            art.need(not ACL_NAMES.intersection(os.listxattr(fd)))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(directory)
    finally:
        os.close(directory)


def _journal(path, uid, previous, expected=None):
    j = Journal(str(path), previous, inspect_owner=uid)
    try:
        raw = os.pread(j.fd, j.size + 1, 0)
        art.need(art.digest(raw) == j.sha256)
        art.need(raw == b"".join(art.encoded(event) + b"\n" for event in j.events))
        records = [event["record"] for event in j.events]
        art.need(records == ([] if expected is None else expected))
        return j.identity
    finally:
        j.close()


@contextmanager
def _liveness(launch):
    fd = os.open(
        role_paths.LIVE_PATH,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o644,
    )
    try:
        os.fchmod(fd, 0o644)
        art.need(os.write(fd, launch.encode()) == 64)
        fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def run(fixture, operations, public, pins, now):
    """Synthetic controller flow. Operations owns the bounded execution boundary."""
    identity = operations.stage(fixture, pins[0])
    observation = operations.exchange(
        "observe",
        {
            "launch": fixture.launch,
            "issued": fixture.issued,
            "identity": identity,
            "identities": {name: fixture.task[name] for name in synthetic.IDENTITIES},
        },
    )
    synthetic.verify_observation(
        fixture, observation, public[1], public[0], pins, now()
    )
    with operations.liveness(fixture.launch):
        handoff = None
        for role in ROLES:
            extra = () if handoff is None else tuple(map(art.digest, handoff[1:]))
            fields = synthetic.grant(fixture, observation, role, identity, *extra)
            reply = operations.exchange(role, {"grant": fields})
            art.need(set(reply) == {"signature"})
            packet = synthetic.packet(
                fixture,
                observation,
                fields,
                bytes.fromhex(reply["signature"]),
                public[0],
                pins[0],
                identity,
                now(),
                handoff,
            )
            operations.stage_grant(role, packet)
            operations.start(role)
            if role == "signer":
                handoff = operations.signer_handoff(fixture)
                role_paths.verify_signer_journal(fixture.job, fixture.launch, *handoff)
        operations.publisher_outcome(fixture)
    return {"status": "HANDOFF_VERIFIED", "publication": "DISABLED"}


class Console:
    """VM-side adapter. The operator starts only the displayed exact unit."""

    def __init__(self, plan, directory):
        self.plan = plan
        self.directory = directory
        self.deadline = time.monotonic() + CASE_LIMIT
        self.identity = {}
        self.publisher_started = None
        self.publisher_invocation = None
        self.publisher_stamp = None

    def wait(self, text, *, field=None):
        art.need(sys.stdin.isatty() and sys.stdout.isatty())
        print(text, flush=True)
        # Interactive input must not extend the case deadline or lease.
        left = min(self.deadline - time.monotonic(), self.plan["expires"] - time.time())
        if hasattr(self, "fixture"):
            left = min(left, self.fixture.expires - time.time())
        art.need(left > 0 and select.select([sys.stdin], [], [], left)[0])
        line = sys.stdin.readline(80)
        if field is None:
            art.need(line == "continue\n")
            return None
        prefix = field + " "
        art.need(line.startswith(prefix) and line.endswith("\n"))
        return line[len(prefix) : -1]

    def stage(self, fixture, pin):
        self.fixture = fixture
        job = fixture.task
        _save(self.directory, "invocation.json", {"case": self.plan["case"]})
        for path in (APP_KEY.parent, PIN.parent, Path(role_paths.GRANT_DIRECTORY)):
            _new_dir(path, 0o700)
        for path, value in ((APP_KEY, synthetic.app_key()), (PIN, pin.encode())):
            with private(path.parent) as parent:
                state._create(parent, path.name, value)
        for role, path in (
            ("signer", role_paths.SIGNER_JOURNAL),
            ("publisher", role_paths.PUBLISHER_JOURNAL),
        ):
            _new_journal(path, job[role + "_uid"], job[role + "_gid"])
            self.identity[role] = _journal(path, job[role + "_uid"], art.digest(b""))
        _new_dir(role_paths.ARTIFACT_CHANNEL.parent, 0o755)
        self.artifact_identity = role_paths.stage_artifact(job, fixture.artifact)
        return self.artifact_identity

    def exchange(self, phase, fields):
        art.need(phase in PHASES)
        _save(self.directory, phase + ".request", {"case": self.plan["case"], **fields})
        expected = self.wait(
            f"Transfer {phase}.request and {phase}.response by the approved console. "
            "Type response followed by the independently supplied response SHA256.",
            field="response",
        )
        art.need(observer._sha256(expected))
        raw = _read(self.directory, phase + ".response")
        art.need(art.digest(raw) == expected)
        return rec._canonical(raw)

    @staticmethod
    def liveness(launch):
        return _liveness(launch)

    @staticmethod
    def stage_grant(role, packet):
        art.need(role in ROLES)
        with private(Path(role_paths.GRANT_DIRECTORY)) as parent:
            state._create(parent, role + ".json", packet)

    def start(self, role):
        art.need(role in ROLES)
        plan_check(self.plan, int(time.time()))
        check_host(self.plan)
        _package(self.plan)
        art.need(_unused(_unit(role)))
        job = self.fixture.task
        art.need(
            role_paths.read_role_artifact(job, self.artifact_identity)
            == self.fixture.artifact
        )
        art.need(int(time.time()) < self.fixture.expires)
        now = int(time.time())
        if role == "publisher":
            self.publisher_started = now
        unit = role_paths.role_unit(role)
        self.wait(
            "After the independent operator gate, run exactly: "
            f"/usr/bin/systemctl start {unit}\n"
            "Type continue only after successful completion and local observation."
        )
        check_host(self.plan)
        current = _unit(role)
        art.need(
            (current.result, current.code, current.status) == ("success", "1", "0")
        )
        stamp = current.stamp
        art.need(stamp.isascii() and stamp.isdecimal() and int(stamp) > 0)
        if role == "publisher":
            identity = current.invocation or self.wait(
                "PID 1 no longer exposes InvocationID. If an independent observer "
                "captured it from PID 1 during this exact start, type invocation "
                "followed by that ID. Otherwise STOP.",
                field="invocation",
            )
            art.need(invocation_id(identity))
            self.publisher_invocation = identity
            self.publisher_stamp = int(stamp)
        art.need(int(time.time()) < self.fixture.expires)

    def signer_handoff(self, fixture):
        return role_paths.inspect_signer_handoff(
            fixture.job,
            fixture.launch,
            self.identity["signer"],
        )

    def publisher_outcome(self, fixture):
        identity = _journal(
            role_paths.PUBLISHER_JOURNAL,
            fixture.task["publisher_uid"],
            None,
            synthetic.publisher_records(fixture),
        )
        art.need(
            identity == self.identity["publisher"]
            and self.publisher_started is not None
            and self.publisher_stamp is not None
            and invocation_id(self.publisher_invocation)
        )
        raw = operator.command(
            [
                "/usr/bin/journalctl",
                "--no-pager",
                "--boot",
                "--unit",
                role_paths.role_unit("publisher"),
                "--since",
                f"@{self.publisher_started}",
                "--lines",
                "25",
                "--output",
                "json",
                "--output-fields",
                "MESSAGE,_SYSTEMD_INVOCATION_ID,_SYSTEMD_UNIT,_BOOT_ID",
            ]
        )
        messages = [art.decode(line.encode()) for line in raw.splitlines()]
        positive = [
            line
            for line in messages
            if line.get("MESSAGE")
            == '{"status":"HANDOFF_VERIFIED","publication":"DISABLED"}'
        ]
        art.need(len(positive) == 1)
        message = positive[0]
        art.need(message.get("_SYSTEMD_INVOCATION_ID") == self.publisher_invocation)
        art.need(message.get("_SYSTEMD_UNIT") == role_paths.role_unit("publisher"))
        art.need(message.get("_BOOT_ID") == self.plan["boot"].replace("-", ""))
        stamp = message.get("__MONOTONIC_TIMESTAMP")
        art.need(isinstance(stamp, str) and re.fullmatch("[0-9]{1,20}", stamp))
        art.need(int(stamp) >= self.publisher_stamp)
        self.wait(
            "Confirm the external zero-peer-events record and recheck role quiescence. "
            "Type continue only if both are verified."
        )
        check_host(self.plan)
        for role in ROLES:
            _unit(role)


def frame(raw):
    art.need(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    coded = base64.b64encode(raw)
    return (
        FRAME_PREFIX
        + b"".join(
            coded[i : i + FRAME_WIDTH] + b"\n"
            for i in range(0, len(coded), FRAME_WIDTH)
        )
        + FRAME_END
    )


def unframe(wire):
    art.need(type(wire) is bytes and len(wire) <= FRAME_LIMIT)
    art.need(wire.startswith(FRAME_PREFIX) and wire.endswith(FRAME_END))
    data = wire[len(FRAME_PREFIX) : -len(FRAME_END)]
    raw = base64.b64decode(data.replace(b"\n", b""), validate=True)
    art.need(frame(raw) == wire)
    return raw


def _receive_frame(fd):
    deadline = time.monotonic() + FRAME_TIMEOUT
    data = bytearray()
    while not data.endswith(b"\n" + FRAME_END):
        remaining = deadline - time.monotonic()
        art.need(remaining > 0 and select.select([fd], [], [], remaining)[0])
        chunk = os.read(fd, min(4096, FRAME_LIMIT + 1 - len(data)))
        art.need(chunk)
        data.extend(chunk)
        art.need(len(data) <= FRAME_LIMIT)
    return bytes(data)


def _exchange_shape(leaf, raw):
    if leaf.endswith(".pub"):
        art.need(len(raw) == 32)
        return
    value = rec._canonical(raw)
    if leaf == "plan.json":
        plan_check(value, int(time.time()))
    elif leaf == "observe.request":
        art.need(set(value) == {"case", "launch", "issued", "identity", "identities"})
    elif leaf.endswith(".request"):
        art.need(set(value) == {"case", "grant"})
    elif leaf == "observe.response":
        art.need(
            set(value)
            == {
                "selection",
                "report",
                "decision",
                "selection_signature",
                "report_signature",
                "decision_signature",
                "receipt",
            }
        )
    else:
        art.need(set(value) == {"signature"})


def _exchange_file(directory, leaf, digest, wire=None):
    art.need(leaf in TO_VM | TO_CUSTODY and observer._sha256(digest))
    raw = _read(directory, leaf) if wire is None else unframe(wire)
    art.need(art.digest(raw) == digest)
    _exchange_shape(leaf, raw)
    if wire is None:
        return frame(raw)
    prespend.retain(directory, leaf, raw)
    art.need(_read(directory, leaf) == raw)
    return None


def _console_transfer(path, leaf, digest, *, receive):
    # Still requires an independently authenticated VM console. The hostname
    # and private path are local rejection checks, not hypervisor attestation.
    vm_side = os.geteuid() == 0
    allowed = TO_VM if vm_side == receive else TO_CUSTODY
    art.need(leaf in allowed and observer._sha256(digest))
    if vm_side:
        _root()
        art.need(path == ROOT and os.uname().nodename == "rehearsal01")
    else:
        art.need(
            os.getuid() == os.geteuid() and not BANNED_ENV.intersection(os.environ)
        )
    with (
        private(path) as directory,
        nullcontext() if vm_side else _custody_lock(directory),
    ):
        if not vm_side:
            marker = rec._canonical(_read(directory, "case.json"))
            art.need(marker["kind"] == "PUB12_SYNTHETIC")
        if receive:
            art.need(sys.stdin.isatty())
            _exchange_file(directory, leaf, digest, _receive_frame(sys.stdin.fileno()))
        else:
            art.need(sys.stdout.isatty())
            sys.stdout.buffer.write(_exchange_file(directory, leaf, digest))
            sys.stdout.buffer.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action")
    commands.add_parser("dry-run")
    for action in ("preflight", "execute"):
        command = commands.add_parser(action)
        command.add_argument("--plan-sha256", required=True)
    command = commands.add_parser("custody-init")
    command.add_argument("directory", type=Path)
    command.add_argument("case")
    command = commands.add_parser("custody-respond")
    command.add_argument("directory", type=Path)
    command.add_argument("phase", choices=("observe", *ROLES))
    command.add_argument("--request-sha256", required=True)
    for action in ("console-send", "console-receive"):
        command = commands.add_parser(action)
        command.add_argument("directory", type=Path)
        command.add_argument("leaf", choices=sorted(TO_VM | TO_CUSTODY))
        command.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    outcome = {"status": "STOP", "evidence": "SOURCE_ONLY", "publication": "DISABLED"}
    if args.action in (None, "dry-run"):
        print(art.encoded(outcome).decode())
        return 0
    try:
        if args.action == "custody-init":
            custody_init(args.directory, args.case)
            outcome["status"] = "SYNTHETIC_CUSTODY_INITIALIZED"
        elif args.action == "custody-respond":
            custody_respond(args.directory, args.phase, args.request_sha256)
            outcome["status"] = "SYNTHETIC_RESPONSE_RETAINED"
        elif args.action in {"console-send", "console-receive"}:
            receive = args.action == "console-receive"
            _console_transfer(args.directory, args.leaf, args.sha256, receive=receive)
            if not receive:
                return 0
            outcome["status"] = "SYNTHETIC_TRANSFER_RETAINED"
        else:
            _root()
            art.need(
                observer._sha256(args.plan_sha256)
                and os.uname().nodename == "rehearsal01"
            )
            with private(ROOT) as directory:
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                raw = _read(directory, "plan.json")
                art.need(art.digest(raw) == args.plan_sha256)
                plan = rec._canonical(raw)
                public, identities = preflight(plan, directory)
                if args.action == "execute":
                    fixture = synthetic.build(
                        secrets.token_hex(32),
                        int(time.time()),
                        identities,
                    )
                    console = Console(plan, directory)
                    console.wait(
                        "Confirm this one approved positive fixture. Type continue."
                    )
                    plan_check(plan, int(time.time()))
                    check_host(plan)
                    art.need(not any(os.path.lexists(path) for path in ABSENT))
                    outcome = run(
                        fixture,
                        console,
                        public,
                        tuple(map(art.digest, public)),
                        lambda: int(time.time()),
                    )
                    outcome["evidence"] = "OPERATOR_EXECUTION_REVIEW_REQUIRED"
                    outcome["kernel_negatives"] = "NOT_TESTED_BY_HARNESS"
                else:
                    outcome["status"] = "PREFLIGHT_CHECKED"
                    outcome["evidence"] = "READ_ONLY_OPERATOR_PREFLIGHT"
    except (Exception, KeyboardInterrupt):
        print('{"status":"STOP","publication":"DISABLED","reconcile":"OPERATOR"}')
        return 1
    print(art.encoded(outcome).decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
