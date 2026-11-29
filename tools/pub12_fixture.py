"""PUB-12 synthetic inputs. No host discovery, service or transport operations."""

import base64
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from agent_platform import worker_publish_artifact as art
from agent_platform import worker_publish_case as case
from agent_platform import worker_publish_observer as observer
from agent_platform import worker_publish_pre_spend as pre_spend
from agent_platform import worker_publish_reconciliation as rec
from agent_platform import worker_publish_recovery_paths as recovery
from agent_platform import worker_publisher as publisher

ORIGIN = b"PUB-12 synthetic rehearsal01 VMID 104\0"
IDENTITIES = {
    "publisher_uid",
    "publisher_gid",
    "signer_uid",
    "signer_gid",
    "worker_uid",
}
WINDOW = 240


@dataclass(frozen=True)
class Fixture:
    launch: str
    issued: int
    job: bytes
    artifact: bytes

    @property
    def expires(self):
        return self.issued + WINDOW

    @property
    def task(self):
        return rec._canonical(self.job)


def build(launch, issued, identities):
    """Build the same tiny isolated AP-WP/1 graph on either side of custody."""
    art.need(observer._sha256(launch) and type(issued) is int and issued > 0)
    art.need(set(identities) == IDENTITIES)
    blob = b"PUB-12 synthetic fixture. Publication disabled.\n"
    blob_id = art.oid("blob", blob)
    tree = b"100644 rehearsal.txt\0" + bytes.fromhex(blob_id)
    tree_id = art.oid("tree", tree)
    author = b"author Fixture <fixture@example.test> 1 +0000\n"
    committer = b"committer Fixture <fixture@example.test> 1 +0000\n"
    parent = art.oid(
        "commit", f"tree {tree_id}\n".encode() + author + committer + b"\nParent\n"
    )
    commit = (
        f"tree {tree_id}\nparent {parent}\n".encode()
        + author
        + committer
        + b"\nOffline rehearsal\n"
    )
    head = art.oid("commit", commit)
    artifact = art.encoded(
        {
            "version": art.VERSION,
            "head": head,
            "objects": [
                {
                    "kind": kind,
                    "oid": art.oid(kind, raw),
                    "data": base64.b64encode(raw).decode("ascii"),
                }
                for kind, raw in (("blob", blob), ("tree", tree), ("commit", commit))
            ],
        }
    )
    art.validate(artifact, head, tree_id, parent)
    app, installation, slug = publisher.WORKERS["worker01"]
    job = dict(
        version=art.VERSION,
        contract=publisher.HOMELAB,
        worker="worker01",
        app_id=app,
        installation_id=installation,
        app_slug=slug,
        bot_login=slug + "[bot]",
        repo_node="PUB12_SYNTHETIC",
        bot_id=4,
        owner_id=2,
        app_owner_id=3,
        issue=169,
        issue_id=5,
        ref=recovery.REF,
        id=art.digest(ORIGIN + launch.encode())[:32],
        base=parent,
        parent=parent,
        head=head,
        tree=tree_id,
        old="ABSENT",
        operation="create",
        pr=None,
        artifact_sha256=art.digest(artifact),
        expires=issued + WINDOW,
        github_ipv4="192.0.0.9",
        journal_sha256=art.digest(b""),
        signer_journal_sha256=art.digest(b""),
        **identities,
    )
    publisher.validate_job(job, issued)
    return Fixture(launch, issued, art.encoded(job), artifact)


def app_key():
    """Generate fresh synthetic material. No key-loading interface."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def observation_values(fixture):
    def marker(label):
        return art.digest(ORIGIN + fixture.launch.encode() + label.encode())

    bound = observer.binding(
        marker("snapshot"),
        fixture.job,
        marker("archive"),
        fixture.launch,
        fixture.issued,
    )
    selection = {
        "schema": "AP-worker01-selection/1",
        "administrator": observer.ADMIN,
        "source": "administrative_installation_repository_inventory",
        "binding": bound,
        "at": fixture.issued,
        "repository_ids": [publisher.REPO_ID],
    }
    objects, *_ = art.validate(
        fixture.artifact,
        fixture.task["head"],
        fixture.task["tree"],
        fixture.task["parent"],
    )
    blob = next(raw for kind, raw in objects.values() if kind == "blob")
    report = {
        "schema": "AP-worker01-observation/1",
        "binding": bound,
        "administrator": observer.ADMIN,
        "at": fixture.issued,
        "started": fixture.issued,
        "selection_sha256": art.digest(art.encoded(selection)),
        "api": {
            **{
                key: marker(key)
                for key in (
                    "classic",
                    "effective_rules",
                    "installation",
                    "app_metadata",
                )
            },
            "rulesets": [[observer.RULESET, marker("rulesets")]],
            "blob_sha256": art.digest(art.canonical("blob", blob)),
        },
    }
    decision = {
        "schema": "AP-worker01-create-draft/1",
        "binding": bound,
        "report_sha256": art.digest(art.encoded(report)),
        "issued": fixture.issued,
        "expires": fixture.expires,
    }
    return selection, report, decision


def observe(fixture, observer_key, approval_key, ledger, now):
    selection, report, decision = observation_values(fixture)
    approval_raw = art.encoded(decision)
    recovery.check_delivery_bounds(
        fixture.job,
        fixture.artifact,
        art.encoded(report),
        approval_key.public_key().public_bytes_raw(),
        approval_raw,
        None,
    )
    challenge = pre_spend.challenge(
        art.digest(approval_raw),
        fixture.launch,
        fixture.expires,
    )
    receipt = pre_spend.reserve(ledger, art.encoded(challenge), approval_key, now)
    return {
        "selection": selection,
        "report": report,
        "decision": decision,
        "selection_signature": observer.sign(
            observer_key, "selection", selection
        ).hex(),
        "report_signature": observer.sign(observer_key, "report", report).hex(),
        "decision_signature": observer.sign(
            approval_key, "create-draft", decision
        ).hex(),
        "receipt": {"record": challenge, "signature": receipt.hex()},
    }


def verify_observation(fixture, value, observer_public, approval_public, pins, now):
    selection, report, decision = observation_values(fixture)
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
    art.need(
        (value["selection"], value["report"], value["decision"])
        == (selection, report, decision)
    )
    art.need(fixture.issued <= now < fixture.expires)
    art.need(len(set(pins)) == 2)
    approval_pin, observer_pin = pins
    observer.verify_report(
        observer_public,
        observer_pin,
        art.encoded(report),
        bytes.fromhex(value["report_signature"]),
        bound=report["binding"],
        selection_bytes=art.encoded(selection),
        selection_signature=bytes.fromhex(value["selection_signature"]),
        blob_sha256=report["api"]["blob_sha256"],
        now=now,
    )
    decision_bytes = art.encoded(decision)
    observer.verify(
        approval_public,
        approval_pin,
        "create-draft",
        decision_bytes,
        bytes.fromhex(value["decision_signature"]),
    )
    receipt = value["receipt"]
    art.need(set(receipt) == {"record", "signature"})
    art.need(
        receipt["record"]
        == pre_spend.challenge(
            art.digest(decision_bytes),
            fixture.launch,
            fixture.expires,
        )
    )
    observer.verify(
        approval_public,
        approval_pin,
        "pre-spend",
        art.encoded(receipt["record"]),
        bytes.fromhex(receipt["signature"]),
    )
    recovery.check_delivery_bounds(
        fixture.job,
        fixture.artifact,
        art.encoded(report),
        approval_public,
        decision_bytes,
        None,
    )


def grant(fixture, observation, role, artifact_identity, result=None, journal=None):
    """Construct only the existing two offline grant audiences."""
    art.need(role in {"signer", "publisher"})
    art.need(
        type(artifact_identity) is list
        and len(artifact_identity) == 2
        and all(type(n) is int and 0 < n < 2**64 for n in artifact_identity)
    )
    job = fixture.task
    fields = {
        "schema": "AP-worker01-recovery-grant/1",
        "case": case.CASE,
        "generation": recovery.GENERATION,
        "role": role,
        "audience": recovery.role_unit(role),
        "launch_id": fixture.launch,
        "job_sha256": art.digest(fixture.job),
        "artifact_sha256": job["artifact_sha256"],
        "artifact_identity": artifact_identity,
        "approval_sha256": art.digest(art.encoded(observation["decision"])),
        "pre_spend_sha256": art.digest(art.encoded(observation["receipt"])),
        "observation_sha256": art.digest(art.encoded(observation["report"])),
        "main": job["parent"],
        "expires": fixture.expires,
    }
    if role == "publisher":
        art.need(observer._sha256(result) and observer._sha256(journal))
        fields.update(signer_result_sha256=result, signer_journal_sha256=journal)
    else:
        art.need(result is None and journal is None)
    return fields


def packet(
    fixture, observation, fields, signature, public, pin, identity, now, handoff=None
):
    raw = art.encoded(fields)
    decision = art.encoded(observation["decision"])
    receipt = art.encoded(observation["receipt"])
    report = art.encoded(observation["report"])
    recovery.verify_grant(
        fields["role"],
        raw,
        signature,
        public_key=public,
        key_pin=pin,
        job_bytes=fixture.job,
        artifact=fixture.artifact,
        approval=decision,
        pre_spend_receipt=receipt,
        observation=report,
        launch_id=fixture.launch,
        now=now,
        handoff=handoff,
        artifact_identity=identity,
    )
    evidence = dict(
        grant=raw,
        signature=signature,
        public_key=public,
        job=fixture.job,
        spent=decision,
        pre_spend_receipt=receipt,
        observation=report,
    )
    if handoff is not None:
        evidence.update(zip(("jwt", "result", "signer_journal"), handoff, strict=True))
    return recovery.credential_packet(fixture.launch, evidence)


def publisher_records(fixture):
    job = fixture.task
    return [
        dict(
            phase="CLAIM",
            job=job["id"],
            ref=job["ref"],
            issue=job["issue"],
            head=job["head"],
        ),
        dict(phase="HANDOFF_VERIFIED", job=job["id"], launch_id=fixture.launch),
    ]
