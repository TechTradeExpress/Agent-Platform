"""Operator-run worker01 Draft publication using the existing AP-WP/1 transaction."""

import argparse
import os
import pwd
import re
import resource
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from . import worker_publish_artifact as art
from . import worker_publisher as pub
from .worker_publish_io import HTTPS, Journal, read_file
from .worker_publish_signer import jwt_for

ROOT = Path("/etc/ap-standard-publisher")
JOB = ROOT / "job.json"
ARTIFACT = ROOT / "candidate.json"
KEY = ROOT / "private" / "worker01.pem"
JOURNAL = "/var/lib/ap-standard-publisher/journal"
CONTRACT = "standard-worker01"
FIELDS = {
    "contract",
    "repository",
    "repo_node",
    "owner_id",
    "app_owner_id",
    "bot_id",
    "issue",
    "issue_id",
    "ref",
    "base",
    "head",
    "tree",
    "artifact_sha256",
    "github_ipv4",
    "id",
    "expires",
    "journal_sha256",
    "main_app_update_denied",
}


def validate_job(job, now):
    art.need(type(job) is dict and set(job) == FIELDS)
    art.need(job["contract"] == CONTRACT and job["repository"] == pub.REPOSITORY)
    art.need(job["main_app_update_denied"] is True)
    for name in ("owner_id", "app_owner_id", "bot_id", "issue_id"):
        art.need(type(job[name]) is int and 0 < job[name] < 2**63)
    issue = job["issue"]
    art.need(type(issue) is int and 0 < issue < 2**31)
    for name in ("base", "head", "tree"):
        art.need(art.sha(job[name]))
    for name, pattern, limit in (
        ("repo_node", r"[A-Za-z0-9_=-]{1,128}", 128),
        ("id", r"[a-f0-9]{32}", 32),
        ("artifact_sha256", r"[a-f0-9]{64}", 64),
        ("journal_sha256", r"[a-f0-9]{64}", 64),
        ("ref", rf"refs/heads/feature/issue-{issue}-[a-z0-9]+(?:-[a-z0-9]+)*", 200),
    ):
        value = job[name]
        art.need(
            type(value) is str and len(value) <= limit and re.fullmatch(pattern, value)
        )
    art.need(type(job["expires"]) is int and now < job["expires"] <= now + 300)
    art.need(type(job["github_ipv4"]) is str)
    app_id, installation_id, slug = pub.WORKERS["worker01"]
    return {
        **job,
        "worker": "worker01",
        "app_id": app_id,
        "installation_id": installation_id,
        "app_slug": slug,
        "bot_login": slug + "[bot]",
        "parent": job["base"],
        "operation": "create",
        "old": "ABSENT",
        "pr": None,
    }


def trusted_process():
    publisher = pwd.getpwnam("ap-publisher")
    worker = pwd.getpwnam("agentdev")
    uid, gid = publisher.pw_uid, publisher.pw_gid
    art.need(uid not in (0, worker.pw_uid) and gid not in (0, worker.pw_gid))
    art.need(os.getresuid() == (uid,) * 3 and os.getresgid() == (gid,) * 3)
    art.need(set(os.getgroups()) <= {gid})
    art.need(sys.flags.isolated and set(os.environ) <= {"LC_CTYPE"})
    for name in (
        "__init__",
        "standard_publisher",
        "worker_publisher",
        "worker_publish_artifact",
        "worker_publish_io",
        "worker_publish_signer",
    ):
        read_file(str(Path(__file__).parent / (name + ".py")), 0, 128 * 1024)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return uid


def publish(job, order, inventory, client, jwt, journal, authorize):
    def effect(operation, target, action, *, cleanup=False):
        if not cleanup:
            authorize()
        journal.append(
            {
                "phase": "UNKNOWN",
                "job": job["id"],
                "operation": operation,
                "digest": art.digest(art.encoded(target)),
            }
        )
        result = action()
        journal.append(
            {
                "phase": "CONFIRMED",
                "job": job["id"],
                "operation": operation,
                "digest": art.digest(
                    result if type(result) is bytes else art.encoded(result)
                ),
            }
        )
        return result

    client.jwt = jwt
    failure = None
    try:
        authorize()
        client.app()
        client.observe(None)
        client.workflows(inventory)
        journal.claim(job)
        effect("mint", pub.REPO_ID, client.mint)
        for oid in order:
            if oid in client.known_objects:
                continue
            try:
                authorize()
                if not client.verify(oid, allow_missing=True):
                    effect("object", oid, lambda oid=oid: client.upload(oid))
            except pub.PublicationFailure as exc:
                exc.object_kind = client.objects[oid][0]
                exc.object_oid = oid
                raise

        def create_ref():
            node = client.observe(None)
            result = client.cas(node)
            client.observe(job["head"])
            return result

        effect("ref", job["ref"], create_ref)

        def create_draft():
            client.observe(job["head"])
            number = client.draft()
            client.job = dict(job, pr=number)
            client.observe(job["head"])
            return number

        pr = effect("draft", job["head"], create_draft)
    except Exception as exc:
        failure = exc
        raise
    finally:
        try:
            if client.token is not None:
                with pub.diagnose(pub.FailureStage.REVOKE):
                    effect("revoke", pub.REPO_ID, client.revoke, cleanup=True)
        except pub.PublicationFailure as cleanup:
            if failure is None:
                raise
            raise failure from cleanup
        finally:
            client.jwt = None
    journal.append(
        {
            "phase": "COMPLETE",
            "job": job["id"],
            "ref": job["ref"],
            "issue": job["issue"],
            "head": job["head"],
            "pr": pr,
        }
    )
    return {
        "status": "PUBLISHED",
        "pr": pr,
        "head": job["head"],
        "runtime": "LIVE_NO_GO",
    }


def reconcile_pre_ref(
    job_data, candidate, journal, observation, *, job_sha, journal_sha
):
    """Correlate retained first-blob evidence offline. Never admit another run."""
    for data, limit in (
        (job_data, 16384),
        (candidate, art.MAX_WIRE),
        (journal, 6 * 8192),
        (observation, 6 * 1024 * 1024),
    ):
        art.need(type(data) is bytes and 0 < len(data) <= limit)
    art.need(art.digest(job_data) == job_sha and art.digest(journal) == journal_sha)
    retained = art.decode(job_data)
    # Check the retained schema independently of its now-expired approval.
    art.need(type(retained) is dict and type(retained.get("expires")) is int)
    job = validate_job(retained, retained["expires"] - 1)
    empty = art.digest(b"")
    art.need(job["journal_sha256"] == empty)
    art.need(art.digest(candidate) == job["artifact_sha256"])
    objects, _, _, _ = art.validate(candidate, job["head"], job["tree"], job["base"])

    proof = art.decode(observation)
    art.need(
        type(proof) is dict
        and set(proof)
        == {
            "object",
            "object_status",
            "ref_route",
            "ref_status",
            "pulls",
            "pulls_status",
            "pulls_route",
            "object_route",
            "repo_id",
        }
    )
    value = proof["object"]
    art.need(type(value) is dict and art.sha(value.get("sha")))
    oid = value["sha"]
    art.need(oid in objects and objects[oid][0] == "blob")
    art.need(
        all(
            type(proof[field]) is int
            for field in ("repo_id", "ref_status", "pulls_status", "object_status")
        )
        and proof["repo_id"] == pub.REPO_ID
        and proof["ref_route"] == pub.ROOT + "/git/ref/" + job["ref"][5:]
        and proof["ref_status"] == 404
        and proof["pulls_route"] == pub.head_pulls(job)
        and proof["pulls_status"] == 200
        and proof["pulls"] == []
        and proof["object_route"] == pub.ROOT + "/git/blobs/" + oid
        and proof["object_status"] == 200
    )

    def effect_record(phase, operation, payload):
        return {
            "phase": phase,
            "job": job["id"],
            "operation": operation,
            "digest": art.digest(payload),
        }

    # The observed case started from an empty journal. Exact canonical bytes
    # exclude other attempts, ref/PR activity, extra minting and incomplete cleanup.
    records = [
        {
            "phase": "CLAIM",
            "job": job["id"],
            "ref": job["ref"],
            "issue": job["issue"],
            "head": job["head"],
        },
        effect_record("UNKNOWN", "mint", art.encoded(pub.REPO_ID)),
        effect_record("CONFIRMED", "mint", b"token_issued"),
        effect_record("UNKNOWN", "object", art.encoded(oid)),
        effect_record("UNKNOWN", "revoke", art.encoded(pub.REPO_ID)),
        effect_record("CONFIRMED", "revoke", b"revoked"),
    ]
    expected = []
    previous = empty
    for record in records:
        raw = art.encoded({"previous": previous, "record": record})
        expected.append(raw + b"\n")
        previous = art.digest(raw)
    art.need(journal == b"".join(expected))
    pub.Client(job, objects, None).check_readback(oid, value, pub.FailureStage.READBACK)
    return {
        "disposition": "PRE_REF_BLOB_PRESENT_REVOKED",
        "job": job["id"],
        "job_sha256": job_sha,
        "journal_sha256": journal_sha,
        "candidate_sha256": job["artifact_sha256"],
        "observation_sha256": art.digest(observation),
        "ref": job["ref"],
        "oid": oid,
    }


def diagnostic(exc):
    if not isinstance(exc, pub.PublicationFailure):
        return {}
    result = exc.diagnostic()
    if type(exc.status) is int and 100 <= exc.status <= 599:
        result["http_status"] = exc.status
    if exc.stage == pub.FailureStage.REVOKE:
        result["operation"] = "revoke"
    elif getattr(exc, "object_kind", None) in ("blob", "tree", "commit") and art.sha(
        getattr(exc, "object_oid", None)
    ):
        result.update(operation="object", kind=exc.object_kind, oid=exc.object_oid)
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--execute", action="store_true", help="Run the approved one-shot job"
    )
    args = parser.parse_args(argv)
    journal = None
    start = None
    try:
        original = read_file(str(JOB), 0, 16384)
        job = validate_job(art.decode(original), int(time.time()))
        wire = HTTPS.homelab(job["github_ipv4"])
        data = read_file(str(ARTIFACT), 0, art.MAX_WIRE)
        art.need(art.digest(data) == job["artifact_sha256"])
        objects, order, inventory, _ = art.validate(
            data, job["head"], job["tree"], job["base"]
        )
        if not args.execute:
            result = {
                "status": "DRY_RUN",
                "repository": pub.REPOSITORY,
                "issue": job["issue"],
                "ref": job["ref"],
                "base": job["base"],
                "head": job["head"],
                "tree": job["tree"],
                "artifact_sha256": job["artifact_sha256"],
                "files": len(inventory),
            }
        else:
            uid = trusted_process()

            def authorize():
                art.need(
                    read_file(str(JOB), 0, 16384) == original
                    and int(time.time()) < job["expires"]
                )

            authorize()
            journal = Journal(JOURNAL, job["journal_sha256"])
            journal.admissible(job)
            start = len(journal.events)
            key = serialization.load_pem_private_key(
                read_file(str(KEY), uid, 16384, private=True, writable_parent=True),
                password=None,
            )
            jwt = jwt_for(key, job["app_id"], job["expires"], int(time.time())).decode(
                "ascii"
            )
            del key
            result = publish(
                job,
                order,
                inventory,
                pub.Client(job, objects, wire),
                jwt,
                journal,
                authorize,
            )
        print(art.encoded({**result, "contract": CONTRACT}).decode())
        return 0
    except Exception as exc:
        uncertain = start is not None and (
            journal.poisoned or len(journal.events) != start
        )
        status = "UNKNOWN_NEEDS_HUMAN" if uncertain else "BLOCKED"
        result = {"contract": CONTRACT, "status": status}
        if failure := diagnostic(exc):
            result["failure"] = failure
        if cleanup := diagnostic(exc.__cause__):
            if cleanup["stage"] == pub.FailureStage.REVOKE:
                result["cleanup_failure"] = cleanup
        print(art.encoded(result).decode())
        return 1
    finally:
        if journal is not None:
            journal.close()


if __name__ == "__main__":
    raise SystemExit(main())
