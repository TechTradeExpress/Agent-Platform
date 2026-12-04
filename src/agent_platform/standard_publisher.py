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
    try:
        authorize()
        client.app()
        client.observe(None)
        client.workflows(inventory)
        journal.claim(job)
        effect("mint", pub.REPO_ID, client.mint)
        for oid in order:
            if oid not in client.known_objects:
                effect("object", oid, lambda oid=oid: client.upload(oid))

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
    finally:
        try:
            if client.token is not None:
                effect("revoke", pub.REPO_ID, client.revoke, cleanup=True)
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
    except Exception:
        uncertain = start is not None and (
            journal.poisoned or len(journal.events) != start
        )
        status = "UNKNOWN_NEEDS_HUMAN" if uncertain else "BLOCKED"
        print(art.encoded({"contract": CONTRACT, "status": status}).decode())
        return 1
    finally:
        if journal is not None:
            journal.close()


if __name__ == "__main__":
    raise SystemExit(main())
