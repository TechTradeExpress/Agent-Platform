"""Operator-run worker01 Draft publication using the existing AP-WP/1 transaction."""

import argparse
import hashlib
import os
import pwd
import re
import resource
import sys
import time
from itertools import groupby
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
RECONCILIATION = ROOT / "pre-ref-approval.json"
OBSERVATION = ROOT / "pre-ref-observation.json"
ABORTED = "ABORTED_RECONCILED"
PRE_REF_DISPOSITION = "PRE_REF_BLOB_PRESENT_REVOKED"
DEFERRED_TREE = "DEFERRED_TREE"
GRAPH_VERIFIED = "GRAPH_VERIFIED"
GRAPH_CONTRACT_VERSION = 1
CLAIM_FIELDS = {"phase", "job", "ref", "issue", "head"}
RECONCILIATION_PINS = {"job_sha256", "journal_sha256", "observation_sha256"}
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


class StandardJournal(Journal):
    """Admit only after fully validated Standard terminal transactions."""

    def admissible(self, job, *, signer=False):
        art.need(not signer)
        raw = os.pread(self.fd, self.size + 1, 0)
        art.need(len(raw) == self.size and art.digest(raw) == job["journal_sha256"])
        seen, refs, issues = terminal_history(raw)
        art.need(job["id"] not in seen)
        art.need(job["ref"] not in refs and job["issue"] not in issues)

    def claim(self, job, *, signer=False):
        self.admissible(job, signer=signer)
        self.append(graph_claim(job))

    def reconcile(self, job, candidate, observation, pins, authorize):
        snapshot = os.pread(self.fd, self.size + 1, 0)
        art.need(art.digest(observation) == pins["observation_sha256"])
        result = reconcile_pre_ref(
            job,
            candidate,
            snapshot,
            observation,
            job_sha=pins["job_sha256"],
            journal_sha=pins["journal_sha256"],
        )
        authorize()
        art.need(os.pread(self.fd, self.size + 1, 0) == snapshot)
        art.need(len(self.events) < EVENT_LIMIT)
        self.append({"phase": ABORTED, **result})
        expected = snapshot + art.encoded(self.events[-1]) + b"\n"
        art.need(os.pread(self.fd, self.size + 1, 0) == expected)
        return {
            "status": ABORTED,
            **result,
            "next_journal_sha256": art.digest(expected),
        }


JOURNAL_LIMIT = 4 * 1024 * 1024
EVENT_LIMIT = 16384


def effect_record(job_id, phase, operation, payload):
    return {
        "phase": phase,
        "job": job_id,
        "operation": operation,
        "digest": art.digest(payload),
    }


def mint_records(job_id):
    return [
        effect_record(job_id, "UNKNOWN", "mint", art.encoded(pub.REPO_ID)),
        effect_record(job_id, "CONFIRMED", "mint", b"token_issued"),
    ]


def revoke_records(job_id):
    return [
        effect_record(job_id, "UNKNOWN", "revoke", art.encoded(pub.REPO_ID)),
        effect_record(job_id, "CONFIRMED", "revoke", b"revoked"),
    ]


def pre_ref_records(claim, oid):
    job_id = claim["job"]
    return [
        claim,
        *mint_records(job_id),
        effect_record(job_id, "UNKNOWN", "object", art.encoded(oid)),
        *revoke_records(job_id),
    ]


def journal_events(raw):
    art.need(len(raw) <= JOURNAL_LIMIT)
    lines = raw.split(b"\n")
    art.need(lines[-1] == b"" and len(lines) - 1 <= EVENT_LIMIT)
    previous = art.digest(b"")
    prefix = hashlib.sha256()
    for line in lines[:-1]:
        art.need(0 < len(line) < 8192)
        event = art.decode(line)
        art.need(
            type(event) is dict
            and set(event) == {"previous", "record"}
            and event["previous"] == previous
            and line == art.encoded(event)
            and type(event["record"]) is dict
            and type(event["record"].get("job")) is str
        )
        yield event["record"], prefix.hexdigest()
        previous = art.digest(line)
        prefix.update(line + b"\n")


def validate_claim(claim):
    issue, ref = claim.get("issue"), claim.get("ref")
    versioned = "graph_version" in claim
    fields = (
        CLAIM_FIELDS | {"graph_version", "tree", "candidate_sha256"}
        if versioned
        else CLAIM_FIELDS
    )
    art.need(
        set(claim) == fields
        and claim["phase"] == "CLAIM"
        and re.fullmatch(r"[a-f0-9]{32}", claim["job"])
        and type(issue) is int
        and 0 < issue < 2**31
        and type(ref) is str
        and len(ref) <= 200
        and re.fullmatch(
            rf"refs/heads/feature/issue-{issue}-[a-z0-9]+(?:-[a-z0-9]+)*", ref
        )
        and art.sha(claim["head"])
    )

    if versioned:
        art.need(
            type(claim["graph_version"]) is int
            and claim["graph_version"] == GRAPH_CONTRACT_VERSION
            and art.sha(claim["tree"])
            and is_digest(claim["candidate_sha256"])
        )
        return {key: claim[key] for key in ("head", "tree", "candidate_sha256")}
    return None


def historical_claim(job):
    return {
        "phase": "CLAIM",
        "job": job["id"],
        "ref": job["ref"],
        "issue": job["issue"],
        "head": job["head"],
    }


def graph_claim(job):
    return {
        **historical_claim(job),
        **graph_binding(job),
        "graph_version": GRAPH_CONTRACT_VERSION,
    }


def graph_binding(job):
    return {
        "head": job["head"],
        "tree": job["tree"],
        "candidate_sha256": job["artifact_sha256"],
    }


def deferred_record(job_id, binding, oid, ordinal):
    return {
        "phase": DEFERRED_TREE,
        "job": job_id,
        **binding,
        "oid": oid,
        "ordinal": ordinal,
        "post_status": 201,
        "readback_status": 404,
    }


def graph_record(job_id, binding, deferred, inventory_digest):
    return {
        "phase": GRAPH_VERIFIED,
        "job": job_id,
        **binding,
        "deferred_sha256": art.digest(art.encoded(deferred)),
        "inventory_sha256": inventory_digest,
    }


def validate_complete(records, binding):
    claim, terminal = records[0], records[-1]
    job_id, pr = claim["job"], terminal.get("pr")
    art.need(type(pr) is int and pr > 0)
    expected_terminal = {key: claim[key] for key in CLAIM_FIELDS}
    expected_terminal.update(phase="COMPLETE", pr=pr)
    if binding is not None:
        art.need(is_digest(terminal.get("graph_sha256")))
        expected_terminal["graph_sha256"] = terminal["graph_sha256"]
    art.need(terminal == expected_terminal)
    tail = [
        effect_record(job_id, "UNKNOWN", "ref", art.encoded(claim["ref"])),
        effect_record(job_id, "CONFIRMED", "ref", bytes.fromhex(claim["head"])),
        effect_record(job_id, "UNKNOWN", "draft", art.encoded(claim["head"])),
        effect_record(job_id, "CONFIRMED", "draft", art.encoded(pr)),
        *revoke_records(job_id),
        terminal,
    ]
    art.need(len(records) >= 10 and records[1:3] == mint_records(job_id))
    art.need(records[-len(tail) :] == tail)
    objects = records[3 : -len(tail)]
    barrier = (
        objects.pop()
        if objects and objects[-1].get("phase") == GRAPH_VERIFIED
        else None
    )
    deferred = []
    art.need((barrier is not None) == (binding is not None))
    if barrier is not None:
        art.need(
            is_digest(barrier.get("inventory_sha256"))
            and terminal["graph_sha256"] == art.digest(art.encoded(barrier))
        )
    art.need(len(objects) % 2 == 0 and len(objects) // 2 <= art.MAX_OBJECTS)
    unknown, confirmed = set(), set()
    head_intent = art.digest(art.encoded(claim["head"]))
    for ordinal, (before, after) in enumerate(
        zip(objects[::2], objects[1::2], strict=True)
    ):
        before_digest = before.get("digest")
        art.need(
            is_digest(before_digest)
            and before_digest not in unknown
            and before
            == dict(
                job=job_id, phase="UNKNOWN", operation="object", digest=before_digest
            )
        )
        unknown.add(before_digest)
        if after.get("phase") == DEFERRED_TREE:
            oid = after.get("oid")
            art.need(
                binding is not None
                and art.sha(oid)
                and oid != claim["head"]
                and before
                == effect_record(job_id, "UNKNOWN", "object", art.encoded(oid))
                and after == deferred_record(job_id, binding, oid, ordinal)
                and type(after["ordinal"]) is int
                and type(after["post_status"]) is int
                and type(after["readback_status"]) is int
            )
            after_digest = art.digest(bytes.fromhex(oid))
            deferred.append(oid)
        else:
            after_digest = after.get("digest")
            art.need(
                is_digest(after_digest)
                and after
                == dict(
                    job=job_id,
                    phase="CONFIRMED",
                    operation="object",
                    digest=after_digest,
                )
            )
        art.need(after_digest not in confirmed)
        if barrier is not None and before_digest == head_intent:
            art.need(
                ordinal == len(objects) // 2 - 1
                and after.get("phase") == "CONFIRMED"
                and after_digest == art.digest(bytes.fromhex(claim["head"]))
            )
        confirmed.add(after_digest)
    if barrier is not None:
        art.need(
            barrier
            == graph_record(job_id, binding, deferred, barrier["inventory_sha256"])
        )


def terminal_history(raw, *, pending=None):
    """Validate all closed attempts and optionally one exact unreconciled suffix."""
    seen, refs, issues = set(), set(), set()
    groups = groupby(journal_events(raw), lambda event: event[0]["job"])
    for job_id, group in groups:
        attempt = list(group)
        records = [record for record, _ in attempt]
        claim, terminal = records[0], records[-1]
        binding = validate_claim(claim)
        art.need(job_id not in seen)
        seen.add(job_id)
        art.need(claim["ref"] not in refs and claim["issue"] not in issues)
        if terminal.get("phase") == ABORTED:
            art.need(
                set(terminal)
                == RECONCILIATION_PINS
                | {"phase", "disposition", "job", "candidate_sha256", "ref", "oid"}
                and terminal["disposition"] == PRE_REF_DISPOSITION
                and all(
                    is_digest(terminal[key])
                    for key in RECONCILIATION_PINS | {"candidate_sha256"}
                )
                and terminal["ref"] == claim["ref"]
                and (
                    binding is None
                    or terminal["candidate_sha256"] == binding["candidate_sha256"]
                )
                and art.sha(terminal["oid"])
                and terminal["journal_sha256"] == attempt[-1][1]
                and records[:-1] == pre_ref_records(claim, terminal["oid"])
            )
        elif terminal.get("phase") == "COMPLETE":
            validate_complete(records, binding)
            refs.add(claim["ref"])
            issues.add(claim["issue"])
        else:
            art.need(pending is not None and records in pending[0])
            art.need(attempt[0][1] == pending[1])
            art.need(next(groups, None) is None)
            return seen, refs, issues
    art.need(pending is None)
    return seen, refs, issues


def graph_inventory(objects, root):
    entries, trees = {}, {}

    def walk(oid, parent, depth):
        art.need(depth <= 32 and len(trees) < art.MAX_OBJECTS)
        kind, payload = objects[oid]
        art.need(kind == "tree")
        trees[parent] = oid
        for entry in art.tree(payload):
            path = parent + "/" + entry["path"] if parent else entry["path"]
            art.need(len(path) <= 1024 and len(entries) < art.MAX_OBJECTS)
            target = entry["sha"]
            art.need(objects[target][0] == entry["type"] and path not in entries)
            entries[path] = {**entry, "path": path}
            if entry["type"] == "tree":
                walk(target, path, depth + 1)

    walk(root, "", 0)
    return entries, trees


def verify_graph(value, head, objects, expected, trees):
    pub.check_object_sha(value, head, status=200)
    entries = value.get("tree")
    art.need(
        value.get("truncated") is False
        and type(entries) is list
        and len(entries) == len(expected)
    )
    children, seen = {}, set()
    for entry in entries:
        art.need(type(entry) is dict and type(entry.get("path")) is str)
        path = entry["path"]
        art.need(path not in seen and path in expected)
        seen.add(path)
        fields = {key: entry.get(key) for key in ("path", "mode", "type", "sha")}
        art.need(fields == expected[path])
        parent, _, name = path.rpartition("/")
        art.need(parent in trees)
        children.setdefault(parent, []).append((name, fields["mode"], fields["sha"]))

    reconstructed = {}
    # Parents were visited before children when constructing the inventory.
    for path, oid in reversed(trees.items()):
        entries = children.get(path, ())
        canonical = b"".join(
            mode.lstrip("0").encode()
            + b" "
            + name.encode()
            + b"\0"
            + bytes.fromhex(
                reconstructed[path + "/" + name if path else name]
                if mode == "040000"
                else target
            )
            for name, mode, target in sorted(
                entries,
                key=lambda entry: entry[0] + ("/" if entry[1] == "040000" else ""),
            )
        )
        actual = art.oid("tree", canonical)
        art.need(actual == oid and objects[oid] == ("tree", canonical))
        reconstructed[path] = actual
    return art.digest(art.encoded([expected[path] for path in sorted(expected)]))


class StandardClient(pub.Client):
    """The Standard transaction adds one candidate-pinned recursive GET."""

    def _graph_route(self):
        return pub.ROOT + "/git/trees/" + self.job["head"] + "?recursive=1"

    def _additional_read(self, path):
        head = self.job["head"]
        return (
            art.sha(head)
            and self.objects.get(head, (None,))[0] == "commit"
            and path == self._graph_route()
        )

    def verify_created_tree(self, oid):
        absent = object()
        with pub.diagnose(pub.FailureStage.READBACK):
            value = self._call(
                "GET",
                pub.ROOT + "/git/trees/" + oid,
                missing=True,
                missing_value=absent,
                require_not_found=True,
                limit=6 * 1024 * 1024,
            )
        if value is absent:
            return False
        self.check_readback(oid, value, pub.FailureStage.READBACK)
        return True

    def _verify_content(self, kind, payload, value):
        super()._verify_content(kind, payload, value)
        if kind == "commit":
            message = art.commit(payload)["message"]
            art.need(value["message"] in (message, message.removesuffix("\n")))

    def verify_candidate_graph(self, expected, trees):
        with pub.diagnose(pub.FailureStage.GRAPH, pub.FailureReason.CONTENT):
            art.need(
                self.token is not None
                and trees[""] == self.job["tree"]
                and art.commit(self.objects[self.job["head"]][1])["tree"] == trees[""]
            )
            value = self._call("GET", self._graph_route())
            return verify_graph(value, self.job["head"], self.objects, expected, trees)


def publish(job, order, inventory, client, jwt, journal, authorize):
    def effect(operation, target, action, *, cleanup=False):
        if not cleanup:
            authorize()
        job_id = job["id"]
        journal.append(effect_record(job_id, "UNKNOWN", operation, art.encoded(target)))
        result = action()
        payload = result if type(result) is bytes else art.encoded(result)
        journal.append(effect_record(job_id, "CONFIRMED", operation, payload))
        return result

    def mint():
        with pub.diagnose(pub.FailureStage.MINT):
            return client.mint()

    client.jwt = jwt
    failure = None
    try:
        authorize()
        client.app()
        client.observe(None)
        client.workflows(inventory)
        expected, trees = graph_inventory(client.objects, job["tree"])
        art.need(order[-1] == job["head"])
        journal.claim(job)
        effect("mint", pub.REPO_ID, mint)
        binding = graph_binding(job)
        accepted = client.known_objects.intersection(client.objects)
        deferred = []
        ordinal = 0
        for oid in order:
            kind, payload = client.objects[oid]
            if oid in accepted and oid != job["head"]:
                continue
            try:
                authorize()
                if kind == "tree":
                    art.need(
                        all(entry["sha"] in accepted for entry in art.tree(payload))
                    )
                if not client.verify(oid, allow_missing=True):
                    if kind == "tree":
                        authorize()
                        journal.append(
                            effect_record(
                                job["id"], "UNKNOWN", "object", art.encoded(oid)
                            )
                        )
                        client.create_object(oid)
                        if client.verify_created_tree(oid):
                            journal.append(
                                effect_record(
                                    job["id"], "CONFIRMED", "object", bytes.fromhex(oid)
                                )
                            )
                        else:
                            journal.append(
                                deferred_record(job["id"], binding, oid, ordinal)
                            )
                            deferred.append(oid)
                    else:
                        effect("object", oid, lambda oid=oid: client.upload(oid))
                    ordinal += 1
                accepted.add(oid)
            except pub.PublicationFailure as exc:
                exc.object_kind = kind
                exc.object_oid = oid
                raise
        art.need(
            job["head"] in accepted
            and accepted == set(client.objects)
            and set(deferred) <= set(trees.values())
        )
        authorize()
        proof = client.verify_candidate_graph(expected, trees)
        barrier = graph_record(job["id"], binding, deferred, proof)
        journal.append(barrier)

        def create_ref():
            node = client.observe(None)
            result = client.cas(node)
            client.observe(job["head"])
            return result

        effect("ref", job["ref"], create_ref)

        def create_draft():
            client.observe(job["head"])
            with pub.diagnose(pub.FailureStage.DRAFT):
                number = client.draft()
            client.job = dict(job, pr=number)
            client.observe(job["head"])
            return number

        pr = effect("draft", job["head"], create_draft)
    except BaseException as exc:
        failure = exc
        raise
    finally:
        try:
            if client.token is not None:
                with pub.diagnose(pub.FailureStage.REVOKE):
                    effect("revoke", pub.REPO_ID, client.revoke, cleanup=True)
        except (pub.PublicationFailure, KeyboardInterrupt) as cleanup:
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
            "graph_sha256": art.digest(art.encoded(barrier)),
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
    """Correlate one retained pre-ref failure with exact offline evidence."""
    for data, limit in (
        (job_data, 16384),
        (candidate, art.MAX_WIRE),
        (journal, JOURNAL_LIMIT),
        (observation, 6 * 1024 * 1024),
    ):
        art.need(type(data) is bytes and 0 < len(data) <= limit)
    art.need(art.digest(job_data) == job_sha and art.digest(journal) == journal_sha)
    retained = art.decode(job_data)
    # Check the retained schema independently of its now-expired approval.
    art.need(
        type(retained) is dict
        and type(retained.get("expires")) is int
        and retained["expires"] > 1
    )
    job = validate_job(retained, retained["expires"] - 1)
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

    exact_suffixes = [
        pre_ref_records(claim, oid)
        for claim in (historical_claim(job), graph_claim(job))
    ]
    terminal_history(journal, pending=(exact_suffixes, job["journal_sha256"]))
    pub.Client(job, objects, None).check_readback(oid, value, pub.FailureStage.READBACK)
    return {
        "disposition": PRE_REF_DISPOSITION,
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
    if exc.detail in (
        "headers",
        "location",
        "framing",
        "size",
        "body_json",
        "response_schema",
    ):
        result["response_check"] = exc.detail
    operations = {
        pub.FailureStage.MINT: "mint",
        pub.FailureStage.DRAFT: "draft",
        pub.FailureStage.REVOKE: "revoke",
    }
    if exc.stage in operations:
        result["operation"] = operations[exc.stage]
    elif getattr(exc, "object_kind", None) in ("blob", "tree", "commit") and art.sha(
        getattr(exc, "object_oid", None)
    ):
        result.update(operation="object", kind=exc.object_kind, oid=exc.object_oid)
    return result


def is_digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def reconciliation_pins(raw, now):
    approval = art.decode(raw)
    art.need(
        type(approval) is dict and set(approval) == RECONCILIATION_PINS | {"expires"}
    )
    expires = approval["expires"]
    art.need(type(expires) is int and now < expires <= now + 300)
    art.need(all(is_digest(approval[field]) for field in RECONCILIATION_PINS))
    return approval


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument(
        "--execute", action="store_true", help="Run the approved one-shot job"
    )
    action.add_argument(
        "--reconcile-pre-ref",
        action="store_true",
        help="Append the operator-approved disposition for the final pre-ref failure",
    )
    args = parser.parse_args(argv)
    journal = None
    start = None
    try:
        if args.reconcile_pre_ref:
            trusted_process()
            approval = read_file(str(RECONCILIATION), 0, 2048)
            pins = reconciliation_pins(approval, int(time.time()))
            journal = StandardJournal(JOURNAL, pins["journal_sha256"])
            start = len(journal.events)

            def authorize_reconciliation():
                art.need(
                    read_file(str(RECONCILIATION), 0, 2048) == approval
                    and int(time.time()) < pins["expires"]
                )

            result = journal.reconcile(
                read_file(str(JOB), 0, 16384),
                read_file(str(ARTIFACT), 0, art.MAX_WIRE),
                read_file(str(OBSERVATION), 0, 6 * 1024 * 1024),
                pins,
                authorize_reconciliation,
            )
            print(art.encoded({**result, "contract": CONTRACT}).decode())
            return 0
        original = read_file(str(JOB), 0, 16384)
        job = validate_job(art.decode(original), int(time.time()))
        wire = HTTPS.homelab(job["github_ipv4"], standard_creation=True)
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
            journal = StandardJournal(JOURNAL, job["journal_sha256"])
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
                StandardClient(job, objects, wire),
                jwt,
                journal,
                authorize,
            )
        print(art.encoded({**result, "contract": CONTRACT}).decode())
        return 0
    except (Exception, KeyboardInterrupt) as exc:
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
