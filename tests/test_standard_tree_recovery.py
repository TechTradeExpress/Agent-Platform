"""Synthetic historical Standard tree recovery tests. No production inputs."""

import base64
import time
from types import SimpleNamespace

import pytest
from test_standard_deferred_trees import chain
from test_worker_publisher import artifact, job_for

from agent_platform import standard_publisher as s
from agent_platform import worker_publish_artifact as a
from agent_platform import worker_publish_io as io
from agent_platform import worker_publisher as p


@pytest.fixture
def evidence(monkeypatch):
    now = int(time.time())
    candidate, head, root, objects = artifact()
    blob, tree = list(objects)[:2]
    base_tree = next(oid for oid, (kind, _) in objects.items() if kind == "tree")
    older = {
        "phase": "CLAIM",
        "job": "1" * 32,
        "ref": "refs/heads/feature/issue-999-old",
        "issue": 999,
        "head": "d" * 40,
    }
    old_id = older["job"]
    effect = s.effect_record
    records = [
        older,
        *s.mint_records(old_id),
        effect(old_id, "UNKNOWN", "object", a.encoded("2" * 40)),
        effect(old_id, "CONFIRMED", "object", bytes.fromhex("2" * 40)),
        effect(old_id, "UNKNOWN", "object", a.encoded(older["head"])),
        effect(old_id, "CONFIRMED", "object", bytes.fromhex(older["head"])),
        effect(old_id, "UNKNOWN", "ref", a.encoded(older["ref"])),
        effect(old_id, "CONFIRMED", "ref", bytes.fromhex(older["head"])),
        effect(old_id, "UNKNOWN", "draft", a.encoded(older["head"])),
        effect(old_id, "CONFIRMED", "draft", a.encoded(7)),
        *s.revoke_records(old_id),
        older | {"phase": "COMPLETE", "pr": 7},
    ]
    prefix = chain(records)
    values = job_for(candidate, head, root) | {
        "contract": s.CONTRACT,
        "repository": p.REPOSITORY,
        "main_app_update_denied": True,
        "journal_sha256": a.digest(prefix),
        "expires": now - 60,
    }
    job = {key: values[key] for key in s.FIELDS}
    raw_job = a.encoded(job)
    records += s.pre_ref_records(s.historical_claim(job), tree)
    journal = chain(records)
    profile = {
        key: job[key]
        for key in (
            "repo_node",
            "owner_id",
            "issue",
            "issue_id",
            "base",
            "head",
            "tree",
            "ref",
        )
    } | {
        "job": job["id"],
        "oid": tree,
        "job_sha256": a.digest(raw_job),
        "candidate_sha256": a.digest(candidate),
        "journal_sha256": a.digest(journal),
        "prefix_sha256": a.digest(prefix),
        "base_tree": base_tree,
        "control_blob": blob,
    }
    monkeypatch.setattr(s, "TREE_R4", profile)
    root_route = p.ROOT
    missing = (404, {"message": "Not Found"})
    reads = {
        "repository": (
            root_route,
            200,
            {
                "id": p.REPO_ID,
                "node_id": job["repo_node"],
                "owner_id": job["owner_id"],
                "full_name": p.REPOSITORY,
                "default_branch": "main",
            },
        ),
        "issue": (
            root_route + f"/issues/{job['issue']}",
            200,
            {
                "id": job["issue_id"],
                "number": job["issue"],
                "state": "open",
            },
        ),
        "main": (
            root_route + "/branches/main",
            200,
            {"sha": job["base"], "protected": True},
        ),
        "ref": (root_route + "/git/ref/" + job["ref"][5:], *missing),
        "pulls": (p.head_pulls(job) + "&page=1", 200, []),
        "head": (root_route + "/git/commits/" + head, *missing),
        "target_tree": (root_route + "/git/trees/" + tree, *missing),
        "base_commit": (
            root_route + "/git/commits/" + job["base"],
            200,
            {"sha": job["base"], "tree": base_tree},
        ),
        "base_tree": (
            root_route + "/git/trees/" + base_tree,
            200,
            {
                "sha": base_tree,
                "tree": a.tree(objects[base_tree][1]),
                "truncated": False,
            },
        ),
        "control_blob": (
            root_route + "/git/blobs/" + blob,
            200,
            {
                "sha": blob,
                "encoding": "base64",
                "content": base64.b64encode(objects[blob][1]).decode(),
            },
        ),
    }
    observation = {
        "version": 1,
        "observed_at": now - 1,
        "valid_until": now + 240,
        "identity": s.tree_pin_fields()
        | {
            key: profile[key]
            for key in (
                "repo_node",
                "owner_id",
                "issue",
                "issue_id",
                "base",
                "head",
                "tree",
            )
        }
        | {"repository": p.REPOSITORY, "repo_id": p.REPO_ID, "contract": s.CONTRACT},
        "reads": {
            name: {
                "route": route,
                "status": status,
                "complete": True,
                "link": None,
                "value": value,
            }
            for name, (route, status, value) in reads.items()
        },
    }
    failure = {
        "contract": s.CONTRACT,
        "status": "UNKNOWN_NEEDS_HUMAN",
        "failure": {
            "http_status": 404,
            "kind": "tree",
            "oid": tree,
            "operation": "object",
            "reason": "unexpected_status",
            "stage": "object_readback",
        },
    }
    approval = s.tree_pin_fields() | {
        "version": 1,
        "disposition": s.TREE_DISPOSITION,
        "historical_basis": s.HISTORICAL_BASIS,
        "expires": now + 120,
    }
    return SimpleNamespace(
        job=raw_job,
        candidate=candidate,
        prefix=prefix,
        journal=journal,
        records=records,
        observation=observation,
        failure=failure,
        approval=approval,
        profile=profile,
        objects=objects,
        now=now,
    )


def inputs(e):
    failure = a.encoded(e.failure) if e.failure is not None else None
    observation = a.encoded(e.observation)
    pins = e.approval | {
        "observation_sha256": a.digest(observation),
        "failure_sha256": a.digest(failure or b""),
    }
    return observation, failure, pins


def reconcile(e):
    observation, failure, pins = inputs(e)
    return s.reconcile_pre_ref(
        e.job,
        e.candidate,
        e.journal,
        observation,
        job_sha=pins["job_sha256"],
        journal_sha=pins["journal_sha256"],
        failure=failure,
        approval=a.encoded(pins),
    )


def open_synthetic(e, tmp_path, monkeypatch):
    path = tmp_path / "synthetic-journal"
    path.touch(mode=0o600)
    path.write_bytes(e.journal)
    monkeypatch.setattr(io, "read_file", lambda *args, **kwargs: b"")
    return path, s.StandardJournal(str(path), a.digest(e.journal))


def apply(journal, e, authorize=lambda: None):
    observation, failure, pins = inputs(e)
    return journal.reconcile(
        e.job,
        e.candidate,
        observation,
        pins,
        authorize,
        failure=failure,
        approval=a.encoded(pins),
    )


def test_abandon_exact_r4_shaped_suffix(evidence, tmp_path, monkeypatch):
    e = evidence
    assert len(e.prefix.splitlines()) == 14 and len(e.journal.splitlines()) == 20
    job = a.decode(e.job)
    path, journal = open_synthetic(e, tmp_path, monkeypatch)
    try:
        with pytest.raises(a.Blocked):
            journal.admissible(job | {"journal_sha256": a.digest(e.journal)})
        result = apply(journal, e)
        final = path.read_bytes()
        assert final.startswith(e.journal)
        assert len(final.splitlines()) == 21
        record = a.decode(final.splitlines()[-1])["record"]
        assert record == {"phase": s.ABORTED, **reconcile(e)}
        assert result["disposition"] == s.TREE_DISPOSITION
        assert result["next_journal_sha256"] == a.digest(final)
        with pytest.raises(a.Blocked):
            journal.admissible(job | {"journal_sha256": a.digest(final)})
        journal.admissible(job | {"id": "e" * 32, "journal_sha256": a.digest(final)})
        with pytest.raises(a.Blocked):
            apply(journal, e)
        assert path.read_bytes() == final
        for change in (
            {"version": True},
            {"failure_sha256": "x"},
            {"oid": job["head"]},
            {"prefix_sha256": "a" * 64},
            {"tree": "a" * 40},
        ):
            with pytest.raises(a.Blocked):
                s.terminal_history(chain([*e.records, record | change]))
    finally:
        journal.close()


@pytest.mark.parametrize("kind", ["blob", "commit", "missing"])
def test_object_cannot_be_substituted(evidence, kind):
    e = evidence
    oid = next((oid for oid, obj in e.objects.items() if obj[0] == kind), "f" * 40)
    e.profile["oid"] = e.approval["oid"] = oid
    e.failure["failure"]["oid"] = oid
    with pytest.raises(a.Blocked):
        reconcile(e)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("stage", "object_post"),
        ("http_status", 403),
        ("kind", "blob"),
        ("oid", "f" * 40),
        ("reason", "transport_error"),
    ],
)
def test_exact_failure_record_required(evidence, field, value):
    evidence.failure["failure"][field] = value
    with pytest.raises(a.Blocked):
        reconcile(evidence)


@pytest.mark.parametrize(
    "target",
    ["job", "candidate", "journal", "failure", "failure_digest", "observation_digest"],
)
def test_approval_pins_exact_inputs(evidence, target):
    e = evidence
    if target in {"failure_digest", "observation_digest"}:
        observation, failure, pins = inputs(e)
        pins[target.replace("_digest", "_sha256")] = "0" * 64
        with pytest.raises(a.Blocked):
            s.reconcile_pre_ref(
                e.job,
                e.candidate,
                e.journal,
                observation,
                job_sha=pins["job_sha256"],
                journal_sha=pins["journal_sha256"],
                failure=failure,
                approval=a.encoded(pins),
            )
        return
    if target == "failure":
        e.failure = None
    else:
        setattr(e, target, getattr(e, target) + b" ")
    with pytest.raises(a.Blocked):
        reconcile(e)


@pytest.mark.parametrize(
    "fault",
    ["revoke_missing", "extra_object", "ref", "draft", "versioned", "following"],
)
def test_historical_sequence_must_be_exact(evidence, fault):
    e = evidence
    if fault == "revoke_missing":
        e.records.pop()
    elif fault == "versioned":
        e.records[14] = s.graph_claim(a.decode(e.job))
    elif fault == "following":
        e.records.append(e.records[0] | {"job": "b" * 32})
    else:
        operation = "object" if fault == "extra_object" else fault
        e.records.insert(
            -2, s.effect_record(e.profile["job"], "UNKNOWN", operation, b"extra")
        )
    e.journal = chain(e.records)
    e.profile["journal_sha256"] = e.approval["journal_sha256"] = a.digest(e.journal)
    e.observation["identity"]["journal_sha256"] = a.digest(e.journal)
    with pytest.raises(a.Blocked):
        reconcile(e)


@pytest.mark.parametrize(
    ("read", "change"),
    [
        ("repository", {"value": {"id": 8}}),
        ("issue", {"value": {"state": "closed"}}),
        ("ref", {"status": 200}),
        ("pulls", {"value": [{"number": 123}]}),
        ("pulls", {"link": "next"}),
        ("pulls", {"complete": False}),
        ("head", {"status": 200}),
        ("main", {"value": {"sha": "9" * 40}}),
        ("target_tree", {"status": 200}),
        ("control_blob", {"status": 404}),
        ("control_blob", {"value": {"sha": "9" * 40}}),
        ("base_tree", {"value": {"truncated": True}}),
        ("base_tree", {"value": []}),
    ],
)
def test_observation_fails_closed(evidence, read, change):
    evidence.observation["reads"][read].update(change)
    with pytest.raises(a.Blocked):
        reconcile(evidence)


@pytest.mark.parametrize(
    "change", ["expired", "version", "stale", "identity", "target"]
)
def test_approval_and_observation_are_versioned_and_fresh(evidence, change):
    e = evidence
    if change == "expired":
        e.approval["expires"] = e.now
    elif change == "version":
        e.approval["version"] = True
    elif change == "stale":
        e.observation["observed_at"] = e.now - 301
    elif change == "identity":
        e.observation["identity"]["head"] = "9" * 40
    else:
        e.approval["ref"] += "-wrong"
    with pytest.raises(a.Blocked):
        reconcile(e)


@pytest.mark.parametrize("fault", ["concurrent", "append", "approval_expired"])
def test_failed_apply_does_not_append(evidence, tmp_path, monkeypatch, fault):
    e = evidence
    path, journal = open_synthetic(e, tmp_path, monkeypatch)
    before = e.journal
    if fault == "concurrent":
        before = e.journal.replace(b"CLAIM", b"OTHER", 1)
    if fault == "append":

        def fail(_):
            raise OSError("synthetic append failure")

        monkeypatch.setattr(journal, "append", fail)

    def authorize():
        if fault == "concurrent":
            path.write_bytes(before)
        if fault == "approval_expired":
            monkeypatch.setattr(s.time, "time", lambda: e.approval["expires"])

    try:
        with pytest.raises(OSError if fault == "append" else a.Blocked):
            apply(journal, e, authorize)
        assert path.read_bytes() == before
    finally:
        journal.close()


@pytest.mark.parametrize("present", [False, True])
def test_cli_recovery_reads_only_offline_inputs(
    evidence, tmp_path, monkeypatch, capsys, present
):
    e = evidence
    if present:
        use_present_tree(e)
    path, journal = open_synthetic(e, tmp_path, monkeypatch)
    journal.close()
    observation, failure, pins = inputs(e)
    files = {
        str(s.JOB): e.job,
        str(s.ARTIFACT): e.candidate,
        str(s.OBSERVATION): observation,
        str(s.RECONCILIATION): a.encoded(pins),
        str(s.FAILURE_EVIDENCE): failure,
    }
    reads = []

    def read(path, owner, limit):
        assert owner == 0 and len(files[path]) <= limit
        reads.append(path)
        return files[path]

    monkeypatch.setattr(s, "read_file", read)
    monkeypatch.setattr(s, "trusted_process", lambda: None)
    monkeypatch.setattr(s, "JOURNAL", str(path))
    monkeypatch.setattr(
        s.HTTPS, "homelab", lambda *args, **kwargs: pytest.fail("network")
    )
    assert s.main(["--reconcile-pre-ref"]) == 0
    output = a.decode(capsys.readouterr().out.encode())
    assert output["next_journal_sha256"] == a.digest(path.read_bytes())
    assert set(reads) == set(files)
    assert reads.count(str(s.RECONCILIATION)) == 2


def test_partial_append_poisons_journal_without_repair(evidence, tmp_path, monkeypatch):
    e = evidence
    path, journal = open_synthetic(e, tmp_path, monkeypatch)
    write = io.os.write

    def short_write(fd, value):
        return write(fd, value[:17])

    try:
        with monkeypatch.context() as patch:
            patch.setattr(io.os, "write", short_write)
            with pytest.raises(a.Blocked):
                apply(journal, e)
        partial = path.read_bytes()
        assert journal.poisoned and partial.startswith(e.journal)
        assert len(partial) == len(e.journal) + 17
        with pytest.raises(a.Blocked):
            apply(journal, e)
        assert path.read_bytes() == partial
    finally:
        journal.close()


def use_present_tree(e):
    oid = e.profile["oid"]
    raw = e.objects[oid][1]
    entries = a.tree(raw)
    e.profile.update(
        present_tree_entries=len(entries),
        present_tree_bytes=len(raw),
        present_tree_sha256=a.digest(raw),
        present_failure_sha256=a.digest(a.encoded(e.failure)),
    )
    e.approval["disposition"] = s.TREE_PRESENT_DISPOSITION
    e.observation["reads"]["target_tree"].update(
        status=200, value={"sha": oid, "truncated": False, "tree": entries}
    )


def test_abandon_with_exact_present_tree(evidence, tmp_path, monkeypatch):
    e = evidence
    use_present_tree(e)
    path, journal = open_synthetic(e, tmp_path, monkeypatch)
    job = a.decode(e.job)
    try:
        result = apply(journal, e)
        final = path.read_bytes()
        assert final.startswith(e.journal) and len(final.splitlines()) == 21
        record = a.decode(final.splitlines()[-1])["record"]
        expected = {"phase": s.ABORTED, **reconcile(e)}
        assert record == expected
        assert record["disposition"] == s.TREE_PRESENT_DISPOSITION
        assert record["target_tree_sha256"] == a.digest(e.objects[e.profile["oid"]][1])
        assert result["next_journal_sha256"] == a.digest(final)
        pin = {"journal_sha256": a.digest(final)}
        journal.admissible(job | pin | {"id": "e" * 32})
        with pytest.raises(a.Blocked):
            journal.admissible(job | pin)
        with pytest.raises(a.Blocked):
            apply(journal, e)
        assert path.read_bytes() == final
        for change in (
            {"disposition": s.TREE_DISPOSITION},
            {"target_tree_sha256": "0" * 64},
            {"failure_sha256": "1" * 64},
        ):
            with pytest.raises(a.Blocked):
                s.terminal_history(chain([*e.records, record | change]))
    finally:
        journal.close()


@pytest.mark.parametrize(
    "change",
    [
        "sha",
        "path",
        "mode",
        "type",
        "entry_sha",
        "missing",
        "extra",
        "duplicate",
        "truncated",
        "omitted_truncated",
        "malformed",
    ],
)
def test_present_tree_requires_exact_reconstructed_contents(evidence, change):
    e = evidence
    use_present_tree(e)
    observation = e.observation["reads"]["target_tree"]
    value = observation["value"]
    entries = value["tree"]
    if change == "sha":
        value["sha"] = "b" * 40
    elif change == "truncated":
        value["truncated"] = True
    elif change == "omitted_truncated":
        del value["truncated"]
    elif change == "malformed":
        entries[0] = []
    elif change == "missing":
        entries.pop()
    elif change in ("extra", "duplicate"):
        entries.append(entries[0] | ({"path": "extra"} if change == "extra" else {}))
    else:
        key, replacement = {
            "path": ("path", "different"),
            "mode": ("mode", "100755"),
            "type": ("type", "tree"),
            "entry_sha": ("sha", "b" * 40),
        }[change]
        entries[0][key] = replacement
    with pytest.raises(a.Blocked):
        reconcile(e)


@pytest.mark.parametrize(
    "fault",
    [
        "present_404",
        "unverified_200",
        "wrong_failure",
        "head",
        "pulls",
        "main",
        "ref",
        "control",
    ],
)
def test_present_requires_approved_observation_and_existing_checks(evidence, fault):
    e = evidence
    use_present_tree(e)
    reads = e.observation["reads"]
    if fault == "present_404":
        reads["target_tree"].update(status=404, value={"message": "Not Found"})
    elif fault == "unverified_200":
        e.approval["disposition"] = s.TREE_DISPOSITION
    elif fault == "wrong_failure":
        e.failure["failure"]["http_status"] = 403
    else:
        reads["control_blob" if fault == "control" else fault]["status"] = 500
    with pytest.raises(a.Blocked):
        reconcile(e)


def test_production_r4_sha256_pins():
    assert s.TREE_R4["candidate_sha256"] == (
        "21d82a70aba67d304def22bf6b59827e6068862e8e19bc8a1be8a83281f0ac22"
    )
    for field, value in s.TREE_R4.items():
        if field.endswith("_sha256"):
            assert len(value) == 64, field
            assert set(value) <= set("0123456789abcdef"), field


@pytest.fixture(params=[s.TREE_DISPOSITION, s.TREE_PRESENT_DISPOSITION])
def production_approval(request):
    now = 1_800_000_000
    return now, s.tree_pin_fields() | {
        "candidate_sha256": (
            "21d82a70aba67d304def22bf6b59827e6068862e8e19bc8a1be8a83281f0ac22"
        ),
        "version": 1,
        "disposition": request.param,
        "historical_basis": s.HISTORICAL_BASIS,
        "failure_sha256": s.TREE_R4["present_failure_sha256"],
        "observation_sha256": "a" * 64,
        "expires": now + 60,
    }


def test_production_identity_approval(production_approval):
    now, approval = production_approval
    assert s.reconciliation_pins(a.encoded(approval), now) == approval


@pytest.mark.parametrize(
    ("field", "malformed"),
    [
        (
            "candidate_sha256",
            "21d82a70aba67d304def22bf6b59827e6068862e8e19bc8a83281f0ac22",
        ),
        ("job_sha256", "1" * 63),
        ("journal_sha256", "1" * 65),
        ("failure_sha256", "g" * 64),
        ("observation_sha256", "A" * 64),
    ],
)
def test_production_rejects_malformed_approval_digests(
    production_approval, field, malformed
):
    now, approval = production_approval
    with pytest.raises(a.Blocked):
        s.reconciliation_pins(a.encoded(approval | {field: malformed}), now)
