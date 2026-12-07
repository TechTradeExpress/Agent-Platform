"""Offline R5 evidence, journal, and recovery entry-point regressions."""

import time
from datetime import datetime
from types import SimpleNamespace

import pytest
from test_standard_deferred_trees import chain
from test_standard_tree_recovery import apply, evidence, open_synthetic
from test_worker_publisher import artifact, job_for

from agent_platform import standard_publisher as s
from agent_platform import standard_r5_evidence as r5
from agent_platform import worker_publish_artifact as a
from agent_platform import worker_publisher as p

# The separate C.2 fixture substitutes a synthetic R4 profile and produces
# a real 21-record append. It never uses the production journal.
legacy_evidence = pytest.fixture(evidence.__wrapped__)


def canonical(value):
    return a.encoded(value) + b"\n"


@pytest.fixture
def case(legacy_evidence, tmp_path, monkeypatch):
    legacy = legacy_evidence
    path, journal = open_synthetic(legacy, tmp_path, monkeypatch)
    try:
        apply(journal, legacy)
        prefix = path.read_bytes()
    finally:
        journal.close()
    assert len(prefix.splitlines()) == 21
    candidate, head, root, objects = artifact()
    values = job_for(candidate, head, root) | {
        "contract": s.CONTRACT,
        "repository": p.REPOSITORY,
        "main_app_update_denied": True,
        "id": "c" * 32,
        "ref": "refs/heads/feature/issue-108-r5",
        "app_owner_id": 30,
        "bot_login": "tte-agent-worker01[bot]",
        "journal_sha256": a.digest(prefix),
        "expires": int(datetime.fromisoformat(r5.R5["audit_occurred_at"]).timestamp())
        + 60,
    }
    job = {key: values[key] for key in s.FIELDS}
    raw_job = a.encoded(job)
    historical = a.encoded({"contract": s.CONTRACT, "status": "UNKNOWN_NEEDS_HUMAN"})
    entries, _ = s.graph_inventory(objects, root)
    inventory = a.digest(a.encoded([entries[path] for path in sorted(entries)]))
    profile = r5.R5 | {
        "job": job["id"],
        "job_sha256": a.digest(raw_job),
        "candidate_sha256": a.digest(candidate),
        "result_sha256": a.digest(historical),
        "prefix_sha256": a.digest(prefix),
        "journal_sha256": "0" * 64,
        "inventory_sha256": inventory,
        "base": job["base"],
        "head": head,
        "tree": root,
        "ref": job["ref"],
        "repo_node": job["repo_node"],
        "org_id": job["owner_id"],
        "issue": job["issue"],
        "issue_id": job["issue_id"],
        "bot_id": job["bot_id"],
        "bot_login": "tte-agent-worker01[bot]",
    }
    monkeypatch.setattr(r5, "R5", profile)
    trees = [oid for oid, (kind, _) in objects.items() if kind == "tree"]
    claim = s.graph_claim(job)
    binding = s.graph_binding(job)
    job_id = job["id"]

    def effect(phase, operation, value):
        return s.effect_record(job_id, phase, operation, value)

    suffix = [claim, *s.mint_records(job_id)]
    for ordinal, oid in enumerate(trees):
        suffix += [
            effect("UNKNOWN", "object", a.encoded(oid)),
            s.deferred_record(job_id, binding, oid, ordinal),
        ]
    suffix += [
        effect("UNKNOWN", "object", a.encoded(head)),
        effect("CONFIRMED", "object", bytes.fromhex(head)),
        s.graph_record(job_id, binding, trees, inventory),
        effect("UNKNOWN", "ref", a.encoded(job["ref"])),
        effect("CONFIRMED", "ref", bytes.fromhex(head)),
        effect("UNKNOWN", "draft", a.encoded(head)),
        *s.revoke_records(job_id),
    ]
    records = [event["record"] for event in map(a.decode, prefix.splitlines())] + suffix
    original = chain(records)
    assert original.startswith(prefix)
    profile["journal_sha256"] = a.digest(original)
    c = a.commit(objects[head][1])
    commit = c | {
        "sha": head,
        "tree": {"sha": c["tree"]},
        "parents": [{"sha": c["parents"][0]}],
    }
    audit = {
        "action": "pull_request.create",
        "operation_type": "create",
        "timestamp": profile["audit_occurred_at"],
        "actor": profile["bot_login"],
        "actor_id": profile["bot_id"],
        "actor_is_bot": True,
        "programmatic_access_type": "GitHub App server-to-server token",
        "user_agent": "Agent-Platform-PUB-02",
        "pull_request_id": profile["pr_id"],
        "pull_request_number": profile["pr"],
        "repo_id": profile["repo_id"],
        "org_id": profile["org_id"],
    }
    now = max(int(time.time()), job["expires"] + 20)
    monkeypatch.setattr(s.time, "time", lambda: now)
    observation = {
        "version": 1,
        "attestation": r5.ATTESTATION,
        "binding": r5.bindings(),
        "remote": r5.remote_projection(),
        "observed_at": now - 1,
        "valid_until": now + 240,
        "commit": commit,
        "graph": {"sha": head, "truncated": False, "tree": list(entries.values())},
    }
    path.write_bytes(original)
    return SimpleNamespace(
        path=path,
        prefix=prefix,
        original=original,
        records=records,
        profile=profile,
        now=now,
        job=raw_job,
        candidate=candidate,
        result=historical,
        audit=audit,
        observation=observation,
    )


def inputs(c, *, expires=None):
    audit, observed = canonical(c.audit), canonical(c.observation)
    approval = r5.approved_fields() | {
        "audit_sha256": a.digest(audit),
        "observation_sha256": a.digest(observed),
        "expires": c.now + 120 if expires is None else expires,
    }
    return {
        "job": c.job,
        "candidate": c.candidate,
        "result": c.result,
        "audit": audit,
        "observation": observed,
        "approval": canonical(approval),
    }


def check(c, **changes):
    return s.check_r5_recovery(c.original, now=c.now, **(inputs(c) | changes))


def test_exact_recovery_and_terminal_replay(case, monkeypatch):
    c = case
    record = check(c)
    assert record["phase"] == r5.PHASE and record["pr"] == 243
    with pytest.raises(a.Blocked):
        s.terminal_history(c.original)
    journal = s.StandardJournal(str(c.path), a.digest(c.original))
    try:
        output = journal.reconcile_r5(inputs(c), lambda: None)
        final = c.path.read_bytes()
        assert final.startswith(c.original) and final.startswith(c.prefix)
        assert len(final.splitlines()) == 37
        assert a.decode(final.splitlines()[-1])["record"] == record
        assert output["next_journal_sha256"] == a.digest(final)
        with pytest.raises(a.Blocked):
            journal.reconcile_r5(inputs(c), lambda: None)
        assert c.path.read_bytes() == final
        monkeypatch.setattr(s.time, "time", lambda: c.now + 1000)
        seen, refs, issues = s.terminal_history(final)
        assert (
            record["job"] in seen
            and record["ref"] in refs
            and record["issue"] in issues
        )
        replay = a.decode(c.job) | {"journal_sha256": a.digest(final)}
        for job in (
            replay,
            replay | {"id": "f" * 32},
            replay | {"id": "f" * 32, "issue": 999},
        ):
            with pytest.raises(a.Blocked):
                journal.admissible(job)
        with pytest.raises(a.Blocked):
            journal.reconcile_r5(inputs(c), lambda: None)
        assert c.path.read_bytes() == final
        for field in (
            "job",
            "pr",
            "pr_id",
            "journal_sha256",
            "barrier_sha256",
            "audit_sha256",
        ):
            with pytest.raises(a.Blocked):
                s.terminal_history(chain([*c.records, record | {field: "bad"}]))
    finally:
        journal.close()


@pytest.mark.parametrize(
    "name", ["job", "candidate", "result", "journal", "audit", "observation"]
)
def test_digest_conflicts(case, name):
    payload = inputs(case)
    if name == "journal":
        case.original += b" "
    else:
        payload[name] += b" "
    with pytest.raises(a.Blocked):
        check(case, **payload)


@pytest.mark.parametrize(
    "fault",
    [
        "barrier_missing",
        "barrier_altered",
        "deferred",
        "revocation",
        "claim",
        "draft",
        "unrelated",
    ],
)
def test_exact_historical_shape_even_with_recomputed_journal_hash(case, fault):
    records = case.records
    if fault == "barrier_missing":
        del records[30]
    elif fault == "barrier_altered":
        records[30] |= {"inventory_sha256": "0" * 64}
    elif fault == "deferred":
        records[25] |= {"oid": "a" * 40}
    elif fault == "revocation":
        records[-1] |= {"digest": "0" * 64}
    elif fault == "draft":
        records[-3] |= {"phase": "CONFIRMED"}
    else:
        records[21] |= {"job" if fault == "unrelated" else "graph_version": "f" * 32}
    case.original = chain(records)
    case.profile["journal_sha256"] = a.digest(case.original)
    case.observation["binding"] = r5.bindings()
    with pytest.raises(a.Blocked):
        check(case)


@pytest.mark.parametrize(
    ("key", "bad"),
    [
        ("action", "pull_request.update"),
        ("operation_type", "update"),
        ("timestamp", "2026-12-06T20:29:00Z"),
        ("org_id", 9),
        ("repo_id", 9),
        ("pull_request_id", 9),
        ("pull_request_number", 9),
        ("actor_id", 9),
        ("actor", "other[bot]"),
        ("actor_is_bot", 1),
        ("programmatic_access_type", "personal access token"),
        ("user_agent", "unknown"),
    ],
)
def test_audit_contract(case, key, bad):
    case.audit[key] = bad
    with pytest.raises(a.Blocked):
        check(case)


@pytest.mark.parametrize(
    "change",
    [
        "repo",
        "app",
        "installation",
        "actor",
        "pr",
        "native_pr",
        "native_issue",
        "stale",
        "missing",
        "graph",
        "commit",
        "conflict",
    ],
)
def test_authenticated_observations(case, change):
    evidence = case.observation
    remote = evidence["remote"]
    if change == "repo":
        remote["repository"]["id"] = 9
    elif change == "app":
        remote["app"]["id"] = 9
    elif change == "installation":
        remote["installation"]["repositories"].append(9)
    elif change == "actor":
        remote["pr"]["author"]["id"] = 9
    elif change == "pr":
        remote["pr"]["id"] = 9
    elif change == "native_pr":
        remote["native"]["pr"]["closing_issues"] = []
    elif change == "native_issue":
        remote["native"]["issue"]["has_next_page"] = True
    elif change == "stale":
        evidence["observed_at"] -= 500
    elif change == "missing":
        del evidence["remote"]
    elif change == "graph":
        evidence["graph"]["tree"].pop()
    elif change == "commit":
        evidence["commit"]["message"] = "wrong"
    else:
        remote["all_state_head_prs"]["numbers"].append(9)
    with pytest.raises(a.Blocked):
        check(case)


def test_historical_timestamp_and_current_expiry_are_separate(case):
    values = a.decode(case.job)
    values["expires"] -= 60
    case.job = a.encoded(values)
    case.profile["job_sha256"] = a.digest(case.job)
    case.observation["binding"] = r5.bindings()
    with pytest.raises(a.Blocked):
        check(case)
    values["expires"] += 60
    case.job = a.encoded(values)
    case.profile["job_sha256"] = a.digest(case.job)
    case.observation["binding"] = r5.bindings()
    with pytest.raises(a.Blocked):
        check(case, approval=inputs(case, expires=case.now)["approval"])


def test_cli_r5_uses_only_offline_inputs(case, monkeypatch, capsys):
    contents = {
        str(s.R5_RECOVERY / (key + ".json")): raw for key, raw in inputs(case).items()
    }
    reads = []

    def read(path, owner, limit):
        assert owner == 0 and len(contents[path]) <= limit
        reads.append(path)
        return contents[path]

    monkeypatch.setattr(s, "read_file", read)
    monkeypatch.setattr(s, "JOURNAL", str(case.path))
    monkeypatch.setattr(s, "trusted_process", lambda: None)
    monkeypatch.setattr(s.HTTPS, "homelab", lambda *args: pytest.fail("network"))
    assert s.main(["--reconcile-r5"]) == 0
    assert a.decode(capsys.readouterr().out.encode())["status"] == r5.PHASE
    assert (
        set(reads) == contents.keys()
        and reads.count(str(s.R5_RECOVERY / "approval.json")) == 2
    )


@pytest.mark.parametrize(
    ("response", "reason", "detail"),
    [
        ({"performed_via_github_app": None}, "invalid_response", "null"),
        ({}, "invalid_response", "missing"),
        ([], "invalid_response", "malformed"),
        ({"performed_via_github_app": "private text"}, "invalid_response", "malformed"),
        ({"performed_via_github_app": {"id": True}}, "invalid_response", "malformed"),
        ({"performed_via_github_app": {}}, "invalid_response", "malformed"),
        (
            {"performed_via_github_app": {"id": 9}},
            "object_content_mismatch",
            "mismatch",
        ),
    ],
)
def test_standard_attribution_fails_closed_with_typed_diagnostic(
    case, monkeypatch, response, reason, detail
):
    j = a.decode(case.job)
    j = s.validate_job(j, j["expires"] - 1) | {"pr": 243}
    client = s.StandardClient(j, {}, None)
    pr = {
        "number": 243,
        "state": "open",
        "draft": True,
        "head": {"repo": {"id": p.REPO_ID}, "ref": j["ref"][11:], "sha": j["head"]},
        "base": {"repo": {"id": p.REPO_ID}, "ref": "main", "sha": j["base"]},
        "user": {"id": j["bot_id"], "login": j["bot_login"]},
        "body": f"Closes #{j['issue']}\n",
    }
    calls = []

    def request(method, path, *args):
        calls.append((method, path))
        return pr if path.endswith("/pulls/243") else response

    monkeypatch.setattr(client, "_call", request)
    with pytest.raises(p.PublicationFailure) as error:
        client.pr(j["head"])
    assert s.diagnostic(error.value) == {
        "stage": "pr_app_attribution",
        "operation": "draft",
        "reason": reason,
        "http_status": 200,
        "response_check": "app_attribution_" + detail,
    }
    assert calls == [("GET", p.ROOT + "/pulls/243"), ("GET", p.ROOT + "/issues/243")]


@pytest.mark.parametrize("client_class", [p.Client, s.StandardClient])
def test_exact_app_attribution_still_requires_native_link(
    client_class, case, monkeypatch
):
    j = a.decode(case.job)
    j = s.validate_job(j, j["expires"] - 1) | {"pr": 243}
    client = client_class(j, {}, None)
    pr = {
        "number": 243,
        "state": "open",
        "draft": True,
        "head": {"repo": {"id": p.REPO_ID}, "ref": j["ref"][11:], "sha": j["head"]},
        "base": {"repo": {"id": p.REPO_ID}, "ref": "main", "sha": j["base"]},
        "user": {"id": j["bot_id"], "login": j["bot_login"]},
        "body": f"Closes #{j['issue']}\n",
    }
    nodes = []
    calls = []

    def request(method, path, *args):
        calls.append((method, path))
        if path.endswith("/pulls/243"):
            return pr
        if path.endswith("/issues/243"):
            return {"performed_via_github_app": {"id": j["app_id"]}}
        assert args[0]["query"] == p.LINKS
        return {
            "data": {
                "repository": {
                    "pullRequest": {
                        "closingIssuesReferences": {
                            "pageInfo": {"hasNextPage": False},
                            "nodes": nodes,
                        }
                    }
                }
            }
        }

    monkeypatch.setattr(client, "_call", request)
    with pytest.raises(a.Blocked):
        client.pr(j["head"])
    nodes.append({"fullDatabaseId": str(j["issue_id"]), "number": j["issue"]})
    client.pr(j["head"])
    assert calls.count(("POST", "/graphql")) == 2
