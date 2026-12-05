"""Explicit synthetic Control Plane caller for the ART-08 projection."""

import json
from dataclasses import asdict, replace
from hashlib import sha256

import pytest

from agent_platform import artifact_pending as pending
from agent_platform import artifact_remote as remote
from agent_platform.control_plane_artifact_handoff import (
    RETRIEVAL_LIMIT,
    Evidence,
    ExportEvidence,
    Observation,
    RetrievalEvidence,
    Scope,
    observe,
)

PAYLOAD = b"synthetic untrusted payload"
ROOT = "/home/agentdev/projects/fixture-project/issue-42"
SCOPE = Scope(
    "fixture-host",
    "fixture-project",
    "issue-42",
    "review.md",
    len(PAYLOAD),
    sha256(PAYLOAD).hexdigest(),
    "a" * 64,
    sha256(ROOT.encode("ascii")).hexdigest(),
)
META = dict(name=SCOPE.name, size=SCOPE.size, sha256=SCOPE.sha256)
ENTRY = dict(
    **META,
    host=SCOPE.host,
    project=SCOPE.project,
    task=SCOPE.task,
    staging_root=ROOT,
)
QUERY = {key: ENTRY[key] for key in ("host", "project", "task", "name")}
QUERY["nonce"] = "b" * 32


def pack(key, *rows):
    return Evidence(SCOPE, remote.encode(key, rows))


def scan(*items, query=QUERY):
    request = pack("query", QUERY)
    return dict(
        discovery_request=request,
        discovery_request_sha256=sha256(request.data).hexdigest(),
        discovery_response=pack(
            "discovery",
            dict(
                query=query,
                count=len(items),
                items=items,
                sha256=pending._items_digest(items),
            ),
        ),
    )


def export(*results, receipt=True, entries=(ENTRY,)):
    request = pack("entries", *entries)
    return dict(
        export=ExportEvidence(request, pack("results", *results) if receipt else None),
        export_request_sha256=sha256(request.data).hexdigest(),
    )


def retrieval(payload=PAYLOAD, sidecar=None):
    if sidecar is None:
        sidecar = f"{SCOPE.sha256}  {SCOPE.name}\n".encode()
    return RetrievalEvidence(Evidence(SCOPE, payload), Evidence(SCOPE, sidecar))


def test_absent_and_verified_empty_are_independent():
    absent = observe(SCOPE)
    empty = observe(
        SCOPE, declaration=pack("artifacts"), managed=pack("entries"), **scan()
    )
    assert absent == Observation("OBSERVED_OFFLINE")
    assert empty == Observation(
        "OBSERVED_OFFLINE",
        declaration="VERIFIED_EMPTY",
        discovery="VERIFIED_EMPTY",
        managed_operation="VERIFIED_EMPTY",
    )


@pytest.mark.parametrize("status", pending.STATUSES)
def test_discovery_does_not_imply_receipt(status):
    result = observe(
        SCOPE, declaration=pack("artifacts", META), **scan(dict(ENTRY, status=status))
    )
    assert result.declaration == "DECLARED"
    assert result.discovery == status
    assert result.export_receipt == result.retrieval == "UNOBSERVED"


@pytest.mark.parametrize("status", sorted(remote.STATUSES) + [None])
def test_export_receipt_is_distinct_from_retrieval_and_managed_state(status):
    observed = observe(
        SCOPE,
        retrieval=retrieval(),
        **export(dict(ENTRY, status=status), receipt=status is not None),
    )
    assert observed.export_receipt == (status or "MISSING_RECEIPT")
    assert observed.retrieval == "VERIFIED_LOCAL_PAIR"
    assert observed.managed_operation == "UNOBSERVED"
    assert observed.disposition == (
        "OBSERVED_OFFLINE"
        if status in {"PUBLISHED", "ALREADY_PUBLISHED"}
        else "INCONCLUSIVE"
    )


def test_success_does_not_reconcile_managed_state():
    result = observe(
        SCOPE,
        managed=pack("entries", ENTRY),
        retrieval=retrieval(),
        **export(dict(ENTRY, status="PUBLISHED")),
    )
    assert result.disposition == result.managed_operation == "UNRESOLVED"
    assert result.export_receipt == "PUBLISHED"


def test_historical_pending_then_published_for_matching_enrollment():
    result = observe(
        SCOPE,
        managed=pack("entries"),
        **scan(dict(ENTRY, status="PENDING")),
        **export(dict(ENTRY, status="PUBLISHED")),
    )
    assert result == Observation(
        "OBSERVED_OFFLINE",
        discovery="PENDING",
        export_receipt="PUBLISHED",
        export_batch="ALL_SUCCESS_RECEIPTS",
        managed_operation="VERIFIED_EMPTY",
    )


@pytest.mark.parametrize(
    ("case", "mismatched"),
    [
        ("discovery-export", "export"),
        ("discovery-managed", "managed"),
        ("export-managed", "managed"),
        ("discovery-export", "discovery"),
    ],
)
def test_inconsistent_task_enrollment_suppresses_all_facts(case, mismatched):
    pairs = {
        source: dict(ENTRY, staging_root=ROOT + "-reenrolled")
        if source == mismatched
        else ENTRY
        for source in case.split("-")
    }
    inputs = {}
    if "discovery" in pairs:
        inputs.update(scan(dict(pairs["discovery"], status="PENDING")))
    if "export" in pairs:
        plan = pairs["export"]
        inputs.update(export(dict(plan, status="PUBLISHED"), entries=(plan,)))
    if "managed" in pairs:
        inputs["managed"] = pack("entries", dict(pairs["managed"], name="other.md"))
    assert observe(SCOPE, **inputs) == Observation("IDENTITY_MISMATCH")


def test_export_requires_complete_batch_for_one_task():
    other = dict(ENTRY, task="issue-43")
    assert observe(
        SCOPE,
        **export(
            dict(ENTRY, status="PUBLISHED"),
            dict(other, status="PUBLISHED"),
            entries=(ENTRY, other),
        ),
    ) == Observation("IDENTITY_MISMATCH")


def test_failed_sibling_receipt_keeps_batch_inconclusive():
    other = dict(ENTRY, name="other.md")
    result = observe(
        SCOPE,
        **export(
            dict(ENTRY, status="PUBLISHED"),
            dict(other, status="UNKNOWN"),
            entries=(ENTRY, other),
        ),
    )
    assert result.export_receipt == "PUBLISHED"
    assert result.export_batch == "FAILED_OR_UNKNOWN_RECEIPTS"
    assert result.disposition == "INCONCLUSIVE"


@pytest.mark.parametrize(
    ("case", "code"),
    [
        ({"declaration": pack("artifacts", META, META)}, "INVALID_EVIDENCE"),
        (
            {
                "declaration": Evidence(
                    SCOPE, b'{"version":1,"version":1,"artifacts":[]}'
                )
            },
            "INVALID_EVIDENCE",
        ),
        ({"declaration": pack("artifacts", dict(META, unknown=0))}, "INVALID_EVIDENCE"),
        (
            {"declaration": Evidence(SCOPE, b"x" * (pending.MANIFEST_BYTES + 1))},
            "INVALID_EVIDENCE",
        ),
        ({"declaration": Evidence(SCOPE, b"\xff")}, "INVALID_EVIDENCE"),
        ({"retrieval": retrieval(b"x" * (RETRIEVAL_LIMIT + 1))}, "INVALID_EVIDENCE"),
        ({"retrieval": retrieval(b"x" * SCOPE.size)}, "RETRIEVAL_MISMATCH"),
        (
            {"retrieval": retrieval(sidecar=b"0" * 64 + b"  review.md")},
            "RETRIEVAL_MISMATCH",
        ),
        (
            {"retrieval": retrieval(sidecar=b"0" * 64 + b"  other.md")},
            "INVALID_EVIDENCE",
        ),
        (scan(query=dict(QUERY, nonce="c" * 32)), "INVALID_EVIDENCE"),
        (scan(dict(ENTRY, status="UNKNOWN")), "INVALID_EVIDENCE"),
        (scan(dict(ENTRY, status="PENDING", host="other")), "INVALID_EVIDENCE"),
        (scan(dict(ENTRY, status="PENDING", size=0)), "IDENTITY_MISMATCH"),
        (export(dict(ENTRY, status="DONE")), "INVALID_EVIDENCE"),
        (export(dict(ENTRY, status="PUBLISHED", sha256="0" * 64)), "INVALID_EVIDENCE"),
        (export(), "INVALID_EVIDENCE"),
        (
            export(dict(ENTRY, status="PUBLISHED"), dict(ENTRY, status="PUBLISHED")),
            "INVALID_EVIDENCE",
        ),
        (export(entries=(dict(ENTRY, task="issue-43"),)), "IDENTITY_MISMATCH"),
        (dict(export(), export_request_sha256="0" * 64), "REQUEST_MISMATCH"),
        (dict(scan(), discovery_request_sha256="0" * 64), "REQUEST_MISMATCH"),
        (dict(declaration=pack("artifacts", META), **scan()), "CONTRADICTORY_EVIDENCE"),
        (
            dict(declaration=pack("artifacts"), **scan(dict(ENTRY, status="PENDING"))),
            "CONTRADICTORY_EVIDENCE",
        ),
        ({"managed": pack("entries", dict(ENTRY, host="other"))}, "IDENTITY_MISMATCH"),
        ({"managed": pack("entries", ENTRY, ENTRY)}, "INVALID_EVIDENCE"),
    ],
)
def test_rejected_evidence_returns_no_partial_observations(case, code):
    assert observe(SCOPE, **case) == Observation(code)


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"window": "f" * 64}, "WINDOW_MISMATCH"),
        ({"project": "forged"}, "IDENTITY_MISMATCH"),
        ({"host": "forged"}, "IDENTITY_MISMATCH"),
        ({"task": "issue-43"}, "IDENTITY_MISMATCH"),
        ({"name": "other.md"}, "IDENTITY_MISMATCH"),
        ({"window": "unknown"}, "INVALID_EXPECTATION"),
        ({"staging_root_sha256": "f" * 64}, "IDENTITY_MISMATCH"),
        ({"staging_root_sha256": ROOT}, "INVALID_EXPECTATION"),
    ],
)
def test_untrusted_scope_cannot_substitute_expected_scope(change, code):
    declared = replace(pack("artifacts", META), scope=replace(SCOPE, **change))
    assert observe(SCOPE, declaration=declared) == Observation(code)


def test_discovery_response_requires_independent_request():
    assert observe(
        SCOPE, discovery_response=scan()["discovery_response"]
    ) == Observation("INCOMPLETE_EVIDENCE")
    assert observe(SCOPE, **dict(scan(), discovery_response=None)).discovery == (
        "MISSING_RESPONSE"
    )
    error = pack("discovery", dict(query=QUERY, error=sorted(pending.ERRORS)[0]))
    assert observe(SCOPE, **dict(scan(), discovery_response=error)).discovery == (
        "DISCOVERY_ERROR"
    )


def test_synthetic_caller_is_read_only_and_output_is_redacted(tmp_path, monkeypatch):
    state = {
        label: tmp_path / label
        for label in ("checkpoint", "admission", "publisher-journal", "outbox", "queue")
    }
    for label, path in state.items():
        path.write_text(label)
    monkeypatch.chdir(tmp_path)

    def unexpected(*args, **kwargs):
        pytest.fail("The projection attempted an I/O operation")

    with monkeypatch.context() as patch:
        for module, attribute in [
            ("builtins", "open"),
            ("os", "open"),
            ("socket", "socket"),
            ("subprocess", "Popen"),
        ]:
            patch.setattr(f"{module}.{attribute}", unexpected)
        inputs = dict(
            declaration=pack("artifacts", META),
            retrieval=retrieval(),
            **scan(dict(ENTRY, status="VERIFIED_EXISTING")),
        )
        first = json.dumps(asdict(observe(SCOPE, **inputs)), sort_keys=True)
        assert json.dumps(asdict(observe(SCOPE, **inputs)), sort_keys=True) == first
    for private_value in (
        *ENTRY.values(),
        QUERY["nonce"],
        SCOPE.window,
        SCOPE.staging_root_sha256,
        PAYLOAD.decode(),
    ):
        assert str(private_value) not in first
    assert {path.name: path.read_text() for path in tmp_path.iterdir()} == {
        label: label for label in state
    }
