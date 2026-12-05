"""ART-08 source-only projection of explicitly supplied synthetic evidence."""

import re
from dataclasses import dataclass
from hashlib import sha256

from . import artifact_files as files
from . import artifact_pending as pending
from . import artifact_remote as remote

RETRIEVAL_LIMIT = 1024**2


@dataclass(frozen=True)
class Scope:
    host: str
    project: str
    task: str
    name: str
    size: int
    sha256: str
    window: str
    staging_root_sha256: str


@dataclass(frozen=True)
class Evidence:
    scope: Scope
    data: bytes


@dataclass(frozen=True)
class ExportEvidence:
    request: Evidence
    receipt: Evidence | None = None


@dataclass(frozen=True)
class RetrievalEvidence:
    payload: Evidence
    sidecar: Evidence


@dataclass(frozen=True)
class Observation:
    disposition: str
    declaration: str = "UNOBSERVED"
    discovery: str = "UNOBSERVED"
    export_receipt: str = "UNOBSERVED"
    export_batch: str = "UNOBSERVED"
    managed_operation: str = "UNOBSERVED"
    retrieval: str = "UNOBSERVED"


class Rejected(ValueError):
    """Fixed diagnostic codes suitable for the redacted projection."""


def _digest(value):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) is not None


def _metadata(name, size, digest):
    return (
        files.artifact_name(name)
        and type(size) is int
        and 0 <= size <= files.MAX_BYTES
        and _digest(digest)
    )


def _validate_scope(scope):
    if not (
        type(scope) is Scope
        and remote.valid_host(scope.host)
        and files.project_name(scope.project)
        and files.task_name(scope.task)
        and _metadata(scope.name, scope.size, scope.sha256)
        and _digest(scope.window)
        and _digest(scope.staging_root_sha256)
    ):
        raise Rejected("INVALID_EXPECTATION")


def _bytes(evidence, expected, limit=remote.WIRE_LIMIT):
    if type(evidence) is not Evidence:
        raise Rejected("INVALID_EVIDENCE")
    _validate_scope(evidence.scope)
    if evidence.scope.window != expected.window:
        raise Rejected("WINDOW_MISMATCH")
    if evidence.scope != expected:
        raise Rejected("IDENTITY_MISMATCH")
    if type(evidence.data) is not bytes or len(evidence.data) > limit:
        raise Rejected("INVALID_EVIDENCE")
    return evidence.data


def _pin(raw, digest):
    if not _digest(digest) or sha256(raw).hexdigest() != digest:
        raise Rejected("REQUEST_MISMATCH")


def _declaration(evidence, scope):
    if evidence is None:
        return "UNOBSERVED"
    raw = _bytes(evidence, scope, pending.MANIFEST_BYTES)
    rows = remote.envelope(raw, "artifacts", remote.HOST_COUNT)
    seen = set()
    total = 0
    for row in rows:
        if (
            type(row) is not dict
            or row.keys() != {"name", "size", "sha256"}
            or not _metadata(row["name"], row["size"], row["sha256"])
            or row["name"] in seen
        ):
            raise Rejected("INVALID_EVIDENCE")
        seen.add(row["name"])
        total += row["size"]
        if row["name"] == scope.name:
            _match_payload(scope, row["size"], row["sha256"])
    if total > remote.HOST_BYTES:
        raise Rejected("INVALID_EVIDENCE")
    if not rows:
        return "VERIFIED_EMPTY"
    return "DECLARED" if scope.name in seen else "NOT_LISTED"


def _match_payload(scope, size, digest):
    if (size, digest) != (scope.size, scope.sha256):
        raise Rejected("IDENTITY_MISMATCH")


def _check_entries(entries, scope):
    identity = (scope.host, scope.project, scope.task)
    for entry in entries:
        if entry.identity[:3] != identity:
            raise Rejected("IDENTITY_MISMATCH")
        if sha256(entry.staging_root.encode("ascii")).hexdigest() != (
            scope.staging_root_sha256
        ):
            raise Rejected("IDENTITY_MISMATCH")
        if entry.name == scope.name:
            _match_payload(scope, entry.size, entry.sha256)


def _discovery(evidence, scope, request, request_sha256):
    if request is None:
        if evidence is not None or request_sha256 is not None:
            raise Rejected("INCOMPLETE_EVIDENCE")
        return "UNOBSERVED"
    raw = _bytes(request, scope)
    _pin(raw, request_sha256)
    query = pending._query(raw)
    if (query["host"], query["project"], query["task"], query["name"]) != (
        scope.host,
        scope.project,
        scope.task,
        scope.name,
    ):
        raise Rejected("IDENTITY_MISMATCH")
    if evidence is None:
        return "MISSING_RESPONSE"
    try:
        results = pending.response(_bytes(evidence, scope), raw)
    except pending.DiscoveryError:
        return "DISCOVERY_ERROR"
    _check_entries((entry for entry, _ in results), scope)
    return results[0][1] if results else "VERIFIED_EMPTY"


def _export(evidence, scope, request_sha256):
    if evidence is None:
        if request_sha256 is not None:
            raise Rejected("INCOMPLETE_EVIDENCE")
        return "UNOBSERVED", "UNOBSERVED"
    if type(evidence) is not ExportEvidence:
        raise Rejected("INVALID_EVIDENCE")
    raw = _bytes(evidence.request, scope)
    _pin(raw, request_sha256)
    plans = remote.entries(raw, count=remote.HOST_COUNT)
    _check_entries(plans, scope)
    remote.request(plans)  # Apply the original host and byte limits.
    batch = {entry.name: entry for entry in plans}
    if scope.name not in batch:
        raise Rejected("IDENTITY_MISMATCH")
    if evidence.receipt is None:
        return "MISSING_RECEIPT", "MISSING_RECEIPT"
    statuses = remote.response(_bytes(evidence.receipt, scope), plans)
    complete = all(
        status in {"PUBLISHED", "ALREADY_PUBLISHED"} for status in statuses.values()
    )
    return (
        statuses[batch[scope.name].identity],
        "ALL_SUCCESS_RECEIPTS" if complete else "FAILED_OR_UNKNOWN_RECEIPTS",
    )


def _managed(evidence, scope):
    if evidence is None:
        return "UNOBSERVED"
    entries = remote.entries(_bytes(evidence, scope), count=remote.HOST_COUNT)
    _check_entries(entries, scope)
    if not entries:
        return "VERIFIED_EMPTY"
    remote.request(entries)
    return "UNRESOLVED"


def _retrieval(evidence, scope):
    if evidence is None:
        return "UNOBSERVED"
    if type(evidence) is not RetrievalEvidence:
        raise Rejected("INVALID_EVIDENCE")
    payload = _bytes(evidence.payload, scope, RETRIEVAL_LIMIT)
    sidecar = _bytes(evidence.sidecar, scope, files.SIDECAR_BYTES)
    if files.parse_checksum(sidecar, scope.name) != scope.sha256:
        raise Rejected("RETRIEVAL_MISMATCH")
    if len(payload) != scope.size or sha256(payload).hexdigest() != scope.sha256:
        raise Rejected("RETRIEVAL_MISMATCH")
    return "VERIFIED_LOCAL_PAIR"


def observe(
    expected,
    *,
    declaration=None,
    discovery_request=None,
    discovery_request_sha256=None,
    discovery_response=None,
    export=None,
    export_request_sha256=None,
    managed=None,
    retrieval=None,
):
    """Return redacted facts for one artifact and one caller-selected window."""
    try:
        _validate_scope(expected)
        declared = _declaration(declaration, expected)
        discovered = _discovery(
            discovery_response, expected, discovery_request, discovery_request_sha256
        )
        if (declared == "DECLARED" and discovered == "VERIFIED_EMPTY") or (
            declared in {"VERIFIED_EMPTY", "NOT_LISTED"}
            and discovered in pending.STATUSES
        ):
            raise Rejected("CONTRADICTORY_EVIDENCE")
        receipt, batch = _export(export, expected, export_request_sha256)
        operation = _managed(managed, expected)
        retrieved = _retrieval(retrieval, expected)
    except Rejected as exc:
        return Observation(str(exc))
    except ValueError:
        return Observation("INVALID_EVIDENCE")
    disposition = "OBSERVED_OFFLINE"
    if operation == "UNRESOLVED":
        disposition = "UNRESOLVED"
    elif discovered in {"DISCOVERY_ERROR", "MISSING_RESPONSE"} or batch in {
        "FAILED_OR_UNKNOWN_RECEIPTS",
        "MISSING_RECEIPT",
    }:
        disposition = "INCONCLUSIVE"
    return Observation(
        disposition, declared, discovered, receipt, batch, operation, retrieved
    )
