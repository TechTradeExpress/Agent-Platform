"""RM-04: offline GitHub REST read-only inspection and audit (source-only).

The inspector consumes validated RM-02 pins and desired state, performs typed
``GET`` operations through an explicitly injected synthetic transport and builds
structurally verified RM-02 observations and results. It contains no HTTP client,
no credential or environment discovery, no clock, no sleep and no persistence. A
valid inspection is offline structural consistency over fabricated provider
responses; it is not authentication, freshness, live capability or authorization.
See docs/repository-manager-inspection.md.
"""

import json
import re
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum

from agent_platform import repository_manager as rm

API_VERSION = "2022-11-28"
HOST = "api.github.com"
ACCEPT = "application/vnd.github+json"
MAX_ID = 2**53 - 1
PER_PAGE = 100
CHECK_SUITE_LIMIT = 1000  # documented run-listing limit; reaching it is incomplete

_LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}")
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")
_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,99}")
_SHA = re.compile(r"[0-9a-f]{40}")
_CHECK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._/:()-]{0,99}")
_REFERENCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")
_LABEL = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_HEADER_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_LINK_ENTRY = re.compile(r'<([^<>\s]*)>\s*;\s*rel="([a-z]{1,16})"')
_LINK_URL = re.compile(
    r"https://api\.github\.com(/[A-Za-z0-9._~%/-]{0,512})\?([A-Za-z0-9._~%=&-]{0,512})"
)
_DIGITS = re.compile(r"[0-9]{1,12}")


class InspectorError(Exception):
    """Invalid caller input (a programming error); carries a stable code only."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _refuse(code):
    raise InspectorError(code)


class _Invalid(Exception):
    """Internal: a provider response did not satisfy the consumed schema."""


# ----------------------------------------------------------------- budgets


@dataclass(frozen=True, slots=True)
class Budgets:
    """Explicit request, page, item, body and header limits (hard ceilings apply)."""

    max_requests: int = 60
    max_pages: int = 10
    max_items: int = 1000
    max_body_bytes: int = 256 * 1024
    max_depth: int = 12
    max_headers: int = 40
    max_header_bytes: int = 4096

    def __post_init__(self):
        for name, ceiling in (
            ("max_requests", 200),
            ("max_pages", 20),
            ("max_items", 5000),
            ("max_body_bytes", 1024 * 1024),
            ("max_depth", 16),
            ("max_headers", 64),
            ("max_header_bytes", 8192),
        ):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= ceiling:
                _refuse(f"budget_{name}")


# ----------------------------------------------------------------- requests


class Operation(StrEnum):
    """The closed GET-only request vocabulary (RM-03 section 14.1, narrowed)."""

    USER_BY_LOGIN = "GET /users/{username}"
    USER_BY_ID = "GET /user/{account_id}"
    REPOSITORY = "GET /repos/{owner}/{repo}"
    ACTIONS_PERMISSIONS = "GET /repos/{owner}/{repo}/actions/permissions"
    ACTIONS_WORKFLOW = "GET /repos/{owner}/{repo}/actions/permissions/workflow"
    BRANCH_PROTECTION = "GET /repos/{owner}/{repo}/branches/{branch}/protection"
    BRANCH_RULES = "GET /repos/{owner}/{repo}/rules/branches/{branch}"
    RULESET = "GET /repos/{owner}/{repo}/rulesets/{ruleset_id}"
    COLLABORATORS = "GET /repos/{owner}/{repo}/collaborators"
    DEPLOY_KEYS = "GET /repos/{owner}/{repo}/keys"
    CHECK_SUITES = "GET /repos/{owner}/{repo}/commits/{ref}/check-suites"
    CHECK_RUNS = "GET /repos/{owner}/{repo}/commits/{ref}/check-runs"


def _p_login(v):
    return type(v) is str and _LOGIN.fullmatch(v) is not None


def _p_repo(v):
    return (
        type(v) is str
        and _REPO.fullmatch(v) is not None
        and v not in (".", "..")
        and not v.endswith(".git")
    )


def _p_branch(v):
    return (
        type(v) is str
        and _BRANCH.fullmatch(v) is not None
        and ".." not in v
        and "//" not in v
        and not v.endswith(("/", ".", ".lock"))
        and not any(part.endswith(".lock") for part in v.split("/"))
        and not any(part == "" or part.startswith(".") for part in v.split("/"))
    )


def _p_id(v):
    return type(v) is int and 1 <= v <= MAX_ID


def _p_sha(v):
    return type(v) is str and _SHA.fullmatch(v) is not None


def _p_check_name(v):
    return type(v) is str and _CHECK_NAME.fullmatch(v) is not None and v == v.strip()


def _p_page(v):
    return type(v) is int and 1 <= v <= 1000


def _p_filter(v):
    return type(v) is str and v in ("latest", "all")


_PATH_RULES = {
    "username": _p_login,
    "account_id": _p_id,
    "owner": _p_login,
    "repo": _p_repo,
    "branch": _p_branch,
    "ruleset_id": _p_id,
    "ref": _p_sha,
}
# operation -> (path parameter names, fixed query pairs, paged, variable query rules)
_SPEC = {
    Operation.USER_BY_LOGIN: (("username",), (), False, {}),
    Operation.USER_BY_ID: (("account_id",), (), False, {}),
    Operation.REPOSITORY: (("owner", "repo"), (), False, {}),
    Operation.ACTIONS_PERMISSIONS: (("owner", "repo"), (), False, {}),
    Operation.ACTIONS_WORKFLOW: (("owner", "repo"), (), False, {}),
    Operation.BRANCH_PROTECTION: (("owner", "repo", "branch"), (), False, {}),
    Operation.BRANCH_RULES: (("owner", "repo", "branch"), (), True, {}),
    Operation.RULESET: (("owner", "repo", "ruleset_id"), (), False, {}),
    Operation.COLLABORATORS: (("owner", "repo"), (("affiliation", "all"),), True, {}),
    Operation.DEPLOY_KEYS: (("owner", "repo"), (), True, {}),
    Operation.CHECK_SUITES: (("owner", "repo", "ref"), (), True, {}),
    Operation.CHECK_RUNS: (
        ("owner", "repo", "ref"),
        (),
        True,
        {"app_id": _p_id, "check_name": _p_check_name, "filter": _p_filter},
    ),
}


def _encode(value):
    """Percent-encode one path segment or query value (unreserved characters only)."""
    out = []
    for byte in str(value).encode("utf-8"):
        char = chr(byte)
        if char.isascii() and (char.isalnum() or char in "-._~"):
            out.append(char)
        else:
            out.append(f"%{byte:02X}")
    return "".join(out)


@dataclass(frozen=True, slots=True, repr=False)
class Request:
    """One validated GET. There is no raw URL, method, header or credential field."""

    operation: Operation
    path: tuple
    query: tuple = ()

    def __post_init__(self):
        if type(self.operation) is not Operation:
            _refuse("request_operation")
        names, _fixed, paged, variable = _SPEC[self.operation]
        if type(self.path) is not tuple or type(self.query) is not tuple:
            _refuse("request_shape")
        for pair in (*self.path, *self.query):
            # exact tuples of an exact str name and a scalar: no nested mutable state
            if type(pair) is not tuple or len(pair) != 2 or type(pair[0]) is not str:
                _refuse("request_shape")
        if tuple(n for n, _v in self.path) != names:
            _refuse("request_path_names")
        for name, value in self.path:
            if not _PATH_RULES[name](value):
                _refuse("request_path_value")
        allowed = set(variable) | ({"page"} if paged else set())
        seen = [n for n, _v in self.query]
        if len(set(seen)) != len(seen) or seen != sorted(seen):
            _refuse("request_query_order")
        if not set(seen) <= allowed:
            _refuse("request_query_name")
        if set(variable) - set(seen):
            _refuse("request_query_missing")
        for name, value in self.query:
            rule = _p_page if name == "page" else variable[name]
            if not rule(value):
                _refuse("request_query_value")

    method = "GET"

    @property
    def headers(self):
        return (("accept", ACCEPT), ("x-github-api-version", API_VERSION))

    @property
    def template(self):
        return self.operation.value.split(" ", 1)[1]

    @property
    def page(self):
        return dict(self.query).get("page", 1)

    @property
    def query_items(self):
        _names, fixed, paged, _variable = _SPEC[self.operation]
        pairs = dict(fixed)
        pairs.update(dict(self.query))
        if paged:
            pairs["per_page"] = PER_PAGE
            pairs.setdefault("page", 1)
        return tuple(sorted(pairs.items()))

    @property
    def path_string(self):
        text = self.template
        for name, value in self.path:
            text = text.replace("{" + name + "}", _encode(value))
        return text

    @property
    def url(self):
        query = "&".join(f"{k}={_encode(v)}" for k, v in self.query_items)
        return f"https://{HOST}{self.path_string}" + (f"?{query}" if query else "")

    def with_page(self, page):
        pairs = dict(self.query)
        pairs["page"] = page
        return Request(self.operation, self.path, tuple(sorted(pairs.items())))

    def __repr__(self):
        return f"Request({self.operation.name}, page={self.page})"


def request(operation, *, page=None, **parameters):
    """The only public builder: validated identifiers, no free-form route."""
    if type(operation) is not Operation:
        _refuse("request_operation")
    names, _fixed, paged, variable = _SPEC[operation]
    path = []
    for name in names:
        if name not in parameters:
            _refuse("request_path_missing")
        path.append((name, parameters.pop(name)))
    query = {k: parameters.pop(k) for k in list(parameters) if k in variable}
    if parameters:
        _refuse("request_parameter_unknown")
    if page is not None:
        if not paged:
            _refuse("request_not_paged")
        query["page"] = page
    return Request(operation, tuple(path), tuple(sorted(query.items())))


_HEADER_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")
MAX_RESPONSE_HEADERS = 64
MAX_RESPONSE_BODY = 1024 * 1024
MAX_HEADER_VALUE = 8192


@dataclass(frozen=True, slots=True, repr=False)
class Response:
    """A transport result. Bodies and headers are never shown in repr or errors.

    Only an invalid status is refused (there is then no observed HTTP result). A
    known status whose metadata cannot be accepted is kept: oversized or ill-typed
    headers and bodies are dropped, retained data stays within hard bounds, header
    names are normalized to lower case and `degraded` records that something was
    discarded, so the classifier can still fail closed on a 429.
    """

    status: int
    headers: tuple = ()
    body: bytes = b""
    degraded: bool = False

    def __post_init__(self):
        if type(self.status) is not int or not 100 <= self.status <= 599:
            _refuse("response_status")
        degraded = self.degraded is not False
        body = self.body
        if type(body) is not bytes or len(body) > MAX_RESPONSE_BODY:
            body, degraded = b"", True
        raw = self.headers
        if type(raw) is not tuple:
            raw, degraded = (), True
        if len(raw) > MAX_RESPONSE_HEADERS:
            degraded = True
        kept = []
        for item in raw[:MAX_RESPONSE_HEADERS]:
            if (
                type(item) is tuple
                and len(item) == 2
                and type(item[0]) is str
                and type(item[1]) is str
                and item[0].isascii()
                and _HEADER_TOKEN.fullmatch(item[0]) is not None
                and len(item[1]) <= MAX_HEADER_VALUE
            ):
                kept.append((item[0].lower(), item[1]))
            else:
                degraded = True
        object.__setattr__(self, "headers", tuple(kept))
        object.__setattr__(self, "body", body)
        object.__setattr__(self, "degraded", degraded)

    def __repr__(self):
        n = f"headers={len(self.headers)}, body={len(self.body)}B"
        return f"Response(status={self.status}, {n}, degraded={self.degraded})"


class TransportError(Exception):
    """May be raised by a synthetic transport to model a transport failure."""


# ----------------------------------------------------------------- outcomes


class FetchKind(StrEnum):
    OK = "ok"
    NOT_FOUND = "not_found"
    FORBIDDEN_AMBIGUOUS = "forbidden_ambiguous"
    PERMISSION = "permission"
    RATE_LIMITED = "rate_limited"
    SERVER_ERROR = "server_error"
    TRANSPORT_ERROR = "transport_error"
    MOVED = "moved"
    REDIRECT = "redirect"
    UNEXPECTED_STATUS = "unexpected_status"
    MALFORMED = "malformed"
    TOO_LARGE = "too_large"
    BUDGET = "budget"


_REASON = {
    FetchKind.NOT_FOUND: "http_404_ambiguous",
    FetchKind.FORBIDDEN_AMBIGUOUS: "http_403_ambiguous",
    FetchKind.PERMISSION: "permission_missing",
    FetchKind.RATE_LIMITED: "rate_limited",
    FetchKind.SERVER_ERROR: "server_error",
    FetchKind.TRANSPORT_ERROR: "transport_error",
    FetchKind.MOVED: "incomplete_observation",
    FetchKind.REDIRECT: "incomplete_observation",
    FetchKind.UNEXPECTED_STATUS: "incomplete_observation",
    FetchKind.MALFORMED: "incomplete_observation",
    FetchKind.TOO_LARGE: "incomplete_observation",
    FetchKind.BUDGET: "incomplete_observation",
}


@dataclass(frozen=True, slots=True)
class StopMetadata:
    """Bounded wait/STOP facts for a future orchestrator. This module never sleeps."""

    kind: str
    retry_after_seconds: int | None = None
    reset_epoch: int | None = None
    minimum_wait_seconds: int | None = None
    lower_evidence: bool = False

    def __post_init__(self):
        if self.kind not in (
            "primary",
            "secondary",
            "retry_after",
            "bare_429",
            "conflicting",
        ):
            _refuse("stop_kind")
        for value in (
            self.retry_after_seconds,
            self.reset_epoch,
            self.minimum_wait_seconds,
        ):
            if value is not None and (
                type(value) is not int or not 0 <= value <= 2**40
            ):
                _refuse("stop_value")


@dataclass(frozen=True, slots=True)
class CallRecord:
    """Immutable per-call metadata: no body, header values or credential."""

    index: int
    operation: str
    template: str
    page: int
    status: int | None
    kind: str
    issued: bool

    @property
    def ref(self):
        return f"call-{self.index:04d}"


class FailureKind(StrEnum):
    IDENTITY_UNAVAILABLE = "identity_unavailable"
    OWNER_MISMATCH = "owner_mismatch"
    REPOSITORY_MISMATCH = "repository_mismatch"
    MOVED = "moved"
    IDENTITY_CONTRADICTORY = "identity_contradictory"
    IDENTITY_CHANGED = "identity_changed"
    REVERIFICATION_UNAVAILABLE = "reverification_unavailable"
    SNAPSHOT_INCONSISTENT = "snapshot_inconsistent"


@dataclass(frozen=True, slots=True)
class AuditFailure:
    """A valid snapshot could not be built without fabrication."""

    kind: FailureKind
    stage: str
    reason: str | None
    calls: tuple
    stop: StopMetadata | None = None

    @property
    def requests_issued(self):
        return sum(1 for c in self.calls if c.issued)


class NoteCode(StrEnum):
    COLLABORATORS_UNATTESTED = "collaborators_visibility_unattested"
    INSTALLED_APPS_NOT_AUTHORITATIVE = "installed_apps_no_authoritative_endpoint"
    ACTIONS_CONFIGURED_NOT_EFFECTIVE = "actions_configured_not_effective_policy"
    BYPASS_NOT_ESTABLISHED = "branch_bypass_not_established"
    LIMITATION_APPLIED = "limitation_context_applied"
    CLASSIC_ABSENCE_NOT_ESTABLISHED = "classic_absence_not_established"
    RULE_EVIDENCE_INCONSISTENT = "ruleset_evidence_inconsistent"
    LIMITATION_NOT_APPLIED = "limitation_context_not_applicable"


@dataclass(frozen=True, slots=True)
class Note:
    control: rm.Control
    code: NoteCode


@dataclass(frozen=True, slots=True)
class LimitationBinding:
    """Which call and underlying response a supplied limitation was reconciled with."""

    control: rm.Control
    call_ref: str
    operation: str
    underlying_reason: str


@dataclass(frozen=True, slots=True, repr=False)
class Inspection:
    """Verified snapshot, results, overall summary and bounded evidence metadata."""

    actual: object
    results: tuple
    overall: object
    report: object
    calls: tuple
    notes: tuple
    stop: StopMetadata | None
    credential_class: str | None
    limitation_bindings: tuple = ()

    def __repr__(self):
        return (
            f"Inspection(overall={self.overall.value}, controls={len(self.results)}, "
            f"calls={len(self.calls)})"
        )


class CollaboratorVisibility(StrEnum):
    UNKNOWN = "unknown"
    ATTESTED_COMPLETE = "attested_complete"


@dataclass(frozen=True, slots=True)
class InspectionContext:
    """Deterministic injected context: no clock, file or environment is read."""

    observed_at: str
    source_ref: str
    evidence_ref: str | None = None
    credential_class: str | None = None
    collaborator_visibility: CollaboratorVisibility = CollaboratorVisibility.UNKNOWN
    limitations: tuple = ()

    def __post_init__(self):
        if (
            type(self.observed_at) is not str
            or _STAMP.fullmatch(self.observed_at) is None
        ):
            _refuse("context_observed_at")
        try:
            datetime.strptime(self.observed_at, "%Y-%m-%dT%H:%M:%SZ")
            valid = True
        except ValueError:
            valid = False
        if not valid:
            _refuse("context_observed_at")
        for name in ("source_ref", "evidence_ref"):
            value = getattr(self, name)
            if value is None and name == "evidence_ref":
                continue
            if type(value) is not str or _REFERENCE.fullmatch(value) is None:
                _refuse(f"context_{name}")
            if value.lower().startswith(
                ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")
            ):
                _refuse(f"context_{name}")
        if self.credential_class is not None and (
            type(self.credential_class) is not str
            or _LABEL.fullmatch(self.credential_class) is None
        ):
            _refuse("context_credential_class")
        if type(self.collaborator_visibility) is not CollaboratorVisibility:
            _refuse("context_collaborator_visibility")
        if type(self.limitations) is not tuple or len(self.limitations) > len(
            rm.Control
        ):
            _refuse("context_limitations")
        controls = [
            lim.control for lim in self.limitations if type(lim) is rm.Limitation
        ]
        if len(controls) != len(self.limitations) or len(set(controls)) != len(
            controls
        ):
            _refuse("context_limitations")


# ----------------------------------------------------------------- decoding


def _decode(body, budgets):
    if len(body) > budgets.max_body_bytes:
        raise _TooLarge
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise _Invalid("utf8")

    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise _Invalid("duplicate")
            out[key] = value
        return out

    def constant(_name):
        raise _Invalid("nonfinite")

    def number(literal):
        if len(literal) > 40:
            raise _Invalid("number")
        value = float(literal)
        if value != value or value in (float("inf"), float("-inf")):
            raise _Invalid("nonfinite")
        return value

    def integer(literal):
        if len(literal) > 20:
            raise _Invalid("integer")
        return int(literal)

    failure = None
    try:
        data = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_constant=constant,
            parse_float=number,
            parse_int=integer,
        )
    except _Invalid as error:
        failure = str(error)
    except (ValueError, RecursionError):
        failure = "json"
    if failure:
        raise _Invalid(failure)
    stack = [(data, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > budgets.max_depth:
            raise _Invalid("depth")
        if type(node) is dict:
            stack.extend((v, depth + 1) for v in node.values())
        elif type(node) is list:
            stack.extend((v, depth + 1) for v in node)
    return data


class _TooLarge(Exception):
    pass


_MISSING = object()


def _dict(v):
    if type(v) is not dict:
        raise _Invalid("object")
    return v


def _list(v, limit):
    if type(v) is not list or len(v) > limit:
        raise _Invalid("array")
    return v


def _int(v, lo=0, hi=MAX_ID):
    if type(v) is not int or not lo <= v <= hi:
        raise _Invalid("integer")
    return v


def _bool(v):
    if type(v) is not bool:
        raise _Invalid("boolean")
    return v


def _str(v, pattern=None, limit=256):
    if (
        type(v) is not str
        or len(v) > limit
        or (pattern and pattern.fullmatch(v) is None)
    ):
        raise _Invalid("string")
    return v


def _enum(v, allowed):
    if type(v) is not str or v not in allowed:
        raise _Invalid("enum")
    return v


def _raise_invalid():
    raise _Invalid("missing")


def _need(d, key):
    if key not in d:
        raise _Invalid("missing")
    return d[key]


# ----------------------------------------------------------------- session

_PERMISSION_PHRASES = (
    "resource not accessible by",
    "must have admin rights",
    "must have push access",
    "requires authentication",
    "bad credentials",
    "saml enforcement",
    "not accessible by personal access token",
)
_PLAN_PHRASE = "upgrade to github pro"


def _small_int(value, hi=10**10):
    if value is not None and _DIGITS.fullmatch(value) is not None and int(value) <= hi:
        return int(value)
    return None


@dataclass(frozen=True, slots=True, repr=False)
class _Fetch:
    kind: FetchKind
    value: object = None
    stop: StopMetadata | None = None
    ref: str = ""
    headers: dict | None = None

    @property
    def ok(self):
        return self.kind is FetchKind.OK

    @property
    def reason(self):
        return _REASON[self.kind]

    def __repr__(self):
        return f"_Fetch({self.kind.value})"


class _Session:
    """Issues allowlisted requests through the injected transport only."""

    def __init__(self, transport, budgets):
        if not callable(transport):
            _refuse("transport")
        self.transport = transport
        self.budgets = budgets
        self.calls = []
        self.stop = None
        self.reserved = 0

    def used(self):
        return sum(1 for c in self.calls if c.issued)

    def _record(self, req, status, kind, issued):
        record = CallRecord(
            len(self.calls) + 1,
            req.operation.name,
            req.template,
            req.page,
            status,
            kind.value,
            issued,
        )
        self.calls.append(record)
        return record

    def get(self, req, parse, *, use_reserve=False):
        if type(req) is not Request:
            _refuse("request_type")
        if self.stop is not None:
            record = self._record(req, None, FetchKind.RATE_LIMITED, False)
            return _Fetch(FetchKind.RATE_LIMITED, None, self.stop, record.ref)
        spare = 0 if use_reserve else self.reserved
        if self.used() + spare >= self.budgets.max_requests:
            record = self._record(req, None, FetchKind.BUDGET, False)
            return _Fetch(FetchKind.BUDGET, None, None, record.ref)
        failure = None
        response = None
        try:
            response = self.transport(req)
        except Exception:  # noqa: BLE001 - any transport failure is a typed outcome
            failure = FetchKind.TRANSPORT_ERROR
        if failure is None and type(response) is not Response:
            failure = FetchKind.TRANSPORT_ERROR
        if failure is not None:
            record = self._record(req, None, failure, True)
            return _Fetch(failure, None, None, record.ref)
        return self._classify(req, response, parse)

    def _headers(self, response):
        """Header facts, whether the header set is within budget, and repeats.

        Individual values stay strictly parsed and bounded; a repeated or oversized
        value is unusable as a single fact, but every repeated value is kept (names
        are already lower case) so conflicting rate-limit indicators are not lost.
        An over-budget or degraded header set is never trusted for ordinary
        observations, but it can never hide a rate limit.
        """
        usable = (
            len(response.headers) <= self.budgets.max_headers and not response.degraded
        )
        seen = {}
        seen_first = {}
        repeats = {}
        for name, value in response.headers:
            if name in seen:
                repeats.setdefault(name, [seen_first[name]]).append(value)
                seen[name] = None
                continue
            seen_first[name] = value
            seen[name] = None if len(value) > self.budgets.max_header_bytes else value
        return seen, usable, repeats

    def _classify(self, req, response, parse):
        status = response.status
        headers, usable, repeats = self._headers(response)

        def done(kind, value=None, stop=None):
            record = self._record(req, status, kind, True)
            if kind is FetchKind.RATE_LIMITED and self.stop is None:
                self.stop = stop
            return _Fetch(kind, value, stop, record.ref, headers)

        if status in (403, 429):
            return self._limited_or_forbidden(
                status, headers, response.body, done, usable, repeats
            )
        if not usable:
            return done(FetchKind.MALFORMED)
        if status == 200:
            try:
                value = parse(_decode(response.body, self.budgets))
            except _TooLarge:
                return done(FetchKind.TOO_LARGE)
            except _Invalid:
                return done(FetchKind.MALFORMED)
            return done(FetchKind.OK, value)
        if 300 <= status < 400:
            moved = status == 301 and req.operation in (
                Operation.REPOSITORY,
                Operation.USER_BY_LOGIN,
                Operation.USER_BY_ID,
            )
            return done(FetchKind.MOVED if moved else FetchKind.REDIRECT)
        if status == 404:
            return done(FetchKind.NOT_FOUND)
        if status == 401:
            return done(FetchKind.PERMISSION)
        if 500 <= status <= 599:
            return done(FetchKind.SERVER_ERROR)
        return done(FetchKind.UNEXPECTED_STATUS)

    def _limited_or_forbidden(
        self, status, headers, body, done, usable=True, repeats=None
    ):
        """RM-03 14.2: ordinary rate-limit headers alone never establish a limit.

        HTTP 429 always fails closed, whatever the header set looks like. Valid
        retry/reset facts are preserved; invalid ones are dropped, never trusted.
        """
        remaining = _small_int(headers.get("x-ratelimit-remaining"))
        reset = _small_int(headers.get("x-ratelimit-reset"), 2**40)
        retry = _small_int(headers.get("retry-after"), 7 * 86400)
        message = _message(body, self.budgets)
        if remaining == 0:
            wait = None if reset is not None or retry is not None else 60
            return done(
                FetchKind.RATE_LIMITED,
                None,
                StopMetadata(
                    "primary",
                    retry_after_seconds=retry,
                    reset_epoch=reset,
                    minimum_wait_seconds=wait,
                ),
            )
        if "secondary rate limit" in message:
            minimum = None if retry is not None else 60
            return done(
                FetchKind.RATE_LIMITED,
                None,
                StopMetadata(
                    "secondary", retry_after_seconds=retry, minimum_wait_seconds=minimum
                ),
            )
        if status == 403 and _conflicting_indicators(repeats or {}):
            # repeated affirmative indicators that cannot be reconciled: stop, but
            # as lower evidence, never as a proven primary or secondary limit
            return done(
                FetchKind.RATE_LIMITED,
                None,
                StopMetadata(
                    "conflicting", minimum_wait_seconds=60, lower_evidence=True
                ),
            )
        if retry is not None:
            return done(
                FetchKind.RATE_LIMITED,
                None,
                StopMetadata("retry_after", retry_after_seconds=retry),
            )
        if status == 429:
            return done(
                FetchKind.RATE_LIMITED,
                None,
                StopMetadata("bare_429", minimum_wait_seconds=60, lower_evidence=True),
            )
        if not usable:
            return done(FetchKind.MALFORMED)  # a 403 whose metadata cannot be trusted
        if "x-github-sso" in headers or any(p in message for p in _PERMISSION_PHRASES):
            return done(FetchKind.PERMISSION)
        return done(FetchKind.FORBIDDEN_AMBIGUOUS)


def _conflicting_indicators(repeats):
    """True when a repeated rate-limit header has any affirmative value."""
    for value in repeats.get("x-ratelimit-remaining", ()):
        if _small_int(value) == 0:
            return True
    return any(
        _small_int(v, 7 * 86400) is not None for v in repeats.get("retry-after", ())
    )


def _message(body, budgets):
    """Lower-cased provider message for fixed-phrase matching only; never stored."""
    if len(body) > budgets.max_body_bytes:
        return ""
    try:
        data = _decode(body, budgets)
    except (_Invalid, _TooLarge):
        return ""
    if type(data) is dict and type(data.get("message")) is str:
        return data["message"][:512].lower()
    return ""


# ----------------------------------------------------------------- pagination


def _next_link(headers, req):
    """Return the next page number, None for no continuation, or raise _Invalid."""
    value = headers.get("link")
    if "link" in headers and value is None:
        raise _Invalid("link_duplicate")
    if value is None:
        return None
    position = 0
    entries = []
    for match in _LINK_ENTRY.finditer(value):
        if value[position : match.start()].strip(" ,") != "":
            raise _Invalid("link_syntax")
        entries.append((match.group(1), match.group(2)))
        position = match.end()
    if not entries or value[position:].strip(" ,") != "":
        raise _Invalid("link_syntax")
    expected = req.query_items
    result = None
    for url, rel in entries:
        parsed = _LINK_URL.fullmatch(url)
        if parsed is None or parsed.group(1) != req.path_string:
            raise _Invalid("link_origin")
        query = parsed.group(2)
        pairs = [part.split("=", 1) for part in query.split("&")] if query else []
        if any(len(p) != 2 for p in pairs) or len({p[0] for p in pairs}) != len(pairs):
            raise _Invalid("link_query")
        found = dict(pairs)
        if rel == "next":
            if result is not None:
                raise _Invalid("link_duplicate_next")
            if set(found) != {k for k, _v in expected}:
                raise _Invalid("link_query")
            for key, wanted in expected:
                if key == "page":
                    continue
                if found[key] != _encode(wanted):
                    raise _Invalid("link_query")
            number = found["page"]
            if _DIGITS.fullmatch(number) is None or int(number) != req.page + 1:
                raise _Invalid("link_progression")
            result = int(number)
        elif rel not in ("prev", "first", "last"):
            raise _Invalid("link_rel")
    return result


@dataclass(frozen=True, slots=True, repr=False)
class _Collected:
    items: tuple
    total: int | None
    failure: str | None  # an RM-02 unavailable reason
    kind: FetchKind | None
    stop: StopMetadata | None
    pages: int
    ref: str = ""

    @property
    def complete(self):
        return self.failure is None

    def __repr__(self):
        return f"_Collected(items={len(self.items)}, failure={self.failure})"


def _collect(
    session, first, parse_page, *, counted=False, tag=None, incomplete_at=None
):
    """Consume one paginated listing under explicit page and item budgets."""
    items = []
    seen = set()
    total = None
    req = first
    pages = 0
    first_ref = ""

    def stop(failure, kind=None, halt=None):
        return _Collected(tuple(items), total, failure, kind, halt, pages, first_ref)

    while True:
        fetch = session.get(req, parse_page)
        pages += 1
        first_ref = first_ref or fetch.ref
        if not fetch.ok:
            if pages == 1 or fetch.kind is FetchKind.RATE_LIMITED:
                return stop(fetch.reason, fetch.kind, fetch.stop)
            return stop("incomplete_pagination", fetch.kind, fetch.stop)
        page_items, page_total = fetch.value
        if len(page_items) > PER_PAGE:
            return stop("incomplete_observation")
        if counted:
            if page_total is None:
                return stop("incomplete_observation")
            if total is not None and page_total != total:
                return stop("incomplete_pagination")
            total = page_total
            if incomplete_at is not None and total >= incomplete_at:
                # a count that reaches the documented listing limit cannot establish
                # complete visibility: stop before consuming a possibly truncated list
                return stop("incomplete_observation")
        for item_id, item in page_items:
            if item_id in seen:
                return stop("incomplete_pagination")
            seen.add(item_id)
            items.append(tag(item, fetch.ref) if tag else item)
        if len(items) > session.budgets.max_items:
            return stop("incomplete_pagination")
        try:
            number = _next_link(fetch.headers or {}, req)
        except _Invalid:
            return stop("incomplete_pagination")
        if number is None:
            if counted and total != len(items):
                return stop("incomplete_pagination")
            return stop(None)
        if pages >= session.budgets.max_pages:
            return stop("incomplete_pagination")
        req = req.with_page(number)


# ----------------------------------------------------------------- parsers


def _account(v):
    d = _dict(v)
    return (
        _int(_need(d, "id"), 1),
        _str(_need(d, "login"), _LOGIN, 39),
        _enum(_need(d, "type"), ("User", "Organization")),
    )


_SETTING_KEYS = {
    rm.Control.REPO_ALLOW_MERGE_COMMIT: "allow_merge_commit",
    rm.Control.REPO_ALLOW_SQUASH_MERGE: "allow_squash_merge",
    rm.Control.REPO_ALLOW_REBASE_MERGE: "allow_rebase_merge",
    rm.Control.REPO_ALLOW_AUTO_MERGE: "allow_auto_merge",
    rm.Control.REPO_DELETE_BRANCH_ON_MERGE: "delete_branch_on_merge",
}


@dataclass(frozen=True, slots=True, repr=False)
class _Repo:
    id: int
    name: str
    full_name: str
    owner: tuple
    visibility: object
    default_branch: object
    settings: tuple  # ((control, bool|_MISSING), ...)

    def __repr__(self):
        return "_Repo"


def _parse_repo(data):
    d = _dict(data)
    owner = _account(_need(d, "owner"))
    name = _str(_need(d, "name"), _REPO, 100)
    full = _str(_need(d, "full_name"), _REFERENCE, 140)
    if full != f"{owner[1]}/{name}":
        raise _Invalid("full_name")
    visibility = d.get("visibility", _MISSING)
    if visibility is not _MISSING:
        _enum(visibility, ("public", "private", "internal"))
    branch = d.get("default_branch", _MISSING)
    if branch is not _MISSING:
        _str(branch, _BRANCH, 100)
        if not _p_branch(branch):
            raise _Invalid("branch")
    settings = []
    for control, key in _SETTING_KEYS.items():
        value = d.get(key, _MISSING)
        if value is not _MISSING:
            _bool(value)
        settings.append((control, value))
    return _Repo(
        _int(_need(d, "id"), 1), name, full, owner, visibility, branch, tuple(settings)
    )


def _parse_actions_permissions(data):
    d = _dict(data)
    if "enabled" in d:
        _bool(d["enabled"])
    value = d.get("allowed_actions", _MISSING)
    if value is not _MISSING:
        _enum(value, ("all", "local_only", "selected"))
    return value


def _parse_workflow(data):
    d = _dict(data)
    token = d.get("default_workflow_permissions", _MISSING)
    if token is not _MISSING:
        _enum(token, ("read", "write"))
    approve = d.get("can_approve_pull_request_reviews", _MISSING)
    if approve is not _MISSING:
        _bool(approve)
    return token, approve


@dataclass(frozen=True, slots=True, repr=False)
class _Classic:
    reviews: object  # True when the review object exists, else None (unknown)
    approvals: object  # int or None
    conversation: object  # bool or None
    has_checks: bool
    strict: object
    checks: object  # tuple of (name, app_id|None) or None (legacy/unknown)
    contexts: object
    linear: object
    force: object
    deletions: object
    enforce_admins: object
    review_bypass_free: object = None  # True/False once the allowances were read

    def __repr__(self):
        return "_Classic"


def _flag(d, key):
    """`{"enabled": bool}` sub-objects; an absent key is unknown (None), never False."""
    if key not in d:
        return None
    return _bool(_need(_dict(d[key]), "enabled"))


def _parse_classic(data):
    d = _dict(data)
    reviews = approvals = review_bypass_free = None
    if "required_pull_request_reviews" in d:
        r = _dict(d["required_pull_request_reviews"])
        reviews = True
        approvals = _int(_need(r, "required_approving_review_count"), 0, 6)
        allowances = r.get("bypass_pull_request_allowances", _MISSING)
        if allowances is not _MISSING:
            a = _dict(allowances)
            lists = [a.get(key, _MISSING) for key in ("users", "teams", "apps")]
            if all(value is not _MISSING for value in lists):
                review_bypass_free = all(len(_list(v, 64)) == 0 for v in lists)
            # a missing allowance list stays unknown: absence is not proof of none
    has_checks = False
    strict = checks = contexts = None
    if "required_status_checks" in d:
        s = _dict(d["required_status_checks"])
        has_checks = True
        strict = _bool(_need(s, "strict"))
        if "checks" in s:
            checks = _check_pins(s["checks"], "app_id")
        if "contexts" in s:
            contexts = tuple(
                _str(c, _CHECK_NAME, 100) for c in _list(s["contexts"], 64)
            )
    return _Classic(
        reviews,
        approvals,
        _flag(d, "required_conversation_resolution"),
        has_checks,
        strict,
        checks,
        contexts,
        _flag(d, "required_linear_history"),
        _flag(d, "allow_force_pushes"),
        _flag(d, "allow_deletions"),
        _flag(d, "enforce_admins"),
        review_bypass_free,
    )


def _check_pins(items, app_key):
    """Exact required-check pins: (name, numeric App ID or None)."""
    parsed = []
    for item in _list(items, 64):
        i = _dict(item)
        app = i.get(app_key, _MISSING)
        if app is not _MISSING and app is not None:
            app = _int(app, 0)
        parsed.append(
            (
                _str(_need(i, "context"), _CHECK_NAME, 100),
                None if app in (_MISSING, None, 0) else app,
            )
        )
    return tuple(parsed)


@dataclass(frozen=True, slots=True, repr=False)
class _Rule:
    kind: str
    ruleset_id: int
    source_type: str
    source_name: object  # the documented ruleset_source; None for unconsumed kinds
    approvals: object = None
    thread_resolution: object = None
    strict: object = None
    checks: object = None
    ref: str = ""  # the call that returned this effective rule

    def __repr__(self):
        return f"_Rule({self.kind})"


_RULE_KINDS = (
    "pull_request",
    "required_status_checks",
    "required_linear_history",
    "non_fast_forward",
    "deletion",
)


def _rule_params(kind, params):
    """The consumed parameters of one rule: (approvals, thread, strict, checks)."""
    approvals = thread = strict = checks = None
    if kind == "pull_request":
        p = _dict(params if params is not _MISSING else _raise_invalid())
        approvals = _int(_need(p, "required_approving_review_count"), 0, 10)
        thread = _bool(_need(p, "required_review_thread_resolution"))
    elif kind == "required_status_checks":
        p = _dict(params if params is not _MISSING else _raise_invalid())
        strict = _bool(_need(p, "strict_required_status_checks_policy"))
        checks = _check_pins(_need(p, "required_status_checks"), "integration_id")
    return approvals, thread, strict, checks


def _parse_rules(data):
    items = []
    for entry in _list(data, PER_PAGE):
        d = _dict(entry)
        kind = _str(_need(d, "type"), None, 64)
        ruleset_id = _int(_need(d, "ruleset_id"), 1)
        source_type = _enum(
            _need(d, "ruleset_source_type"), ("Repository", "Organization")
        )
        # every effective rule must name its ruleset source, consumed or not: the
        # source decides which rulesets are reconciled with their details
        source_name = _str(_need(d, "ruleset_source"), _REFERENCE, 140)
        if kind not in _RULE_KINDS:
            items.append(
                (
                    (ruleset_id, kind),
                    _Rule("other", ruleset_id, source_type, source_name),
                )
            )
            continue
        approvals, thread, strict, checks = _rule_params(
            kind, d.get("parameters", _MISSING)
        )
        items.append(
            (
                (ruleset_id, kind),
                _Rule(
                    kind,
                    ruleset_id,
                    source_type,
                    source_name,
                    approvals,
                    thread,
                    strict,
                    checks,
                ),
            )
        )
    return items, None


@dataclass(frozen=True, slots=True, repr=False)
class _Detail:
    id: int
    enforcement: str
    target: str
    source_type: str
    source: str
    actors: object  # tuple of (actor_id, actor_type) or _MISSING
    rules: tuple  # ((kind, (approvals, thread, strict, checks)), ...) consumed kinds

    def __repr__(self):
        return "_Detail"


def _parse_ruleset_detail(data):
    d = _dict(data)
    actors = d.get("bypass_actors", _MISSING)
    if actors is not _MISSING:
        actors = tuple(
            (
                _int(_need(_dict(a), "actor_id"), 0),
                _str(_need(_dict(a), "actor_type"), None, 32),
            )
            for a in _list(actors, 64)
        )
    rules = []
    for entry in _list(_need(d, "rules"), 64):
        r = _dict(entry)
        kind = _str(_need(r, "type"), None, 64)
        if kind in _RULE_KINDS:
            rules.append((kind, _rule_params(kind, r.get("parameters", _MISSING))))
    return _Detail(
        _int(_need(d, "id"), 1),
        _enum(_need(d, "enforcement"), ("active", "evaluate", "disabled")),
        _enum(_need(d, "target"), ("branch", "tag", "push")),
        _enum(_need(d, "source_type"), ("Repository", "Organization", "Enterprise")),
        _str(_need(d, "source"), _REFERENCE, 140),
        actors,
        tuple(rules),
    )


def _parse_people(data):
    out = []
    for entry in _list(data, PER_PAGE):
        d = _dict(entry)
        out.append((_int(_need(d, "id"), 1), None))
    return out, None


def _parse_keys(data):
    out = []
    for entry in _list(data, PER_PAGE):
        d = _dict(entry)
        out.append((_int(_need(d, "id"), 1), None))
    return out, None


# ----------------------------------------------------------------- identity


@dataclass(frozen=True, slots=True, repr=False)
class _Identity:
    owner: tuple
    repo: _Repo
    owner_by_id: tuple

    def __repr__(self):
        return "_Identity"


def _failure(session, kind, stage, reason, stop=None):
    return AuditFailure(kind, stage, reason, tuple(session.calls), stop or session.stop)


def _read_identity(session, pins, stage):
    """Independent owner (by login and by numeric ID) and repository reads, compared."""
    pin = pins.repository
    spare = stage == "final"
    by_login = session.get(
        request(Operation.USER_BY_LOGIN, username=pin.ref.owner.login),
        _account,
        use_reserve=spare,
    )
    if not by_login.ok:
        return _unavailable_identity(session, by_login, stage)
    by_id = session.get(
        request(Operation.USER_BY_ID, account_id=pin.ref.owner.id),
        _account,
        use_reserve=spare,
    )
    if not by_id.ok:
        return _unavailable_identity(session, by_id, stage)
    expected = (pin.ref.owner.id, pin.ref.owner.login, pin.ref.owner.kind)
    if by_login.value != by_id.value:
        return _failure(session, FailureKind.IDENTITY_CONTRADICTORY, stage, None)
    if by_login.value != expected:
        return _failure(session, FailureKind.OWNER_MISMATCH, stage, None)
    repo = session.get(
        request(Operation.REPOSITORY, owner=pin.ref.owner.login, repo=pin.ref.name),
        _parse_repo,
        use_reserve=spare,
    )
    if not repo.ok:
        return _unavailable_identity(session, repo, stage)
    if repo.value.owner != expected:
        return _failure(session, FailureKind.OWNER_MISMATCH, stage, None)
    r = repo.value
    if (r.id, r.name, r.full_name) != (pin.ref.id, pin.ref.name, pin.ref.full_name):
        return _failure(session, FailureKind.REPOSITORY_MISMATCH, stage, None)
    if r.visibility is not _MISSING and r.visibility != pin.visibility:
        return _failure(session, FailureKind.REPOSITORY_MISMATCH, stage, None)
    if r.default_branch is not _MISSING and r.default_branch != pin.default_branch:
        return _failure(session, FailureKind.REPOSITORY_MISMATCH, stage, None)
    if r.visibility is _MISSING or r.default_branch is _MISSING:
        # the pinned identity must be observed in full; nothing is copied from pins
        kind = (
            FailureKind.IDENTITY_UNAVAILABLE
            if stage == "initial"
            else FailureKind.REVERIFICATION_UNAVAILABLE
        )
        return _failure(session, kind, stage, "incomplete_observation")
    return _Identity(by_login.value, r, by_id.value)


def _unavailable_identity(session, fetch, stage):
    if fetch.kind is FetchKind.MOVED:
        return _failure(session, FailureKind.MOVED, stage, fetch.reason)
    kind = (
        FailureKind.IDENTITY_UNAVAILABLE
        if stage == "initial"
        else FailureKind.REVERIFICATION_UNAVAILABLE
    )
    return _failure(session, kind, stage, fetch.reason, fetch.stop)


def _identity_view(repo):
    return (
        repo.id,
        repo.name,
        repo.full_name,
        repo.owner,
        repo.visibility,
        repo.default_branch,
    )


# ----------------------------------------------------------------- branch controls


@dataclass(frozen=True, slots=True, repr=False)
class _Mechanism:
    """One protection mechanism read: known (with data) or unknown (with a reason)."""

    known: bool
    reason: str | None
    data: object = None
    ref: str = ""
    conflict: bool = False

    def __repr__(self):
        return f"_Mechanism(known={self.known})"


@dataclass(frozen=True, slots=True)
class _Value:
    value: object


@dataclass(frozen=True, slots=True)
class _Unavailable:
    reason: str
    ref: str = ""  # the failing call, when one call is responsible


@dataclass(frozen=True, slots=True)
class _Conflict:
    first: tuple  # (ref, value)
    second: tuple


@dataclass(frozen=True, slots=True)
class _DetailEntry:
    ref: str
    value: object  # a _Detail, or None when the read failed


@dataclass(frozen=True, slots=True)
class _Standing:
    """What the evidence establishes about one effective rule's bypass exposure."""

    state: str  # "free" (bypass-free and consistent), "unknown" or "inconsistent"
    ref: str = ""  # the ruleset detail call, when one was made
    conflicts: tuple = ()  # ((parameter, effective, detail), ...)


def _first_unknown(*mechanisms):
    for m in mechanisms:
        if not m.known:
            return _Unavailable(m.reason or "incomplete_observation", m.ref)
    return _Unavailable("incomplete_observation")


def _pins(mapping):
    return tuple(rm.CheckPin(name, app) for name, app in sorted(mapping.items()))


_RESTRICTIVE = (
    rm.Control.BRANCH_REQUIRE_PULL_REQUEST,
    rm.Control.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
    rm.Control.BRANCH_REQUIRE_UP_TO_DATE,
    rm.Control.BRANCH_REQUIRE_LINEAR_HISTORY,
)
_PERMISSIVE = (rm.Control.BRANCH_ALLOW_FORCE_PUSHES, rm.Control.BRANCH_ALLOW_DELETIONS)
_BRANCH_CONTROLS = (
    set(_RESTRICTIVE)
    | set(_PERMISSIVE)
    | {
        rm.Control.BRANCH_REQUIRED_APPROVALS,
        rm.Control.BRANCH_REQUIRED_CHECKS,
    }
)
_RULE_KIND_OF = {
    rm.Control.BRANCH_REQUIRE_PULL_REQUEST: "pull_request",
    rm.Control.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: "pull_request",
    rm.Control.BRANCH_REQUIRE_UP_TO_DATE: "required_status_checks",
    rm.Control.BRANCH_REQUIRE_LINEAR_HISTORY: "required_linear_history",
    rm.Control.BRANCH_ALLOW_FORCE_PUSHES: "non_fast_forward",
    rm.Control.BRANCH_ALLOW_DELETIONS: "deletion",
}
_RULE_PARAM_OF = {
    rm.Control.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: "thread_resolution",
    rm.Control.BRANCH_REQUIRE_UP_TO_DATE: "strict",
}


def _canon(checks):
    if checks is None:
        return None
    return tuple(sorted(checks, key=lambda c: (c[0], c[1] or 0)))


@dataclass(frozen=True, slots=True)
class _Reconciled:
    """Effective rules reconciled with their ruleset details, in both directions."""

    rules: dict  # (ruleset_id, kind) -> _Standing for each consumed effective rule
    missing: frozenset  # consumed kinds a detail lists but the effective read omits


_NO_EVIDENCE = _Reconciled({}, frozenset())
# the consumed rule parameters each control depends on (existence is always consumed)
_PARAMS_OF = {
    rm.Control.BRANCH_REQUIRED_APPROVALS: ("approvals",),
    rm.Control.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: ("thread_resolution",),
    rm.Control.BRANCH_REQUIRE_UP_TO_DATE: ("strict",),
    rm.Control.BRANCH_REQUIRED_CHECKS: ("checks",),
}


def _detail_identity_ok(d, ruleset_id, full_name):
    identity = (d.id, d.source_type, d.source, d.enforcement, d.target)
    return identity == (ruleset_id, "Repository", full_name, "active", "branch")


def _standing(rule, details, full_name):
    """Classify one effective rule against the ruleset detail and the pinned target.

    A rule counts as a bypass-free restriction only when its source is this
    repository, its detail agrees on identity, source, enforcement, target and every
    consumed parameter, and the detail positively lists no bypass actors. A
    parameter disagreement keeps the bypass standing but is recorded as a conflict;
    an identity, presence or duplicate problem makes the rule inconsistent.
    """
    if rule.source_type != "Repository":
        return _Standing("unknown")  # organization bypass cannot be read here
    if rule.source_name != full_name:
        return _Standing("inconsistent")  # another repository's ruleset
    entry = details.get(rule.ruleset_id)
    if entry is None:
        return _Standing("unknown")
    d = entry.value
    if d is None:
        return _Standing("unknown", entry.ref)
    if not _detail_identity_ok(d, rule.ruleset_id, full_name):
        return _Standing("inconsistent", entry.ref)
    listed = [params for kind, params in d.rules if kind == rule.kind]
    if len(listed) != 1:
        return _Standing("inconsistent", entry.ref)  # absent or duplicated in detail
    approvals, thread, strict, checks = listed[0]
    conflicts = tuple(
        (name, effective, detail)
        for name, effective, detail in (
            ("approvals", rule.approvals, approvals),
            ("thread_resolution", rule.thread_resolution, thread),
            ("strict", rule.strict, strict),
            ("checks", _canon(rule.checks), _canon(checks)),
        )
        if effective != detail
    )
    state = "unknown" if d.actors is _MISSING or d.actors else "free"
    return _Standing(state, entry.ref, conflicts)


def _mixed_rulesets(rules):
    """Ruleset IDs whose effective records disagree on the source identity.

    Every effective record of a ruleset, consumed or not, must carry one source
    type and one source name; otherwise the ruleset is a single inconsistent
    evidence group (this is independent of record order and page boundaries).
    """
    seen = {}
    for r in rules:
        seen.setdefault(r.ruleset_id, set()).add((r.source_type, r.source_name))
    return {
        ruleset_id for ruleset_id, identities in seen.items() if len(identities) > 1
    }


def _reconcile(rules, details, full_name):
    """Per-rule standing plus the consumed kinds an effective read omitted."""
    mixed = _mixed_rulesets(rules)
    standing = {
        (r.ruleset_id, r.kind): (
            _Standing("inconsistent")  # one mixed ruleset is one inconsistent group
            if r.ruleset_id in mixed
            else _standing(r, details, full_name)
        )
        for r in rules
        if r.kind != "other"  # unconsumed rule types gain no authority
    }
    missing = set()
    for ruleset_id, entry in details.items():
        d = entry.value
        if d is None or not _detail_identity_ok(d, ruleset_id, full_name):
            continue
        present = {r.kind for r in rules if r.ruleset_id == ruleset_id}
        omitted = {kind for kind, _params in d.rules} - present
        if omitted:
            missing |= omitted
            for key, st in list(standing.items()):  # the whole ruleset is suspect
                if key[0] == ruleset_id:
                    standing[key] = _Standing("inconsistent", entry.ref, st.conflicts)
    return _Reconciled(standing, frozenset(missing))


def _stand(rec, rule):
    return rec.rules.get((rule.ruleset_id, rule.kind)) or _Standing("unknown")


def _contested(control, st):
    """Whether reconciliation problems block this control's use of the rule."""
    if st.state == "inconsistent":
        return True
    return any(name in _PARAMS_OF.get(control, ()) for name, _e, _d in st.conflicts)


def _kind_for(control):
    return {
        rm.Control.BRANCH_REQUIRED_APPROVALS: "pull_request",
        rm.Control.BRANCH_REQUIRED_CHECKS: "required_status_checks",
    }.get(control) or _RULE_KIND_OF[control]


def _blockers(control, rules, rec):
    """Contested rules of the control's kind, and whether a rule of it was omitted."""
    kind = _kind_for(control)
    contested = []
    if rules.known:
        for rule in rules.data:
            if rule.kind == kind:
                st = _stand(rec, rule)
                if _contested(control, st):
                    contested.append((rule, st))
    return contested, kind in rec.missing


def _param_conflict(parameter, contested):
    """A real two-call disagreement on the control's own parameter, else unavailable."""
    for rule, st in contested:
        for name, effective, detail in st.conflicts:
            if (
                name == parameter
                and st.ref
                and rule.ref
                and st.ref != rule.ref
                and effective != detail
            ):
                return _Conflict((rule.ref, effective), (st.ref, detail))
    return _Unavailable("incomplete_observation")


def _derive_restrictive(control, classic, rules, rec):
    """Booleans that a protection turns True; every claim must be bypass-free."""
    contested, omitted = _blockers(control, rules, rec)
    if contested or omitted:
        # a contradiction inside one ruleset is never hidden by another source
        return _param_conflict(_RULE_PARAM_OF.get(control), contested)
    sources = []
    c_val = None
    if classic.known:
        c = classic.data
        c_val = {
            rm.Control.BRANCH_REQUIRE_PULL_REQUEST: c.reviews,
            rm.Control.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: c.conversation,
            rm.Control.BRANCH_REQUIRE_UP_TO_DATE: c.strict,
            rm.Control.BRANCH_REQUIRE_LINEAR_HISTORY: c.linear,
        }[control]
        if c_val is True:
            free = c.enforce_admins is True
            if control is rm.Control.BRANCH_REQUIRE_PULL_REQUEST:
                free = free and c.review_bypass_free is True
            sources.append(free)
    if rules.known:
        kind = _RULE_KIND_OF[control]
        for rule in rules.data:
            if rule.kind != kind:
                continue
            claims = (
                bool(rule.thread_resolution)
                if control is rm.Control.BRANCH_REQUIRE_CONVERSATION_RESOLUTION
                else bool(rule.strict)
                if control is rm.Control.BRANCH_REQUIRE_UP_TO_DATE
                else True
            )
            if claims:
                sources.append(_stand(rec, rule).state == "free")
    if any(sources):
        return _Value(True)
    if sources:
        return _Unavailable("incomplete_observation")
    if classic.known and c_val is False and rules.known:
        return _Value(False)
    return _first_unknown(classic, rules)


def _derive_permissive(control, classic, rules, rec):
    """Booleans that a protection turns False (the action is not allowed)."""
    contested, omitted = _blockers(control, rules, rec)
    if contested or omitted:
        return _Unavailable("incomplete_observation")  # presence-only: no conflict
    sources = []
    c_val = None
    if classic.known:
        c = classic.data
        c_val = (
            c.force if control is rm.Control.BRANCH_ALLOW_FORCE_PUSHES else c.deletions
        )
        if c_val is False:
            sources.append(c.enforce_admins is True)
    if rules.known:
        for rule in rules.data:
            if rule.kind == _RULE_KIND_OF[control]:
                sources.append(_stand(rec, rule).state == "free")
    if any(sources):
        return _Value(False)
    if sources:
        return _Unavailable("incomplete_observation")
    if classic.known and c_val is True and rules.known:
        return _Value(True)
    return _first_unknown(classic, rules)


def _derive_approvals(classic, rules, rec):
    if not (classic.known and rules.known):
        return _first_unknown(classic, rules)
    control = rm.Control.BRANCH_REQUIRED_APPROVALS
    contested, omitted = _blockers(control, rules, rec)
    if contested or omitted:
        return _param_conflict("approvals", contested)
    c = classic.data
    if c.approvals is None:
        return _Unavailable("incomplete_observation")
    values = [(c.approvals, c.enforce_admins is True and c.review_bypass_free is True)]
    values.extend(
        (rule.approvals, _stand(rec, rule).state == "free")
        for rule in rules.data
        if rule.kind == "pull_request"
    )
    if any(v > 0 and not ok for v, ok in values):
        return _Unavailable("incomplete_observation")
    return _Value(max(v for v, _ok in values))


def _source_pins(checks):
    """Name -> app set for one source, or None when any pin lacks a numeric App ID."""
    out = {}
    for name, app in checks:
        if app is None:
            return None
        out.setdefault(name, set()).add(app)
    return out


def _check_conflict(contested):
    """Effective and detail check lists that disagree, bound to their own calls."""
    for rule, st in contested:
        for name, effective, detail in st.conflicts:
            if name != "checks" or not (st.ref and rule.ref and st.ref != rule.ref):
                continue
            both = [_source_pins(effective), _source_pins(detail)]
            if any(b is None or any(len(a) > 1 for a in b.values()) for b in both):
                continue
            first, second = ({n: next(iter(a)) for n, a in b.items()} for b in both)
            if first != second and len(first) <= rm.MAX_CHECKS >= len(second):
                return _Conflict((rule.ref, _pins(first)), (st.ref, _pins(second)))
    return _Unavailable("incomplete_observation")


def _derive_checks(classic, rules, rec):
    if not (classic.known and rules.known):
        return _first_unknown(classic, rules)
    contested, omitted = _blockers(rm.Control.BRANCH_REQUIRED_CHECKS, rules, rec)
    if contested or omitted:
        return _check_conflict(contested)
    c = classic.data
    if not c.has_checks or c.checks is None or classic.conflict:
        return _Unavailable("incomplete_observation")
    if c.checks and c.enforce_admins is not True:
        return _Unavailable("incomplete_observation")
    from_classic = _source_pins(c.checks)
    from_rules = {}
    rule_ref = {}
    for rule in rules.data:
        if rule.kind != "required_status_checks":
            continue
        st = _stand(rec, rule)
        if rule.checks and st.state != "free":
            return _Unavailable("incomplete_observation")
        pinned = _source_pins(rule.checks)
        if pinned is None:
            return _Unavailable("incomplete_observation")
        for name, apps in pinned.items():
            from_rules.setdefault(name, set()).update(apps)
            rule_ref.setdefault(name, rule.ref)
    if (
        from_classic is None
        or any(len(a) > 1 for a in from_classic.values())
        or any(len(a) > 1 for a in from_rules.values())
    ):
        return _Unavailable("incomplete_observation")  # inconsistent or multiple pins
    one = {n: next(iter(a)) for n, a in from_classic.items()}
    two = {n: next(iter(a)) for n, a in from_rules.items()}
    clash = sorted(n for n, app in one.items() if n in two and two[n] != app)
    if clash:
        name = clash[0]
        return _Conflict(
            (classic.ref, (rm.CheckPin(name, one[name]),)),
            (rule_ref[name], (rm.CheckPin(name, two[name]),)),
        )
    merged = {**one, **two}
    if len(merged) > rm.MAX_CHECKS:
        return _Unavailable("incomplete_observation")
    return _Value(_pins(merged))


def _derive_branch(control, classic, rules, rec):
    if control in _RESTRICTIVE:
        return _derive_restrictive(control, classic, rules, rec)
    if control in _PERMISSIVE:
        return _derive_permissive(control, classic, rules, rec)
    if control is rm.Control.BRANCH_REQUIRED_APPROVALS:
        return _derive_approvals(classic, rules, rec)
    return _derive_checks(classic, rules, rec)


# ----------------------------------------------------------------- coverage


@dataclass(frozen=True, slots=True)
class Coverage:
    operations: tuple
    basis: str


_SETTING_BASIS = (
    "repository setting; an absent field is incomplete, never false; "
    "the initial and final reads must agree"
)
_ACTIONS_BASIS = "configured repository value; not an effective organization policy"
_BRANCH_BASIS = (
    "classic protection and effective rules, bypass-gated; "
    "an unreadable mechanism is never assumed absent"
)
_BRANCH_OPS = (Operation.BRANCH_PROTECTION, Operation.BRANCH_RULES, Operation.RULESET)
COVERAGE = {
    rm.Control.REPO_ALLOW_MERGE_COMMIT: Coverage(
        (Operation.REPOSITORY,), _SETTING_BASIS
    ),
    rm.Control.REPO_ALLOW_SQUASH_MERGE: Coverage(
        (Operation.REPOSITORY,), _SETTING_BASIS
    ),
    rm.Control.REPO_ALLOW_REBASE_MERGE: Coverage(
        (Operation.REPOSITORY,), _SETTING_BASIS
    ),
    rm.Control.REPO_ALLOW_AUTO_MERGE: Coverage((Operation.REPOSITORY,), _SETTING_BASIS),
    rm.Control.REPO_DELETE_BRANCH_ON_MERGE: Coverage(
        (Operation.REPOSITORY,), _SETTING_BASIS
    ),
    rm.Control.ACTIONS_ALLOWED_ACTIONS: Coverage(
        (Operation.ACTIONS_PERMISSIONS,), _ACTIONS_BASIS
    ),
    rm.Control.ACTIONS_DEFAULT_TOKEN_PERMISSIONS: Coverage(
        (Operation.ACTIONS_WORKFLOW,), _ACTIONS_BASIS
    ),
    rm.Control.ACTIONS_CAN_APPROVE_PULL_REQUESTS: Coverage(
        (Operation.ACTIONS_WORKFLOW,), _ACTIONS_BASIS
    ),
    rm.Control.BRANCH_REQUIRE_PULL_REQUEST: Coverage(_BRANCH_OPS, _BRANCH_BASIS),
    rm.Control.BRANCH_REQUIRED_APPROVALS: Coverage(
        _BRANCH_OPS, "both mechanisms must be known and bypass-free; " + _BRANCH_BASIS
    ),
    rm.Control.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: Coverage(
        _BRANCH_OPS, _BRANCH_BASIS
    ),
    rm.Control.BRANCH_REQUIRE_UP_TO_DATE: Coverage(_BRANCH_OPS, _BRANCH_BASIS),
    rm.Control.BRANCH_REQUIRE_LINEAR_HISTORY: Coverage(_BRANCH_OPS, _BRANCH_BASIS),
    rm.Control.BRANCH_ALLOW_FORCE_PUSHES: Coverage(_BRANCH_OPS, _BRANCH_BASIS),
    rm.Control.BRANCH_ALLOW_DELETIONS: Coverage(_BRANCH_OPS, _BRANCH_BASIS),
    rm.Control.BRANCH_REQUIRED_CHECKS: Coverage(
        _BRANCH_OPS,
        "exact name and numeric App ID from both mechanisms; " + _BRANCH_BASIS,
    ),
    rm.Control.OBSERVE_COLLABORATOR_COUNT: Coverage(
        (Operation.COLLABORATORS,),
        "visible deduplicated count; complete only with a visibility attestation",
    ),
    rm.Control.OBSERVE_INSTALLED_APP_COUNT: Coverage(
        (), "no authoritative per-repository endpoint; always unverified"
    ),
    rm.Control.OBSERVE_DEPLOY_KEY_COUNT: Coverage(
        (Operation.DEPLOY_KEYS,), "deduplicated count after complete pagination"
    ),
}
assert set(COVERAGE) == set(rm.Control)

# Only an ambiguous or permission-class response to one allowlisted call can be
# reconciled with affirmative limitation evidence; malformed, transient or
# incomplete observations never can.
_LIMITABLE = frozenset(
    {"http_403_ambiguous", "http_404_ambiguous", "permission_missing"}
)


# ----------------------------------------------------------------- inspection


def _validate_inputs(pins, desired, context):
    if type(pins) is not rm.ExistingPins or type(desired) is not rm.DesiredState:
        _refuse("inputs")
    if type(context) is not InspectionContext:
        _refuse("context")
    if "audit_read" not in pins.admin_scope:
        _refuse("scope_audit_read")
    try:
        rm.verify_target(desired.target, pins)
    except rm.RepositoryManagerError:
        _refuse("target")
    if type(desired.target) is not rm.ExistingTarget:
        _refuse("target")
    scope = {c.control for c in desired.controls}
    for lim in context.limitations:
        if lim.control not in scope or lim.repository_id != pins.repository.ref.id:
            _refuse("context_limitations")
        # the evidence must name an allowlisted read of this very control, document
        # the API version in use, and not postdate the snapshot it is attached to
        endpoints = {op.value for op in COVERAGE[lim.control].operations}
        if (
            lim.endpoint not in endpoints
            or lim.documentation_version != API_VERSION
            or lim.observed_at > context.observed_at
        ):
            _refuse("context_limitations")


def inspect_repository(pins, desired, transport, context, budgets=None):
    """Audit one existing repository: an `Inspection` or a typed `AuditFailure`."""
    _validate_inputs(pins, desired, context)
    session = _Session(transport, budgets or Budgets())
    initial = _read_identity(session, pins, "initial")
    if type(initial) is AuditFailure:
        return initial
    scope = tuple(c.control for c in desired.controls)
    session.reserved = 3  # the final identity re-verification must stay possible
    state = _downstream(session, initial, pins, scope, context)
    session.reserved = 0
    final = _final_identity(session, pins, initial)
    if type(final) is AuditFailure:
        return final
    try:
        return _build(desired, context, session, initial, final, state, scope)
    except rm.RepositoryManagerError as error:
        return _failure(
            session, FailureKind.SNAPSHOT_INCONSISTENT, "build", error.reason
        )


@dataclass(slots=True)
class _State:
    actions: object = None
    workflow: object = None
    classic: object = None
    rules: object = None
    standing: dict = None
    collaborators: object = None
    keys: object = None


def _mech(fetch):
    if fetch.ok:
        return _Mechanism(True, None, fetch.value, fetch.ref)
    return _Mechanism(False, fetch.reason, None, fetch.ref)


def _tag_rule(rule, ref):
    return replace(rule, ref=ref)


def _downstream(session, initial, pins, scope, context):
    repo = initial.repo
    owner, name = pins.repository.ref.owner.login, pins.repository.ref.name
    st = _State()
    wanted = set(scope)
    if rm.Control.ACTIONS_ALLOWED_ACTIONS in wanted:
        st.actions = session.get(
            request(Operation.ACTIONS_PERMISSIONS, owner=owner, repo=name),
            _parse_actions_permissions,
        )
    if wanted & {
        rm.Control.ACTIONS_DEFAULT_TOKEN_PERMISSIONS,
        rm.Control.ACTIONS_CAN_APPROVE_PULL_REQUESTS,
    }:
        st.workflow = session.get(
            request(Operation.ACTIONS_WORKFLOW, owner=owner, repo=name), _parse_workflow
        )
    if wanted & _BRANCH_CONTROLS:
        branch = repo.default_branch  # the identity gate guarantees it was observed
        classic = session.get(
            request(Operation.BRANCH_PROTECTION, owner=owner, repo=name, branch=branch),
            _parse_classic,
        )
        st.classic = _mech(classic)
        if classic.ok:
            c = classic.value
            legacy = (
                c.contexts is not None
                and c.checks is not None
                and {n for n, _a in c.checks} != set(c.contexts)
            )
            st.classic = _Mechanism(True, None, c, classic.ref, conflict=legacy)
        collected = _collect(
            session,
            request(Operation.BRANCH_RULES, owner=owner, repo=name, branch=branch),
            _parse_rules,
            tag=_tag_rule,
        )
        if collected.complete:
            st.rules = _Mechanism(True, None, collected.items, collected.ref)
            full_name = pins.repository.ref.full_name
            details = _read_details(session, owner, name, collected.items, full_name)
            st.standing = _reconcile(collected.items, details, full_name)
        else:
            st.rules = _Mechanism(False, collected.failure, None, collected.ref)
    if rm.Control.OBSERVE_COLLABORATOR_COUNT in wanted:
        st.collaborators = _collect(
            session,
            request(Operation.COLLABORATORS, owner=owner, repo=name),
            _parse_people,
        )
    if rm.Control.OBSERVE_DEPLOY_KEY_COUNT in wanted:
        st.keys = _collect(
            session, request(Operation.DEPLOY_KEYS, owner=owner, repo=name), _parse_keys
        )
    return st


def _read_details(session, owner, name, rules, full_name):
    """Ruleset detail reads for repository-source rules naming the pinned target."""
    mixed = _mixed_rulesets(rules)  # no detail is read for an inconsistent group
    ids = sorted(
        {
            r.ruleset_id
            for r in rules
            if r.source_type == "Repository"
            and r.source_name == full_name
            and r.ruleset_id not in mixed
        }
    )
    entries = {}
    for ruleset_id in ids[:10]:
        fetch = session.get(
            request(Operation.RULESET, owner=owner, repo=name, ruleset_id=ruleset_id),
            _parse_ruleset_detail,
        )
        entries[ruleset_id] = _DetailEntry(fetch.ref, fetch.value if fetch.ok else None)
    return entries


def _unavail(control, reason):
    return rm.Observation(control, False, None, reason)


def _value_obs(control, value):
    return rm.Observation(control, True, value)


def _from_fetch(control, fetch, pick):
    if fetch is None:
        return _unavail(control, "incomplete_observation")
    if not fetch.ok:
        return _unavail(control, fetch.reason)
    value = pick(fetch.value)
    if value is _MISSING:
        return _unavail(control, "incomplete_observation")
    return _value_obs(control, value)


def _setting(control, first, final, refs):
    a = dict(first.settings).get(control, _MISSING)
    b = dict(final.settings).get(control, _MISSING)
    if a is _MISSING or b is _MISSING:
        return _unavail(control, "incomplete_observation"), None
    if a != b:
        pair = tuple(
            sorted(
                (
                    rm.ConflictingObservation(r, v)
                    for r, v in ((refs[0], a), (refs[1], b))
                ),
                key=lambda o: o.ref,
            )
        )
        return _unavail(control, "conflicting_observations"), pair
    return _value_obs(control, a), None


def _touching_inconsistent(control, st):
    contested, omitted = _blockers(control, st.rules, st.standing or _NO_EVIDENCE)
    return bool(contested) or omitted


def _branch(control, st, notes):
    if st.classic is None or st.rules is None:
        return _unavail(control, "incomplete_observation"), None, ""
    rec = st.standing or _NO_EVIDENCE
    derived = _derive_branch(control, st.classic, st.rules, rec)
    if not st.classic.known:
        notes.append(Note(control, NoteCode.CLASSIC_ABSENCE_NOT_ESTABLISHED))
    if st.rules.known and _touching_inconsistent(control, st):
        notes.append(Note(control, NoteCode.RULE_EVIDENCE_INCONSISTENT))
    elif (
        type(derived) is _Unavailable
        and st.rules.known
        and derived.reason == "incomplete_observation"
    ):
        notes.append(Note(control, NoteCode.BYPASS_NOT_ESTABLISHED))
    if type(derived) is _Value:
        return _value_obs(control, derived.value), None, ""
    if type(derived) is _Conflict:
        pair = tuple(
            sorted(
                (
                    rm.ConflictingObservation(derived.first[0], derived.first[1]),
                    rm.ConflictingObservation(derived.second[0], derived.second[1]),
                ),
                key=lambda o: o.ref,
            )
        )
        if len({p.ref for p in pair}) == 2 and pair[0].value != pair[1].value:
            return _unavail(control, "conflicting_observations"), pair, ""
        return _unavail(control, "incomplete_observation"), None, ""
    return _unavail(control, derived.reason), None, derived.ref


def _fetch_obs(control, fetch, pick):
    """Observation plus the failing call's ref (empty when nothing failed)."""
    obs = _from_fetch(control, fetch, pick)
    return obs, None, ("" if fetch is None or fetch.ok else fetch.ref)


def _count_obs(control, collected, notes, *, attested=True):
    if collected is None or not collected.complete:
        failure = collected.failure if collected else "incomplete_observation"
        ref = collected.ref if collected else ""
        return _unavail(control, failure), None, ref
    if not attested or not collected.items:
        notes.append(Note(control, NoteCode.COLLABORATORS_UNATTESTED))
        return _unavail(control, "incomplete_observation"), None, ""
    return _value_obs(control, len(collected.items)), None, ""


def _observe(control, st, first, final, refs, context, notes):
    """Returns (observation, conflict pair or None, failing call ref or empty)."""
    if control in _SETTING_KEYS:
        obs, pair = _setting(control, first, final, refs)
        return obs, pair, ""
    if control is rm.Control.ACTIONS_ALLOWED_ACTIONS:
        notes.append(Note(control, NoteCode.ACTIONS_CONFIGURED_NOT_EFFECTIVE))
        return _fetch_obs(control, st.actions, lambda v: v)
    if control is rm.Control.ACTIONS_DEFAULT_TOKEN_PERMISSIONS:
        notes.append(Note(control, NoteCode.ACTIONS_CONFIGURED_NOT_EFFECTIVE))
        return _fetch_obs(control, st.workflow, lambda v: v[0])
    if control is rm.Control.ACTIONS_CAN_APPROVE_PULL_REQUESTS:
        notes.append(Note(control, NoteCode.ACTIONS_CONFIGURED_NOT_EFFECTIVE))
        return _fetch_obs(control, st.workflow, lambda v: v[1])
    if control is rm.Control.OBSERVE_INSTALLED_APP_COUNT:
        notes.append(Note(control, NoteCode.INSTALLED_APPS_NOT_AUTHORITATIVE))
        return _unavail(control, "not_observed"), None, ""
    if control is rm.Control.OBSERVE_COLLABORATOR_COUNT:
        attested = (
            context.collaborator_visibility is CollaboratorVisibility.ATTESTED_COMPLETE
        )
        return _count_obs(control, st.collaborators, notes, attested=attested)
    if control is rm.Control.OBSERVE_DEPLOY_KEY_COUNT:
        c = st.keys
        if c is not None and c.complete:
            return _value_obs(control, len(c.items)), None, ""
        return _count_obs(control, c, notes)
    return _branch(control, st, notes)


def _build(desired, context, session, initial, final, st, scope):
    repo = initial.repo
    repo_refs = [
        c.ref for c in session.calls if c.operation == "REPOSITORY" and c.issued
    ]
    refs = (repo_refs[0], repo_refs[-1])
    observations, conflicts, notes, origins = {}, {}, [], {}
    for control in scope:
        obs, pair, origin = _observe(
            control, st, initial.repo, final.repo, refs, context, notes
        )
        observations[control] = obs
        origins[control] = origin
        if pair:
            conflicts[control] = pair
    bindings = []
    by_ref = {c.ref: c for c in session.calls if c.issued}
    for lim in context.limitations:
        obs = observations.get(lim.control)
        call = by_ref.get(origins.get(lim.control, ""))
        if (
            obs is not None
            and not obs.observed
            and obs.limitation is None
            and obs.reason in _LIMITABLE
            and call is not None
            and Operation[call.operation].value == lim.endpoint
        ):
            observations[lim.control] = rm.Observation(
                lim.control, False, None, None, lim
            )
            notes.append(Note(lim.control, NoteCode.LIMITATION_APPLIED))
            bindings.append(
                LimitationBinding(lim.control, call.ref, call.operation, obs.reason)
            )
        else:
            notes.append(Note(lim.control, NoteCode.LIMITATION_NOT_APPLIED))
    complete_identity = (
        repo.visibility is not _MISSING and repo.default_branch is not _MISSING
    )
    identity = rm.ObservedIdentity(
        rm.RepositoryRef(rm.Owner(*initial.owner), repo.id, repo.name, repo.full_name),
        None if repo.visibility is _MISSING else repo.visibility,
        None if repo.default_branch is _MISSING else repo.default_branch,
        None if complete_identity else "incomplete_observation",
    )
    ordered = tuple(observations[c] for c in scope)
    actual = rm.ActualState(
        identity,
        rm.digest(desired),
        "synthetic_fixture",
        context.source_ref,
        context.observed_at,
        scope,
        identity.complete and all(o.observed for o in ordered),
        ordered,
    )
    rm.verify_actual(actual, desired)
    results = tuple(_result(desired, actual, c, conflicts) for c in scope)
    for item in results:
        rm.verify_result(item, desired, actual)
    overall = rm.summarize(desired, actual, results)
    report = None
    if context.evidence_ref is not None:
        report = rm.build_compliance(desired, actual, results, context.evidence_ref)
    return Inspection(
        actual,
        results,
        overall,
        report,
        tuple(session.calls),
        tuple(notes),
        session.stop,
        context.credential_class,
        tuple(bindings),
    )


def _result(desired, actual, control, conflicts):
    setting = next(c for c in desired.controls if c.control == control)
    seen = actual.observation_of(control)
    if seen.observed:
        same = seen.value == setting.value
        result = rm.Result.COMPLIANT if same else rm.Result.NONCOMPLIANT
        evidence = (rm.Match if same else rm.Difference)(setting.value, seen.value)
    elif seen.limitation is not None:
        result, evidence = rm.Result.UNSUPPORTED, seen.limitation
    elif seen.reason == "conflicting_observations" and control in conflicts:
        result, evidence = rm.Result.CONTRADICTORY, rm.Conflict(conflicts[control])
    else:
        reason = (
            "incomplete_observation"
            if seen.reason == "conflicting_observations"
            else seen.reason
        )
        result, evidence = rm.Result.UNVERIFIED, rm.Unavailable(reason)
    return rm.ControlResult(
        rm.digest(desired),
        rm.digest(actual),
        control,
        setting.blocking,
        result,
        evidence,
    )


# --------------------------------------------------------- creation-name inspection


class NameOutcome(StrEnum):
    COLLISION_OBSERVED = "collision_observed"
    OWNER_MISMATCH = "owner_mismatch"
    MOVED = "moved"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class NameInspection:
    """Creation-name inspection. It can never report an authoritative absence."""

    outcome: NameOutcome
    reason: str | None
    calls: tuple
    stop: StopMetadata | None = None

    @property
    def creation_permitted(self):
        return False  # automated creation stays blocked under ADR 012 section 10

    @property
    def absence_established(self):
        return False


def inspect_creation_name(pre, transport, budgets=None):
    """Observe only a collision, a typed mismatch or an unknown; never absence."""
    if type(pre) is not rm.PreCreation:
        _refuse("inputs")
    session = _Session(transport, budgets or Budgets())

    def result(outcome, reason=None):
        return NameInspection(outcome, reason, tuple(session.calls), session.stop)

    expected = (pre.owner.id, pre.owner.login, pre.owner.kind)
    by_login = session.get(
        request(Operation.USER_BY_LOGIN, username=pre.owner.login), _account
    )
    if not by_login.ok:
        return result(NameOutcome.UNKNOWN, by_login.reason)
    by_id = session.get(
        request(Operation.USER_BY_ID, account_id=pre.owner.id), _account
    )
    if not by_id.ok:
        return result(NameOutcome.UNKNOWN, by_id.reason)
    if by_login.value != expected or by_id.value != expected:
        return result(NameOutcome.OWNER_MISMATCH)
    repo = session.get(
        request(Operation.REPOSITORY, owner=pre.owner.login, repo=pre.name), _parse_repo
    )
    if repo.kind is FetchKind.MOVED:
        return result(NameOutcome.MOVED, repo.reason)
    if not repo.ok:
        return result(
            NameOutcome.UNKNOWN, repo.reason
        )  # 404, 403, errors: never absence
    if repo.value.owner != expected or repo.value.name != pre.name:
        return result(NameOutcome.OWNER_MISMATCH)
    return result(NameOutcome.COLLISION_OBSERVED)


# ----------------------------------------------------------------- check runs


class CheckRunStatus(StrEnum):
    MATCHED = "matched"
    APP_MISMATCH = "app_mismatch"
    NOT_SEEN_NOT_ABSENT = "not_seen_not_absent"
    INCOMPLETE_OBSERVATION = "incomplete_observation"
    INCOMPLETE_PAGINATION = "incomplete_pagination"
    EVIDENCE_MISMATCH = "evidence_mismatch"
    IDENTITY_NOT_VERIFIED = "identity_not_verified"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class CheckRunObservation:
    """Exact-SHA check-identity evidence bound to a verified target and snapshot.

    A match shows that a check run with this exact name and numeric App ID exists on
    the exact commit. It is not evidence that the check passed, that it is required,
    or that any governance control is enforced; it never infers that a check is
    absent either.
    """

    status: CheckRunStatus
    reason: str | None
    ref: str
    check_name: str
    app_id: int
    filter: str
    runs_seen: int
    suites_total: int | None
    calls: tuple
    stop: StopMetadata | None = None
    fork_pushes_not_detected: bool = True  # documented caveat, always carried
    target_sha256: str = ""  # digest of the pinned target the reads were bound to
    repository_id: int = 0
    full_name: str = ""
    observed_at: str = ""
    source_ref: str = ""
    identity_verified: bool = False  # owner and repository read before and after
    identity_failure: object = None

    @property
    def ci_success_established(self):
        return False  # conclusions are never read or evaluated

    @property
    def governance_enforced(self):
        return False  # a required-check rule is a separate, bypass-gated question


def _parse_check_suites(data):
    d = _dict(data)
    total = _int(_need(d, "total_count"), 0)
    items = []
    for entry in _list(_need(d, "check_suites"), PER_PAGE):
        e = _dict(entry)
        app = _need(e, "app")
        app_id = None if app is None else _int(_need(_dict(app), "id"), 1)
        sha = _str(_need(e, "head_sha"), _SHA, 40)
        suite_id = _int(_need(e, "id"), 1)
        items.append((suite_id, (suite_id, sha, app_id)))
    return items, total


def _parse_check_runs(data):
    d = _dict(data)
    total = _int(_need(d, "total_count"), 0)
    items = []
    for entry in _list(_need(d, "check_runs"), PER_PAGE):
        e = _dict(entry)
        app = _need(e, "app")
        app_id = None if app is None else _int(_need(_dict(app), "id"), 1)
        suite = _need(e, "check_suite")
        suite_id = None if suite is None else _int(_need(_dict(suite), "id"), 1)
        items.append(
            (
                _int(_need(e, "id"), 1),
                (
                    _str(_need(e, "name"), _CHECK_NAME, 100),
                    app_id,
                    _str(_need(e, "head_sha"), _SHA, 40),
                    suite_id,
                ),
            )
        )
    return items, total


def _final_identity(session, pins, initial):
    """Re-read the identity after inspection; any difference is a typed failure."""
    final = _read_identity(session, pins, "final")
    if type(final) is AuditFailure:
        return final
    if (
        final.owner != initial.owner
        or final.owner_by_id != initial.owner_by_id
        or _identity_view(final.repo) != _identity_view(initial.repo)
    ):
        return _failure(session, FailureKind.IDENTITY_CHANGED, "final", None)
    return final


def inspect_check_runs(
    pins, transport, *, ref, check_name, app_id, filter, context, budgets=None
):
    """Exact-SHA check-run listing with explicit filters; no credential is chosen."""
    if type(pins) is not rm.ExistingPins or type(context) is not InspectionContext:
        _refuse("inputs")
    if "audit_read" not in pins.admin_scope:
        _refuse("scope_audit_read")
    if not (
        _p_sha(ref)
        and _p_check_name(check_name)
        and _p_id(app_id)
        and _p_filter(filter)
    ):
        _refuse("check_run_arguments")
    session = _Session(transport, budgets or Budgets())
    target = pins.repository.ref
    owner, name = target.owner.login, target.name
    bound = {
        "target_sha256": rm.digest(pins),
        "repository_id": target.id,
        "full_name": target.full_name,
        "observed_at": context.observed_at,
        "source_ref": context.source_ref,
    }

    def out(status, reason=None, seen=0, suites=None, verified=False, failure=None):
        stop = failure.stop if failure is not None else session.stop
        return CheckRunObservation(
            status,
            reason if failure is None else failure.reason,
            ref,
            check_name,
            app_id,
            filter,
            seen,
            suites,
            tuple(session.calls),
            stop,
            identity_verified=verified,
            identity_failure=None if failure is None else failure.kind,
            **bound,
        )

    def unverified(failure):
        return out(CheckRunStatus.IDENTITY_NOT_VERIFIED, failure=failure)

    initial = _read_identity(session, pins, "initial")
    if type(initial) is AuditFailure:
        return unverified(initial)
    session.reserved = 3  # the final identity re-verification must stay possible
    outcome = _read_check_evidence(
        session, owner, name, ref, check_name, app_id, filter
    )
    session.reserved = 0
    status, reason, seen, suites = outcome
    if status is CheckRunStatus.UNAVAILABLE:
        # no evidence was obtained, so there is nothing to bind to the identity
        return out(status, reason, seen, suites)
    final = _final_identity(session, pins, initial)
    if type(final) is AuditFailure:
        return unverified(final)
    return out(status, reason, seen, suites, verified=True)


def _failed_status(failure):
    if failure == "incomplete_observation":
        return CheckRunStatus.INCOMPLETE_OBSERVATION
    if failure == "incomplete_pagination":
        return CheckRunStatus.INCOMPLETE_PAGINATION
    return CheckRunStatus.UNAVAILABLE


def _read_check_evidence(session, owner, name, ref, check_name, app_id, filter):
    """(status, reason, runs seen, suite total) after validating the relationships."""
    suites = _collect(
        session,
        request(Operation.CHECK_SUITES, owner=owner, repo=name, ref=ref),
        _parse_check_suites,
        counted=True,
        incomplete_at=CHECK_SUITE_LIMIT,
    )
    if not suites.complete:
        return _failed_status(suites.failure), suites.failure, 0, suites.total
    # the listing is the whole population of suites on this exact reference; a count
    # that reaches the documented limit may hide older suites, so it is incomplete
    if suites.total >= CHECK_SUITE_LIMIT:
        return (
            CheckRunStatus.INCOMPLETE_OBSERVATION,
            "incomplete_observation",
            0,
            suites.total,
        )
    if any(sha != ref for _id, sha, _app in suites.items):
        return (
            CheckRunStatus.EVIDENCE_MISMATCH,
            "incomplete_observation",
            0,
            suites.total,
        )
    suite_apps = {suite_id: app for suite_id, _sha, app in suites.items}
    runs = _collect(
        session,
        request(
            Operation.CHECK_RUNS,
            owner=owner,
            repo=name,
            ref=ref,
            app_id=app_id,
            check_name=check_name,
            filter=filter,
        ),
        _parse_check_runs,
        counted=True,
    )
    if not runs.complete:
        return _failed_status(runs.failure), runs.failure, len(runs.items), suites.total
    seen = len(runs.items)

    def stop(status):
        return status, "incomplete_observation", seen, suites.total

    incomplete = False
    for run_name, run_app, head_sha, suite_id in runs.items:
        if run_app is None or suite_id is None:
            incomplete = True
            continue
        suite_app = suite_apps.get(suite_id, _MISSING)
        if (
            head_sha != ref
            or run_name != check_name
            or suite_app is _MISSING  # a suite that is not on this reference
            or (suite_app is not None and suite_app != run_app)  # a conflicting App
        ):
            return stop(CheckRunStatus.EVIDENCE_MISMATCH)
        if suite_app is None:
            incomplete = True  # the suite's App is unavailable: no positive relation
    if incomplete:
        return stop(CheckRunStatus.INCOMPLETE_OBSERVATION)
    if any(run[1] != app_id for run in runs.items):
        return CheckRunStatus.APP_MISMATCH, None, seen, suites.total
    if runs.items:
        return CheckRunStatus.MATCHED, None, seen, suites.total
    return CheckRunStatus.NOT_SEEN_NOT_ABSENT, None, seen, suites.total
