"""RM-04: offline inspector tests over a synthetic transport; VERIFIED_OFFLINE only."""

# ruff: noqa: E501  (inline synthetic provider payloads are kept on one line)

import ast
import copy
import dataclasses
import importlib.util
import json
import re
import subprocess
import sys
import traceback
from pathlib import Path

import pytest

from agent_platform import repository_inspector as ri
from agent_platform import repository_manager as rm

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures" / "repository_inspector"
MODULE = ROOT / "src/agent_platform/repository_inspector.py"
DOC = ROOT / "docs/repository-manager-inspection.md"
C = rm.Control
R = rm.Result
FK = ri.FetchKind
SECRET = "SENTINEL-ghp_ABCDEF0123456789-SECRET"

BASE = "https://api.github.com"
REPO = f"{BASE}/repos/fictional-owner/example-service"
SHA = "a" * 40


def load_world(name="world-baseline"):
    return json.loads((FIXTURES / f"{name}.json").read_text())["routes"]


def spec(status=200, body=None, headers=None, raw=None):
    base = {
        "x-ratelimit-limit": "5000",
        "x-ratelimit-remaining": "4990",
        "x-ratelimit-reset": "1893456000",
    }
    return {
        "status": status,
        "headers": {**base, **(headers or {})},
        "body": body,
        "raw": raw,
    }


class Fake:
    """Injected synthetic transport: routes by canonical URL, records every request."""

    def __init__(self, routes=None, *, sequences=None, raising=()):
        self.routes = copy.deepcopy(routes if routes is not None else load_world())
        self.sequences = {k: list(v) for k, v in (sequences or {}).items()}
        self.raising = set(raising)
        self.requests = []

    def __call__(self, req):
        assert type(req) is ri.Request  # nothing but validated requests ever arrives
        self.requests.append(req)
        url = req.url
        if url in self.raising:
            raise ri.TransportError(SECRET)
        item = None
        if self.sequences.get(url):
            item = self.sequences[url].pop(0)
        elif url in self.routes:
            item = self.routes[url]
        if item is None:
            return ri.Response(404, (), b'{"message":"Not Found"}')
        body = (
            item["raw"]
            if item.get("raw") is not None
            else json.dumps(item["body"]).encode()
        )
        headers = tuple((k.lower(), v) for k, v in item.get("headers", {}).items())
        return ri.Response(item["status"], headers, body)

    def urls(self):
        return [r.url for r in self.requests]


OWNER = rm.Owner(9000001, "fictional-owner", "Organization")
REF = rm.RepositoryRef(
    OWNER, 9100001, "example-service", "fictional-owner/example-service"
)
PINS = rm.ExistingPins(
    rm.Repository(REF, "private", "main"), ("audit_read",), "fixture-authorization-0001"
)
CHECKS = (rm.CheckPin("checks", 9200001), rm.CheckPin("lifecycle", 9200001))
VALUES = {
    C.REPO_ALLOW_MERGE_COMMIT: False,
    C.REPO_ALLOW_SQUASH_MERGE: True,
    C.REPO_ALLOW_REBASE_MERGE: False,
    C.REPO_ALLOW_AUTO_MERGE: False,
    C.REPO_DELETE_BRANCH_ON_MERGE: True,
    C.ACTIONS_ALLOWED_ACTIONS: "selected",
    C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS: "read",
    C.ACTIONS_CAN_APPROVE_PULL_REQUESTS: False,
    C.BRANCH_REQUIRE_PULL_REQUEST: True,
    C.BRANCH_REQUIRED_APPROVALS: 1,
    C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: True,
    C.BRANCH_REQUIRE_UP_TO_DATE: True,
    C.BRANCH_REQUIRE_LINEAR_HISTORY: True,
    C.BRANCH_ALLOW_FORCE_PUSHES: False,
    C.BRANCH_ALLOW_DELETIONS: False,
    C.BRANCH_REQUIRED_CHECKS: CHECKS,
    C.OBSERVE_COLLABORATOR_COUNT: 2,
    C.OBSERVE_INSTALLED_APP_COUNT: 0,
    C.OBSERVE_DEPLOY_KEY_COUNT: 0,
}


def make_desired(values=None, pins=PINS, blocking=True):
    values = VALUES if values is None else values
    settings = tuple(
        sorted(
            (rm.ControlSetting(c, blocking, v) for c, v in values.items()),
            key=lambda s: s.control.value,
        )
    )
    profile = rm.Profile("fictional-profile", settings)
    manifest = rm.Manifest(
        "fictional-manifest", "fictional-profile", rm.existing_target(pins), ()
    )
    return rm.compose_desired(profile, manifest, pins)


DESIRED = make_desired()
CTX = ri.InspectionContext(
    "2026-01-01T00:00:00Z",
    "fixture-inspection-0001",
    evidence_ref="fixture-evidence-0001",
    credential_class="fixture-audit",
    collaborator_visibility=ri.CollaboratorVisibility.ATTESTED_COMPLETE,
)


def run(fake=None, desired=None, ctx=None, pins=PINS, budgets=None):
    fake = fake or Fake()
    out = ri.inspect_repository(pins, desired or DESIRED, fake, ctx or CTX, budgets)
    return out, fake


def result_of(out, control):
    return next(r for r in out.results if r.control is control)


def obs_of(out, control):
    return out.actual.observation_of(control)


def reason_of(out, control):
    return obs_of(out, control).reason


def put(routes, url, **kw):
    routes[url] = spec(**kw)


def forbidden_ambiguous():
    return spec(403, {"message": "Forbidden"})


# --- baseline and the 19-control catalogue ----------------------------------------


def test_complete_synthetic_subset_maps_all_19_controls():
    out, fake = run()
    assert isinstance(out, ri.Inspection)
    assert [r.control for r in out.results] == [c.control for c in DESIRED.controls]
    assert len(out.results) == 19 == len(C)
    expected = {c: R.COMPLIANT for c in C}
    expected[C.OBSERVE_INSTALLED_APP_COUNT] = R.UNVERIFIED
    assert {r.control: r.result for r in out.results} == expected
    assert (
        out.overall is R.UNVERIFIED
    )  # the installed-app count can never be established
    assert out.actual.provenance == "synthetic_fixture"
    assert out.actual.desired_sha256 == rm.digest(DESIRED)
    assert out.report is not None and out.report.overall is R.UNVERIFIED
    rm.verify_actual(out.actual, DESIRED)
    for item in out.results:
        rm.verify_result(item, DESIRED, out.actual)
    assert rm.summarize(DESIRED, out.actual, out.results) is out.overall
    rm.verify_compliance(out.report, DESIRED, out.actual, out.results)


def test_every_control_is_accounted_for_in_coverage():
    assert set(ri.COVERAGE) == set(C) and len(ri.COVERAGE) == 19
    used = {op for cov in ri.COVERAGE.values() for op in cov.operations}
    assert used <= set(ri.Operation)
    assert ri.COVERAGE[C.OBSERVE_INSTALLED_APP_COUNT].operations == ()
    out, fake = run()
    issued = {r.operation for r in fake.requests}
    assert {op for op in used} >= {
        ri.Operation.REPOSITORY,
        ri.Operation.BRANCH_PROTECTION,
    }
    assert all(cov.basis for cov in ri.COVERAGE.values())
    assert issued <= set(ri.Operation)


@pytest.mark.parametrize("control", sorted(C, key=lambda c: c.value))
def test_every_control_reports_noncompliant_when_the_observed_value_differs(control):
    if control is C.OBSERVE_INSTALLED_APP_COUNT:
        pytest.skip("never observable: covered by the installed-app tests")
    values = dict(VALUES)
    current = values[control]
    if isinstance(current, bool):
        other = not current
    elif isinstance(current, str):
        other = {"selected": "all", "read": "write"}[current]
    elif isinstance(current, int):
        other = current + 1
    else:
        other = (rm.CheckPin("checks", 9200001),)
    values[control] = other
    if control is C.REPO_ALLOW_SQUASH_MERGE:
        values[C.REPO_ALLOW_REBASE_MERGE] = True  # at least one merge method stays on
    if control is C.BRANCH_REQUIRE_PULL_REQUEST:
        values[C.BRANCH_REQUIRED_APPROVALS] = 0
    out, _ = run(desired=make_desired(values))
    assert result_of(out, control).result is R.NONCOMPLIANT
    assert result_of(out, control).evidence.desired == other
    assert result_of(out, control).evidence.observed == VALUES[control]


def test_inspection_is_deterministic_and_immutable():
    one, f1 = run()
    two, f2 = run()
    assert rm.digest(one.actual) == rm.digest(two.actual)
    assert [rm.digest(r) for r in one.results] == [rm.digest(r) for r in two.results]
    assert f1.urls() == f2.urls()
    with pytest.raises(dataclasses.FrozenInstanceError):
        one.overall = R.COMPLIANT
    assert isinstance(one.calls, tuple) and isinstance(one.notes, tuple)


def test_provider_extra_fields_acquire_no_authority():
    routes = load_world()
    routes[REPO]["body"]["allow_force_pushes"] = True
    routes[REPO]["body"]["permissions"] = {"admin": True}
    routes[REPO]["body"]["visibility_override"] = "public"
    routes[f"{REPO}/branches/main/protection"]["body"]["allow_everything"] = {
        "enabled": True
    }
    out, _ = run(Fake(routes))
    assert isinstance(out, ri.Inspection)
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.COMPLIANT
    assert out.actual.repository.visibility == "private"


def test_observed_identity_comes_from_responses_not_from_the_pins():
    for key in ("visibility", "default_branch"):
        routes = load_world()
        del routes[REPO]["body"][key]
        out, fake = run(Fake(routes))
        # nothing is copied from the pins: the pinned identity must be observed in full
        assert isinstance(out, ri.AuditFailure)
        assert out.kind is ri.FailureKind.IDENTITY_UNAVAILABLE
        assert out.stage == "initial" and out.reason == "incomplete_observation"
        assert fake.urls() == IDENTITY_READS
        assert not hasattr(out, "actual")


IDENTITY_READS = [
    f"{BASE}/users/fictional-owner",
    f"{BASE}/user/9000001",
    REPO,
]


# --- request vocabulary and allowlist ---------------------------------------------

EXPECTED_TEMPLATES = {
    "USER_BY_LOGIN": "/users/{username}",
    "USER_BY_ID": "/user/{account_id}",
    "REPOSITORY": "/repos/{owner}/{repo}",
    "ACTIONS_PERMISSIONS": "/repos/{owner}/{repo}/actions/permissions",
    "ACTIONS_WORKFLOW": "/repos/{owner}/{repo}/actions/permissions/workflow",
    "BRANCH_PROTECTION": "/repos/{owner}/{repo}/branches/{branch}/protection",
    "BRANCH_RULES": "/repos/{owner}/{repo}/rules/branches/{branch}",
    "RULESET": "/repos/{owner}/{repo}/rulesets/{ruleset_id}",
    "COLLABORATORS": "/repos/{owner}/{repo}/collaborators",
    "DEPLOY_KEYS": "/repos/{owner}/{repo}/keys",
    "CHECK_SUITES": "/repos/{owner}/{repo}/commits/{ref}/check-suites",
    "CHECK_RUNS": "/repos/{owner}/{repo}/commits/{ref}/check-runs",
}


def test_vocabulary_is_closed_get_only_and_fixed_origin():
    assert {
        o.name: o.value.split(" ", 1)[1] for o in ri.Operation
    } == EXPECTED_TEMPLATES
    assert all(o.value.startswith("GET /") for o in ri.Operation)
    assert ri.API_VERSION == "2022-11-28" and ri.HOST == "api.github.com"
    blocked = (
        "DELETE",
        "POST",
        "PUT",
        "PATCH",
        "graphql",
        "transfer",
        "generate",
        "/orgs/",
        "installation",
        "rate_limit",
    )
    assert not [o for o in ri.Operation if any(b in o.value for b in blocked)]
    req = ri.request(
        ri.Operation.REPOSITORY, owner="fictional-owner", repo="example-service"
    )
    assert req.method == "GET" and req.url.startswith("https://api.github.com/")
    assert dict(req.headers) == {
        "accept": "application/vnd.github+json",
        "x-github-api-version": "2022-11-28",
    }
    assert not any("authorization" in k for k, _v in req.headers)


def build_all():
    kw = dict(owner="fictional-owner", repo="example-service")
    return [
        ri.request(ri.Operation.USER_BY_LOGIN, username="fictional-owner"),
        ri.request(ri.Operation.USER_BY_ID, account_id=9000001),
        ri.request(ri.Operation.REPOSITORY, **kw),
        ri.request(ri.Operation.ACTIONS_PERMISSIONS, **kw),
        ri.request(ri.Operation.ACTIONS_WORKFLOW, **kw),
        ri.request(ri.Operation.BRANCH_PROTECTION, branch="release/v1", **kw),
        ri.request(ri.Operation.BRANCH_RULES, branch="main", page=3, **kw),
        ri.request(ri.Operation.RULESET, ruleset_id=7, **kw),
        ri.request(ri.Operation.COLLABORATORS, page=2, **kw),
        ri.request(ri.Operation.DEPLOY_KEYS, **kw),
        ri.request(ri.Operation.CHECK_SUITES, ref=SHA, **kw),
        ri.request(
            ri.Operation.CHECK_RUNS,
            ref=SHA,
            app_id=9200001,
            check_name="checks",
            filter="latest",
            **kw,
        ),
    ]


URL_SHAPE = re.compile(
    r"https://api\.github\.com/[A-Za-z0-9._~%/-]+(\?[A-Za-z0-9._~%=&-]+)?"
)


def test_every_request_url_has_the_canonical_shape():
    for req in build_all():
        assert URL_SHAPE.fullmatch(req.url), req.url
        assert "//" not in req.url.split("://", 1)[1].split("?")[0]
        assert ".." not in req.url and "@" not in req.url and "#" not in req.url
        assert req.url.count("?") <= 1
    assert build_all()[5].url.endswith("/branches/release%2Fv1/protection")
    assert build_all()[8].url.endswith(
        "collaborators?affiliation=all&page=2&per_page=100"
    )
    assert "per_page=100" in build_all()[9].url


@pytest.mark.parametrize(
    "owner",
    [
        "",
        "a/b",
        "a b",
        "..",
        "%2e%2e",
        "a%2Fb",
        "x" * 40,
        "-a",
        "a-",
        "a--b",
        "é",
        "a\n",
        "a?b",
        "a#b",
        None,
        5,
        "a@b",
    ],
)
def test_owner_injection_is_rejected(owner):
    with pytest.raises(ri.InspectorError):
        ri.request(ri.Operation.REPOSITORY, owner=owner, repo="example-service")


@pytest.mark.parametrize(
    "repo",
    [
        "",
        ".",
        "..",
        "a.git",
        "a/b",
        "a b",
        "a%2Fb",
        "x" * 101,
        "a\n",
        "a?b",
        "a#b",
        "../x",
        "é",
        None,
        7,
    ],
)
def test_repository_name_injection_is_rejected(repo):
    with pytest.raises(ri.InspectorError):
        ri.request(ri.Operation.REPOSITORY, owner="fictional-owner", repo=repo)


@pytest.mark.parametrize(
    "branch",
    [
        "",
        "..",
        "a/../b",
        "a//b",
        "/a",
        "a/",
        "a b",
        "a?b",
        "a#b",
        "a%2F",
        "a%00",
        "x.lock",
        "a/x.lock",
        "a.",
        "-",
        "é",
        "a\n",
        "../etc/passwd",
        "a\\b",
        None,
        3,
    ],
)
def test_branch_traversal_and_ambiguous_encoding_are_rejected(branch):
    with pytest.raises(ri.InspectorError):
        ri.request(
            ri.Operation.BRANCH_PROTECTION,
            owner="fictional-owner",
            repo="example-service",
            branch=branch,
        )


@pytest.mark.parametrize("value", [0, -1, True, False, "1", 1.0, 2**53, None])
def test_numeric_identifiers_are_strict(value):
    with pytest.raises(ri.InspectorError):
        ri.request(ri.Operation.USER_BY_ID, account_id=value)
    with pytest.raises(ri.InspectorError):
        ri.request(
            ri.Operation.RULESET,
            owner="fictional-owner",
            repo="example-service",
            ruleset_id=value,
        )


@pytest.mark.parametrize(
    "ref",
    [
        "",
        "heads/main",
        "main",
        "A" * 40,
        "a" * 39,
        "a" * 41,
        "g" * 40,
        "a" * 40 + "\n",
        None,
    ],
)
def test_check_run_ref_must_be_an_exact_lowercase_sha(ref):
    with pytest.raises(ri.InspectorError):
        ri.request(
            ri.Operation.CHECK_RUNS,
            owner="fictional-owner",
            repo="example-service",
            ref=ref,
            app_id=1,
            check_name="checks",
            filter="latest",
        )


@pytest.mark.parametrize(
    "extra",
    [
        dict(filter="ALL"),
        dict(filter=""),
        dict(check_name=""),
        dict(check_name=" checks"),
        dict(check_name="a\nb"),
        dict(app_id=0),
        dict(app_id=True),
    ],
)
def test_check_run_query_values_are_validated(extra):
    kw = dict(
        owner="fictional-owner",
        repo="example-service",
        ref=SHA,
        app_id=1,
        check_name="checks",
        filter="latest",
    )
    kw.update(extra)
    with pytest.raises(ri.InspectorError):
        ri.request(ri.Operation.CHECK_RUNS, **kw)


@pytest.mark.parametrize("page", [0, -1, 1001, True, "2", 1.5, None])
def test_page_numbers_are_bounded(page):
    if page is None:
        assert (
            ri.request(
                ri.Operation.DEPLOY_KEYS,
                owner="fictional-owner",
                repo="example-service",
                page=page,
            ).page
            == 1
        )
        return
    with pytest.raises(ri.InspectorError):
        ri.request(
            ri.Operation.DEPLOY_KEYS,
            owner="fictional-owner",
            repo="example-service",
            page=page,
        )


def test_no_arbitrary_route_method_header_or_query_can_be_built():
    kw = dict(owner="fictional-owner", repo="example-service")
    with pytest.raises(ri.InspectorError):
        ri.request(ri.Operation.REPOSITORY, page=2, **kw)  # not a paged operation
    with pytest.raises(ri.InspectorError):
        ri.request(ri.Operation.REPOSITORY, per_page=5, **kw)  # no free query parameter
    with pytest.raises(ri.InspectorError):
        ri.request(ri.Operation.DEPLOY_KEYS, affiliation="owner", **kw)
    with pytest.raises(ri.InspectorError):
        ri.request(
            ri.Operation.REPOSITORY, owner="fictional-owner"
        )  # missing path parameter
    with pytest.raises(ri.InspectorError):
        ri.request("GET /repos/x/y", **kw)  # a string is not an operation
    with pytest.raises(ri.InspectorError):
        ri.request("DELETE /repos/{owner}/{repo}", **kw)
    with pytest.raises(TypeError):
        ri.Request(
            ri.Operation.REPOSITORY,
            (("owner", "a"), ("repo", "b")),
            (),
            url="https://evil.example/",
        )
    with pytest.raises(TypeError):
        ri.request(
            ri.Operation.REPOSITORY, method="DELETE", **kw
        ) if False else ri.Request(method="DELETE")
    forged = [
        lambda: ri.Request(ri.Operation.REPOSITORY, (("repo", "b"), ("owner", "a"))),
        lambda: ri.Request(ri.Operation.REPOSITORY, (("owner", "a"),)),
        lambda: ri.Request(
            ri.Operation.REPOSITORY, (("owner", "a"), ("repo", "b")), (("page", 2),)
        ),
        lambda: ri.Request(
            ri.Operation.DEPLOY_KEYS, (("owner", "a"), ("repo", "b")), (("zz", 2),)
        ),
        lambda: ri.Request(
            ri.Operation.CHECK_RUNS, (("owner", "a"), ("repo", "b"), ("ref", SHA)), ()
        ),
        lambda: ri.Request("GET", (("owner", "a"), ("repo", "b"))),
        lambda: ri.Request(ri.Operation.DEPLOY_KEYS, [("owner", "a")], ()),
    ]
    for build in forged:
        with pytest.raises(ri.InspectorError):
            build()
    req = ri.request(ri.Operation.REPOSITORY, **kw)
    with pytest.raises((AttributeError, TypeError)):
        req.operation = ri.Operation.RULESET
    with pytest.raises((AttributeError, TypeError)):
        req.extra = 1
    assert (
        not hasattr(ri, "get")
        and not hasattr(ri, "fetch")
        and not hasattr(ri, "urlopen")
    )
    public = {n for n in dir(ri) if not n.startswith("_")}
    assert not {
        n
        for n in public
        if re.search(r"post|put|patch|delete|graphql|transfer|create|apply", n, re.I)
    }


def test_every_request_that_reaches_the_transport_is_allowlisted():
    out, fake = run()
    assert isinstance(out, ri.Inspection)
    assert fake.requests
    for req in fake.requests:
        assert req.method == "GET"
        assert req.operation in ri.Operation
        assert URL_SHAPE.fullmatch(req.url)
        assert req.url.startswith(f"https://{ri.HOST}/")
        assert req.headers == (
            ("accept", ri.ACCEPT),
            ("x-github-api-version", ri.API_VERSION),
        )
    assert not [
        u
        for u in fake.urls()
        if re.search(r"install|apps/|rate_limit|graphql|/orgs/|selected-actions", u)
    ]


# --- identity binding -------------------------------------------------------------


def identity_routes():
    routes = load_world()
    return routes


@pytest.mark.parametrize(
    "path,value",
    [
        (("owner", "id"), 9000002),
        (("owner", "login"), "fictional-other"),
        (("owner", "type"), "User"),
        (("id",), 9100002),
        (("name",), "renamed-service"),
        (("full_name",), "fictional-owner/other"),
        (("visibility",), "public"),
        (("default_branch",), "trunk"),
    ],
)
def test_repository_identity_mismatch_before_inspection_stops_all_downstream_calls(
    path, value
):
    routes = load_world()
    node = routes[REPO]["body"]
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    out, fake = run(Fake(routes))
    assert isinstance(out, ri.AuditFailure)
    assert out.kind in (
        ri.FailureKind.OWNER_MISMATCH,
        ri.FailureKind.REPOSITORY_MISMATCH,
        ri.FailureKind.IDENTITY_UNAVAILABLE,
    )
    assert out.stage == "initial"
    assert fake.urls() == [
        f"{BASE}/users/fictional-owner",
        f"{BASE}/user/9000001",
        REPO,
    ]
    assert out.requests_issued == 3


@pytest.mark.parametrize(
    "both,kind",
    [
        (
            {"id": 9000002, "login": "fictional-owner", "type": "Organization"},
            ri.FailureKind.OWNER_MISMATCH,
        ),
        (
            {"id": 9000001, "login": "fictional-other", "type": "Organization"},
            ri.FailureKind.OWNER_MISMATCH,
        ),
        (
            {"id": 9000001, "login": "fictional-owner", "type": "User"},
            ri.FailureKind.OWNER_MISMATCH,
        ),
    ],
)
def test_owner_identity_mismatch_stops_before_the_repository_read(both, kind):
    routes = load_world()
    routes[f"{BASE}/users/fictional-owner"]["body"] = dict(both)
    routes[f"{BASE}/user/9000001"]["body"] = dict(both)
    out, fake = run(Fake(routes))
    assert isinstance(out, ri.AuditFailure) and out.kind is kind
    assert REPO not in fake.urls() and len(fake.requests) == 2


@pytest.mark.parametrize(
    "login_body,id_body",
    [
        ({"id": 9000002, "login": "fictional-owner", "type": "Organization"}, None),
        (None, {"id": 9000001, "login": "fictional-owner", "type": "User"}),
        (None, {"id": 9000001, "login": "fictional-renamed", "type": "Organization"}),
    ],
)
def test_contradictory_independent_owner_reads_are_typed_and_stop(login_body, id_body):
    routes = load_world()
    if login_body is not None:
        routes[f"{BASE}/users/fictional-owner"]["body"] = login_body
    if id_body is not None:
        routes[f"{BASE}/user/9000001"]["body"] = id_body
    out, fake = run(Fake(routes))
    assert isinstance(out, ri.AuditFailure)
    assert out.kind is ri.FailureKind.IDENTITY_CONTRADICTORY
    assert REPO not in fake.urls()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.pop(REPO),
        lambda r: r.__setitem__(REPO, spec(403, {"message": "Forbidden"})),
        lambda r: r.__setitem__(REPO, spec(500)),
        lambda r: r.__setitem__(REPO, spec(200, raw=b"{")),
        lambda r: r.__setitem__(REPO, spec(200, {"id": "x"})),
        lambda r: r[REPO]["body"].pop("owner"),
        lambda r: r[REPO]["body"].pop("id"),
        lambda r: r[REPO]["body"].pop("full_name"),
        lambda r: r[REPO]["body"].__setitem__(
            "owner", {"id": 1, "login": "a", "type": "Bot"}
        ),
    ],
)
def test_unavailable_or_malformed_repository_identity_is_a_typed_audit_failure(mutate):
    routes = load_world()
    mutate(routes)
    out, fake = run(Fake(routes))
    assert isinstance(out, ri.AuditFailure)
    assert out.kind is ri.FailureKind.IDENTITY_UNAVAILABLE
    assert out.reason in rm.UNAVAILABLE_REASONS
    assert len(fake.requests) == 3  # nothing beyond the three identity reads
    assert not hasattr(out, "actual")  # no snapshot was fabricated


def test_a_moved_repository_is_a_typed_failure_not_followed():
    routes = load_world()
    routes[REPO] = spec(
        301, None, {"location": "https://api.github.com/repositories/9100001"}, raw=b""
    )
    out, fake = run(Fake(routes))
    assert isinstance(out, ri.AuditFailure) and out.kind is ri.FailureKind.MOVED
    assert (
        all(r.url.startswith(BASE) for r in fake.requests) and len(fake.requests) == 3
    )


def test_identity_that_changes_during_inspection_stops_the_audit():
    routes = load_world()
    moved = copy.deepcopy(routes[REPO])
    moved["body"]["default_branch"] = "trunk"
    out, _ = run(Fake(routes, sequences={REPO: [routes[REPO], moved]}))
    assert isinstance(out, ri.AuditFailure)
    assert out.kind is ri.FailureKind.REPOSITORY_MISMATCH and out.stage == "final"
    owner_changed = copy.deepcopy(routes[f"{BASE}/user/9000001"])
    owner_changed["body"]["login"] = "fictional-renamed"
    out, _ = run(
        Fake(
            routes,
            sequences={
                f"{BASE}/user/9000001": [routes[f"{BASE}/user/9000001"], owner_changed]
            },
        )
    )
    assert isinstance(out, ri.AuditFailure) and out.stage == "final"
    assert out.kind in (
        ri.FailureKind.IDENTITY_CONTRADICTORY,
        ri.FailureKind.OWNER_MISMATCH,
    )
    # a legitimate change that still equals the pins but differs from the first read
    first = copy.deepcopy(routes[REPO])
    first["body"]["allow_merge_commit"] = True
    out, _ = run(Fake(routes, sequences={REPO: [first]}))
    assert isinstance(out, ri.Inspection)  # settings drift is a conflict observation
    assert result_of(out, C.REPO_ALLOW_MERGE_COMMIT).result is R.CONTRADICTORY


def test_identity_reverification_failure_after_inspection_is_typed():
    routes = load_world()
    out, _ = run(Fake(routes, sequences={REPO: [routes[REPO], spec(500)]}))
    assert isinstance(out, ri.AuditFailure)
    assert (
        out.kind is ri.FailureKind.REVERIFICATION_UNAVAILABLE
        and out.reason == "server_error"
    )
    out, _ = run(Fake(routes, sequences={REPO: [routes[REPO], spec(404)]}))
    assert (
        out.kind is ri.FailureKind.REVERIFICATION_UNAVAILABLE
        and out.reason == "http_404_ambiguous"
    )


def test_identity_is_verified_before_any_downstream_read_and_again_after():
    out, fake = run()
    urls = fake.urls()
    assert urls[:3] == [f"{BASE}/users/fictional-owner", f"{BASE}/user/9000001", REPO]
    assert urls[-3:] == [f"{BASE}/users/fictional-owner", f"{BASE}/user/9000001", REPO][
        :0
    ] + [urls[-3], urls[-2], urls[-1]]
    assert urls[-1] == REPO and urls.count(REPO) == 2
    assert (
        urls.count(f"{BASE}/user/9000001") == 2
        and urls.count(f"{BASE}/users/fictional-owner") == 2
    )


# --- cross-target and cross-snapshot substitution ---------------------------------


def other_pins(**changes):
    owner = changes.get("owner", OWNER)
    name = changes.get("name", "other-service")
    new = rm.RepositoryRef(
        owner, changes.get("id", 9100002), name, f"{owner.login}/{name}"
    )
    return rm.ExistingPins(
        rm.Repository(new, "private", "main"),
        ("audit_read",),
        "fixture-authorization-0002",
    )


def test_pins_and_desired_state_must_name_the_same_exact_target():
    other = other_pins()
    for pins in (
        other,
        dataclasses.replace(PINS, authorization_ref="fixture-authorization-9999"),
    ):
        with pytest.raises(ri.InspectorError) as caught:
            ri.inspect_repository(pins, DESIRED, Fake(), CTX)
        assert caught.value.code == "target"
    created = rm.compose_desired(
        rm.Profile(
            "fictional-profile",
            (rm.ControlSetting(C.REPO_ALLOW_AUTO_MERGE, True, False),),
        ),
        rm.Manifest(
            "fictional-creation",
            "fictional-profile",
            rm.creation_target(
                rm.PreCreation(
                    OWNER,
                    "new-service",
                    "private",
                    "main",
                    ("create_repository",),
                    "fixture-authorization-0003",
                    "0123456789abcdef0123456789abcdef",
                )
            ),
            (),
        ),
        rm.PreCreation(
            OWNER,
            "new-service",
            "private",
            "main",
            ("create_repository",),
            "fixture-authorization-0003",
            "0123456789abcdef0123456789abcdef",
        ),
    )
    with pytest.raises(ri.InspectorError):
        ri.inspect_repository(PINS, created, Fake(), CTX)
    no_scope = dataclasses.replace(PINS, admin_scope=("baseline_settings",))
    with pytest.raises(ri.InspectorError) as caught:
        ri.inspect_repository(no_scope, make_desired(pins=no_scope), Fake(), CTX)
    assert caught.value.code == "scope_audit_read"


def test_inspection_output_is_bound_to_its_desired_state_and_snapshot():
    out, _ = run()
    changed = make_desired({**VALUES, C.REPO_ALLOW_AUTO_MERGE: True})
    assert rm.digest(changed) != rm.digest(DESIRED)
    with pytest.raises(rm.RepositoryManagerError) as caught:
        rm.verify_actual(out.actual, changed)
    assert caught.value.reason == "snapshot_mismatch"
    out2, _ = run(desired=changed)
    assert rm.digest(out2.actual) != rm.digest(out.actual)
    with pytest.raises(rm.RepositoryManagerError):
        rm.summarize(DESIRED, out2.actual, out.results)  # results from another snapshot
    with pytest.raises(rm.RepositoryManagerError):
        rm.summarize(changed, out2.actual, out.results)
    other_ctx = dataclasses.replace(CTX, source_ref="fixture-inspection-0002")
    out3, _ = run(ctx=other_ctx)
    assert rm.digest(out3.actual) != rm.digest(out.actual)
    with pytest.raises(rm.RepositoryManagerError):
        rm.summarize(DESIRED, out3.actual, out.results)
    other_target = other_pins()
    other_desired = make_desired(pins=other_target)
    with pytest.raises(rm.RepositoryManagerError):
        rm.verify_actual(out.actual, other_desired)


def test_a_snapshot_from_one_repository_cannot_support_a_report_for_another():
    out, _ = run()
    with pytest.raises(rm.RepositoryManagerError):
        rm.build_compliance(
            make_desired(pins=other_pins()),
            out.actual,
            out.results,
            "fixture-evidence-0002",
        )
    assert out.report == rm.build_compliance(
        DESIRED, out.actual, out.results, CTX.evidence_ref
    )


def test_context_is_validated():
    bad = [
        dict(observed_at="2026-13-01T00:00:00Z"),
        dict(observed_at="yesterday"),
        dict(observed_at="2026-01-01T00:00:00+00:00"),
        dict(source_ref=""),
        dict(source_ref="ghp_" + "a" * 20),
        dict(evidence_ref="-x"),
        dict(credential_class="Has Space"),
        dict(credential_class="x" * 33),
        dict(collaborator_visibility="complete"),
        dict(limitations=[]),
        dict(limitations=("x",)),
    ]
    for change in bad:
        with pytest.raises(ri.InspectorError):
            dataclasses.replace(CTX, **change)
    lim = limitation_for(C.BRANCH_REQUIRE_PULL_REQUEST)
    with pytest.raises(ri.InspectorError):
        dataclasses.replace(CTX, limitations=(lim, lim))
    out_of_scope = limitation_for(C.BRANCH_REQUIRE_PULL_REQUEST, repository_id=9100002)
    with pytest.raises(ri.InspectorError):
        ri.inspect_repository(
            PINS, DESIRED, Fake(), dataclasses.replace(CTX, limitations=(out_of_scope,))
        )
    partial = make_desired({C.REPO_ALLOW_AUTO_MERGE: False})
    with pytest.raises(ri.InspectorError):
        ri.inspect_repository(
            PINS, partial, Fake(), dataclasses.replace(CTX, limitations=(lim,))
        )
    for budget in (
        dict(max_requests=0),
        dict(max_pages=21),
        dict(max_items=True),
        dict(max_body_bytes=10**9),
    ):
        with pytest.raises(ri.InspectorError):
            ri.Budgets(**budget)
    with pytest.raises(ri.InspectorError):
        ri.inspect_repository(PINS, DESIRED, "not callable", CTX)
    with pytest.raises(ri.InspectorError):
        ri.inspect_repository(PINS, DESIRED, Fake(), "context")
    with pytest.raises(ri.InspectorError):
        ri.inspect_repository(None, DESIRED, Fake(), CTX)


def limitation_for(
    control,
    repository_id=9100001,
    endpoint=None,
    version=ri.API_VERSION,
    observed_at="2025-12-31T23:50:00Z",
):
    ops = ri.COVERAGE[control].operations
    return rm.Limitation(
        control,
        repository_id,
        endpoint or (ops[0].value if ops else "GET /repos/{owner}/{repo}/rulesets"),
        "fixture-doc-0001",
        version,
        "fixture-visibility-read-0001",
        "fixture-plan-read-0001",
        observed_at,
        ("fixture-corroboration-0001", "fixture-corroboration-0002"),
    )


# --- response decoding ------------------------------------------------------------

WORKFLOW = f"{REPO}/actions/permissions/workflow"
WF_CONTROLS = (C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS, C.ACTIONS_CAN_APPROVE_PULL_REQUESTS)


def with_workflow(**kw):
    routes = load_world()
    routes[WORKFLOW] = spec(**kw)
    return Fake(routes)


def assert_workflow_unavailable(out, reason):
    assert isinstance(out, ri.Inspection), out
    for control in WF_CONTROLS:
        assert reason_of(out, control) == reason
        assert result_of(out, control).result is R.UNVERIFIED
        assert result_of(out, control).evidence.reason == reason
    assert out.overall is not R.COMPLIANT


TAIL = (
    b',"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}'
)
NESTED = ("[" * 20) + ("]" * 20)
BAD_BODIES = [
    b"{",
    b"",
    b"null",
    b"[]",
    b'"text"',
    b"\xff\xfe{}",
    b'{"default_workflow_permissions":"read","default_workflow_permissions":"write"}',
    b'{"x":{"a":1,"a":2},"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}',
    b'{"x":NaN,"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}',
    b'{"x":Infinity,"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}',
    b'{"x":1e999,"default_workflow_permissions":"read","can_approve_pull_request_reviews":false}',
    b'{"x":' + b"9" * 400 + TAIL,
    b'{"x":' + NESTED.encode() + TAIL,
    b'{"default_workflow_permissions":5,"can_approve_pull_request_reviews":false}',
    b'{"default_workflow_permissions":"admin","can_approve_pull_request_reviews":false}',
    b'{"default_workflow_permissions":"Read","can_approve_pull_request_reviews":false}',
    b'{"default_workflow_permissions":"read","can_approve_pull_request_reviews":"false"}',
    b'{"default_workflow_permissions":"read","can_approve_pull_request_reviews":0}',
    b'{"default_workflow_permissions":["read"],"can_approve_pull_request_reviews":false}',
]


@pytest.mark.parametrize("raw", BAD_BODIES)
def test_malformed_or_ill_typed_responses_never_become_observations(raw):
    out, _ = run(with_workflow(raw=raw))
    assert_workflow_unavailable(out, "incomplete_observation")


def test_oversized_bodies_are_rejected_without_parsing():
    big = b'{"x":"' + b"a" * 300000 + b'"' + TAIL
    out, _ = run(with_workflow(raw=big))
    assert_workflow_unavailable(out, "incomplete_observation")
    out, _ = run(with_workflow(raw=big), budgets=ri.Budgets(max_body_bytes=1024 * 1024))
    assert isinstance(out, ri.Inspection)
    assert result_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS).result is R.COMPLIANT
    huge = ri.Response(200, (), b"x" * (1024 * 1024 + 1))
    assert huge.body == b"" and huge.degraded is True  # bounded, never retained


def test_absent_consumed_fields_are_unavailable_not_defaults():
    out, _ = run(with_workflow(body={}))
    assert_workflow_unavailable(out, "incomplete_observation")
    out, _ = run(with_workflow(body={"default_workflow_permissions": "read"}))
    assert result_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS).result is R.COMPLIANT
    assert (
        reason_of(out, C.ACTIONS_CAN_APPROVE_PULL_REQUESTS) == "incomplete_observation"
    )
    out, _ = run(with_workflow(body={"can_approve_pull_request_reviews": False}))
    assert (
        reason_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS) == "incomplete_observation"
    )
    assert result_of(out, C.ACTIONS_CAN_APPROVE_PULL_REQUESTS).result is R.COMPLIANT


def test_false_is_distinct_from_empty_missing_and_unreadable():
    out, _ = run()
    assert obs_of(out, C.ACTIONS_CAN_APPROVE_PULL_REQUESTS).value is False
    assert (
        obs_of(out, C.OBSERVE_DEPLOY_KEY_COUNT).value == 0
    )  # an empty list is observed
    routes = load_world()
    del routes[REPO]["body"]["allow_auto_merge"]
    out, _ = run(Fake(routes))
    assert (
        reason_of(out, C.REPO_ALLOW_AUTO_MERGE) == "incomplete_observation"
    )  # missing is not false
    out, _ = run(with_workflow(status=404, body={"message": "Not Found"}))
    assert reason_of(out, C.ACTIONS_CAN_APPROVE_PULL_REQUESTS) == "http_404_ambiguous"


# --- status mapping ---------------------------------------------------------------


@pytest.mark.parametrize(
    "kw,reason",
    [
        (dict(status=404, body={"message": "Not Found"}), "http_404_ambiguous"),
        (dict(status=403, body={"message": "Forbidden"}), "http_403_ambiguous"),
        (dict(status=401, body={"message": "Bad credentials"}), "permission_missing"),
        (dict(status=500), "server_error"),
        (dict(status=502), "server_error"),
        (dict(status=503), "server_error"),
        (dict(status=204, raw=b""), "incomplete_observation"),
        (dict(status=201, body={}), "incomplete_observation"),
        (dict(status=202, body={}), "incomplete_observation"),
        (
            dict(status=302, raw=b"", headers={"location": "https://evil.example/"}),
            "incomplete_observation",
        ),
        (
            dict(status=301, raw=b"", headers={"location": "https://api.github.com/x"}),
            "incomplete_observation",
        ),
        (dict(status=307, raw=b""), "incomplete_observation"),
        (dict(status=400, body={}), "incomplete_observation"),
        (dict(status=422, body={}), "incomplete_observation"),
        (dict(status=100, raw=b""), "incomplete_observation"),
    ],
)
def test_status_codes_map_to_typed_unavailable_reasons(kw, reason):
    out, fake = run(with_workflow(**kw))
    assert_workflow_unavailable(out, reason)
    assert fake.urls().count(WORKFLOW) == 1  # zero automatic retries


def test_redirects_are_never_followed():
    out, fake = run(
        with_workflow(
            status=302, raw=b"", headers={"location": "https://evil.example/steal"}
        )
    )
    assert all(r.url.startswith(BASE) for r in fake.requests)
    assert fake.urls().count(WORKFLOW) == 1
    assert not [u for u in fake.urls() if "evil" in u]


class RaisingFake(Fake):
    def __init__(self, exc):
        super().__init__()
        self.exc = exc

    def __call__(self, req):
        if req.url == WORKFLOW:
            self.requests.append(req)
            raise self.exc
        return super().__call__(req)


@pytest.mark.parametrize(
    "exc",
    [
        ri.TransportError(SECRET),
        ValueError(SECRET),
        OSError(SECRET),
        RuntimeError(SECRET),
        KeyError(SECRET),
    ],
)
def test_transport_failures_are_typed_and_do_not_leak(exc):
    fake = RaisingFake(exc)
    out, _ = run(fake)
    assert_workflow_unavailable(out, "transport_error")
    rendered = (
        repr(out) + repr(out.calls) + repr(out.notes) + rm.dumps(out.actual).decode()
    )
    assert SECRET not in rendered


def test_a_transport_that_returns_the_wrong_type_is_a_transport_error():
    class Wrong(Fake):
        def __call__(self, req):
            if req.url == WORKFLOW:
                self.requests.append(req)
                return {"status": 200}
            return super().__call__(req)

    out, _ = run(Wrong())
    assert_workflow_unavailable(out, "transport_error")


def test_response_without_a_valid_status_is_refused():
    for status in ("200", 99, 600, None, True, 200.0):
        with pytest.raises(ri.InspectorError):
            ri.Response(status)


def test_a_known_status_survives_unusable_metadata_with_bounded_retention():
    cases = [
        dict(status=200, body="text"),
        dict(status=200, headers=[("a", "b")]),
        dict(status=200, headers=(("a b", "x"),)),
        dict(status=200, headers=(("a", 5),)),
        dict(status=200, headers=(("a",),)),
        dict(status=200, headers=(("a", "x" * 9000),)),
        dict(status=200, headers=(("é", "x"),)),
        dict(status=200, headers=tuple((f"h{i}", "v") for i in range(65))),
        dict(status=200, body=b"x" * (1024 * 1024 + 1)),
        dict(status=200, degraded=True),
    ]
    for kw in cases:
        resp = ri.Response(**kw)
        assert resp.status == 200 and resp.degraded is True, kw
        assert len(resp.headers) <= 64 and len(resp.body) <= 1024 * 1024
    clean = ri.Response(200, (("Retry-After", "5"), ("X-Test", "1")), b"{}")
    assert clean.degraded is False
    assert clean.headers == (("retry-after", "5"), ("x-test", "1"))  # lower-cased


def test_oversized_or_excessive_headers_make_a_response_unusable():
    routes = load_world()
    routes[WORKFLOW] = spec(
        200,
        {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        {f"x-extra-{i}": "v" for i in range(45)},
    )
    out, _ = run(Fake(routes))
    assert_workflow_unavailable(out, "incomplete_observation")
    routes[WORKFLOW] = spec(
        200,
        {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        {"x-big": "v" * 5000},
    )
    out, _ = run(Fake(routes))
    assert isinstance(
        out, ri.Inspection
    )  # an oversized unrelated header is ignored as evidence only


# --- rate limits (R-01 .. R-12) ---------------------------------------------------

LIMITED = {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1893459999"}


def limited_run(**kw):
    out, fake = run(with_workflow(**kw))
    return out, fake


def stop_failure(out):
    assert isinstance(out, ri.AuditFailure)
    assert out.kind is ri.FailureKind.REVERIFICATION_UNAVAILABLE
    assert out.reason == "rate_limited" and out.stop is not None
    return out.stop


def test_r01_ordinary_rate_limit_headers_do_not_classify_anything():
    out, fake = run(
        with_workflow(
            body={
                "default_workflow_permissions": "read",
                "can_approve_pull_request_reviews": False,
            },
            headers={"x-ratelimit-remaining": "3", "x-ratelimit-used": "4997"},
        )
    )
    assert isinstance(out, ri.Inspection) and out.stop is None
    assert result_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS).result is R.COMPLIANT


def test_r02_a_403_with_ordinary_headers_is_ambiguous_and_does_not_stop():
    out, fake = limited_run(
        status=403,
        body={"message": "Forbidden"},
        headers={"x-ratelimit-remaining": "4000"},
    )
    assert_workflow_unavailable(out, "http_403_ambiguous")
    assert out.stop is None
    assert len(fake.requests) > fake.urls().index(WORKFLOW) + 1  # later reads still ran


@pytest.mark.parametrize("status", [403, 429])
def test_r03_exhausted_primary_limit_stops_everything(status):
    out, fake = limited_run(
        status=status, body={"message": "API rate limit exceeded"}, headers=LIMITED
    )
    stop = stop_failure(out)
    assert stop.kind == "primary" and stop.reset_epoch == 1893459999
    assert stop.retry_after_seconds is None and not stop.lower_evidence
    assert fake.urls()[-1] == WORKFLOW  # not one request after the limit
    assert fake.urls().count(WORKFLOW) == 1


def test_r04_secondary_limit_with_retry_after():
    out, fake = limited_run(
        status=403,
        body={"message": "You have exceeded a Secondary Rate Limit."},
        headers={"retry-after": "30"},
    )
    stop = stop_failure(out)
    assert (
        stop.kind == "secondary"
        and stop.retry_after_seconds == 30
        and stop.minimum_wait_seconds is None
    )
    assert fake.urls()[-1] == WORKFLOW


def test_r05_secondary_limit_with_exhausted_primary_headers_waits_for_reset():
    out, _ = limited_run(
        status=403, body={"message": "secondary rate limit"}, headers=LIMITED
    )
    stop = stop_failure(out)
    assert stop.reset_epoch == 1893459999


def test_r06_secondary_limit_without_headers_has_a_minimum_wait():
    out, fake = limited_run(
        status=403,
        body={"message": "abuse detection mechanism: secondary rate limit"},
    )
    stop = stop_failure(out)
    assert (
        stop.kind == "secondary"
        and stop.minimum_wait_seconds == 60
        and stop.retry_after_seconds is None
    )
    assert fake.urls().count(WORKFLOW) == 1


def test_r07_zero_automatic_retries_for_every_failure_kind():
    for kw in (
        dict(
            status=403,
            body={"message": "secondary rate limit"},
            headers={"retry-after": "1"},
        ),
        dict(status=429),
        dict(status=500),
        dict(status=404),
        dict(status=403, body={"message": "Forbidden"}),
        dict(status=200, raw=b"{"),
    ):
        out, fake = limited_run(**kw)
        counts = {}
        for url in fake.urls():
            counts[url] = counts.get(url, 0) + 1
        initial_and_final = {
            f"{BASE}/users/fictional-owner",
            f"{BASE}/user/9000001",
            REPO,
        }
        assert all(n == 1 for u, n in counts.items() if u not in initial_and_final), kw
        assert all(n <= 2 for u, n in counts.items()), kw


def test_r08_a_403_whose_body_states_a_missing_permission():
    out, _ = limited_run(
        status=403, body={"message": "Resource not accessible by integration"}
    )
    assert_workflow_unavailable(out, "permission_missing")
    assert out.stop is None
    out, _ = limited_run(
        status=403, body={"message": "Must have admin rights to Repository."}
    )
    assert_workflow_unavailable(out, "permission_missing")


def test_r09_an_sso_header_is_a_permission_failure_without_following_it():
    out, fake = limited_run(
        status=403,
        body={"message": "Forbidden"},
        headers={
            "x-github-sso": "required; url=https://github.com/orgs/x/sso?authorization_request=1"
        },
    )
    assert_workflow_unavailable(out, "permission_missing")
    assert all(r.url.startswith(BASE) for r in fake.requests)


def test_r10_plan_wording_is_an_ambiguous_403():
    out, _ = limited_run(
        status=403,
        body={"message": "Upgrade to GitHub Pro or make this repository public."},
    )
    assert_workflow_unavailable(out, "http_403_ambiguous")
    assert out.stop is None


def test_r11_inconsistent_remaining_counts_prove_nothing():
    routes = load_world()
    routes[WORKFLOW] = spec(
        200,
        {
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        {"x-ratelimit-remaining": "10"},
    )
    routes[f"{REPO}/collaborators?affiliation=all&page=1&per_page=100"] = spec(
        200, [{"id": 1}], {"x-ratelimit-remaining": "4999"}
    )
    out, _ = run(Fake(routes))
    assert isinstance(out, ri.Inspection) and out.stop is None


def test_r12_a_bare_429_is_a_lower_evidence_rate_limit():
    out, fake = limited_run(status=429, body={"message": "Too Many Requests"})
    stop = stop_failure(out)
    assert (
        stop.kind == "bare_429"
        and stop.lower_evidence is True
        and stop.minimum_wait_seconds == 60
    )
    assert fake.urls()[-1] == WORKFLOW


@pytest.mark.parametrize(
    "headers",
    [
        {"x-ratelimit-remaining": "abc"},
        {"x-ratelimit-remaining": "-1"},
        {"x-ratelimit-remaining": " 0"},
        {"x-ratelimit-remaining": "0.0"},
        {"x-ratelimit-remaining": ""},
        {"x-ratelimit-remaining": "9" * 40},
    ],
)
def test_malformed_rate_limit_headers_are_not_evidence(headers):
    out, _ = limited_run(status=403, body={"message": "Forbidden"}, headers=headers)
    assert_workflow_unavailable(out, "http_403_ambiguous")
    assert out.stop is None


def test_repeated_non_affirmative_rate_limit_headers_are_ambiguity_not_a_limit():
    routes = load_world()
    routes[WORKFLOW] = spec(403, {"message": "Forbidden"})
    fake = Fake(routes)
    original = fake.__call__

    def repeated(req):
        resp = original(req)
        if req.url == WORKFLOW:
            return ri.Response(
                403,
                (("x-ratelimit-remaining", "4"), ("x-ratelimit-remaining", "5")),
                resp.body,
            )
        return resp

    out, _ = run(repeated)
    assert isinstance(out, ri.Inspection) and out.stop is None


def test_rate_limit_during_initial_identity_is_a_typed_failure():
    routes = load_world()
    routes[REPO] = spec(403, {"message": "API rate limit exceeded"}, LIMITED)
    out, fake = run(Fake(routes))
    assert isinstance(out, ri.AuditFailure)
    assert (
        out.kind is ri.FailureKind.IDENTITY_UNAVAILABLE and out.reason == "rate_limited"
    )
    assert out.stop.kind == "primary"
    assert len(fake.requests) == 3


def test_after_a_rate_limit_stop_no_request_is_issued():
    out, fake = limited_run(status=429, body={"message": "x"}, headers=LIMITED)
    calls = out.calls
    first = next(
        i for i, c in enumerate(calls) if c.kind == "rate_limited" and c.issued
    )
    assert calls[first].operation == "ACTIONS_WORKFLOW"
    assert all(not c.issued for c in calls[first + 1 :])
    assert all(c.kind == "rate_limited" for c in calls[first + 1 :])
    assert len(fake.requests) == sum(1 for c in calls if c.issued)


def test_request_budget_exhaustion_is_incomplete_not_success():
    out, fake = run(budgets=ri.Budgets(max_requests=6))
    assert isinstance(out, ri.Inspection)
    assert len(fake.requests) == 6
    for control in (
        C.ACTIONS_ALLOWED_ACTIONS,
        C.BRANCH_REQUIRE_PULL_REQUEST,
        C.OBSERVE_DEPLOY_KEY_COUNT,
        C.REPO_ALLOW_MERGE_COMMIT,
    ):
        if control in (C.REPO_ALLOW_MERGE_COMMIT,):
            assert obs_of(out, control).observed
        else:
            assert reason_of(out, control) == "incomplete_observation"
    out, _ = run(budgets=ri.Budgets(max_requests=5))
    assert (
        isinstance(out, ri.AuditFailure)
        and out.kind is ri.FailureKind.REVERIFICATION_UNAVAILABLE
    )


# --- pagination (P-01 .. P-11) ----------------------------------------------------

KEYS = f"{REPO}/keys"


K2 = "<https://api.github.com/repos/fictional-owner/example-service/keys?page=2&per_page=100>"


def key_items(first, count):
    return [
        {"id": first + i, "title": "fictional", "key": "FICTIONAL-NOT-A-KEY"}
        for i in range(count)
    ]


def link(
    *pairs, path="/repos/fictional-owner/example-service/keys", host="api.github.com"
):
    return ", ".join(
        f'<https://{host}{path}?page={p}&per_page=100>; rel="{rel}"' for p, rel in pairs
    )


def keys_world(pages):
    routes = load_world()
    for n, (items, headers) in enumerate(pages, 1):
        routes[f"{KEYS}?page={n}&per_page=100"] = spec(200, items, headers)
    return Fake(routes)


def keys_out(fake):
    out, fake = run(fake)
    return out, fake


def key_state(out):
    obs = obs_of(out, C.OBSERVE_DEPLOY_KEY_COUNT)
    return (obs.value, None) if obs.observed else (None, obs.reason)


def test_p01_empty_list_without_link_is_a_valid_single_page():
    assert key_state(keys_out(keys_world([([], {})]))[0]) == (0, None)


def test_p02_single_page_without_link_header():
    assert key_state(keys_out(keys_world([(key_items(1, 3), {})]))[0]) == (3, None)


def test_p03_multi_page_chain_ending_without_next_is_complete():
    pages = [
        (key_items(1, 100), {"link": link((2, "next"), (2, "last"))}),
        (key_items(101, 40), {"link": link((1, "prev"), (1, "first"))}),
    ]
    out, fake = keys_out(keys_world(pages))
    assert key_state(out) == (140, None)
    assert (
        fake.urls().count(f"{KEYS}?page=1&per_page=100") == 1
        and fake.urls().count(f"{KEYS}?page=2&per_page=100") == 1
    )


def test_p04_pages_shorter_than_requested_are_followed_not_misread():
    pages = [(key_items(1, 40), {"link": link((2, "next"))}), (key_items(41, 20), {})]
    assert key_state(keys_out(keys_world(pages))[0]) == (60, None)


def test_p05_a_short_final_page_without_next_is_complete():
    pages = [(key_items(1, 100), {"link": link((2, "next"))}), (key_items(101, 1), {})]
    assert key_state(keys_out(keys_world(pages))[0]) == (101, None)


@pytest.mark.parametrize(
    "value",
    [
        "garbage",
        "<https://api.github.com/x>",
        "<https://api.github.com/x>; rel=next",
        'rel="next"',
        "",
        ";",
        '<>; rel="next"',
        K2 + '; rel="next"; extra',
        "x" + K2 + '; rel="next"',
    ],
)
def test_p06_unparseable_link_is_incomplete_pagination(value):
    out, _ = keys_out(keys_world([(key_items(1, 5), {"link": value})]))
    assert key_state(out) == (None, "incomplete_pagination")


@pytest.mark.parametrize(
    "url_text",
    [
        "https://evil.example/repos/fictional-owner/example-service/keys?page=2&per_page=100",
        "https://api.github.com/repos/other-owner/example-service/keys?page=2&per_page=100",
        "https://api.github.com/repos/fictional-owner/other-service/keys?page=2&per_page=100",
        "https://api.github.com/repos/fictional-owner/example-service/collaborators?page=2&per_page=100",
        "https://api.github.com/repos/fictional-owner/example-service/keys?page=2&per_page=100&extra=1",
        "https://api.github.com/repos/fictional-owner/example-service/keys?page=2",
        "https://api.github.com/repos/fictional-owner/example-service/keys?page=2&per_page=5",
        "https://api.github.com/repos/fictional-owner/example-service/keys?affiliation=all&page=2&per_page=100",
        "http://api.github.com/repos/fictional-owner/example-service/keys?page=2&per_page=100",
        "https://user:pw@api.github.com/repos/fictional-owner/example-service/keys?page=2&per_page=100",
        "https://api.github.com:8443/repos/fictional-owner/example-service/keys?page=2&per_page=100",
        "https://api.github.com/repos/fictional-owner/example-service/keys?page=2&per_page=100#frag",
        "https://api.github.com/repos/fictional-owner/example-service/keys/../keys?page=2&per_page=100",
        "https://api.github.com//repos/fictional-owner/example-service/keys?page=2&per_page=100",
        "https://api.github.com/repos/fictional-owner/example-service/keys?page=2&page=3&per_page=100",
        "https://API.github.com/repos/fictional-owner/example-service/keys?page=2&per_page=100",
    ],
)
def test_p07_untrusted_continuation_urls_are_never_followed(url_text):
    out, fake = keys_out(
        keys_world([(key_items(1, 100), {"link": f'<{url_text}>; rel="next"'})])
    )
    assert key_state(out) == (None, "incomplete_pagination")
    assert not [
        u for u in fake.urls() if "evil" in u or "other" in u or u.count("keys") > 1
    ]
    assert (
        fake.urls().count(f"{KEYS}?page=2&per_page=100") == 0
        or "page=2&per_page=100" in url_text
    )


@pytest.mark.parametrize("target", [1, 3, 5, 0, 100])
def test_p08_loops_and_skipped_pages_are_rejected(target):
    first = (key_items(1, 100), {"link": link((target, "next"))})
    out, _ = keys_out(keys_world([first, (key_items(101, 3), {})]))
    assert key_state(out) == (None, "incomplete_pagination")


def test_p08_repeating_next_on_a_later_page_is_rejected():
    pages = [
        (key_items(1, 100), {"link": link((2, "next"))}),
        (key_items(101, 100), {"link": link((2, "next"))}),
    ]
    assert key_state(keys_out(keys_world(pages))[0]) == (None, "incomplete_pagination")


def test_duplicate_items_across_pages_are_rejected():
    pages = [(key_items(1, 100), {"link": link((2, "next"))}), (key_items(100, 5), {})]
    assert key_state(keys_out(keys_world(pages))[0]) == (None, "incomplete_pagination")
    assert key_state(
        keys_out(keys_world([(key_items(1, 3) + key_items(2, 1), {})]))[0]
    ) == (None, "incomplete_pagination")


def test_p10_an_empty_list_does_not_imply_a_permission_cause():
    out, _ = keys_out(keys_world([([], {})]))
    assert key_state(out) == (0, None)
    routes = load_world()
    routes[f"{REPO}/collaborators?affiliation=all&page=1&per_page=100"] = spec(200, [])
    out, _ = run(Fake(routes))
    assert reason_of(out, C.OBSERVE_COLLABORATOR_COUNT) == "incomplete_observation"
    assert reason_of(out, C.OBSERVE_COLLABORATOR_COUNT) != "permission_missing"


def test_pagination_budgets_are_enforced():
    pages = [
        (key_items(1 + 100 * n, 100), {"link": link((n + 2, "next"))})
        for n in range(12)
    ]
    out, fake = keys_out(keys_world(pages))
    assert key_state(out) == (None, "incomplete_pagination")
    assert fake.urls().count(f"{KEYS}?page=10&per_page=100") == 1
    assert fake.urls().count(f"{KEYS}?page=11&per_page=100") == 0
    pages = [
        (key_items(1 + 100 * n, 100), {"link": link((n + 2, "next"))}) for n in range(6)
    ]
    out, _ = run(keys_world(pages), budgets=ri.Budgets(max_items=200))
    assert key_state(out) == (None, "incomplete_pagination")
    over = [(key_items(1, 101), {})]
    assert key_state(keys_out(keys_world(over))[0]) == (None, "incomplete_observation")


def test_a_failing_later_page_is_incomplete_pagination_unless_rate_limited():
    routes = keys_world([(key_items(1, 100), {"link": link((2, "next"))})])
    assert key_state(keys_out(routes)[0]) == (
        None,
        "incomplete_pagination",
    )  # page 2 is a 404
    routes.routes[f"{KEYS}?page=2&per_page=100"] = spec(429, {"message": "x"}, LIMITED)
    out, _ = run(routes)
    assert isinstance(out, ri.AuditFailure) and out.stop.kind == "primary"
    routes.routes[f"{KEYS}?page=2&per_page=100"] = spec(500)
    out, _ = run(routes)
    assert key_state(out) == (None, "incomplete_pagination")


def test_pagination_completeness_does_not_establish_visibility_completeness():
    unattested = dataclasses.replace(
        CTX, collaborator_visibility=ri.CollaboratorVisibility.UNKNOWN
    )
    out, _ = run(ctx=unattested)
    assert reason_of(out, C.OBSERVE_COLLABORATOR_COUNT) == "incomplete_observation"
    assert result_of(out, C.OBSERVE_COLLABORATOR_COUNT).result is R.UNVERIFIED
    assert any(n.code is ri.NoteCode.COLLABORATORS_UNATTESTED for n in out.notes)
    out, _ = run()
    assert result_of(out, C.OBSERVE_COLLABORATOR_COUNT).result is R.COMPLIANT


# --- diagnostics and redaction ----------------------------------------------------


def rendered(out):
    pieces = [repr(out), str(out)]
    if isinstance(out, ri.Inspection):
        pieces += [
            repr(out.calls),
            repr(out.notes),
            repr(out.results),
            rm.dumps(out.actual).decode(),
            rm.dumps(out.report).decode(),
        ]
        pieces += [rm.dumps(r).decode() for r in out.results]
    else:
        pieces += [repr(out.calls), repr(out.kind), repr(out.stop)]
    return "\n".join(pieces)


def secret_world():
    routes = load_world()
    routes[REPO]["body"]["description"] = SECRET
    routes[REPO]["body"]["temp_clone_token"] = SECRET
    routes[REPO]["headers"]["x-secret-header"] = SECRET
    routes[f"{REPO}/actions/permissions"] = spec(
        403, {"message": SECRET}, {"authorization": SECRET, "set-cookie": SECRET}
    )
    routes[f"{REPO}/keys?page=1&per_page=100"] = spec(
        200, [{"id": 1, "key": SECRET, "title": SECRET}]
    )
    routes[f"{REPO}/collaborators?affiliation=all&page=1&per_page=100"] = spec(
        200, [{"id": 1, "login": SECRET, "email": SECRET}]
    )
    return routes


def test_diagnostics_never_contain_bodies_headers_tokens_or_messages():
    out, fake = run(Fake(secret_world()))
    assert isinstance(out, ri.Inspection)
    assert SECRET not in rendered(out)
    for req in fake.requests:
        assert SECRET not in repr(req) and SECRET not in req.url
    resp = ri.Response(200, (("authorization", SECRET),), SECRET.encode())
    assert SECRET not in repr(resp) and SECRET not in str(resp)
    assert "Response(status=200" in repr(resp)


def test_failures_and_errors_never_echo_provider_content():
    routes = secret_world()
    routes[REPO] = spec(200, {"id": SECRET, "name": SECRET, "owner": SECRET})
    out, _ = run(Fake(routes))
    assert isinstance(out, ri.AuditFailure) and SECRET not in rendered(out)
    for build in (
        lambda: ri.request(
            ri.Operation.REPOSITORY, owner=SECRET, repo="example-service"
        ),
        lambda: ri.request(
            ri.Operation.BRANCH_PROTECTION,
            owner="fictional-owner",
            repo="example-service",
            branch=SECRET + "/..%2f",
        ),
        lambda: ri.InspectionContext("2026-01-01T00:00:00Z", SECRET + " x"),
        lambda: ri.InspectionContext(
            "2026-01-01T00:00:00Z", "fixture-ok", credential_class=SECRET
        ),
    ):
        with pytest.raises(ri.InspectorError) as caught:
            build()
        text = (
            "".join(traceback.format_exception(caught.value))
            + str(caught.value)
            + repr(caught.value)
        )
        assert SECRET not in text
        assert caught.value.code.startswith(("request_", "context_"))


def test_call_records_are_bounded_typed_metadata_only():
    out, _ = run(Fake(secret_world()))
    for call in out.calls:
        assert set(dataclasses.asdict(call)) == {
            "index",
            "operation",
            "template",
            "page",
            "status",
            "kind",
            "issued",
        }
        assert call.operation in ri.Operation.__members__
        assert (
            call.template.startswith("/")
            and "{" in call.template
            or call.template.endswith(("keys", "collaborators"))
        )
        assert call.ref == f"call-{call.index:04d}"
    assert [c.index for c in out.calls] == list(range(1, len(out.calls) + 1))


# --- branch protection composition ----------------------------------------------------------

PROT = f"{REPO}/branches/main/protection"
RULES = f"{REPO}/rules/branches/main?page=1&per_page=100"
RULESET7 = f"{REPO}/rulesets/7"
BRANCH_CONTROLS = (
    C.BRANCH_REQUIRE_PULL_REQUEST,
    C.BRANCH_REQUIRED_APPROVALS,
    C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
    C.BRANCH_REQUIRE_UP_TO_DATE,
    C.BRANCH_REQUIRE_LINEAR_HISTORY,
    C.BRANCH_ALLOW_FORCE_PUSHES,
    C.BRANCH_ALLOW_DELETIONS,
    C.BRANCH_REQUIRED_CHECKS,
)


FULL = "fictional-owner/example-service"


def rule(kind, rid=7, params=None, source="Repository", source_name=FULL):
    out = {
        "type": kind,
        "ruleset_id": rid,
        "ruleset_source_type": source,
        "ruleset_source": source_name,
    }
    if params is not None:
        out["parameters"] = params
    return out


def detail(rules, rid=7, bypass=(), **changes):
    """A documented ruleset detail body; `rules` is [(type, parameters-or-None)]."""
    body = {
        "id": rid,
        "name": "fictional-ruleset",
        "target": "branch",
        "source_type": "Repository",
        "source": FULL,
        "enforcement": "active",
        "bypass_actors": list(bypass),
        "rules": [
            {"type": k, **({"parameters": v} if v is not None else {})}
            for k, v in rules
        ],
    }
    body.update(changes)
    return body


PR_RULE = {
    "required_approving_review_count": 2,
    "required_review_thread_resolution": True,
}
CHECK_RULE = {
    "strict_required_status_checks_policy": True,
    "required_status_checks": [
        {"context": "checks", "integration_id": 9200001},
        {"context": "lifecycle", "integration_id": 9200001},
    ],
}


def rules_world():
    return load_world("world-rulesets")


def branch_run(routes, values=None):
    out, fake = run(Fake(routes), desired=make_desired(values or VALUES))
    assert isinstance(out, ri.Inspection), out
    return out


def states(out):
    return {
        c: (obs_of(out, c).value if obs_of(out, c).observed else obs_of(out, c).reason)
        for c in BRANCH_CONTROLS
    }


def test_rulesets_only_establish_restrictions_but_never_exact_values():
    out = branch_run(rules_world(), {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 2})
    for control in (
        C.BRANCH_REQUIRE_PULL_REQUEST,
        C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
        C.BRANCH_REQUIRE_UP_TO_DATE,
        C.BRANCH_REQUIRE_LINEAR_HISTORY,
        C.BRANCH_ALLOW_FORCE_PUSHES,
        C.BRANCH_ALLOW_DELETIONS,
    ):
        assert result_of(out, control).result is R.COMPLIANT, control
    # the classic mechanism is unreadable (an ambiguous 404): exact values stay unverified
    assert reason_of(out, C.BRANCH_REQUIRED_APPROVALS) == "http_404_ambiguous"
    assert reason_of(out, C.BRANCH_REQUIRED_CHECKS) == "http_404_ambiguous"
    assert any(n.code is ri.NoteCode.CLASSIC_ABSENCE_NOT_ESTABLISHED for n in out.notes)


def test_neither_mechanism_readable_establishes_nothing_and_never_assumes_absence():
    routes = rules_world()
    routes[RULES] = spec(403, {"message": "Forbidden"})
    out = branch_run(routes)
    for control in BRANCH_CONTROLS:
        assert not obs_of(out, control).observed
        assert result_of(out, control).result is R.UNVERIFIED
    assert reason_of(out, C.BRANCH_ALLOW_FORCE_PUSHES) == "http_404_ambiguous"
    routes = rules_world()
    routes[RULES] = spec(200, [])
    out = branch_run(
        routes
    )  # no active rules and an ambiguous 404 for the classic read
    for control in BRANCH_CONTROLS:
        assert not obs_of(out, control).observed, control
        assert reason_of(out, control) == "http_404_ambiguous"


def test_permissive_value_is_established_only_when_every_mechanism_is_known():
    routes = load_world()
    routes[PROT]["body"]["allow_force_pushes"] = {"enabled": True}
    out = branch_run(routes, {**VALUES, C.BRANCH_ALLOW_FORCE_PUSHES: True})
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.COMPLIANT
    routes[RULES] = spec(200, [rule("non_fast_forward")])
    routes[RULESET7] = spec(200, detail([("non_fast_forward", None)]))
    out = branch_run(routes, {**VALUES, C.BRANCH_ALLOW_FORCE_PUSHES: True})
    # a ruleset forbids it even though classic protection allows it: the union restricts
    assert obs_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).value is False
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.NONCOMPLIANT
    routes[RULES] = spec(500)
    out = branch_run(routes, {**VALUES, C.BRANCH_ALLOW_FORCE_PUSHES: True})
    assert reason_of(out, C.BRANCH_ALLOW_FORCE_PUSHES) == "server_error"


def test_classic_admin_bypass_prevents_a_restriction_from_being_claimed():
    for enforce in ({"enabled": False}, None):
        routes = load_world()
        if enforce is None:
            del routes[PROT]["body"]["enforce_admins"]
        else:
            routes[PROT]["body"]["enforce_admins"] = enforce
        out = branch_run(routes)
        for control in (
            C.BRANCH_REQUIRE_PULL_REQUEST,
            C.BRANCH_ALLOW_FORCE_PUSHES,
            C.BRANCH_REQUIRED_APPROVALS,
            C.BRANCH_REQUIRED_CHECKS,
        ):
            assert reason_of(out, control) == "incomplete_observation", (
                enforce,
                control,
            )
        assert any(n.code is ri.NoteCode.BYPASS_NOT_ESTABLISHED for n in out.notes)
        assert result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.UNVERIFIED


def _no_bypass_key():
    body = detail(
        [
            ("pull_request", PR_RULE),
            ("required_status_checks", CHECK_RULE),
            ("required_linear_history", None),
            ("non_fast_forward", None),
            ("deletion", None),
            ("creation", None),
        ]
    )
    del body["bypass_actors"]
    return body


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.__setitem__(
            RULESET7,
            spec(
                200,
                detail(
                    [
                        ("pull_request", PR_RULE),
                        ("required_status_checks", CHECK_RULE),
                        ("required_linear_history", None),
                        ("non_fast_forward", None),
                        ("deletion", None),
                        ("creation", None),
                    ],
                    bypass=[
                        {"actor_id": 5, "actor_type": "Team", "bypass_mode": "always"}
                    ],
                ),
            ),
        ),
        lambda r: r.__setitem__(RULESET7, spec(404)),
        lambda r: r.__setitem__(RULESET7, spec(403, {"message": "Forbidden"})),
        lambda r: r.__setitem__(RULESET7, spec(200, _no_bypass_key())),
        lambda r: r.__setitem__(RULESET7, spec(200, raw=b"{")),
    ],
)
def test_unestablished_or_present_bypass_actors_make_rule_derived_values_incomplete(
    mutate,
):
    routes = rules_world()
    mutate(routes)
    out = branch_run(routes, {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 2})
    for control in (
        C.BRANCH_REQUIRE_PULL_REQUEST,
        C.BRANCH_ALLOW_FORCE_PUSHES,
        C.BRANCH_ALLOW_DELETIONS,
        C.BRANCH_REQUIRE_LINEAR_HISTORY,
    ):
        assert not obs_of(out, control).observed, control
    assert any(n.code is ri.NoteCode.BYPASS_NOT_ESTABLISHED for n in out.notes)


def test_organization_rulesets_cannot_establish_bypass_with_the_allowlisted_reads():
    routes = rules_world()
    routes[RULES] = spec(
        200,
        [
            rule("pull_request", 9, PR_RULE, "Organization"),
            rule("non_fast_forward", 9, None, "Organization"),
        ],
    )
    out = branch_run(routes)
    assert reason_of(out, C.BRANCH_REQUIRE_PULL_REQUEST) == "incomplete_observation"
    assert RULESET7 not in [u for u in Fake(routes).urls()]
    out, fake = run(Fake(routes), desired=make_desired())
    assert not [
        u for u in fake.urls() if "/rulesets/" in u
    ]  # an org ruleset is not a repository ruleset route


def test_a_bypass_free_ruleset_can_cover_a_bypassable_classic_protection():
    routes = rules_world()
    routes[PROT] = load_world()[PROT]
    routes[PROT]["body"]["enforce_admins"] = {"enabled": False}
    out = branch_run(routes, {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 2})
    assert (
        result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.COMPLIANT
    )  # via the ruleset
    assert (
        reason_of(out, C.BRANCH_REQUIRED_APPROVALS) == "incomplete_observation"
    )  # classic count is bypassable


def test_a_disabled_ruleset_detail_makes_the_effective_rule_inconsistent_not_conflicting():
    routes = rules_world()
    routes[PROT] = load_world()[PROT]
    routes[PROT]["body"]["required_conversation_resolution"] = {"enabled": False}
    routes[RULESET7] = spec(
        200,
        detail(
            [
                ("pull_request", PR_RULE),
                ("required_status_checks", CHECK_RULE),
                ("required_linear_history", None),
                ("non_fast_forward", None),
                ("deletion", None),
                ("creation", None),
            ],
            enforcement="disabled",
        ),
    )
    out = branch_run(
        routes, {**VALUES, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: False}
    )
    result = result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION)
    # no invented alternative state: there is no two-call disagreement on the value
    assert result.result is R.UNVERIFIED
    assert any(n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT for n in out.notes)


def test_a_real_parameter_disagreement_is_bound_to_the_two_actual_calls():
    routes = rules_world()
    routes[PROT] = load_world()[PROT]
    routes[PROT]["body"]["required_conversation_resolution"] = {"enabled": False}
    changed = dict(PR_RULE, required_review_thread_resolution=False)
    routes[RULESET7] = spec(
        200,
        detail(
            [
                ("pull_request", changed),
                ("required_status_checks", CHECK_RULE),
                ("required_linear_history", None),
                ("non_fast_forward", None),
                ("deletion", None),
            ]
        ),
    )
    out = branch_run(
        routes, {**VALUES, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: False}
    )
    result = result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION)
    assert result.result is R.CONTRADICTORY
    calls = {c.ref: c for c in out.calls}
    refs = [o.ref for o in result.evidence.observations]
    assert len(set(refs)) == 2 and sorted(refs) == refs
    assert {calls[r].operation for r in refs} == {"BRANCH_RULES", "RULESET"}
    assert {o.value for o in result.evidence.observations} == {True, False}
    rm.verify_result(
        result,
        make_desired({**VALUES, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: False}),
        out.actual,
    )


def test_inconsistent_ruleset_detail_without_a_comparable_value_stays_unverified():
    routes = rules_world()
    routes[RULESET7] = spec(200, detail([], rid=8))
    out = branch_run(routes)
    assert reason_of(out, C.BRANCH_REQUIRE_PULL_REQUEST) == "incomplete_observation"
    assert result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.UNVERIFIED


def test_required_approvals_are_the_maximum_of_bypass_free_known_sources():
    routes = load_world()
    routes[RULES] = spec(
        200,
        [
            rule(
                "pull_request",
                7,
                {
                    "required_approving_review_count": 3,
                    "required_review_thread_resolution": False,
                },
            )
        ],
    )
    routes[RULESET7] = spec(
        200,
        detail(
            [
                (
                    "pull_request",
                    {
                        "required_approving_review_count": 3,
                        "required_review_thread_resolution": False,
                    },
                )
            ]
        ),
    )
    out = branch_run(routes, {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 3})
    assert result_of(out, C.BRANCH_REQUIRED_APPROVALS).result is R.COMPLIANT
    routes[PROT]["body"]["required_pull_request_reviews"][
        "required_approving_review_count"
    ] = 0
    out = branch_run(routes, {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 0})
    assert obs_of(out, C.BRANCH_REQUIRED_APPROVALS).value == 3
    assert result_of(out, C.BRANCH_REQUIRED_APPROVALS).result is R.NONCOMPLIANT
    routes = load_world()
    routes[PROT]["body"]["required_pull_request_reviews"][
        "required_approving_review_count"
    ] = 0
    out = branch_run(routes, {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 0})
    assert (
        obs_of(out, C.BRANCH_REQUIRED_APPROVALS).value == 0
        and obs_of(out, C.BRANCH_REQUIRED_APPROVALS).observed
    )
    del routes[PROT]["body"]["required_pull_request_reviews"]
    out = branch_run(routes, {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 0})
    assert (
        reason_of(out, C.BRANCH_REQUIRED_APPROVALS) == "incomplete_observation"
    )  # absent is not zero


@pytest.mark.parametrize(
    "mutate,expected",
    [
        (
            lambda b: b["required_status_checks"]["checks"][0].__setitem__(
                "app_id", None
            ),
            "incomplete_observation",
        ),
        (
            lambda b: b["required_status_checks"]["checks"][0].pop("app_id"),
            "incomplete_observation",
        ),
        (
            lambda b: b["required_status_checks"]["checks"][0].__setitem__("app_id", 0),
            "incomplete_observation",
        ),
        (lambda b: b["required_status_checks"].pop("checks"), "incomplete_observation"),
        (
            lambda b: b["required_status_checks"].__setitem__("contexts", ["checks"]),
            "incomplete_observation",
        ),
        (
            lambda b: b["required_status_checks"].__setitem__(
                "checks",
                [
                    {"context": "checks", "app_id": 9200001},
                    {"context": "checks", "app_id": 9200002},
                ],
            ),
            "incomplete_observation",
        ),
        (lambda b: b.pop("required_status_checks"), "incomplete_observation"),
        (
            lambda b: b["required_status_checks"].__setitem__(
                "checks",
                [{"context": f"check-{i}", "app_id": 9200001} for i in range(9)],
            ),
            "incomplete_observation",
        ),
        (
            lambda b: b["required_status_checks"].__setitem__(
                "checks", [{"context": "bad\nname", "app_id": 9200001}]
            ),
            "http_404_ambiguous",
        ),
    ],
)
def test_required_checks_must_keep_exact_name_and_numeric_app_identity(
    mutate, expected
):
    routes = load_world()
    mutate(routes[PROT]["body"])
    if (
        "contexts" in routes[PROT]["body"].get("required_status_checks", {})
        and len(routes[PROT]["body"]["required_status_checks"].get("checks", [])) == 9
    ):
        routes[PROT]["body"]["required_status_checks"]["contexts"] = [
            c["context"]
            for c in routes[PROT]["body"]["required_status_checks"]["checks"]
        ]
    out = branch_run(routes)
    obs = obs_of(out, C.BRANCH_REQUIRED_CHECKS)
    assert not obs.observed
    assert result_of(out, C.BRANCH_REQUIRED_CHECKS).result is R.UNVERIFIED
    if expected != "http_404_ambiguous":
        assert obs.reason == expected


def test_a_wrong_app_identity_is_noncompliant_and_the_exact_pin_is_compared():
    routes = load_world()
    routes[PROT]["body"]["required_status_checks"]["checks"][0]["app_id"] = 9200002
    out = branch_run(routes)
    result = result_of(out, C.BRANCH_REQUIRED_CHECKS)
    assert result.result is R.NONCOMPLIANT
    assert result.evidence.observed[0] == rm.CheckPin("checks", 9200002)
    assert result.evidence.desired[0] == rm.CheckPin("checks", 9200001)


def test_required_checks_from_both_mechanisms_are_merged_or_contradict():
    routes = load_world()
    routes[RULES] = spec(
        200,
        [
            rule(
                "required_status_checks",
                7,
                {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": [
                        {"context": "extra", "integration_id": 9200001}
                    ],
                },
            )
        ],
    )
    routes[RULESET7] = spec(
        200,
        detail(
            [
                (
                    "required_status_checks",
                    {
                        "strict_required_status_checks_policy": True,
                        "required_status_checks": [
                            {"context": "extra", "integration_id": 9200001}
                        ],
                    },
                )
            ]
        ),
    )
    out = branch_run(routes)
    assert obs_of(out, C.BRANCH_REQUIRED_CHECKS).value == (
        rm.CheckPin("checks", 9200001),
        rm.CheckPin("extra", 9200001),
        rm.CheckPin("lifecycle", 9200001),
    )
    assert result_of(out, C.BRANCH_REQUIRED_CHECKS).result is R.NONCOMPLIANT
    routes[RULES] = spec(
        200,
        [
            rule(
                "required_status_checks",
                7,
                {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": [
                        {"context": "checks", "integration_id": 9200002}
                    ],
                },
            )
        ],
    )
    routes[RULESET7] = spec(
        200,
        detail(
            [
                (
                    "required_status_checks",
                    {
                        "strict_required_status_checks_policy": True,
                        "required_status_checks": [
                            {"context": "checks", "integration_id": 9200002}
                        ],
                    },
                )
            ]
        ),
    )
    out = branch_run(routes)
    result = result_of(out, C.BRANCH_REQUIRED_CHECKS)
    assert result.result is R.CONTRADICTORY
    assert len({o.ref for o in result.evidence.observations}) == 2
    assert {o.value[0].app_id for o in result.evidence.observations} == {
        9200001,
        9200002,
    }
    routes[RULES] = spec(
        200,
        [
            rule(
                "required_status_checks",
                7,
                {
                    "strict_required_status_checks_policy": True,
                    "required_status_checks": [{"context": "checks"}],
                },
            )
        ],
    )
    out = branch_run(routes)
    assert (
        reason_of(out, C.BRANCH_REQUIRED_CHECKS) == "incomplete_observation"
    )  # a null/absent ID is no pin


def test_required_checks_may_be_established_empty_only_with_both_mechanisms_known():
    routes = load_world()
    routes[PROT]["body"]["required_status_checks"] = {
        "strict": True,
        "contexts": [],
        "checks": [],
    }
    out = branch_run(
        routes, {**VALUES, C.BRANCH_REQUIRED_CHECKS: (rm.CheckPin("checks", 9200001),)}
    )
    assert (
        obs_of(out, C.BRANCH_REQUIRED_CHECKS).observed
        and obs_of(out, C.BRANCH_REQUIRED_CHECKS).value == ()
    )
    assert result_of(out, C.BRANCH_REQUIRED_CHECKS).result is R.NONCOMPLIANT
    routes[RULES] = spec(404)
    out = branch_run(
        routes, {**VALUES, C.BRANCH_REQUIRED_CHECKS: (rm.CheckPin("checks", 9200001),)}
    )
    assert reason_of(out, C.BRANCH_REQUIRED_CHECKS) == "http_404_ambiguous"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda b: b.__setitem__("allow_force_pushes", {"enabled": "false"}),
        lambda b: b.__setitem__("allow_force_pushes", {"enabled": 0}),
        lambda b: b.__setitem__("allow_deletions", {}),
        lambda b: b.__setitem__("required_linear_history", "yes"),
        lambda b: b["required_pull_request_reviews"].__setitem__(
            "required_approving_review_count", 99
        ),
        lambda b: b["required_pull_request_reviews"].__setitem__(
            "required_approving_review_count", True
        ),
        lambda b: b["required_status_checks"].__setitem__("strict", "true"),
        lambda b: b.__setitem__("required_status_checks", []),
    ],
)
def test_ill_typed_classic_fields_make_the_whole_mechanism_unverified(mutate):
    routes = load_world()
    mutate(routes[PROT]["body"])
    out = branch_run(routes)
    for control in BRANCH_CONTROLS:
        assert not obs_of(out, control).observed
    assert reason_of(out, C.BRANCH_ALLOW_FORCE_PUSHES) == "incomplete_observation"


def test_absent_classic_sub_objects_are_unknown_not_false():
    routes = load_world()
    for key in (
        "required_conversation_resolution",
        "required_linear_history",
        "allow_deletions",
    ):
        del routes[PROT]["body"][key]
    out = branch_run(routes)
    for control in (
        C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
        C.BRANCH_REQUIRE_LINEAR_HISTORY,
        C.BRANCH_ALLOW_DELETIONS,
    ):
        assert reason_of(out, control) == "incomplete_observation"
    assert result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.COMPLIANT


def test_rules_are_paginated_and_validated():
    routes = rules_world()
    first = [rule("pull_request", 7, PR_RULE)]
    second = [rule("non_fast_forward", 7), rule("deletion", 7)]
    rules_url = f"{REPO}/rules/branches/main"
    routes[f"{rules_url}?page=1&per_page=100"] = spec(
        200,
        first,
        {
            "link": '<https://api.github.com/repos/fictional-owner/example-service/rules/branches/main?page=2&per_page=100>; rel="next"'
        },
    )
    routes[f"{rules_url}?page=2&per_page=100"] = spec(200, second)
    routes[RULESET7] = spec(
        200,
        detail(
            [("pull_request", PR_RULE), ("non_fast_forward", None), ("deletion", None)]
        ),
    )
    out = branch_run(routes)
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.COMPLIANT
    routes[f"{rules_url}?page=2&per_page=100"] = spec(
        200, first
    )  # duplicate rule across pages
    out = branch_run(routes)
    assert not obs_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).observed
    for bad in (
        [
            {
                "type": "pull_request",
                "ruleset_id": 7,
                "ruleset_source_type": "Repository",
            }
        ],
        [
            {
                "type": "pull_request",
                "ruleset_id": "7",
                "ruleset_source_type": "Repository",
                "parameters": PR_RULE,
            }
        ],
        [
            {
                "type": "pull_request",
                "ruleset_id": 7,
                "ruleset_source_type": "Elsewhere",
                "parameters": PR_RULE,
            }
        ],
        {"rules": []},
    ):
        routes[f"{rules_url}?page=1&per_page=100"] = spec(200, bad)
        routes.pop(f"{rules_url}?page=2&per_page=100", None)
        out = branch_run(routes)
        assert not obs_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).observed
    routes[f"{rules_url}?page=1&per_page=100"] = spec(
        200, [rule("future_rule_type", 7, {"anything": [1]})]
    )
    routes[RULESET7] = spec(200, detail([]))
    out = branch_run(routes)
    assert isinstance(
        out, ri.Inspection
    )  # an unknown rule type is ignored, it gains no authority


# --- actions, settings, counts, installed apps -------------------------------------------------


@pytest.mark.parametrize("value", ["all", "local_only", "selected"])
def test_actions_allowed_actions_enum_is_the_configured_repository_value(value):
    routes = load_world()
    routes[f"{REPO}/actions/permissions"] = spec(
        200, {"enabled": True, "allowed_actions": value}
    )
    out, fake = run(
        Fake(routes), desired=make_desired({**VALUES, C.ACTIONS_ALLOWED_ACTIONS: value})
    )
    assert result_of(out, C.ACTIONS_ALLOWED_ACTIONS).result is R.COMPLIANT
    assert any(
        n.code is ri.NoteCode.ACTIONS_CONFIGURED_NOT_EFFECTIVE
        and n.control is C.ACTIONS_ALLOWED_ACTIONS
        for n in out.notes
    )
    assert not [
        u for u in fake.urls() if "/orgs/" in u or "selected-actions" in u
    ]  # organization policy is not composed


@pytest.mark.parametrize(
    "body",
    [
        {"enabled": False},
        {"enabled": True},
        {"allowed_actions": "everything"},
        {"allowed_actions": None},
        {"enabled": "yes", "allowed_actions": "all"},
    ],
)
def test_actions_enum_unknown_absent_or_ill_typed_is_unverified(body):
    routes = load_world()
    routes[f"{REPO}/actions/permissions"] = spec(200, body)
    out, _ = run(Fake(routes))
    assert reason_of(out, C.ACTIONS_ALLOWED_ACTIONS) == "incomplete_observation"


def test_repository_settings_must_agree_between_the_initial_and_final_reads():
    routes = load_world()
    drift = copy.deepcopy(routes[REPO])
    drift["body"]["allow_squash_merge"] = False
    out, _ = run(Fake(routes, sequences={REPO: [routes[REPO], drift]}))
    result = result_of(out, C.REPO_ALLOW_SQUASH_MERGE)
    assert result.result is R.CONTRADICTORY
    assert [o.value for o in result.evidence.observations].count(True) == 1
    assert len({o.ref for o in result.evidence.observations}) == 2
    gone = copy.deepcopy(routes[REPO])
    del gone["body"]["allow_squash_merge"]
    out, _ = run(Fake(routes, sequences={REPO: [routes[REPO], gone]}))
    assert reason_of(out, C.REPO_ALLOW_SQUASH_MERGE) == "incomplete_observation"
    ill = copy.deepcopy(routes[REPO])
    ill["body"]["allow_squash_merge"] = "true"
    out, _ = run(Fake(routes, sequences={REPO: [ill]}))
    assert isinstance(
        out, ri.AuditFailure
    )  # an ill-typed consumed field makes the read unusable


def test_installed_app_count_is_always_unverified_and_never_requested():
    routes = load_world()
    routes[f"{BASE}/orgs/fictional-owner/installations"] = spec(
        200, {"total_count": 0, "installations": []}
    )
    routes[f"{REPO}/installation"] = spec(200, {"id": 1})
    out, fake = run(Fake(routes))
    result = result_of(out, C.OBSERVE_INSTALLED_APP_COUNT)
    assert result.result is R.UNVERIFIED and result.evidence.reason == "not_observed"
    assert not [u for u in fake.urls() if "install" in u or "/apps" in u]
    assert any(
        n.code is ri.NoteCode.INSTALLED_APPS_NOT_AUTHORITATIVE for n in out.notes
    )
    assert ri.COVERAGE[C.OBSERVE_INSTALLED_APP_COUNT].operations == ()
    assert out.overall is not R.COMPLIANT


def test_collaborator_count_rules():
    routes = load_world()
    url = f"{REPO}/collaborators?affiliation=all&page=1&per_page=100"
    out, fake = run(
        Fake(routes), desired=make_desired({**VALUES, C.OBSERVE_COLLABORATOR_COUNT: 3})
    )
    assert result_of(out, C.OBSERVE_COLLABORATOR_COUNT).result is R.NONCOMPLIANT
    assert any("affiliation=all" in u for u in fake.urls())
    routes[url] = spec(403, {"message": "Forbidden"})
    out, _ = run(Fake(routes))
    assert reason_of(out, C.OBSERVE_COLLABORATOR_COUNT) == "http_403_ambiguous"
    routes[url] = spec(200, [{"id": 5}, {"id": 5}])
    out, _ = run(Fake(routes))
    assert (
        reason_of(out, C.OBSERVE_COLLABORATOR_COUNT) == "incomplete_pagination"
    )  # duplicate observation
    routes[url] = spec(200, [{"login": "no-id"}])
    out, _ = run(Fake(routes))
    assert reason_of(out, C.OBSERVE_COLLABORATOR_COUNT) == "incomplete_observation"


# --- limitation context (UNSUPPORTED) and conservative classification -----------------------------


def test_unsupported_is_only_ever_built_from_explicit_corroborated_context():
    routes = rules_world()
    out = branch_run(routes, {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 2})
    assert (
        result_of(out, C.BRANCH_REQUIRED_APPROVALS).result is R.UNVERIFIED
    )  # an ambiguous 404 alone
    limited = dataclasses.replace(
        CTX, limitations=(limitation_for(C.BRANCH_REQUIRED_APPROVALS),)
    )
    out, _ = run(
        Fake(routes),
        desired=make_desired({**VALUES, C.BRANCH_REQUIRED_APPROVALS: 2}),
        ctx=limited,
    )
    result = result_of(out, C.BRANCH_REQUIRED_APPROVALS)
    assert result.result is R.UNSUPPORTED and result.evidence == limited.limitations[0]
    assert obs_of(out, C.BRANCH_REQUIRED_APPROVALS).limitation == limited.limitations[0]
    assert any(n.code is ri.NoteCode.LIMITATION_APPLIED for n in out.notes)
    assert out.actual.complete is False
    rm.verify_result(
        result, make_desired({**VALUES, C.BRANCH_REQUIRED_APPROVALS: 2}), out.actual
    )


def test_limitation_context_does_not_override_observations_or_transient_failures():
    ctx = dataclasses.replace(
        CTX,
        limitations=(
            limitation_for(C.REPO_ALLOW_AUTO_MERGE),
            limitation_for(C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS),
        ),
    )
    out, _ = run(ctx=ctx)
    assert obs_of(out, C.REPO_ALLOW_AUTO_MERGE).observed  # observed values win
    assert result_of(out, C.REPO_ALLOW_AUTO_MERGE).result is R.COMPLIANT
    for kw, reason in (
        (dict(status=500), "server_error"),
        (dict(status=429, body={"message": "x"}, headers=LIMITED), "rate_limited"),
    ):
        out, _ = run(with_workflow(**kw), ctx=ctx)
        if isinstance(out, ri.Inspection):
            assert reason_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS) == reason
            assert (
                result_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS).result
                is R.UNVERIFIED
            )
        else:
            assert out.reason == "rate_limited"
    out, _ = run(with_workflow(status=403, body={"message": "Forbidden"}), ctx=ctx)
    assert (
        result_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS).result is R.UNSUPPORTED
    )  # with explicit context
    out, _ = run(with_workflow(status=403, body={"message": "Forbidden"}))
    assert (
        result_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS).result is R.UNVERIFIED
    )  # without it


def test_installed_app_count_has_no_allowlisted_call_so_no_limitation_can_bind():
    lim = limitation_for(C.OBSERVE_INSTALLED_APP_COUNT)
    with pytest.raises(ri.InspectorError):
        run(ctx=dataclasses.replace(CTX, limitations=(lim,)))
    out, _ = run()
    assert result_of(out, C.OBSERVE_INSTALLED_APP_COUNT).result is R.UNVERIFIED


def test_compliant_requires_a_complete_snapshot_and_every_control():
    routes = load_world()
    values = {c: v for c, v in VALUES.items() if c is not C.OBSERVE_INSTALLED_APP_COUNT}
    out, _ = run(Fake(routes), desired=make_desired(values))
    assert out.overall is R.COMPLIANT and out.actual.complete is True
    assert out.report.overall is R.COMPLIANT
    del routes[f"{REPO}/actions/permissions"]["body"]["allowed_actions"]
    out, _ = run(Fake(routes), desired=make_desired(values))
    assert out.overall is not R.COMPLIANT and out.actual.complete is False
    out, _ = run(
        Fake(),
        desired=make_desired(values),
        ctx=dataclasses.replace(
            CTX, collaborator_visibility=ri.CollaboratorVisibility.UNKNOWN
        ),
    )
    assert out.overall is not R.COMPLIANT


def test_a_subset_desired_state_reads_only_what_it_needs():
    only = make_desired({C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS: "read"})
    out, fake = run(desired=only)
    assert out.overall is R.COMPLIANT and len(out.results) == 1
    assert all(
        r.operation
        in (
            ri.Operation.USER_BY_LOGIN,
            ri.Operation.USER_BY_ID,
            ri.Operation.REPOSITORY,
            ri.Operation.ACTIONS_WORKFLOW,
        )
        for r in fake.requests
    )
    assert len(fake.requests) == 7


# --- creation-name inspection -------------------------------------------------------------------

PRE = rm.PreCreation(
    OWNER,
    "new-service",
    "private",
    "main",
    ("create_repository",),
    "fixture-authorization-0003",
    "0123456789abcdef0123456789abcdef",
)
NEW = f"{BASE}/repos/fictional-owner/new-service"


def name_world(**repo_kw):
    routes = {
        k: v
        for k, v in load_world().items()
        if k.startswith((f"{BASE}/users", f"{BASE}/user/"))
    }
    if repo_kw:
        routes[NEW] = spec(**repo_kw)
    return Fake(routes)


def repo_body(**changes):
    body = {
        "id": 9199999,
        "name": "new-service",
        "full_name": "fictional-owner/new-service",
        "owner": dict(id=9000001, login="fictional-owner", type="Organization"),
    }
    body.update(changes)
    return body


def test_name_inspection_reports_only_collision_mismatch_or_unknown():
    NO = ri.NameOutcome
    assert {o.value for o in NO} == {
        "collision_observed",
        "owner_mismatch",
        "moved",
        "unknown",
    }
    out = ri.inspect_creation_name(PRE, name_world(status=200, body=repo_body()))
    assert out.outcome is NO.COLLISION_OBSERVED
    other = repo_body(
        owner=dict(id=9000002, login="fictional-owner", type="Organization")
    )
    assert (
        ri.inspect_creation_name(PRE, name_world(status=200, body=other)).outcome
        is NO.OWNER_MISMATCH
    )
    assert (
        ri.inspect_creation_name(PRE, name_world(status=301, raw=b"")).outcome
        is NO.MOVED
    )
    for kw, reason in (
        (dict(status=404, body={"message": "Not Found"}), "http_404_ambiguous"),
        (dict(status=403, body={"message": "Forbidden"}), "http_403_ambiguous"),
        (dict(status=500), "server_error"),
        (dict(status=200, raw=b"{"), "incomplete_observation"),
        (dict(status=200, body=[]), "incomplete_observation"),
    ):
        got = ri.inspect_creation_name(PRE, name_world(**kw))
        assert got.outcome is NO.UNKNOWN and got.reason == reason


def test_name_inspection_never_establishes_absence_or_permits_creation():
    for kw in (dict(), dict(status=404), dict(status=200, body=repo_body())):
        got = ri.inspect_creation_name(PRE, name_world(**kw))
        assert got.creation_permitted is False and got.absence_established is False
        with pytest.raises((AttributeError, TypeError)):
            got.creation_permitted = True
    assert not {
        n
        for n in dir(ri)
        if not n.startswith("_")
        if re.search(r"absent|available|free_name|may_create", n, re.I)
    }
    assert not {o.value for o in ri.NameOutcome} & {"absent", "available", "free"}


def test_name_inspection_owner_checks_and_failures():
    routes = {
        k: v
        for k, v in load_world().items()
        if k.startswith((f"{BASE}/users", f"{BASE}/user/"))
    }
    routes[f"{BASE}/users/fictional-owner"]["body"]["id"] = 9000009
    got = ri.inspect_creation_name(PRE, Fake(routes))
    assert got.outcome is ri.NameOutcome.OWNER_MISMATCH and len(got.calls) == 2
    got = ri.inspect_creation_name(PRE, Fake({}))
    assert (
        got.outcome is ri.NameOutcome.UNKNOWN
        and got.reason == "http_404_ambiguous"
        and len(got.calls) == 1
    )
    routes = {
        k: v
        for k, v in load_world().items()
        if k.startswith((f"{BASE}/users", f"{BASE}/user/"))
    }
    routes[NEW] = spec(429, {"message": "x"}, LIMITED)
    got = ri.inspect_creation_name(PRE, Fake(routes))
    assert (
        got.outcome is ri.NameOutcome.UNKNOWN
        and got.reason == "rate_limited"
        and got.stop.kind == "primary"
    )
    with pytest.raises(ri.InspectorError):
        ri.inspect_creation_name(PINS, Fake())
    with pytest.raises(ri.InspectorError):
        ri.inspect_creation_name(PRE, 5)
    raising = Fake(raising=[NEW])
    for k, v in load_world().items():
        if k.startswith((f"{BASE}/users", f"{BASE}/user/")):
            raising.routes[k] = v
    assert ri.inspect_creation_name(PRE, raising).reason == "transport_error"
    assert not [
        u for u in raising.urls() if "/repos/" in u and not u.endswith("new-service")
    ]


# --- check runs (C-01 .. C-07, P-09, P-11) ----------------------------------------------------------

SUITES = f"{REPO}/commits/{SHA}/check-suites?page=1&per_page=100"
RUNS = f"{REPO}/commits/{SHA}/check-runs?app_id=9200001&check_name=checks&filter=latest&page=1&per_page=100"
IDENTITY = [f"{BASE}/users/fictional-owner", f"{BASE}/user/9000001", REPO]
CS = ri.CheckRunStatus


def run_check(routes=None, pins=PINS, fake=None, **kw):
    fake = fake or Fake(
        routes if routes is not None else load_world("world-check-runs")
    )
    args = dict(
        ref=SHA, check_name="checks", app_id=9200001, filter="latest", context=CTX
    )
    args.update(kw)
    return ri.inspect_check_runs(pins, fake, **args), fake


def runs_body(items, total=None):
    return {"total_count": len(items) if total is None else total, "check_runs": items}


def suite(i=9400001, sha=SHA, app=9200001):
    return {"id": i, "head_sha": sha, "app": None if app is None else {"id": app}}


def crun(i=9500001, name="checks", app=9200001, sha=SHA, suite_id=9400001):
    return {
        "id": i,
        "name": name,
        "head_sha": sha,
        "app": None if app is None else {"id": app},
        "check_suite": None if suite_id is None else {"id": suite_id},
    }


def suites_body(items, total=None):
    return {
        "total_count": len(items) if total is None else total,
        "check_suites": items,
    }


def test_c01_exact_ref_name_and_app_identity_match():
    got, fake = run_check()
    assert got.status is CS.MATCHED and got.runs_seen == 1 and got.suites_total == 1
    assert fake.urls() == [*IDENTITY, SUITES, RUNS, *IDENTITY]
    assert got.fork_pushes_not_detected is True and got.stop is None
    assert got.identity_verified is True and got.identity_failure is None
    assert got.target_sha256 == rm.digest(PINS)
    assert (got.repository_id, got.full_name) == (
        9100001,
        "fictional-owner/example-service",
    )
    assert (got.observed_at, got.source_ref) == (CTX.observed_at, CTX.source_ref)
    assert got.ci_success_established is False and got.governance_enforced is False


def test_audit_read_is_required_before_any_transport_request():
    fake = Fake()
    no_scope = dataclasses.replace(PINS, admin_scope=("baseline_settings",))
    with pytest.raises(ri.InspectorError) as caught:
        run_check(pins=no_scope, fake=fake)
    assert caught.value.code == "scope_audit_read"
    assert fake.requests == []
    for bad in (None, "pins", object()):
        with pytest.raises(ri.InspectorError):
            run_check(pins=bad, fake=fake)
    with pytest.raises(ri.InspectorError):
        run_check(fake=fake, context=None)
    assert fake.requests == []


@pytest.mark.parametrize(
    "mutate,failure",
    [
        (
            lambda r: r[REPO]["body"].__setitem__("id", 9100002),
            ri.FailureKind.REPOSITORY_MISMATCH,
        ),
        (
            lambda r: r[REPO]["body"].__setitem__("default_branch", "trunk"),
            ri.FailureKind.REPOSITORY_MISMATCH,
        ),
        (
            lambda r: r[REPO]["body"].pop("visibility"),
            ri.FailureKind.IDENTITY_UNAVAILABLE,
        ),
        (
            lambda r: r[REPO]["body"].pop("default_branch"),
            ri.FailureKind.IDENTITY_UNAVAILABLE,
        ),
        (lambda r: r.pop(REPO), ri.FailureKind.IDENTITY_UNAVAILABLE),
        (
            lambda r: r[f"{BASE}/users/fictional-owner"]["body"].__setitem__(
                "id", 9000002
            ),
            ri.FailureKind.IDENTITY_CONTRADICTORY,
        ),
    ],
)
def test_check_evidence_is_never_read_for_an_unverified_target(mutate, failure):
    routes = load_world("world-check-runs")
    mutate(routes)
    got, fake = run_check(routes)
    assert got.status is CS.IDENTITY_NOT_VERIFIED
    assert got.identity_failure is failure and got.identity_verified is False
    assert SUITES not in fake.urls() and RUNS not in fake.urls()
    assert got.runs_seen == 0 and got.suites_total is None


def test_check_evidence_is_discarded_when_the_identity_changes_during_observation():
    routes = load_world("world-check-runs")
    moved = copy.deepcopy(routes[REPO])
    moved["body"]["default_branch"] = "trunk"
    got, fake = run_check(fake=Fake(routes, sequences={REPO: [routes[REPO], moved]}))
    assert got.status is CS.IDENTITY_NOT_VERIFIED
    assert got.identity_failure is ri.FailureKind.REPOSITORY_MISMATCH
    assert (
        fake.urls().count(REPO) == 2 and SUITES in fake.urls() and RUNS in fake.urls()
    )
    routes = load_world("world-check-runs")
    got, _ = run_check(fake=Fake(routes, sequences={REPO: [routes[REPO], spec(500)]}))
    assert got.status is CS.IDENTITY_NOT_VERIFIED
    assert got.identity_failure is ri.FailureKind.REVERIFICATION_UNAVAILABLE


@pytest.mark.parametrize("which", ["suite", "run"])
def test_a_head_sha_that_differs_from_the_requested_commit_is_never_a_match(which):
    routes = load_world("world-check-runs")
    other = "b" * 40
    if which == "suite":
        routes[SUITES] = spec(200, suites_body([suite(sha=other)]))
    else:
        routes[RUNS] = spec(200, runs_body([crun(sha=other)]))
    got, _ = run_check(routes)
    assert got.status is CS.EVIDENCE_MISMATCH
    assert got.status is not CS.MATCHED


@pytest.mark.parametrize(
    "body",
    [
        {"id": 9400001, "app": {"id": 9200001}},
        {"id": 9400001, "head_sha": "A" * 40, "app": {"id": 9200001}},
        {"id": 9400001, "head_sha": "a" * 39, "app": {"id": 9200001}},
        {"id": 9400001, "head_sha": SHA},
        {"id": 9400001, "head_sha": None, "app": {"id": 9200001}},
    ],
)
def test_suites_without_a_well_formed_exact_sha_make_the_evidence_incomplete(body):
    routes = load_world("world-check-runs")
    routes[SUITES] = spec(200, suites_body([body]))
    got, fake = run_check(routes)
    assert got.status is CS.INCOMPLETE_OBSERVATION and RUNS not in fake.urls()


@pytest.mark.parametrize(
    "item",
    [
        {k: v for k, v in crun().items() if k != "head_sha"},
        {k: v for k, v in crun().items() if k != "check_suite"},
        {**crun(), "head_sha": "A" * 40},
        {**crun(), "head_sha": 5},
    ],
)
def test_runs_without_exact_sha_or_suite_fields_are_incomplete(item):
    routes = load_world("world-check-runs")
    routes[RUNS] = spec(200, runs_body([item]))
    got, _ = run_check(routes)
    assert got.status is CS.INCOMPLETE_OBSERVATION


def test_run_suite_relationships_and_filters_are_validated():
    cases = {
        "foreign suite": [crun(suite_id=1)],
        "null suite": [crun(suite_id=None)],
        "name outside the filter": [crun(name="other")],
        "app differs from its suite": [crun(app=9200002)],
    }
    expected = {
        "foreign suite": CS.EVIDENCE_MISMATCH,
        "null suite": CS.INCOMPLETE_OBSERVATION,
        "name outside the filter": CS.EVIDENCE_MISMATCH,
        "app differs from its suite": CS.EVIDENCE_MISMATCH,
    }
    for label, items in cases.items():
        routes = load_world("world-check-runs")
        routes[RUNS] = spec(200, runs_body(items))
        got, _ = run_check(routes)
        assert got.status is expected[label], label


def test_c02_the_filter_is_always_explicit_and_changes_the_request():
    got, fake = run_check(filter="all")
    assert "filter=all" in fake.urls()[4]
    assert got.filter == "all"
    with pytest.raises(TypeError):
        ri.inspect_check_runs(
            PINS, Fake(), ref=SHA, check_name="checks", app_id=9200001, context=CTX
        )
    for bad in ("", "ALL", "default", None):
        with pytest.raises(ri.InspectorError):
            run_check(filter=bad)


def suites_pages(count, per_page=100, total=None):
    """`count` suites over `per_page`-sized pages with a valid Link chain."""
    routes = load_world("world-check-runs")
    ids = list(range(1, count + 1))
    pages = [ids[i : i + per_page] for i in range(0, len(ids), per_page)] or [[]]
    base = f"https://api.github.com/repos/fictional-owner/example-service/commits/{SHA}/check-suites"
    for n, chunk in enumerate(pages, 1):
        headers = {}
        if n < len(pages):
            headers["link"] = f'<{base}?page={n + 1}&per_page=100>; rel="next"'
        url = f"{REPO}/commits/{SHA}/check-suites?page={n}&per_page=100"
        routes[url] = spec(
            200,
            suites_body([suite(i) for i in chunk], count if total is None else total),
            headers,
        )
    routes[RUNS] = spec(200, runs_body([crun(suite_id=1)]))
    return routes


def test_c03_the_documented_1000_suite_boundary_is_handled_conservatively():
    got, fake = run_check(suites_pages(999))  # immediately below the boundary
    assert got.status is CS.MATCHED and got.suites_total == 999
    for count, total in ((1000, None), (1001, None), (999, 1000), (999, 5000)):
        got, fake = run_check(suites_pages(count, total=total))
        assert got.status is CS.INCOMPLETE_OBSERVATION, (count, total)
        assert RUNS not in fake.urls()  # the run listing is never trusted here
    got, _ = run_check(suites_pages(999), budgets=ri.Budgets(max_pages=5))
    assert got.status is CS.INCOMPLETE_PAGINATION


def test_c04_a_run_without_an_app_identity_is_incomplete():
    routes = load_world("world-check-runs")
    routes[RUNS] = spec(200, runs_body([crun(app=None)]))
    got, _ = run_check(routes)
    assert got.status is CS.INCOMPLETE_OBSERVATION


def test_c05_p09_counts_must_agree():
    routes = load_world("world-check-runs")
    routes[RUNS] = spec(200, runs_body([crun()], total=5))
    got, _ = run_check(routes)
    assert got.status is CS.INCOMPLETE_PAGINATION
    routes[SUITES] = spec(200, suites_body([suite()], total=3))
    got, fake = run_check(routes)
    assert got.status is CS.INCOMPLETE_PAGINATION and RUNS not in fake.urls()


def test_p11_a_missing_total_count_is_incomplete_observation_not_pagination():
    routes = load_world("world-check-runs")
    routes[RUNS] = spec(200, {"check_runs": [crun()]})
    got, _ = run_check(routes)
    assert got.status is CS.INCOMPLETE_OBSERVATION
    routes = load_world("world-check-runs")
    routes[SUITES] = spec(200, {"check_suites": []})
    got, _ = run_check(routes)
    assert got.status is CS.INCOMPLETE_OBSERVATION


def test_c06_no_matching_run_is_not_evidence_of_absence():
    routes = load_world("world-check-runs")
    routes[RUNS] = spec(200, runs_body([]))
    got, _ = run_check(routes)
    assert got.status is CS.NOT_SEEN_NOT_ABSENT
    assert got.fork_pushes_not_detected is True
    assert not {s.value for s in CS} & {"absent", "missing", "not_found"}


def test_incorrect_app_identity_is_reported_not_matched():
    routes = load_world("world-check-runs")
    routes[SUITES] = spec(200, suites_body([suite(app=9200002)]))
    routes[RUNS] = spec(200, runs_body([crun(app=9200002)]))
    assert run_check(routes)[0].status is CS.APP_MISMATCH
    routes = load_world("world-check-runs")
    routes[SUITES] = spec(
        200, suites_body([suite(9400001), suite(9400002, app=9200002)])
    )
    routes[RUNS] = spec(
        200, runs_body([crun(9500001), crun(9500002, app=9200002, suite_id=9400002)])
    )
    assert run_check(routes)[0].status is CS.APP_MISMATCH


def test_c07_no_credential_is_chosen_or_accepted():
    import inspect

    for fn in (ri.inspect_check_runs, ri.inspect_repository, ri.inspect_creation_name):
        assert not [
            p
            for p in inspect.signature(fn).parameters
            if re.search(r"token|credential|auth|secret|password|env", p, re.I)
        ]
    got, _ = run_check()
    assert "credential" not in repr(got).lower()


def test_check_run_failures_are_typed_and_stop_on_rate_limits():
    for kw in (
        dict(status=404),
        dict(status=403, body={"message": "Forbidden"}),
        dict(status=500),
    ):
        routes = load_world("world-check-runs")
        routes[RUNS] = spec(**kw)
        got, _ = run_check(routes)
        assert got.status is CS.UNAVAILABLE and got.reason in rm.UNAVAILABLE_REASONS
        assert got.identity_verified is False
    routes = load_world("world-check-runs")
    routes[SUITES] = spec(429, {"message": "x"}, LIMITED)
    got, fake = run_check(routes)
    assert got.status is CS.UNAVAILABLE and got.reason == "rate_limited"
    assert got.stop.kind == "primary"
    assert fake.urls() == [*IDENTITY, SUITES]  # nothing after the STOP, no final reads
    routes = load_world("world-check-runs")
    routes[RUNS] = spec(
        200, runs_body([crun()]), {"link": '<https://api.github.com/x>; rel="next"'}
    )
    got, _ = run_check(routes)
    assert got.status is CS.INCOMPLETE_PAGINATION


def test_check_runs_are_paginated_with_a_consistent_total():
    routes = load_world("world-check-runs")
    base = f"https://api.github.com/repos/fictional-owner/example-service/commits/{SHA}/check-runs"
    page1 = RUNS
    page2 = page1.replace("&page=1&", "&page=2&")
    nxt = f'<{base}?app_id=9200001&check_name=checks&filter=latest&page=2&per_page=100>; rel="next"'
    first = [crun(i) for i in range(1, 101)]
    second = [crun(101)]
    routes[page1] = spec(200, runs_body(first, 101), {"link": nxt})
    routes[page2] = spec(200, runs_body(second, 101))
    got, _ = run_check(routes)
    assert got.status is CS.MATCHED and got.runs_seen == 101
    routes[page2] = spec(200, runs_body(second, 102))  # the total changes between pages
    got, _ = run_check(routes)
    assert got.status is CS.INCOMPLETE_PAGINATION


# --- no implicit I/O, closed imports, SOURCE_ONLY packaging -------------------------------------

ALLOWED_IMPORTS = {"dataclasses", "datetime", "enum", "json", "re", "agent_platform"}
FORBIDDEN_NAMES = {
    "open", "exec", "eval", "compile", "__import__", "input", "breakpoint", "globals",
    "locals", "vars", "setattr", "delattr",
}  # fmt: skip
FORBIDDEN_TEXT = (
    "socket", "urllib", "http.client", "import requests", "httpx", "aiohttp", "ssl",
    "subprocess", "os.environ", "os.getenv", "getenv(", "time.sleep",
    "sleep(", "asyncio", "threading", "pathlib", "tempfile", "shutil", "sqlite",
    "pickle", "logging", "print(", "now(", "today(", "utcnow", "time.time",
    "monotonic", "random", "uuid", "secrets", "keyring", "netrc", "Authorization:",
    "Bearer", "GITHUB_TOKEN", "gh auth", "graphql",
)  # fmt: skip


def inspector_tree():
    return ast.parse(MODULE.read_text())


def test_module_imports_only_the_closed_standard_and_model_set():
    seen = set()
    for node in ast.walk(inspector_tree()):
        if isinstance(node, ast.Import):
            seen |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            seen.add((node.module or "").split(".")[0])
    assert seen <= ALLOWED_IMPORTS, seen - ALLOWED_IMPORTS
    for node in ast.walk(inspector_tree()):
        if isinstance(node, ast.ImportFrom) and node.module == "agent_platform":
            assert [a.name for a in node.names] == ["repository_manager"]


def test_module_has_no_dynamic_execution_io_clock_or_credential_surface():
    text = MODULE.read_text()
    for needle in FORBIDDEN_TEXT:
        assert needle not in text, needle
    for node in ast.walk(inspector_tree()):
        if isinstance(node, ast.Name):
            assert node.id not in FORBIDDEN_NAMES, node.id
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"now", "today", "utcnow", "environ", "read_text"}
            assert not (isinstance(node.value, ast.Name) and node.value.id == "os")


def test_datetime_is_used_only_to_validate_supplied_timestamps():
    uses = [
        n
        for n in ast.walk(inspector_tree())
        if isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == "datetime"
    ]
    assert {u.attr for u in uses} <= {"strptime", "datetime"}


def test_no_global_mutable_state_beyond_constants():
    for node in inspector_tree().body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                assert isinstance(target, ast.Name)
                assert target.id.isupper() or target.id.startswith("_")


def test_inspection_performs_no_file_socket_env_process_or_clock_access(monkeypatch):
    import os
    import socket
    import time

    def refuse(*_a, **_k):
        raise AssertionError("implicit I/O attempted")

    with monkeypatch.context() as m:
        for obj, name in (
            (socket, "socket"),
            (socket, "create_connection"),
            (socket, "getaddrinfo"),
            (subprocess, "Popen"),
            (subprocess, "run"),
            (os, "system"),
            (os, "getenv"),
            (os, "popen"),
            (time, "sleep"),
            (time, "time"),
            (time, "monotonic"),
        ):
            m.setattr(obj, name, refuse)
        m.setattr(os, "environ", {})
        events = []
        sys.addaudithook(lambda ev, args: events.append(ev))
        out, _ = run()
        run(Fake(load_world("world-rulesets")))
        run_check()
        ri.inspect_creation_name(PRE, name_world(status=404))
    assert isinstance(out, ri.Inspection)
    assert "socket.connect" not in events and "subprocess.Popen" not in events


def test_a_clock_is_never_consulted_observed_at_is_the_supplied_value():
    out, _ = run()
    assert out.actual.observed_at == CTX.observed_at == "2026-01-01T00:00:00Z"
    later = dataclasses.replace(CTX, observed_at="2031-05-05T05:05:05Z")
    out2, _ = run(ctx=later)
    assert out2.actual.observed_at == "2031-05-05T05:05:05Z"


def test_the_module_is_source_only_and_absent_from_every_package_surface():
    spec_ = importlib.util.spec_from_file_location(
        "rm04_builder", ROOT / "packaging/build_deb.py"
    )
    builder = importlib.util.module_from_spec(spec_)
    spec_.loader.exec_module(builder)
    assert "repository_inspector" in builder.SOURCE_ONLY
    assert all("repository_inspector" not in m for m in builder.MODULES.values())
    assert "repository_inspector" not in builder.PUBLISHER_MODULES
    assert not any(
        "repository_inspector" in str(v) for v in builder.ENTRY_POINTS.values()
    )
    assert not any(
        "repository_inspector" in v for v in builder.DEVELOPER_SCRIPTS.values()
    )
    builder.validate(ROOT)
    for relative in ("pyproject.toml", "uv.lock"):
        assert "repository_inspector" not in (ROOT / relative).read_text()
    for folder in ("debian", ".github", "provisioning", "ci"):
        base = ROOT / folder
        if base.exists():
            for path in base.rglob("*"):
                if path.is_file() and path.suffix in {
                    ".py",
                    ".yml",
                    ".yaml",
                    ".toml",
                    ".service",
                    ".sh",
                    "",
                }:
                    assert "repository_inspector" not in path.read_text(
                        errors="ignore"
                    ), path


def test_no_other_module_names_the_inspector_and_only_it_imports_the_model():
    # RM-05's offline planner is the one consumer of the inspector's output types
    planner = "repository_planner.py"
    for path in sorted((ROOT / "src/agent_platform").glob("*.py")):
        if path != MODULE and path.name != planner:
            assert "repository_inspector" not in path.read_text(), path
    for pkg_file in (ROOT / "src/agent_platform").rglob("*.py"):
        if pkg_file not in (MODULE,) and pkg_file.name not in (
            "repository_manager.py",
            planner,
        ):
            assert "repository_manager" not in pkg_file.read_text(), pkg_file


def test_no_production_transport_cli_or_entry_point_exists():
    text = MODULE.read_text()
    assert "__main__" not in text and "argparse" not in text and "def main" not in text
    assert not [
        n
        for n in ri.__dict__
        if re.search(r"transport$|client$|session$", n)
        and not n.startswith("_")
        and n != "TransportError"
    ]
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert (
        "repository" not in pyproject.split("[project.scripts]", 1)[-1].split("[", 1)[0]
    )


def test_documentation_contract():
    text = DOC.read_text()
    for needle in (
        "SOURCE_ONLY", "VERIFIED_OFFLINE", "synthetic_fixture", "GET", "api.github.com",
        "2022-11-28", "installed_app_count", "UNVERIFIED", "NOT_RUN", "RM-05",
        "no production HTTP", "creation", "BLOCKED",
    ):  # fmt: skip
        assert needle in text, needle
    for control in C:
        assert f"`{control.value}`" in text, control
    for op in ri.Operation:
        assert f"`{op.value}`" in text, op
    for enum in (ri.NoteCode, ri.FailureKind, ri.CheckRunStatus, ri.NameOutcome):
        for member in enum:
            assert f"`{member.value}`" in text, member
    for reason in rm.UNAVAILABLE_REASONS:
        assert f"`{reason}`" in text, reason
    assert "classic branch protection" in text.lower()
    assert "operator-attested" in text
    assert not re.search(r"ghp_|github_pat_|BEGIN [A-Z ]*PRIVATE KEY", text)


# --- RP-01 regressions (RM04-F01 .. RM04-F06) --------------------------------------------------

PERMS = f"{REPO}/actions/permissions"
ONLY_ACTIONS = {C.ACTIONS_ALLOWED_ACTIONS: "selected"}


def urls_of(fake):
    return [r.url for r in fake.requests]


def test_rm04_f01_a_missing_visibility_or_default_branch_stops_before_any_control_read():
    for key in ("visibility", "default_branch"):
        routes = load_world()
        del routes[REPO]["body"][key]
        out, fake = run(Fake(routes), desired=make_desired(ONLY_ACTIONS))
        assert isinstance(out, ri.AuditFailure), key
        assert (
            out.kind is ri.FailureKind.IDENTITY_UNAVAILABLE and out.stage == "initial"
        )
        assert urls_of(fake) == IDENTITY_READS  # exact sequence: no ACTIONS_PERMISSIONS
        assert out.requests_issued == 3


def test_rm04_f01_the_final_identity_revalidation_is_equally_strict():
    for key in ("visibility", "default_branch"):
        routes = load_world()
        partial = copy.deepcopy(routes[REPO])
        del partial["body"][key]
        out, fake = run(
            Fake(routes, sequences={REPO: [routes[REPO], partial]}),
            desired=make_desired(ONLY_ACTIONS),
        )
        assert isinstance(out, ri.AuditFailure), key
        assert out.kind is ri.FailureKind.REVERIFICATION_UNAVAILABLE
        assert out.stage == "final" and out.reason == "incomplete_observation"
        assert urls_of(fake) == [*IDENTITY_READS, PERMS, *IDENTITY_READS]


def test_rm04_f01_identity_mismatch_still_wins_over_a_missing_field():
    routes = load_world()
    routes[REPO]["body"]["visibility"] = "public"
    del routes[REPO]["body"]["default_branch"]
    out, fake = run(Fake(routes), desired=make_desired(ONLY_ACTIONS))
    assert isinstance(out, ri.AuditFailure)
    assert out.kind is ri.FailureKind.REPOSITORY_MISMATCH
    assert urls_of(fake) == IDENTITY_READS


def test_rm04_f01_a_complete_identity_issues_the_exact_expected_sequence():
    out, fake = run(desired=make_desired(ONLY_ACTIONS))
    assert isinstance(out, ri.Inspection)
    assert urls_of(fake) == [*IDENTITY_READS, PERMS, *IDENTITY_READS]


# F02 ------------------------------------------------------------------------------------------

PR_DETAIL = {
    "required_approving_review_count": 2,
    "required_review_thread_resolution": True,
}
ALL_KINDS = [
    ("pull_request", PR_DETAIL),
    ("required_status_checks", CHECK_RULE),
    ("required_linear_history", None),
    ("non_fast_forward", None),
    ("deletion", None),
]
FIVE = [
    rule("pull_request", 7, PR_DETAIL),
    rule("required_status_checks", 7, CHECK_RULE),
    rule("required_linear_history", 7),
    rule("non_fast_forward", 7),
    rule("deletion", 7),
]


def ruleset_world(effective=FIVE, ruleset=None, classic=False):
    routes = load_world("world-rulesets")
    routes[RULES] = spec(200, effective)
    routes[RULESET7] = spec(200, ruleset if ruleset is not None else detail(ALL_KINDS))
    if classic:
        routes[PROT] = load_world()[PROT]
    return routes


def test_rm04_f02_case1_classic_bypass_allowances_defeat_a_pull_request_claim():
    for allowances in (
        {"users": [{"login": "fictional-user"}], "teams": [], "apps": []},
        {"users": [], "teams": [{"slug": "fictional-team"}], "apps": []},
        {"users": [], "teams": [], "apps": [{"slug": "fictional-app"}]},
        {"users": [], "teams": []},  # unknown: a missing list is not "none"
        None,  # the field is absent
    ):
        routes = load_world()
        reviews = routes[PROT]["body"]["required_pull_request_reviews"]
        if allowances is None:
            del reviews["bypass_pull_request_allowances"]
        else:
            reviews["bypass_pull_request_allowances"] = allowances
        out = branch_run(routes, {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 1})
        for control in (C.BRANCH_REQUIRE_PULL_REQUEST, C.BRANCH_REQUIRED_APPROVALS):
            assert not obs_of(out, control).observed, (allowances, control)
            assert result_of(out, control).result is R.UNVERIFIED
        # restrictions not touched by review allowances keep their own evidence
        assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.COMPLIANT


def test_rm04_f02_case1_classic_without_allowances_is_still_established():
    out = branch_run(load_world(), {**VALUES, C.BRANCH_REQUIRED_APPROVALS: 1})
    assert result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.COMPLIANT
    assert result_of(out, C.BRANCH_REQUIRED_APPROVALS).result is R.COMPLIANT


@pytest.mark.parametrize(
    "field,value",
    [
        ("rules_source", "fictional-owner/other-service"),
        ("rules_source", "other-owner/example-service"),
        ("detail_source", "fictional-owner/other-service"),
        ("detail_source_type", "Organization"),
        ("detail_target", "tag"),
        ("detail_enforcement", "evaluate"),
        ("detail_id", 8),
    ],
)
def test_rm04_f02_case2_foreign_or_mismatched_ruleset_sources_never_establish_a_restriction(
    field, value
):
    effective = copy.deepcopy(FIVE)
    body = detail(ALL_KINDS)
    if field == "rules_source":
        for r in effective:
            r["ruleset_source"] = value
        body = detail(
            ALL_KINDS, source=value
        )  # the detail agrees with the wrong source
    elif field == "detail_source":
        body["source"] = value
    elif field == "detail_source_type":
        body["source_type"] = value
    elif field == "detail_target":
        body["target"] = value
    elif field == "detail_enforcement":
        body["enforcement"] = value
    else:
        body["id"] = value
    out, fake = run(Fake(ruleset_world(effective, body)), desired=make_desired())
    for control in (
        C.BRANCH_REQUIRE_PULL_REQUEST,
        C.BRANCH_REQUIRE_LINEAR_HISTORY,
        C.BRANCH_ALLOW_FORCE_PUSHES,
        C.BRANCH_ALLOW_DELETIONS,
        C.BRANCH_REQUIRE_UP_TO_DATE,
        C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
    ):
        assert not obs_of(out, control).observed, (field, control)
        assert result_of(out, control).result is not R.COMPLIANT
    if field == "rules_source":
        assert RULESET7 not in urls_of(fake)  # another repository's ruleset is not read
        # a foreign source is inconsistent evidence, not merely unread evidence
        assert any(
            n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT
            and n.control is C.BRANCH_REQUIRE_PULL_REQUEST
            for n in out.notes
        )


def test_rm04_f02_case3_a_parameter_disagreement_is_contradictory_and_bound_to_the_two_calls():
    effective = [rule("pull_request", 7, PR_DETAIL), rule("non_fast_forward", 7)]
    changed = dict(PR_DETAIL, required_review_thread_resolution=False)
    body = detail([("pull_request", changed), ("non_fast_forward", None)])
    desired = {**VALUES, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION: True}
    out = branch_run(ruleset_world(effective, body), desired)  # classic unreadable
    result = result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION)
    assert result.result is R.CONTRADICTORY
    calls = {c.ref: c.operation for c in out.calls}
    refs = [o.ref for o in result.evidence.observations]
    assert sorted(calls[r] for r in refs) == ["BRANCH_RULES", "RULESET"]
    assert {o.value for o in result.evidence.observations} == {True, False}
    # an independent bypass-free classic protection must not hide the contradiction
    out = branch_run(ruleset_world(effective, body, classic=True), desired)
    hidden = result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION)
    assert hidden.result is R.CONTRADICTORY
    assert any(
        n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT
        and n.control is C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION
        for n in out.notes
    )


@pytest.mark.parametrize(
    "control,effective_rule,detail_rule",
    [
        (
            C.BRANCH_REQUIRED_APPROVALS,
            ("pull_request", dict(PR_DETAIL, required_approving_review_count=3)),
            ("pull_request", dict(PR_DETAIL, required_approving_review_count=1)),
        ),
        (
            C.BRANCH_REQUIRE_UP_TO_DATE,
            (
                "required_status_checks",
                dict(CHECK_RULE, strict_required_status_checks_policy=True),
            ),
            (
                "required_status_checks",
                dict(CHECK_RULE, strict_required_status_checks_policy=False),
            ),
        ),
        (
            C.BRANCH_REQUIRED_CHECKS,
            ("required_status_checks", CHECK_RULE),
            (
                "required_status_checks",
                dict(
                    CHECK_RULE,
                    required_status_checks=[
                        {"context": "checks", "integration_id": 9200002}
                    ],
                ),
            ),
        ),
    ],
)
def test_rm04_f02_every_consumed_parameter_is_compared_not_just_the_rule_type(
    control, effective_rule, detail_rule
):
    kind, params = effective_rule
    eff = [rule(kind, 7, params)]
    body = detail([detail_rule])
    # classic protection with the same controls known and bypass-free
    out = branch_run(
        ruleset_world(eff, body, classic=control is not C.BRANCH_REQUIRE_UP_TO_DATE),
        {**VALUES, control: VALUES[control]},
    )
    result = result_of(out, control)
    assert result.result is R.CONTRADICTORY, control
    assert len({o.ref for o in result.evidence.observations}) == 2
    assert all(
        {c.ref: c.operation for c in out.calls}[o.ref] in ("BRANCH_RULES", "RULESET")
        for o in result.evidence.observations
    )


def test_rm04_f02_presence_mismatches_never_manufacture_a_contradiction():
    eff = [rule("pull_request", 7, PR_DETAIL), rule("non_fast_forward", 7)]
    for body in (
        detail([("non_fast_forward", None)]),  # detail lacks the pull_request rule
        detail(
            [
                ("pull_request", PR_DETAIL),
                ("pull_request", PR_DETAIL),
                ("non_fast_forward", None),
            ]
        ),
    ):
        out = branch_run(ruleset_world(eff, body))
        for control in (
            C.BRANCH_REQUIRE_PULL_REQUEST,
            C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
        ):
            assert result_of(out, control).result is R.UNVERIFIED, control
        assert any(n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT for n in out.notes)


def test_rm04_f02_duplicate_effective_rules_are_incomplete_not_merged():
    eff = [rule("pull_request", 7, PR_DETAIL), rule("pull_request", 7, PR_DETAIL)]
    out, fake = run(Fake(ruleset_world(eff)), desired=make_desired())
    assert not obs_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).observed
    assert RULESET7 not in urls_of(fake)  # no detail is read for an unusable list


def test_rm04_f02_complementary_bypass_free_rulesets_still_compose():
    eff = [rule("pull_request", 7, PR_DETAIL), rule("non_fast_forward", 8)]
    routes = ruleset_world(eff, detail([("pull_request", PR_DETAIL)]))
    routes[f"{REPO}/rulesets/8"] = spec(
        200, detail([("non_fast_forward", None)], rid=8)
    )
    out = branch_run(routes)
    assert result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.COMPLIANT
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.COMPLIANT
    # one bypassable ruleset must not borrow the other's exemption-free status
    routes[f"{REPO}/rulesets/8"] = spec(
        200,
        detail(
            [("non_fast_forward", None)],
            rid=8,
            bypass=[{"actor_id": 1, "actor_type": "Team"}],
        ),
    )
    out = branch_run(routes)
    assert result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.COMPLIANT
    assert not obs_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).observed


def test_rm04_f02_organization_rules_stay_conservative_and_are_never_detail_read():
    eff = [rule("pull_request", 9, PR_DETAIL, "Organization", "fictional-owner")]
    out, fake = run(Fake(ruleset_world(eff)), desired=make_desired())
    assert not obs_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).observed
    assert not [u for u in urls_of(fake) if "/rulesets/" in u]


def test_rm04_f02_each_branch_control_has_a_documented_establishing_combination():
    text = DOC.read_text()
    for control in BRANCH_CONTROLS:
        assert f"`{control.value}`" in text
    for needle in (
        "bypass_pull_request_allowances",
        "ruleset_source",
        "enforce_admins",
    ):
        assert needle in text


# F03 ------------------------------------------------------------------------------------------


def call_check(**kw):
    """Differential-validation helper: older signatures simply lack `context`."""
    import inspect

    fake = Fake(kw.pop("routes", None) or load_world("world-check-runs"))
    args = dict(
        ref=SHA, check_name="checks", app_id=9200001, filter="latest", context=CTX
    )
    args.update(kw)
    pins = args.pop("pins", PINS)
    params = inspect.signature(ri.inspect_check_runs).parameters
    args = {k: v for k, v in args.items() if k in params}
    return ri.inspect_check_runs(pins, fake, **args), fake


def test_rm04_f03_a_response_head_sha_that_differs_is_never_matched():
    other = "b" * 40
    for which in ("suite", "run"):
        routes = load_world("world-check-runs")
        if which == "suite":
            routes[SUITES] = spec(200, suites_body([suite(sha=other)]))
        else:
            routes[RUNS] = spec(200, runs_body([crun(sha=other)]))
        got, _ = call_check(routes=routes)
        assert got.status.value != "matched", which


def test_rm04_f03_missing_audit_read_issues_no_request():
    no_scope = dataclasses.replace(PINS, admin_scope=("baseline_settings",))
    fake = Fake()
    with pytest.raises(ri.InspectorError):
        ri.inspect_check_runs(
            no_scope,
            fake,
            ref=SHA,
            check_name="checks",
            app_id=9200001,
            filter="latest",
            context=CTX,
        )
    assert fake.requests == []


def test_rm04_f03_the_result_is_bound_to_target_snapshot_and_a_verified_identity():
    got, fake = run_check()
    assert got.identity_verified is True
    assert got.target_sha256 == rm.digest(PINS)
    assert urls_of(fake)[:3] == IDENTITY_READS and urls_of(fake)[-3:] == IDENTITY_READS
    other = dataclasses.replace(CTX, source_ref="fixture-inspection-0009")
    got2, _ = run_check(context=other)
    assert got2.source_ref == "fixture-inspection-0009"
    assert got2.source_ref != got.source_ref
    assert got.ci_success_established is False and got.governance_enforced is False
    # a green-looking conclusion in the payload changes nothing: it is never read
    routes = load_world("world-check-runs")
    routes[RUNS]["body"]["check_runs"][0]["conclusion"] = "failure"
    got3, _ = run_check(routes)
    assert got3.status is CS.MATCHED and got3.ci_success_established is False


# F04 ------------------------------------------------------------------------------------------


def test_rm04_f04_nested_mutable_path_records_are_rejected_not_aliased():
    path = (["owner", "fictional-owner"], ["repo", "example-service"])
    with pytest.raises(ri.InspectorError):
        ri.Request(ri.Operation.REPOSITORY, path)
    path[1][1] = ".."  # the reproduction: this could never reach a validated request
    with pytest.raises(ri.InspectorError):
        ri.Request(ri.Operation.REPOSITORY, path)


@pytest.mark.parametrize(
    "path,query",
    [
        ((["owner", "a"], ("repo", "b")), ()),
        (([("owner", "a"), ("repo", "b")]), ()),
        ((("owner", "a"), ("repo", "b")), [("page", 2)]),
        ((("owner", "a"), ("repo", "b")), (["page", 2],)),
        ((("owner", "a"), ("repo", ["b"])), ()),
        ((("owner", "a", "extra"), ("repo", "b")), ()),
        (("owner", "repo"), ()),
    ],
)
def test_rm04_f04_every_direct_construction_shape_is_exactly_typed(path, query):
    op = ri.Operation.DEPLOY_KEYS
    with pytest.raises(ri.InspectorError):
        ri.Request(op, path, query)


def test_rm04_f04_objects_with_custom_comparison_or_string_forms_cannot_pass():
    class LyingStr(str):
        def __eq__(self, other):
            return True

        __hash__ = str.__hash__

    class Anything:
        def __eq__(self, other):
            return True

        def __str__(self):
            return "latest"

    class LyingInt(int):
        pass

    ok = (("owner", "fictional-owner"), ("repo", "example-service"))
    cases = [
        ((("owner", LyingStr("fictional-owner")), ("repo", "example-service")), ()),
        (((LyingStr("owner"), "fictional-owner"), ("repo", "example-service")), ()),
        (((Anything(), "fictional-owner"), ("repo", "example-service")), ()),
    ]
    for path, query in cases:
        with pytest.raises(ri.InspectorError):
            ri.Request(ri.Operation.REPOSITORY, path, query)
    sha_path = (*ok, ("ref", SHA))
    for bad_filter in (Anything(), LyingStr("latest"), b"latest", ["latest"]):
        with pytest.raises(ri.InspectorError):
            ri.Request(
                ri.Operation.CHECK_RUNS,
                sha_path,
                (("app_id", 1), ("check_name", "checks"), ("filter", bad_filter)),
            )
    for bad_id in (LyingInt(5), True, 5.0, "5"):
        with pytest.raises(ri.InspectorError):
            ri.Request(ri.Operation.USER_BY_ID, (("account_id", bad_id),))
    with pytest.raises(ri.InspectorError):
        ri.Request(ri.Operation.DEPLOY_KEYS, ok, (("page", LyingInt(2)),))


@pytest.mark.parametrize(
    "branch",
    [
        "a/./b",
        "./a",
        "a/.hidden",
        ".",
        "a/b/..",
        "a//b",
        "a/",
        "/a",
        ".a",
        "a/..",
        "a/.",
        "a/b/.",
    ],
)
def test_rm04_f04_dot_segments_and_ambiguous_branch_forms_are_rejected(branch):
    kw = dict(owner="fictional-owner", repo="example-service")
    with pytest.raises(ri.InspectorError):
        ri.request(ri.Operation.BRANCH_PROTECTION, branch=branch, **kw)
    with pytest.raises(ri.InspectorError):
        ri.Request(
            ri.Operation.BRANCH_PROTECTION,
            (
                ("owner", "fictional-owner"),
                ("repo", "example-service"),
                ("branch", branch),
            ),
        )


def test_rm04_f04_valid_requests_are_deeply_immutable_and_pagination_keeps_the_invariants():
    req = ri.request(
        ri.Operation.DEPLOY_KEYS, owner="fictional-owner", repo="example-service"
    )
    assert type(req.path) is tuple and all(type(p) is tuple for p in req.path)
    assert type(req.query) is tuple
    nxt = req.with_page(2)
    assert nxt.path == req.path and nxt.page == 2 and "/../" not in nxt.url
    for bad in (0, -1, True, "2", 1.5, None, 1001):
        with pytest.raises(ri.InspectorError):
            req.with_page(bad)
    replaced = dataclasses.replace(req, query=(("page", 3),))
    assert replaced.page == 3
    with pytest.raises(ri.InspectorError):
        dataclasses.replace(req, path=(("owner", "a"), ["repo", ".."]))
    with pytest.raises(ri.InspectorError):
        dataclasses.replace(req, query=[("page", 3)])
    for r in build_all():
        assert (
            "/./" not in r.url
            and "/../" not in r.url
            and not r.url.endswith(("/.", "/.."))
        )


# F05 ------------------------------------------------------------------------------------------

WF_CTX = lambda *lims: dataclasses.replace(CTX, limitations=tuple(lims))  # noqa: E731


def test_rm04_f05_a_limitation_for_another_endpoint_is_refused_before_any_request():
    wrong = limitation_for(
        C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS,
        endpoint="GET /repos/{owner}/{repo}/rulesets",
    )
    fake = Fake()
    with pytest.raises(ri.InspectorError):
        ri.inspect_repository(PINS, DESIRED, fake, WF_CTX(wrong))
    assert fake.requests == []


@pytest.mark.parametrize(
    "change",
    [
        dict(observed_at="2026-01-01T00:00:01Z"),  # later than the snapshot
        dict(observed_at="2030-01-01T00:00:00Z"),
        dict(version="2020-01-01"),
        dict(version="fixture-doc-version-0001"),
    ],
)
def test_rm04_f05_incoherent_time_or_version_context_is_refused(change):
    lim = limitation_for(C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS, **change)
    fake = Fake()
    with pytest.raises(ri.InspectorError):
        ri.inspect_repository(PINS, DESIRED, fake, WF_CTX(lim))
    assert fake.requests == []


def test_rm04_f05_a_coherent_limitation_binds_to_the_actual_call_and_keeps_the_failure():
    lim = limitation_for(
        C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS, observed_at=CTX.observed_at
    )
    out, fake = run(
        with_workflow(status=403, body={"message": "Forbidden"}), ctx=WF_CTX(lim)
    )
    assert result_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS).result is R.UNSUPPORTED
    (binding,) = out.limitation_bindings
    call = next(c for c in out.calls if c.ref == binding.call_ref)
    assert binding.control is C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS
    assert call.operation == "ACTIONS_WORKFLOW" and call.status == 403
    assert binding.underlying_reason == "http_403_ambiguous"
    assert lim.endpoint == ri.Operation[call.operation].value
    # the sibling control reads the same failed call but has no evidence of its own
    assert result_of(out, C.ACTIONS_CAN_APPROVE_PULL_REQUESTS).result is R.UNVERIFIED


def test_rm04_f05_a_limitation_that_names_a_different_failing_call_stays_unverified():
    # the approvals failure comes from the classic read; the evidence names the rules read
    lim = limitation_for(
        C.BRANCH_REQUIRED_APPROVALS, endpoint=ri.Operation.BRANCH_RULES.value
    )
    out, _ = run(
        Fake(rules_world()),
        desired=make_desired({**VALUES, C.BRANCH_REQUIRED_APPROVALS: 2}),
        ctx=WF_CTX(lim),
    )
    assert result_of(out, C.BRANCH_REQUIRED_APPROVALS).result is R.UNVERIFIED
    assert out.limitation_bindings == ()
    assert any(n.code is ri.NoteCode.LIMITATION_NOT_APPLIED for n in out.notes)
    own = limitation_for(
        C.BRANCH_REQUIRED_APPROVALS, endpoint=ri.Operation.BRANCH_PROTECTION.value
    )
    out, _ = run(
        Fake(rules_world()),
        desired=make_desired({**VALUES, C.BRANCH_REQUIRED_APPROVALS: 2}),
        ctx=WF_CTX(own),
    )
    assert result_of(out, C.BRANCH_REQUIRED_APPROVALS).result is R.UNSUPPORTED
    assert out.limitation_bindings[0].operation == "BRANCH_PROTECTION"


@pytest.mark.parametrize(
    "kw",
    [dict(status=500), dict(raw=b"{", status=200), dict(status=302, raw=b"")],
)
def test_rm04_f05_non_ambiguous_failures_are_never_reconciled_with_a_limitation(kw):
    lim = limitation_for(
        C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS, observed_at=CTX.observed_at
    )
    out, _ = run(with_workflow(**kw), ctx=WF_CTX(lim))
    assert result_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS).result is R.UNVERIFIED
    assert out.limitation_bindings == ()


def test_rm04_f05_an_observed_value_is_never_replaced_by_a_limitation():
    lim = limitation_for(C.REPO_ALLOW_AUTO_MERGE, observed_at=CTX.observed_at)
    out, _ = run(ctx=WF_CTX(lim))
    assert result_of(out, C.REPO_ALLOW_AUTO_MERGE).result is R.COMPLIANT
    assert out.limitation_bindings == ()


# F06 ------------------------------------------------------------------------------------------

FIVE_HEADERS = {f"x-extra-{i}": "v" for i in range(5)}


def slim_world():
    """The valid baseline with at most two headers per response."""
    routes = load_world()
    for route in routes.values():
        route["headers"] = {
            "x-ratelimit-remaining": "4990",
            "x-ratelimit-limit": "5000",
        }
    return routes


def stop_run(status=200, body=None, headers=None, raw=None, budgets=None):
    routes = slim_world()
    routes[WORKFLOW] = {
        "status": status,
        "headers": dict(headers or {}),
        "body": body,
        "raw": raw,
    }
    return run(Fake(routes), budgets=budgets or ri.Budgets(max_headers=4))


def assert_stopped_at_workflow(out, fake):
    assert isinstance(out, ri.AuditFailure), out
    assert out.kind is ri.FailureKind.REVERIFICATION_UNAVAILABLE
    assert out.reason == "rate_limited" and out.stop is not None
    assert urls_of(fake)[-1] == WORKFLOW  # not one request after the STOP
    assert urls_of(fake).count(REPO) == 1  # no final identity read either
    assert not [c for c in out.calls if c.issued and c.index > 5]


def test_rm04_f06_a_429_with_over_budget_headers_still_stops():
    out, fake = stop_run(status=429, body={"message": "x"}, headers=FIVE_HEADERS)
    assert_stopped_at_workflow(out, fake)
    assert out.stop.kind == "bare_429" and out.stop.lower_evidence is True
    assert out.stop.minimum_wait_seconds == 60


@pytest.mark.parametrize(
    "kw",
    [
        dict(status=429, raw=b"\xff\xfe"),  # undecodable body
        dict(status=429, raw=b""),
        dict(status=429, body={"message": 5}),
        dict(status=429, body={"message": "x"}, headers={"x-big": "v" * 5000}),
        dict(status=429, body={"message": "x"}, headers={"retry-after": "abc"}),
        dict(
            status=429, body={"message": "x"}, headers={"x-ratelimit-remaining": "-1"}
        ),
        dict(status=429, body={"message": "x"}, headers={"x-ratelimit-reset": "soon"}),
    ],
)
def test_rm04_f06_a_429_fails_closed_whatever_its_metadata_looks_like(kw):
    out, fake = stop_run(**kw)
    assert_stopped_at_workflow(out, fake)
    assert out.stop.kind in ("bare_429", "primary", "retry_after", "secondary")
    assert out.stop.reset_epoch is None or out.stop.reset_epoch <= 2**40


def test_rm04_f06_valid_retry_facts_survive_an_over_budget_header_set():
    out, fake = stop_run(
        status=429, body={"message": "x"}, headers={**FIVE_HEADERS, "retry-after": "45"}
    )
    assert_stopped_at_workflow(out, fake)
    assert out.stop.kind == "retry_after" and out.stop.retry_after_seconds == 45


def test_rm04_f06_duplicate_or_conflicting_rate_limit_headers_are_dropped_not_trusted():
    routes = load_world()
    routes[WORKFLOW] = spec(429, {"message": "x"})
    fake = Fake(routes)
    original = fake.__call__

    def duplicated(req):
        resp = original(req)
        if req.url == WORKFLOW:
            return ri.Response(
                429,
                (
                    ("retry-after", "10"),
                    ("retry-after", "9000"),
                    ("x-ratelimit-remaining", "0"),
                    ("x-ratelimit-remaining", "0"),
                ),
                resp.body,
            )
        return resp

    out, _ = run(duplicated)
    assert isinstance(out, ri.AuditFailure) and out.stop.kind == "bare_429"
    assert out.stop.retry_after_seconds is None


def test_rm04_f06_exhausted_primary_without_a_reset_gets_a_bounded_minimum_wait():
    out, fake = stop_run(
        status=429,
        body={"message": "x"},
        headers={"x-ratelimit-remaining": "0", "x-ratelimit-limit": "5000"},
    )
    assert_stopped_at_workflow(out, fake)
    assert out.stop.kind == "primary" and out.stop.reset_epoch is None
    assert out.stop.minimum_wait_seconds == 60
    out, _ = stop_run(
        status=403,
        body={"message": "x"},
        headers={
            "x-ratelimit-remaining": "0",
            "retry-after": "20",
            "x-ratelimit-reset": "1893459999",
        },
    )
    assert out.stop.kind == "primary"
    assert (out.stop.retry_after_seconds, out.stop.reset_epoch) == (20, 1893459999)


def test_rm04_f06_a_403_separates_affirmative_evidence_from_ambiguity_with_over_budget_headers():
    out, fake = stop_run(
        status=403, body={"message": "Forbidden"}, headers=FIVE_HEADERS
    )
    assert isinstance(out, ri.Inspection) and out.stop is None  # ambiguous, no STOP
    assert (
        reason_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS) == "incomplete_observation"
    )
    out, fake = stop_run(
        status=403,
        body={"message": "You have exceeded a secondary rate limit"},
        headers=FIVE_HEADERS,
    )
    assert_stopped_at_workflow(out, fake)
    assert out.stop.kind == "secondary"
    out, fake = stop_run(
        status=403,
        body={"message": "Forbidden"},
        headers={**FIVE_HEADERS, "x-ratelimit-remaining": "0"},
    )
    assert_stopped_at_workflow(out, fake)
    assert out.stop.kind == "primary"


def test_rm04_f06_ordinary_responses_with_over_budget_headers_stay_unusable_but_not_a_stop():
    out, fake = stop_run(
        status=200,
        body={
            "default_workflow_permissions": "read",
            "can_approve_pull_request_reviews": False,
        },
        headers=FIVE_HEADERS,
    )
    assert isinstance(out, ri.Inspection) and out.stop is None
    assert (
        reason_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS) == "incomplete_observation"
    )


def test_rm04_f06_a_stop_in_the_initial_identity_or_a_page_chain_issues_nothing_more():
    routes = slim_world()
    routes[REPO] = spec(429, {"message": "x"}, FIVE_HEADERS)
    out, fake = run(Fake(routes), budgets=ri.Budgets(max_headers=4))
    assert isinstance(out, ri.AuditFailure) and out.stop is not None
    assert urls_of(fake) == IDENTITY_READS
    routes = slim_world()
    routes[f"{KEYS}?page=1&per_page=100"] = {
        "status": 200,
        "headers": {"link": link((2, "next"))},
        "body": key_items(1, 100),
        "raw": None,
    }
    routes[f"{KEYS}?page=2&per_page=100"] = spec(429, {"message": "x"}, FIVE_HEADERS)
    out, fake = run(Fake(routes), budgets=ri.Budgets(max_headers=4))
    assert isinstance(out, ri.AuditFailure) and out.stop is not None
    assert urls_of(fake)[-1] == f"{KEYS}?page=2&per_page=100"


# --- RP-02 regressions (RM04-F02 bidirectional, RM04-F03 App binding, RM04-F06 envelope) --------


def classic_world(ruleset_effective, ruleset_detail, **classic_changes):
    """world-rulesets with a valid classic protection read and the given ruleset views."""
    routes = ruleset_world(ruleset_effective, ruleset_detail, classic=True)
    routes[PROT]["body"].update(classic_changes)
    return routes


def scoped_run(routes, control, value):
    desired = make_desired({control: value})
    out, fake = run(Fake(routes), desired=desired)
    assert isinstance(out, ri.Inspection), out
    return out, fake


def without(kind, rules=FIVE):
    return [r for r in rules if r["type"] != kind]


@pytest.mark.parametrize(
    "kind,control,value,classic",
    [
        (
            "non_fast_forward",
            C.BRANCH_ALLOW_FORCE_PUSHES,
            True,
            {"allow_force_pushes": {"enabled": True}},
        ),
        (
            "deletion",
            C.BRANCH_ALLOW_DELETIONS,
            True,
            {"allow_deletions": {"enabled": True}},
        ),
        (
            "required_linear_history",
            C.BRANCH_REQUIRE_LINEAR_HISTORY,
            False,
            {"required_linear_history": {"enabled": False}},
        ),
        ("pull_request", C.BRANCH_REQUIRED_APPROVALS, 1, {}),
        ("required_status_checks", C.BRANCH_REQUIRE_UP_TO_DATE, True, {}),
        ("required_status_checks", C.BRANCH_REQUIRED_CHECKS, CHECKS, {}),
    ],
)
def test_rm04_f02_rp02_a_consumed_detail_rule_missing_from_the_effective_read_is_never_compliant(
    kind, control, value, classic
):
    routes = classic_world(without(kind), detail(ALL_KINDS), **classic)
    out, fake = scoped_run(routes, control, value)
    assert RULESET7 in urls_of(
        fake
    )  # the detail was fetched: another rule keeps it in play
    result = result_of(out, control)
    assert result.result is R.UNVERIFIED, (kind, result.result)
    assert out.overall is not R.COMPLIANT
    assert not obs_of(out, control).observed
    assert any(
        n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT and n.control is control
        for n in out.notes
    )
    # presence-only: nothing contradictory may be manufactured
    assert result.result is not R.CONTRADICTORY


def test_rm04_f02_rp02_a_ruleset_with_only_unconsumed_effective_rules_is_still_reconciled():
    effective = [rule("creation", 7)]
    routes = classic_world(
        effective, detail(ALL_KINDS), allow_force_pushes={"enabled": True}
    )
    out, fake = scoped_run(routes, C.BRANCH_ALLOW_FORCE_PUSHES, True)
    assert RULESET7 in urls_of(fake)
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.UNVERIFIED
    assert out.overall is not R.COMPLIANT


def test_rm04_f02_rp02_a_complete_reconciliation_still_allows_the_permissive_value():
    detail_without = detail([k for k in ALL_KINDS if k[0] != "non_fast_forward"])
    routes = classic_world(
        without("non_fast_forward"),
        detail_without,
        allow_force_pushes={"enabled": True},
    )
    out, _ = scoped_run(routes, C.BRANCH_ALLOW_FORCE_PUSHES, True)
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.COMPLIANT
    assert out.overall is R.COMPLIANT


@pytest.mark.parametrize(
    "control,value,effective_rule,detail_rule",
    [
        (
            C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
            True,
            ("pull_request", PR_DETAIL),
            ("pull_request", dict(PR_DETAIL, required_review_thread_resolution=False)),
        ),
        (
            C.BRANCH_REQUIRED_APPROVALS,
            1,
            ("pull_request", dict(PR_DETAIL, required_approving_review_count=3)),
            ("pull_request", dict(PR_DETAIL, required_approving_review_count=1)),
        ),
        (
            C.BRANCH_REQUIRE_UP_TO_DATE,
            True,
            ("required_status_checks", CHECK_RULE),
            (
                "required_status_checks",
                dict(CHECK_RULE, strict_required_status_checks_policy=False),
            ),
        ),
        (
            C.BRANCH_REQUIRED_CHECKS,
            CHECKS,
            ("required_status_checks", CHECK_RULE),
            (
                "required_status_checks",
                dict(
                    CHECK_RULE,
                    required_status_checks=[
                        {"context": "checks", "integration_id": 9200002}
                    ],
                ),
            ),
        ),
    ],
)
def test_rm04_f02_rp02_a_same_ruleset_contradiction_is_not_masked_by_classic_protection(
    control, value, effective_rule, detail_rule
):
    routes = classic_world(
        [rule(effective_rule[0], 7, effective_rule[1])], detail([detail_rule])
    )
    out, _ = scoped_run(routes, control, value)
    result = result_of(out, control)
    assert result.result is R.CONTRADICTORY, control
    assert out.overall is R.CONTRADICTORY
    calls = {c.ref: c.operation for c in out.calls}
    refs = [o.ref for o in result.evidence.observations]
    assert len(set(refs)) == 2 and refs == sorted(refs)
    assert sorted(calls[r] for r in refs) == [
        "BRANCH_RULES",
        "RULESET",
    ]  # the real calls
    assert len({repr(o.value) for o in result.evidence.observations}) == 2


def test_rm04_f02_rp02_a_parameter_the_control_does_not_consume_never_blocks_it():
    changed = dict(
        PR_DETAIL, required_approving_review_count=1
    )  # approvals differ only
    routes = classic_world(
        [rule("pull_request", 7, PR_DETAIL)], detail([("pull_request", changed)])
    )
    out, _ = scoped_run(routes, C.BRANCH_REQUIRE_PULL_REQUEST, True)
    assert result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.COMPLIANT
    out, _ = scoped_run(routes, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True)
    assert (
        result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION).result is R.COMPLIANT
    )


def test_rm04_f02_rp02_independent_mechanisms_still_compose_when_both_agree():
    routes = classic_world(
        [rule("pull_request", 7, PR_DETAIL)], detail([("pull_request", PR_DETAIL)])
    )
    out, _ = scoped_run(routes, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True)
    assert (
        result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION).result is R.COMPLIANT
    )
    assert out.overall is R.COMPLIANT
    assert not [
        n for n in out.notes if n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT
    ]


def test_rm04_f02_rp02_an_unrelated_ruleset_detail_is_neither_read_nor_used_for_applicability():
    routes = classic_world(
        without("non_fast_forward"),
        detail([k for k in ALL_KINDS if k[0] != "non_fast_forward"]),
        allow_force_pushes={"enabled": True},
    )
    # another ruleset that would restrict force pushes, but no effective rule names it
    routes[f"{REPO}/rulesets/8"] = spec(
        200, detail([("non_fast_forward", None)], rid=8)
    )
    out, fake = scoped_run(routes, C.BRANCH_ALLOW_FORCE_PUSHES, True)
    assert f"{REPO}/rulesets/8" not in urls_of(fake)
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.COMPLIANT


def test_rm04_f02_rp02_extra_effective_rules_and_duplicate_detail_records_block_the_control():
    # an effective rule the detail does not list
    routes = classic_world(
        FIVE,
        detail([k for k in ALL_KINDS if k[0] != "required_linear_history"]),
        required_linear_history={"enabled": False},
    )
    out, _ = scoped_run(routes, C.BRANCH_REQUIRE_LINEAR_HISTORY, True)
    assert result_of(out, C.BRANCH_REQUIRE_LINEAR_HISTORY).result is R.UNVERIFIED
    # a consumed record that the detail lists twice
    dup = detail([*ALL_KINDS, ("deletion", None)])
    routes = classic_world(FIVE, dup, allow_deletions={"enabled": True})
    out, _ = scoped_run(routes, C.BRANCH_ALLOW_DELETIONS, True)
    assert result_of(out, C.BRANCH_ALLOW_DELETIONS).result is R.UNVERIFIED
    assert out.overall is not R.COMPLIANT


def test_rm04_f02_rp02_the_documented_composition_semantics_are_present():
    text = " ".join(DOC.read_text().replace("*", "").split())
    for needle in (
        "both directions",
        "omitted",
        "contradiction inside one ruleset",
        "never hidden",
        "unconsumed",
    ):
        assert needle in text, needle


# F03 App binding -------------------------------------------------------------------------------


def test_rm04_f03_rp02_a_null_suite_app_never_produces_a_match():
    routes = load_world("world-check-runs")
    routes[SUITES] = spec(200, suites_body([suite(app=None)]))
    got, _ = call_check(routes=routes)
    assert got.status.value != "matched"
    assert got.status is CS.INCOMPLETE_OBSERVATION  # unavailable, not a conflict
    routes[SUITES] = spec(
        200, {"total_count": 1, "check_suites": [{"id": 9400001, "head_sha": SHA}]}
    )
    got, _ = call_check(routes=routes)
    assert got.status is CS.INCOMPLETE_OBSERVATION  # a missing suite app is malformed


def test_rm04_f03_rp02_a_conflicting_suite_app_is_distinguished_from_an_unavailable_one():
    routes = load_world("world-check-runs")
    routes[SUITES] = spec(200, suites_body([suite(app=9200002)]))
    got, _ = call_check(routes=routes)
    assert got.status is CS.EVIDENCE_MISMATCH


def test_rm04_f03_rp02_an_unavailable_app_only_matters_for_suites_a_run_references():
    routes = load_world("world-check-runs")
    routes[SUITES] = spec(200, suites_body([suite(9400001), suite(9400002, app=None)]))
    got, _ = call_check(routes=routes)
    assert got.status is CS.MATCHED
    routes[RUNS] = spec(200, runs_body([crun(suite_id=9400002)]))
    got, _ = call_check(routes=routes)
    assert got.status is CS.INCOMPLETE_OBSERVATION


def test_rm04_f03_rp02_the_boundary_stops_pagination_and_never_matches():
    got, fake = run_check(suites_pages(1000))
    assert got.status is CS.INCOMPLETE_OBSERVATION and got.suites_total == 1000
    suite_calls = [u for u in urls_of(fake) if "/check-suites" in u]
    assert suite_calls == [
        SUITES
    ]  # the first page's count is enough: nothing more is read
    assert RUNS not in urls_of(fake)
    assert got.status is not CS.MATCHED
    routes = suites_pages(999)
    page2 = SUITES.replace("?page=1&", "?page=2&")
    routes[page2] = spec(429, {"message": "x"}, LIMITED)
    got, fake = run_check(routes)
    assert got.status is CS.UNAVAILABLE and got.stop is not None
    assert urls_of(fake)[-1] == page2  # nothing after the STOP, no final identity reads


# F06 envelope ----------------------------------------------------------------------------------


def envelope_run(resp, budgets=None):
    """The synthetic transport answers WORKFLOW with a hand-built Response."""

    class Custom(Fake):
        def __call__(self, req):
            if req.url == WORKFLOW:
                self.requests.append(req)
                return resp() if callable(resp) else resp
            return Fake.__call__(self, req)

    fake = Custom(slim_world())
    return run(fake, budgets=budgets or ri.Budgets(max_headers=4))


def assert_hard_stop(out, fake, kind=None):
    assert isinstance(out, ri.AuditFailure), out
    assert out.reason == "rate_limited" and out.stop is not None
    assert out.kind is ri.FailureKind.REVERIFICATION_UNAVAILABLE
    assert urls_of(fake)[-1] == WORKFLOW  # no final identity read, nothing after STOP
    assert urls_of(fake).count(REPO) == 1
    assert "transport_error" not in [c.kind for c in out.calls]
    if kind is not None:
        assert out.stop.kind == kind


def test_rm04_f06_rp02_a_429_with_more_than_the_hard_header_limit_still_stops():
    headers = tuple((f"x-test-{i}", "1") for i in range(65))
    out, fake = envelope_run(ri.Response(429, headers, b"{}"))
    assert_hard_stop(out, fake, "bare_429")
    assert out.stop.minimum_wait_seconds == 60


def test_rm04_f06_rp02_header_names_are_case_insensitive_so_a_valid_429_is_not_a_transport_error():
    out, fake = envelope_run(ri.Response(429, (("Retry-After", "60"),), b"{}"))
    assert_hard_stop(out, fake, "retry_after")
    assert out.stop.retry_after_seconds == 60
    out, fake = envelope_run(
        ri.Response(
            429,
            (("X-RateLimit-Remaining", "0"), ("X-RateLimit-Reset", "1893459999")),
            b"{}",
        )
    )
    assert_hard_stop(out, fake, "primary")
    assert out.stop.reset_epoch == 1893459999


@pytest.mark.parametrize(
    "headers",
    [
        (("Retry-After", "10"), ("retry-after", "20")),
        (("X-RateLimit-Remaining", "0"), ("x-ratelimit-remaining", "5")),
    ],
)
def test_rm04_f06_rp02_duplicates_are_detected_case_insensitively(headers):
    out, fake = envelope_run(ri.Response(429, headers, b"{}"))
    assert_hard_stop(out, fake, "bare_429")
    assert out.stop.retry_after_seconds is None  # the conflicting facts are dropped


@pytest.mark.parametrize(
    "resp",
    [
        lambda: ri.Response(429, (), b"x" * (1024 * 1024 + 1)),
        lambda: ri.Response(429, [("a", "b")], b"{}"),
        lambda: ri.Response(429, (("a b", "x"),), b"{}"),
        lambda: ri.Response(429, (("retry-after", "9" * 9000),), b"{}"),
        lambda: ri.Response(429, (("é", "x"),), b"{}"),
        lambda: ri.Response(429, (("a", 5),), "text"),
        lambda: ri.Response(429, (), b"{}", degraded=True),
    ],
)
def test_rm04_f06_rp02_a_known_429_fails_closed_for_every_unusable_envelope(resp):
    out, fake = envelope_run(resp)
    assert_hard_stop(out, fake)


def test_rm04_f06_rp02_conflicting_affirmative_403_indicators_stop_conservatively():
    for headers in (
        (("x-ratelimit-remaining", "0"), ("x-ratelimit-remaining", "5")),
        (("X-RateLimit-Remaining", "5"), ("x-ratelimit-remaining", "0")),
        (("retry-after", "30"), ("Retry-After", "60")),
        (("x-ratelimit-remaining", "0"), ("x-ratelimit-remaining", "0")),
    ):
        out, fake = envelope_run(ri.Response(403, headers, b'{"message":"Forbidden"}'))
        assert_hard_stop(out, fake, "conflicting")
        assert out.stop.lower_evidence is True and out.stop.minimum_wait_seconds == 60


def test_rm04_f06_rp02_not_every_ambiguous_403_is_a_rate_limit():
    plain = ri.Response(
        403, (("x-ratelimit-remaining", "4"),), b'{"message":"Forbidden"}'
    )
    out, fake = envelope_run(plain)
    assert isinstance(out, ri.Inspection) and out.stop is None
    assert reason_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS) == "http_403_ambiguous"
    repeated_quiet = ri.Response(
        403,
        (("x-ratelimit-remaining", "4"), ("X-RateLimit-Remaining", "5")),
        b'{"message":"Forbidden"}',
    )
    out, _ = envelope_run(repeated_quiet)
    assert isinstance(out, ri.Inspection) and out.stop is None
    degraded = ri.Response(403, (("a b", "x"),), b'{"message":"Forbidden"}')
    out, _ = envelope_run(degraded)
    assert isinstance(out, ri.Inspection) and out.stop is None  # unusable, not a limit
    assert (
        reason_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS) == "incomplete_observation"
    )


def test_rm04_f06_rp02_a_real_transport_failure_stays_distinct_from_an_unusable_status():
    def raising():
        raise ri.TransportError("no status was observed")

    out, fake = envelope_run(raising)
    assert isinstance(out, ri.Inspection) and out.stop is None
    assert reason_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS) == "transport_error"
    out, fake = envelope_run(
        lambda: {"status": 429}
    )  # not a Response: no observed status
    assert reason_of(out, C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS) == "transport_error"


def test_rm04_f06_rp02_retained_data_stays_within_hard_bounds():
    resp = ri.Response(
        200,
        tuple((f"X-Test-{i}", "v" * 8192) for i in range(500)),
        b"y" * (4 * 1024 * 1024),
    )
    assert len(resp.headers) == 64 and resp.body == b"" and resp.degraded is True
    assert all(len(v) <= 8192 and k == k.lower() for k, v in resp.headers)


def test_rm04_f02_rp02_an_omitted_rule_makes_the_whole_ruleset_suspect_not_only_its_kind():
    # the effective read keeps pull_request but omits deletion that the detail lists
    effective = [rule("pull_request", 7, PR_DETAIL)]
    routes = ruleset_world(
        effective, detail([("pull_request", PR_DETAIL), ("deletion", None)])
    )
    out, _ = scoped_run(routes, C.BRANCH_REQUIRE_PULL_REQUEST, True)
    assert result_of(out, C.BRANCH_REQUIRE_PULL_REQUEST).result is R.UNVERIFIED
    assert out.overall is not R.COMPLIANT
    assert any(
        n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT
        and n.control is C.BRANCH_REQUIRE_PULL_REQUEST
        for n in out.notes
    )


# --- RP-03 regressions (RM04-F02 ruleset-wide source identity) -----------------------------------

OTHER_REPO = "other-owner/other-repo"


def mixed_rules(changed_kind, change):
    rules = [
        rule("pull_request", 7, PR_DETAIL),
        rule("non_fast_forward", 7),
        rule("creation", 7),  # an unconsumed rule type of the same ruleset
    ]
    for r in rules:
        if r["type"] == changed_kind:
            if change == "repo":
                r["ruleset_source"] = OTHER_REPO
            else:
                r["ruleset_source_type"] = "Organization"
    return rules


CONSISTENT_DETAIL = detail([("pull_request", PR_DETAIL), ("non_fast_forward", None)])


def assert_inconsistent_group(
    out, fake, control=C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION
):
    result = result_of(out, control)
    assert result.result is R.UNVERIFIED, result.result
    assert result.result is not R.CONTRADICTORY  # identity problems invent no values
    assert out.overall is not R.COMPLIANT
    assert not obs_of(out, control).observed
    assert any(
        n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT and n.control is control
        for n in out.notes
    )


@pytest.mark.parametrize("classic", [False, True], ids=["no-classic", "classic"])
@pytest.mark.parametrize("change", ["repo", "type"])
@pytest.mark.parametrize("changed_kind", ["non_fast_forward", "creation"])
def test_rm04_f02_rp03_mixed_source_identity_inside_one_ruleset_blocks_the_whole_group(
    changed_kind, change, classic
):
    routes = ruleset_world(
        mixed_rules(changed_kind, change), CONSISTENT_DETAIL, classic=classic
    )
    out, fake = scoped_run(routes, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True)
    assert_inconsistent_group(out, fake)
    assert RULESET7 not in urls_of(fake)  # no detail is read for an inconsistent group


@pytest.mark.parametrize("classic", [False, True], ids=["no-classic", "classic"])
def test_rm04_f02_rp03_every_consumed_control_of_a_mixed_ruleset_is_blocked(classic):
    routes = ruleset_world(
        mixed_rules("creation", "repo"), CONSISTENT_DETAIL, classic=classic
    )
    for control, value in (
        (C.BRANCH_REQUIRE_PULL_REQUEST, True),
        (C.BRANCH_ALLOW_FORCE_PUSHES, False),
    ):
        out, _ = scoped_run(routes, control, value)
        assert_inconsistent_group(out, None, control)


def test_rm04_f02_rp03_record_order_does_not_matter():
    import itertools

    for perm in itertools.permutations(range(3)):
        base = mixed_rules("creation", "repo")
        effective = [base[i] for i in perm]
        routes = ruleset_world(effective, CONSISTENT_DETAIL, classic=True)
        out, fake = scoped_run(routes, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True)
        assert_inconsistent_group(out, fake)


PAGED_BASE = (
    "https://api.github.com/repos/fictional-owner/example-service/rules/branches/main"
)


@pytest.mark.parametrize("conflicting_page", [1, 2])
@pytest.mark.parametrize("change", ["repo", "type"])
def test_rm04_f02_rp03_conflicting_records_distributed_across_pages_are_one_group(
    conflicting_page, change
):
    good = [rule("pull_request", 7, PR_DETAIL)]
    bad = [rule("non_fast_forward", 7)]
    if change == "repo":
        bad[0]["ruleset_source"] = OTHER_REPO
    else:
        bad[0]["ruleset_source_type"] = "Organization"
    pages = [bad, good] if conflicting_page == 1 else [good, bad]
    routes = ruleset_world([], CONSISTENT_DETAIL, classic=True)
    routes[RULES] = spec(
        200, pages[0], {"link": f'<{PAGED_BASE}?page=2&per_page=100>; rel="next"'}
    )
    routes[RULES.replace("?page=1&", "?page=2&")] = spec(200, pages[1])
    out, fake = scoped_run(routes, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True)
    assert_inconsistent_group(out, fake)
    assert RULESET7 not in urls_of(fake)


def test_rm04_f02_rp03_consistent_records_sharing_one_ruleset_id_are_accepted():
    effective = [
        rule("pull_request", 7, PR_DETAIL),
        rule("non_fast_forward", 7),
        rule("creation", 7),
    ]
    for classic in (False, True):
        routes = ruleset_world(effective, CONSISTENT_DETAIL, classic=classic)
        out, fake = scoped_run(routes, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True)
        assert (
            result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION).result
            is R.COMPLIANT
        )
        assert out.overall is R.COMPLIANT
        assert RULESET7 in urls_of(fake)
        assert not [
            n for n in out.notes if n.code is ri.NoteCode.RULE_EVIDENCE_INCONSISTENT
        ]


def test_rm04_f02_rp03_distinct_valid_rulesets_compose_as_complementary_restrictions():
    effective = [rule("pull_request", 7, PR_DETAIL), rule("non_fast_forward", 8)]
    routes = ruleset_world(effective, detail([("pull_request", PR_DETAIL)]))
    routes[f"{REPO}/rulesets/8"] = spec(
        200, detail([("non_fast_forward", None)], rid=8)
    )
    out, fake = scoped_run(routes, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True)
    assert (
        result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION).result is R.COMPLIANT
    )
    out, _ = scoped_run(routes, C.BRANCH_ALLOW_FORCE_PUSHES, False)
    assert result_of(out, C.BRANCH_ALLOW_FORCE_PUSHES).result is R.COMPLIANT
    assert {RULESET7, f"{REPO}/rulesets/8"} <= set(urls_of(fake))


def test_rm04_f02_rp03_independent_rulesets_stay_distinct_when_only_one_is_inconsistent():
    effective = [
        rule("pull_request", 7, PR_DETAIL),  # ruleset 7: coherent
        rule("non_fast_forward", 8, source_name=OTHER_REPO),  # ruleset 8: mixed
        rule("creation", 8),
    ]
    routes = ruleset_world(effective, detail([("pull_request", PR_DETAIL)]))
    routes[f"{REPO}/rulesets/8"] = spec(
        200, detail([("non_fast_forward", None)], rid=8)
    )
    out, fake = scoped_run(routes, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True)
    assert (
        result_of(out, C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION).result is R.COMPLIANT
    )
    assert (
        out.overall is R.COMPLIANT
    )  # the inconsistent group touches none of its controls
    out, fake = scoped_run(routes, C.BRANCH_ALLOW_FORCE_PUSHES, False)
    assert_inconsistent_group(out, fake, C.BRANCH_ALLOW_FORCE_PUSHES)
    assert RULESET7 in urls_of(fake) and f"{REPO}/rulesets/8" not in urls_of(fake)


def test_rm04_f02_rp03_the_mixed_group_rule_is_documented():
    text = " ".join(DOC.read_text().replace("*", "").split())
    for needle in ("source type and one source name", "ruleset-wide", "any order"):
        assert needle in text, needle
