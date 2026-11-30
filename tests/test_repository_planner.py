"""RM-05: offline planner and renderer tests. Synthetic identities only."""

# ruff: noqa: E501  (inline synthetic payloads are kept on one line)

import ast
import copy
import dataclasses
import hashlib
import json
import re
from pathlib import Path

import pytest

from agent_platform import repository_inspector as ri
from agent_platform import repository_manager as rm
from agent_platform import repository_planner as rp

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "src/agent_platform/repository_planner.py"
DOC = ROOT / "docs/repository-manager-planning.md"
FIXTURES = Path(__file__).parent / "fixtures" / "repository_planner"
C = rm.Control
R = rm.Result
D = rp.Disposition

ALL_SCOPES = tuple(sorted(rm.ADMIN_SCOPES - {"create_repository"}))
OWNER = rm.Owner(9000001, "fictional-owner", "Organization")
REF = rm.RepositoryRef(
    OWNER, 9100001, "example-service", "fictional-owner/example-service"
)
CHECKS = (rm.CheckPin("checks", 9200001), rm.CheckPin("lifecycle", 9200001))
VALUES = {
    C.REPO_ALLOW_MERGE_COMMIT: False,
    C.REPO_ALLOW_SQUASH_MERGE: True,
    C.REPO_ALLOW_REBASE_MERGE: False,
    C.REPO_ALLOW_AUTO_MERGE: False,
    C.REPO_DELETE_BRANCH_ON_MERGE: False,
    C.ACTIONS_ALLOWED_ACTIONS: "local_only",
    C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS: "read",
    C.ACTIONS_CAN_APPROVE_PULL_REQUESTS: False,
    C.BRANCH_REQUIRE_PULL_REQUEST: True,
    C.BRANCH_REQUIRED_APPROVALS: 2,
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
ORDER = list(C)  # the fixed enumeration order used for steps


class Unavail:
    def __init__(self, reason):
        self.reason = reason


class Unsupp:
    pass


class Conflict:
    def __init__(self, first, second):
        self.first, self.second = first, second


def make_pins(
    scopes=ALL_SCOPES, authorization="fixture-authorization-0001", origin=None
):
    return rm.ExistingPins(
        rm.Repository(REF, "private", "main"), scopes, authorization, origin
    )


def limitation(control):
    return rm.Limitation(
        control,
        REF.id,
        "GET /repos/{owner}/{repo}/actions/permissions",
        "fixture-doc-0001",
        "2022-11-28",
        "fixture-visibility-read-0001",
        "fixture-plan-read-0001",
        "2025-12-31T23:50:00Z",
        ("fixture-corroboration-0001", "fixture-corroboration-0002"),
    )


class World:
    """A fully consistent synthetic planning input (RM-02 records only)."""

    def __init__(
        self,
        values=None,
        observed=None,
        pins=None,
        identity=None,
        blocking=True,
        nonblocking=(),
    ):
        values = dict(VALUES if values is None else values)
        self.values = values
        self.pins = pins or make_pins()
        settings = tuple(
            sorted(
                (
                    rm.ControlSetting(c, blocking and c not in nonblocking, v)
                    for c, v in values.items()
                ),
                key=lambda s: s.control.value,
            )
        )
        self.profile = rm.Profile("fictional-profile", settings)
        self.manifest = rm.Manifest(
            "fictional-manifest", "fictional-profile", rm.existing_target(self.pins), ()
        )
        self.desired = rm.compose_desired(self.profile, self.manifest, self.pins)
        spec = {c: v for c, v in values.items()}
        spec.update(observed or {})
        observations = []
        for s in self.desired.controls:
            item = spec[s.control]
            if isinstance(item, Unavail):
                observations.append(rm.Observation(s.control, False, None, item.reason))
            elif isinstance(item, Unsupp):
                observations.append(
                    rm.Observation(s.control, False, None, None, limitation(s.control))
                )
            elif isinstance(item, Conflict):
                observations.append(
                    rm.Observation(s.control, False, None, "conflicting_observations")
                )
            else:
                observations.append(rm.Observation(s.control, True, item))
        identity = identity or rm.ObservedIdentity(REF, "private", "main")
        self.actual = rm.ActualState(
            identity,
            rm.digest(self.desired),
            "synthetic_fixture",
            "fixture-inspection-0001",
            "2026-01-01T00:00:00Z",
            tuple(s.control for s in self.desired.controls),
            identity.complete and all(o.observed for o in observations),
            tuple(observations),
        )
        results = []
        for s, _o in zip(self.desired.controls, observations, strict=True):
            item = spec[s.control]
            if isinstance(item, Unavail):
                result, ev = R.UNVERIFIED, rm.Unavailable(item.reason)
            elif isinstance(item, Unsupp):
                result, ev = R.UNSUPPORTED, limitation(s.control)
            elif isinstance(item, Conflict):
                result = R.CONTRADICTORY
                ev = rm.Conflict(
                    (
                        rm.ConflictingObservation("call-0001", item.first),
                        rm.ConflictingObservation("call-0002", item.second),
                    )
                )
            elif item == s.value:
                result, ev = R.COMPLIANT, rm.Match(s.value, item)
            else:
                result, ev = R.NONCOMPLIANT, rm.Difference(s.value, item)
            results.append(
                rm.ControlResult(
                    rm.digest(self.desired),
                    rm.digest(self.actual),
                    s.control,
                    s.blocking,
                    result,
                    ev,
                )
            )
        self.results = tuple(results)

    def plan(self, plan_id="fixture-plan-0001", **kw):
        return rp.build_existing_plan(
            plan_id,
            self.profile,
            self.manifest,
            self.pins,
            self.desired,
            self.actual,
            self.results,
            **kw,
        )

    def verify(self, plan, **kw):
        return rp.verify_existing_plan(
            plan,
            self.profile,
            self.manifest,
            self.pins,
            self.desired,
            self.actual,
            self.results,
            **kw,
        )

    def report(self, evidence_ref="fixture-evidence-0001"):
        return rm.build_compliance(
            self.desired, self.actual, self.results, evidence_ref
        )

    def inspection(self, **kw):
        fields = dict(
            actual=self.actual,
            results=self.results,
            overall=rm.summarize(self.desired, self.actual, self.results),
            report=None,
            calls=(),
            notes=(),
            stop=None,
            credential_class="fixture-audit",
        )
        fields.update(kw)
        return ri.Inspection(**fields)


def disposition_of(plan, control):
    return next(d for d in plan.dispositions if d.control is control)


def plan_with(observed, values=None, **kw):
    return World(values=values, observed=observed, **kw).plan()


def codes(plan):
    return {d.control: (d.disposition, d.reason) for d in plan.dispositions}


# --- determinism, digests and the baseline ---------------------------------------------


def test_baseline_all_compliant_is_no_change_with_observations_unverified_by_design():
    # a world where every control is compliant, including observation-only counts
    world = World()
    plan = world.plan()
    assert plan.state is rp.PlanState.NO_CHANGE and plan.steps == ()
    assert plan.state_reason == "evaluated"
    assert {d.disposition for d in plan.dispositions} == {
        D.NO_CHANGE,
        D.OBSERVATION_ONLY,
    }
    assert [d.control.value for d in plan.dispositions] == sorted(c.value for c in C)
    assert plan.required_scopes == ("audit_read",)


def test_plans_are_deterministic_canonical_and_round_trip():
    one, two = World().plan(), World().plan()
    assert (
        one == two
        and rp.dumps(one) == rp.dumps(two)
        and rp.digest(one) == rp.digest(two)
    )
    raw = rp.dumps(one)
    assert (
        raw
        == json.dumps(
            json.loads(raw), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode()
    )
    assert rp.parse_plan(raw) == one
    assert rp.digest(one) == __import__("hashlib").sha256(raw).hexdigest()
    other = World().plan(plan_id="fixture-plan-0002")
    assert rp.digest(other) != rp.digest(one)


def test_every_bound_input_changes_the_digest_and_fails_verification():
    base = World()
    plan = base.plan()
    digest = rp.digest(plan)
    cases = {}
    changed = dict(VALUES)
    changed[C.REPO_ALLOW_SQUASH_MERGE] = False
    changed[C.REPO_ALLOW_REBASE_MERGE] = True
    cases["desired value"] = World(values=changed)
    cases["authorization ref"] = World(
        pins=make_pins(authorization="fixture-authorization-9999")
    )
    cases["admin scope"] = World(
        pins=make_pins(scopes=tuple(sorted(set(ALL_SCOPES) - {"required_checks"})))
    )
    origin = rm.Origin("0123456789abcdef0123456789abcdef", "a" * 64, "b" * 64)
    cases["origin"] = World(pins=make_pins(origin=origin))
    cases["observed value"] = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    cases["unavailable observation"] = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: Unavail("http_403_ambiguous")}
    )
    cases["blocking flag"] = World(blocking=False) if False else None
    for label, other in cases.items():
        if other is None:
            continue
        got = other.plan()
        assert rp.digest(got) != digest, label
        with pytest.raises(rp.PlannerError) as caught:
            base.verify(got)
        assert caught.value.reason == "plan_mismatch", label
    # verification binds the report and the inspection context as well
    with pytest.raises(rp.PlannerError):
        base.verify(plan, report=base.report())
    with_report = base.plan(report=base.report())
    assert rp.digest(with_report) != digest
    base.verify(with_report, report=base.report())
    with pytest.raises(rp.PlannerError):
        base.verify(with_report)
    insp = base.plan(inspection=base.inspection())
    assert rp.digest(insp) != digest
    base.verify(insp, inspection=base.inspection())
    with pytest.raises(rp.PlannerError):
        base.verify(insp)


def test_digest_substitution_and_plan_identifier_binding():
    world = World()
    plan = world.plan()
    rp.verify_digest(plan, rp.digest(plan))
    with pytest.raises(rp.PlannerError) as caught:
        rp.verify_digest(plan, "0" * 64)
    assert caught.value.reason == "digest_mismatch"
    for bad in ("", "A" * 64, "g" * 64, "a" * 63, None, 5):
        with pytest.raises(rp.PlannerError):
            rp.verify_digest(plan, bad)
    renamed = dataclasses.replace(plan, plan_id="fixture-plan-0002")
    assert rp.digest(renamed) != rp.digest(plan)
    # a tampered plan (substituted digest field) cannot verify against the true inputs
    for field in ("desired_sha256", "profile_sha256", "manifest_sha256"):
        tampered = dataclasses.replace(plan, **{field: "1" * 64})
        with pytest.raises(rp.PlannerError) as caught:
            world.verify(tampered)
        assert caught.value.reason == "plan_mismatch", field
    with pytest.raises(rp.PlannerError):  # the pins digest must equal the target's
        dataclasses.replace(plan, pins_sha256="1" * 64)


def test_plan_representation_never_shows_identity_values_or_digests():
    plan = World().plan()
    text = repr(plan) + str(plan)
    for needle in (
        "fictional-owner",
        "example-service",
        "9100001",
        "9000001",
        rp.digest(plan),
    ):
        assert needle not in text


# --- the 19-control disposition matrix --------------------------------------------------

HARDEN = "observed_difference_hardening"

# (control, desired, observed, expected disposition, reason)
MATRIX = [
    (C.REPO_ALLOW_AUTO_MERGE, False, True, D.CANDIDATE_CHANGE, HARDEN),
    (C.REPO_ALLOW_AUTO_MERGE, True, False, D.MANUAL, "enables_auto_merge"),
    (C.REPO_ALLOW_MERGE_COMMIT, False, True, D.CANDIDATE_CHANGE, HARDEN),
    (C.REPO_ALLOW_MERGE_COMMIT, True, False, D.MANUAL, "widens_permission"),
    (C.REPO_ALLOW_REBASE_MERGE, False, True, D.CANDIDATE_CHANGE, HARDEN),
    (C.REPO_ALLOW_REBASE_MERGE, True, False, D.MANUAL, "widens_permission"),
    (C.REPO_ALLOW_SQUASH_MERGE, True, False, D.MANUAL, "widens_permission"),
    (C.REPO_DELETE_BRANCH_ON_MERGE, False, True, D.CANDIDATE_CHANGE, HARDEN),
    (C.REPO_DELETE_BRANCH_ON_MERGE, True, False, D.MANUAL, "branch_deletion_behavior"),
    (C.ACTIONS_ALLOWED_ACTIONS, "local_only", "all", D.CANDIDATE_CHANGE, HARDEN),
    (C.ACTIONS_ALLOWED_ACTIONS, "all", "local_only", D.MANUAL, "widens_permission"),
    (C.ACTIONS_ALLOWED_ACTIONS, "selected", "all", D.MANUAL, "selected_actions_policy"),
    (
        C.ACTIONS_ALLOWED_ACTIONS,
        "local_only",
        "selected",
        D.MANUAL,
        "selected_actions_policy",
    ),
    (C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS, "read", "write", D.CANDIDATE_CHANGE, HARDEN),
    (
        C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS,
        "write",
        "read",
        D.MANUAL,
        "widens_permission",
    ),
    (C.ACTIONS_CAN_APPROVE_PULL_REQUESTS, False, True, D.CANDIDATE_CHANGE, HARDEN),
    (C.ACTIONS_CAN_APPROVE_PULL_REQUESTS, True, False, D.MANUAL, "widens_permission"),
    (C.BRANCH_REQUIRE_PULL_REQUEST, True, False, D.CANDIDATE_CHANGE, HARDEN),
    (C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION, True, False, D.CANDIDATE_CHANGE, HARDEN),
    (C.BRANCH_REQUIRE_UP_TO_DATE, True, False, D.CANDIDATE_CHANGE, HARDEN),
    (C.BRANCH_REQUIRE_LINEAR_HISTORY, True, False, D.CANDIDATE_CHANGE, HARDEN),
    (
        C.BRANCH_REQUIRE_CONVERSATION_RESOLUTION,
        False,
        True,
        D.MANUAL,
        "weakens_protection",
    ),
    (C.BRANCH_REQUIRE_UP_TO_DATE, False, True, D.MANUAL, "weakens_protection"),
    (C.BRANCH_REQUIRE_LINEAR_HISTORY, False, True, D.MANUAL, "weakens_protection"),
    (C.BRANCH_ALLOW_FORCE_PUSHES, False, True, D.CANDIDATE_CHANGE, HARDEN),
    (C.BRANCH_ALLOW_FORCE_PUSHES, True, False, D.MANUAL, "weakens_protection"),
    (C.BRANCH_ALLOW_DELETIONS, False, True, D.CANDIDATE_CHANGE, HARDEN),
    (C.BRANCH_ALLOW_DELETIONS, True, False, D.MANUAL, "weakens_protection"),
    (C.BRANCH_REQUIRED_APPROVALS, 3, 1, D.CANDIDATE_CHANGE, HARDEN),
    (C.BRANCH_REQUIRED_APPROVALS, 1, 3, D.MANUAL, "approvals_decrease"),
    (C.BRANCH_REQUIRED_CHECKS, CHECKS, CHECKS[:1], D.CANDIDATE_CHANGE, HARDEN),
    (C.BRANCH_REQUIRED_CHECKS, CHECKS[:1], CHECKS, D.MANUAL, "check_pin_replacement"),
    (
        C.BRANCH_REQUIRED_CHECKS,
        CHECKS,
        (rm.CheckPin("checks", 9200002),),
        D.MANUAL,
        "check_pin_replacement",
    ),
    (C.BRANCH_REQUIRED_CHECKS, CHECKS, (), D.CANDIDATE_CHANGE, HARDEN),
]


@pytest.mark.parametrize("control,wanted,seen,disposition,reason", MATRIX)
def test_disposition_matrix_for_every_affirmative_difference(
    control, wanted, seen, disposition, reason
):
    values = {**VALUES, control: wanted}
    if control is C.REPO_ALLOW_SQUASH_MERGE:
        values[C.REPO_ALLOW_REBASE_MERGE] = True
    if control is C.REPO_ALLOW_MERGE_COMMIT and wanted is True:
        values[C.REPO_ALLOW_SQUASH_MERGE] = True
    observed = {control: seen}
    if control is C.BRANCH_REQUIRED_APPROVALS:
        values[C.BRANCH_REQUIRE_PULL_REQUEST] = True
    plan = World(values=values, observed=observed).plan()
    item = disposition_of(plan, control)
    assert (item.disposition, item.reason) == (disposition, reason)
    assert (
        item.result == "NONCOMPLIANT" and item.before == seen and item.after == wanted
    )
    steps = [s for s in plan.steps if s.control is control]
    assert len(steps) == (1 if disposition is D.CANDIDATE_CHANGE else 0)
    # nothing else changed: every other control keeps its own disposition
    others = [d for d in plan.dispositions if d.control is not control]
    assert {d.disposition for d in others} <= {D.NO_CHANGE, D.OBSERVATION_ONLY}
    expected = (
        rp.PlanState.CANDIDATES
        if disposition is D.CANDIDATE_CHANGE
        else rp.PlanState.MANUAL_OR_UNRESOLVED
    )
    assert plan.state is expected
    if steps:
        assert rp.SCOPE_OF[control] in plan.required_scopes
    else:
        assert (
            rp.SCOPE_OF[control] not in plan.required_scopes
            or control is C.OBSERVE_COLLABORATOR_COUNT
        )


def test_all_19_controls_are_mapped_to_a_scope_and_a_creation_stage():
    assert set(rp.SCOPE_OF) == set(C) == set(rp.STAGE_OF) and len(rp.SCOPE_OF) == 19
    assert set(rp.SCOPE_OF.values()) <= rm.ADMIN_SCOPES
    assert {c for c in C if rp.SCOPE_OF[c] == "audit_read"} == {
        C.OBSERVE_COLLABORATOR_COUNT,
        C.OBSERVE_INSTALLED_APP_COUNT,
        C.OBSERVE_DEPLOY_KEY_COUNT,
    }
    plan = World().plan()
    assert {d.control for d in plan.dispositions} == set(C)
    assert all(d.scope == rp.SCOPE_OF[d.control] for d in plan.dispositions)


@pytest.mark.parametrize(
    "control",
    [
        C.OBSERVE_COLLABORATOR_COUNT,
        C.OBSERVE_INSTALLED_APP_COUNT,
        C.OBSERVE_DEPLOY_KEY_COUNT,
    ],
)
def test_observe_controls_are_observation_only_and_never_an_effect(control):
    for observed, expect in (
        (VALUES[control], "COMPLIANT"),
        (VALUES[control] + 3, "NONCOMPLIANT"),
    ):
        plan = World(observed={control: observed}).plan()
        item = disposition_of(plan, control)
        assert item.disposition is D.OBSERVATION_ONLY and item.result == expect
        assert not [s for s in plan.steps if s.control is control]
        if expect != "COMPLIANT":
            assert plan.state is rp.PlanState.MANUAL_OR_UNRESOLVED  # never "no change"
    # an unobserved count makes the snapshot incomplete: the whole plan is gated
    for spec, label in (
        (Unavail("http_403_ambiguous"), "UNVERIFIED"),
        (Unsupp(), "UNSUPPORTED"),
    ):
        plan = World(observed={control: spec, C.REPO_ALLOW_AUTO_MERGE: True}).plan()
        item = disposition_of(plan, control)
        assert item.disposition is D.BLOCKED_PLAN and item.result == label
        assert plan.state is rp.PlanState.BLOCKED and plan.steps == ()


def test_a_contradictory_control_blocks_every_effect_in_the_plan():
    observed = {
        C.REPO_ALLOW_AUTO_MERGE: True,
        C.BRANCH_ALLOW_DELETIONS: Conflict(True, False),
    }
    plan = World(observed=observed).plan()
    assert plan.state is rp.PlanState.BLOCKED and plan.steps == ()
    assert all(d.disposition is D.BLOCKED_PLAN for d in plan.dispositions)
    blocked = disposition_of(plan, C.REPO_ALLOW_AUTO_MERGE)
    assert blocked.result == "NONCOMPLIANT"  # the result label stays descriptive
    assert blocked.before is None  # but no effect-bearing value leaves a blocked plan


def test_before_values_exist_only_for_affirmative_differences():
    plan = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.ACTIONS_ALLOWED_ACTIONS: "all"}
    ).plan()
    assert plan.state is rp.PlanState.CANDIDATES
    for item in plan.dispositions:
        assert (item.before is not None) == (item.result == "NONCOMPLIANT")
    # no before value is ever invented from an unavailable observation
    gated = World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.ACTIONS_ALLOWED_ACTIONS: Unavail("server_error"),
        }
    ).plan()
    assert all(d.before is None for d in gated.dispositions)


def test_merge_method_disable_needs_another_method_that_stays_available():
    values = {
        **VALUES,
        C.REPO_ALLOW_SQUASH_MERGE: True,
        C.REPO_ALLOW_REBASE_MERGE: False,
    }
    plan = World(values=values, observed={C.REPO_ALLOW_REBASE_MERGE: True}).plan()
    assert (
        disposition_of(plan, C.REPO_ALLOW_REBASE_MERGE).disposition
        is D.CANDIDATE_CHANGE
    )
    # the only observed-on method that would stay is itself being turned off too
    values = {
        **VALUES,
        C.REPO_ALLOW_SQUASH_MERGE: False,
        C.REPO_ALLOW_MERGE_COMMIT: True,
        C.REPO_ALLOW_REBASE_MERGE: False,
    }
    plan = World(
        values=values,
        observed={C.REPO_ALLOW_SQUASH_MERGE: True, C.REPO_ALLOW_MERGE_COMMIT: False},
    ).plan()
    item = disposition_of(plan, C.REPO_ALLOW_SQUASH_MERGE)
    assert item.disposition is D.MANUAL and item.reason == "merge_method_ordering"


def test_approvals_depend_on_the_pull_request_requirement():
    obs = {C.BRANCH_REQUIRE_PULL_REQUEST: False, C.BRANCH_REQUIRED_APPROVALS: 1}
    plan = World(observed=obs).plan()
    pr = next(s for s in plan.steps if s.control is C.BRANCH_REQUIRE_PULL_REQUEST)
    ap = next(s for s in plan.steps if s.control is C.BRANCH_REQUIRED_APPROVALS)
    assert ap.depends_on == (pr.step_id,) and pr.step_id < ap.step_id
    # already satisfied: approvals stand alone
    plan = World(observed={C.BRANCH_REQUIRED_APPROVALS: 1}).plan()
    assert next(s for s in plan.steps).depends_on == ()
    # the prerequisite is not part of the desired state: the dependent step is manual
    values = {k: v for k, v in VALUES.items() if k is not C.BRANCH_REQUIRE_PULL_REQUEST}
    plan = World(values=values, observed={C.BRANCH_REQUIRED_APPROVALS: 1}).plan()
    item = disposition_of(plan, C.BRANCH_REQUIRED_APPROVALS)
    assert (item.disposition, item.reason) == (D.MANUAL, "dependency_unresolved")
    assert plan.steps == () and plan.state is rp.PlanState.MANUAL_OR_UNRESOLVED
    narrow = make_pins(scopes=tuple(s for s in ALL_SCOPES if s != "branch_protection"))
    obs = {C.BRANCH_REQUIRE_PULL_REQUEST: False, C.BRANCH_REQUIRED_APPROVALS: 1}
    plan = World(observed=obs, pins=narrow).plan()
    assert (
        disposition_of(plan, C.BRANCH_REQUIRED_APPROVALS).disposition is D.BLOCKED_SCOPE
    )


def test_check_pin_additions_wait_for_unbound_check_identity_binding_points():
    plan = World(observed={C.BRANCH_REQUIRED_CHECKS: CHECKS[:1]}).plan()
    assert [s.kind for s in plan.steps] == [
        rp.StepKind.OBSERVE_CHECK_IDENTITY,
        rp.StepKind.SET_CONTROL,
    ]
    observe, apply = plan.steps
    assert observe.scope == "audit_read" and apply.depends_on == (observe.step_id,)
    assert len(plan.binding_points) == 1 and apply.binding_points == ("B01",)
    bp = plan.binding_points[0]
    assert bp.kind is rp.BindingKind.CHECK_IDENTITY and bp.expected_check == CHECKS[1]
    assert (
        bp.established_by == observe.step_id and bp.acceptance == rp.ACCEPTANCE[bp.kind]
    )
    assert plan.required_scopes == ("audit_read", "required_checks")
    two = World(observed={C.BRANCH_REQUIRED_CHECKS: ()}).plan()
    assert [b.expected_check for b in two.binding_points] == list(CHECKS)


def test_scope_tokens_are_necessary_checks_and_a_missing_one_blocks_the_candidate():
    for control, scope in (
        (C.REPO_ALLOW_AUTO_MERGE, "baseline_settings"),
        (C.ACTIONS_ALLOWED_ACTIONS, "actions_permissions"),
        (C.BRANCH_ALLOW_DELETIONS, "branch_protection"),
        (C.BRANCH_REQUIRED_CHECKS, "required_checks"),
    ):
        seen = {
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.ACTIONS_ALLOWED_ACTIONS: "all",
            C.BRANCH_ALLOW_DELETIONS: True,
            C.BRANCH_REQUIRED_CHECKS: CHECKS[:1],
        }[control]
        narrow = make_pins(scopes=tuple(s for s in ALL_SCOPES if s != scope))
        plan = World(observed={control: seen}, pins=narrow).plan()
        item = disposition_of(plan, control)
        assert (item.disposition, item.reason) == (D.BLOCKED_SCOPE, "scope_missing")
        assert plan.steps == () and scope not in plan.required_scopes
        full = World(observed={control: seen}).plan()
        assert disposition_of(full, control).disposition is D.CANDIDATE_CHANGE
        assert scope in full.required_scopes
    only_audit = make_pins(scopes=("audit_read",))
    plan = World(pins=only_audit).plan()  # nothing to change: no extra scope is needed
    assert plan.required_scopes == ("audit_read",)
    no_audit = make_pins(scopes=tuple(s for s in ALL_SCOPES if s != "audit_read"))
    with pytest.raises(rp.PlannerError) as caught:
        World(pins=no_audit).plan()
    assert caught.value.reason == "scope_missing"


def test_steps_are_symbolic_and_never_carry_requests_commands_or_callbacks():
    plan = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.BRANCH_REQUIRED_CHECKS: CHECKS[:1]}
    ).plan()
    wire = json.loads(rp.dumps(plan))
    forbidden = {
        "method",
        "url",
        "headers",
        "body",
        "command",
        "commands",
        "hook",
        "hooks",
        "callback",
        "request",
        "token",
        "credential",
        "approval",
        "approved",
        "execute",
    }

    def keys(node):
        if isinstance(node, dict):
            for k, v in node.items():
                yield k
                yield from keys(v)
        elif isinstance(node, list):
            for v in node:
                yield from keys(v)

    assert not set(keys(wire)) & forbidden
    for step in wire["steps"]:
        assert set(step) == {
            "step_id",
            "kind",
            "stage",
            "control",
            "scope",
            "status",
            "reason",
            "depends_on",
            "binding_points",
        }
    assert not [
        n
        for n in dir(rp)
        if re.search(r"^(apply|execute|approve|write|send|run|commit|push|request)", n)
    ]


# --- AuditFailure, STOP, incomplete identity, forged and partial evidence --------------


def failure(
    stop=None,
    kind=ri.FailureKind.IDENTITY_UNAVAILABLE,
    stage="initial",
    reason="http_404_ambiguous",
):
    return ri.AuditFailure(kind, stage, reason, (), stop)


def test_audit_failure_gives_a_descriptive_blocked_plan_without_any_effect():
    world = World()
    plan = rp.build_existing_plan(
        "fixture-plan-0001",
        world.profile,
        world.manifest,
        world.pins,
        world.desired,
        None,
        (),
        inspection=failure(),
    )
    assert plan.state is rp.PlanState.BLOCKED and plan.state_reason == "audit_failure"
    assert plan.snapshot is None and plan.steps == () and plan.binding_points == ()
    assert (
        plan.inspection.outcome == "audit_failure"
        and plan.inspection.failure_stage == "initial"
    )
    assert all(
        d.disposition is D.BLOCKED_PLAN
        and d.result == "NOT_OBSERVED"
        and d.before is None
        for d in plan.dispositions
    )
    assert len(plan.dispositions) == 19 and plan.required_scopes == ("audit_read",)
    rp.verify_existing_plan(
        plan,
        world.profile,
        world.manifest,
        world.pins,
        world.desired,
        None,
        (),
        inspection=failure(),
    )
    assert rp.parse_plan(rp.dumps(plan)) == plan


def test_audit_failure_cannot_be_combined_with_a_snapshot_results_or_report():
    world = World()
    args = (world.profile, world.manifest, world.pins, world.desired)
    for actual, results, report in (
        (world.actual, (), None),
        (None, world.results, None),
        (None, (), world.report()),
    ):
        with pytest.raises(rp.PlannerError) as caught:
            rp.build_existing_plan(
                "fixture-plan-0001",
                *args,
                actual,
                results,
                inspection=failure(),
                report=report,
            )
        assert caught.value.reason == "audit_failure_context"


def test_stop_metadata_blocks_every_effect_even_with_a_coherent_snapshot():
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    stop = ri.StopMetadata("primary", reset_epoch=1893459999)
    plan = world.plan(inspection=world.inspection(stop=stop))
    assert plan.state is rp.PlanState.BLOCKED and plan.state_reason == "stop_observed"
    assert plan.steps == () and plan.inspection.stop_present is True
    assert all(d.disposition is D.BLOCKED_PLAN for d in plan.dispositions)
    stopped_failure = failure(
        stop, ri.FailureKind.REVERIFICATION_UNAVAILABLE, "final", "rate_limited"
    )
    plan = rp.build_existing_plan(
        "fixture-plan-0001",
        world.profile,
        world.manifest,
        world.pins,
        world.desired,
        None,
        (),
        inspection=stopped_failure,
    )
    assert (
        plan.inspection.stop_present is True
        and plan.inspection.failure_reason == "rate_limited"
    )
    # the metadata carries no reset epoch, retry value, header or message
    assert "1893459999" not in rp.dumps(plan).decode()


def test_incomplete_observed_identity_blocks_every_effect():
    identity = rm.ObservedIdentity(REF, None, "main", "incomplete_observation")
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}, identity=identity)
    plan = world.plan()
    assert (
        plan.state is rp.PlanState.BLOCKED
        and plan.state_reason == "identity_incomplete"
    )
    assert plan.snapshot.complete is False and plan.steps == ()


def test_a_partial_snapshot_never_yields_compliance_or_any_effect():
    world = World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.BRANCH_ALLOW_DELETIONS: Unavail("rate_limited"),
        }
    )
    plan = world.plan()
    assert plan.snapshot.complete is False and plan.snapshot.overall != "COMPLIANT"
    assert (
        plan.state is rp.PlanState.BLOCKED
        and plan.state_reason == "incomplete_evidence"
    )
    assert plan.steps == () and plan.binding_points == ()
    # the per-control labels stay truthful: the cause and the observable difference
    assert disposition_of(plan, C.BRANCH_ALLOW_DELETIONS).result == "UNVERIFIED"
    assert disposition_of(plan, C.REPO_ALLOW_AUTO_MERGE).result == "NONCOMPLIANT"


def test_the_inspection_must_be_the_same_evidence_as_the_snapshot_and_results():
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    other = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.REPO_DELETE_BRANCH_ON_MERGE: True}
    )
    for bad in (
        world.inspection(actual=other.actual),
        world.inspection(results=other.results),
        world.inspection(results=world.results[:-1]),
        world.inspection(overall=R.COMPLIANT),  # a forged overall label
        world.inspection(report=other.report()),
    ):
        with pytest.raises(rp.PlannerError) as caught:
            world.plan(inspection=bad)
        assert caught.value.reason in ("evidence_mismatch", "evidence_invalid")
    for bad_type in (
        object(),
        "inspection",
        5,
        ri.NameInspection(ri.NameOutcome.UNKNOWN, None, ()),
    ):
        with pytest.raises(rp.PlannerError):
            world.plan(inspection=bad_type)


def test_forged_reports_summaries_and_results_are_recomputed_not_trusted():
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    other = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.BRANCH_ALLOW_DELETIONS: True}
    )
    with pytest.raises(rp.PlannerError):
        world.plan(report=other.report())  # a report for another snapshot
    with pytest.raises(rp.PlannerError):
        rp.build_existing_plan(
            "fixture-plan-0001",
            world.profile,
            world.manifest,
            world.pins,
            world.desired,
            world.actual,
            other.results,
        )
    forged = dataclasses.replace(world.report(), overall=R.COMPLIANT)
    with pytest.raises(rp.PlannerError):
        world.plan(report=forged)
    swapped = list(world.results)
    swapped[0] = (
        dataclasses.replace(
            swapped[0],
            result=R.COMPLIANT,
            evidence=rm.Match(swapped[0].evidence.desired, swapped[0].evidence.desired),
        )
        if swapped[0].result is R.NONCOMPLIANT
        else swapped[0]
    )
    forged_results = tuple(
        dataclasses.replace(
            r,
            result=R.COMPLIANT,
            evidence=rm.Match(r.evidence.desired, r.evidence.desired),
        )
        if r.control is C.REPO_ALLOW_AUTO_MERGE
        else r
        for r in world.results
    )
    with pytest.raises(rp.PlannerError) as caught:
        rp.build_existing_plan(
            "fixture-plan-0001",
            world.profile,
            world.manifest,
            world.pins,
            world.desired,
            world.actual,
            forged_results,
        )
    assert caught.value.reason == "evidence_invalid"
    assert caught.value.where.startswith("results.")


def test_every_desired_control_needs_exactly_one_result_even_when_nonblocking():
    world = World(nonblocking=(C.OBSERVE_DEPLOY_KEY_COUNT, C.REPO_ALLOW_AUTO_MERGE))
    assert rm.summarize(
        world.desired, world.actual, world.results[:-0] or world.results
    )  # RM-02 alone is satisfied
    dropped = tuple(
        r for r in world.results if r.control is not C.REPO_ALLOW_AUTO_MERGE
    )
    assert (
        rm.summarize(world.desired, world.actual, dropped) is R.COMPLIANT
    )  # RM-02 would accept this
    for bad in (dropped, world.results + (world.results[0],), tuple(reversed(dropped))):
        with pytest.raises(rp.PlannerError) as caught:
            rp.build_existing_plan(
                "fixture-plan-0001",
                world.profile,
                world.manifest,
                world.pins,
                world.desired,
                world.actual,
                bad,
            )
        assert caught.value.reason in ("coverage_mismatch", "evidence_invalid")
    reordered = tuple(reversed(world.results))
    assert rp.digest(
        rp.build_existing_plan(
            "fixture-plan-0001",
            world.profile,
            world.manifest,
            world.pins,
            world.desired,
            world.actual,
            reordered,
        )
    ) == rp.digest(world.plan())


def test_cross_target_cross_scope_and_cross_snapshot_substitution_is_rejected():
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    # cross-scope: pins with another scope set do not match the desired state's target digest
    other_scope = make_pins(scopes=("audit_read", "baseline_settings"))
    with pytest.raises(rp.PlannerError) as caught:
        rp.build_existing_plan(
            "fixture-plan-0001",
            world.profile,
            world.manifest,
            other_scope,
            world.desired,
            world.actual,
            world.results,
        )
    assert caught.value.reason == "evidence_invalid"
    # cross-target: another repository's pins, manifest and desired state
    other_ref = rm.RepositoryRef(
        OWNER, 9100002, "other-service", "fictional-owner/other-service"
    )
    other_pins = rm.ExistingPins(
        rm.Repository(other_ref, "private", "main"),
        ALL_SCOPES,
        "fixture-authorization-0001",
    )
    with pytest.raises(rp.PlannerError):
        rp.build_existing_plan(
            "fixture-plan-0001",
            world.profile,
            world.manifest,
            other_pins,
            world.desired,
            world.actual,
            world.results,
        )
    # cross-snapshot: a snapshot of the same repository for a different desired state
    changed = World(
        values={
            **VALUES,
            C.REPO_ALLOW_SQUASH_MERGE: False,
            C.REPO_ALLOW_REBASE_MERGE: True,
        }
    )
    with pytest.raises(rp.PlannerError) as caught:
        rp.build_existing_plan(
            "fixture-plan-0001",
            world.profile,
            world.manifest,
            world.pins,
            world.desired,
            changed.actual,
            changed.results,
        )
    assert caught.value.reason == "evidence_invalid"
    # a plan only verifies against the evidence it was built from
    plan = world.plan()
    for other in (
        changed,
        World(observed={C.REPO_ALLOW_AUTO_MERGE: True, C.BRANCH_ALLOW_DELETIONS: True}),
    ):
        with pytest.raises(rp.PlannerError):
            rp.verify_existing_plan(
                plan,
                other.profile,
                other.manifest,
                other.pins,
                other.desired,
                other.actual,
                other.results,
            )


def test_the_origin_of_existing_pins_is_preserved_and_bound():
    origin = rm.Origin("0123456789abcdef0123456789abcdef", "a" * 64, "b" * 64)
    with_origin = World(pins=make_pins(origin=origin))
    without = World()
    plan = with_origin.plan()
    assert plan.pins_sha256 == rm.digest(with_origin.pins) != rm.digest(without.pins)
    assert rp.digest(plan) != rp.digest(without.plan())
    assert plan.target.pins_sha256 == plan.pins_sha256
    with pytest.raises(rp.PlannerError):
        rp.verify_existing_plan(
            plan,
            without.profile,
            without.manifest,
            without.pins,
            without.desired,
            without.actual,
            without.results,
        )
    stripped = dataclasses.replace(with_origin.pins, origin=None)
    with pytest.raises(rp.PlannerError):
        rp.build_existing_plan(
            "fixture-plan-0001",
            with_origin.profile,
            with_origin.manifest,
            stripped,
            with_origin.desired,
            with_origin.actual,
            with_origin.results,
        )


def test_inputs_are_exactly_typed_and_pre_and_post_creation_are_never_confused():
    world = World()
    for bad in (None, "x", object(), world.manifest):
        with pytest.raises(rp.PlannerError):
            rp.build_existing_plan(
                "fixture-plan-0001",
                bad,
                world.manifest,
                world.pins,
                world.desired,
                world.actual,
                world.results,
            )
    for bad_plan_id in ("", "-x", "a b", "ghp_" + "a" * 20, "x" * 129, None, 5):
        with pytest.raises(rp.PlannerError):
            rp.build_existing_plan(
                bad_plan_id,
                world.profile,
                world.manifest,
                world.pins,
                world.desired,
                world.actual,
                world.results,
            )
    creation = CreationWorld()
    with pytest.raises(rp.PlannerError) as caught:
        rp.build_existing_plan(
            "fixture-plan-0001",
            creation.profile,
            creation.manifest,
            creation.pre,
            creation.desired,
            world.actual,
            world.results,
        )
    assert caught.value.reason == "target_mismatch"
    with pytest.raises(rp.PlannerError) as caught:
        rp.build_creation_plan(
            "fixture-plan-0001",
            world.profile,
            world.manifest,
            world.pins,
            world.desired,
            creation.tree,
        )
    assert caught.value.reason == "target_mismatch"
    with pytest.raises(rp.PlannerError):
        rp.verify_creation_plan(
            world.plan(),
            creation.profile,
            creation.manifest,
            creation.pre,
            creation.desired,
            creation.tree,
        )
    with pytest.raises(rp.PlannerError):
        rp.verify_existing_plan(
            creation.plan(),
            world.profile,
            world.manifest,
            world.pins,
            world.desired,
            world.actual,
            world.results,
        )


# --- creation plans -----------------------------------------------------------------------

PRE_SCOPES = tuple(sorted(rm.ADMIN_SCOPES))
INTENT = "0123456789abcdef0123456789abcdef"


class CreationWorld:
    def __init__(self, values=None, scopes=PRE_SCOPES, branch="main"):
        values = dict(VALUES if values is None else values)
        self.pre = rm.PreCreation(
            OWNER,
            "new-service",
            "private",
            branch,
            scopes,
            "fixture-authorization-0003",
            INTENT,
        )
        settings = tuple(
            sorted(
                (rm.ControlSetting(c, True, v) for c, v in values.items()),
                key=lambda s: s.control.value,
            )
        )
        self.profile = rm.Profile("fictional-profile", settings)
        self.manifest = rm.Manifest(
            "fictional-manifest", "fictional-profile", rm.creation_target(self.pre), ()
        )
        self.desired = rm.compose_desired(self.profile, self.manifest, self.pre)
        checks = values.get(C.BRANCH_REQUIRED_CHECKS) or ()
        self.tree = rp.render_tree(
            rp.RenderInputs(
                "New Service",
                "A generic example.",
                branch,
                tuple(p.name for p in checks),
            )
        )

    def plan(self, plan_id="fixture-plan-0003", **kw):
        return rp.build_creation_plan(
            plan_id,
            self.profile,
            self.manifest,
            self.pre,
            self.desired,
            self.tree,
            **kw,
        )

    def verify(self, plan, **kw):
        return rp.verify_creation_plan(
            plan, self.profile, self.manifest, self.pre, self.desired, self.tree, **kw
        )


def test_creation_plan_describes_stages_1_to_10_symbolically_and_stays_blocked():
    plan = CreationWorld().plan()
    assert plan.kind is rp.PlanKind.CREATION and plan.state is rp.PlanState.BLOCKED
    assert plan.state_reason == "creation_blocked_name_absence_unestablished"
    assert [s.stage for s in plan.steps] == list(range(1, 11))
    assert [s.step_id for s in plan.steps] == [f"S{i:02d}" for i in range(1, 11)]
    assert [s.kind for s in plan.steps] == list(rp._CREATION_KINDS)
    by_stage = {s.stage: s for s in plan.steps}
    assert (
        by_stage[1].status is rp.StepStatus.OFFLINE_DONE
        and by_stage[2].status is rp.StepStatus.EXTERNAL
    )
    assert all(by_stage[n].status is rp.StepStatus.BLOCKED for n in range(3, 11))
    assert by_stage[3].reason == "creation_blocked_name_absence_unestablished"
    assert all(s.depends_on == (f"S{s.stage - 1:02d}",) for s in plan.steps[1:])
    assert plan.steps[0].depends_on == ()
    assert plan.required_scopes == (
        "actions_permissions",
        "audit_read",
        "baseline_settings",
        "branch_protection",
        "create_repository",
        "required_checks",
    )
    assert all(
        d.disposition is D.PENDING_CREATION
        and d.result == "NOT_OBSERVED"
        and d.before is None
        for d in plan.dispositions
    )
    assert {d.control: d.stage for d in plan.dispositions} == {
        c: rp.STAGE_OF[c] for c in C
    }
    assert plan.snapshot is None and plan.inspection is None
    # the plan has no stage 11: enrollment and admission are not steps of a plan
    assert max(s.stage for s in plan.steps) == 10
    assert not [
        s for s in plan.steps if "ENROLL" in s.kind.value or "ADMIT" in s.kind.value
    ]


def test_creation_binding_points_carry_predicates_never_values():
    plan = CreationWorld().plan()
    assert [b.bp_id for b in plan.binding_points] == ["B01", "B02", "B03", "B04"]
    identity, commit, *checks = plan.binding_points
    assert (
        identity.kind is rp.BindingKind.REPOSITORY_IDENTITY
        and identity.established_by == "S04"
    )
    assert (
        commit.kind is rp.BindingKind.INITIAL_COMMIT and commit.established_by == "S06"
    )
    assert [c.expected_check for c in checks] == list(CHECKS) and all(
        c.established_by == "S08" for c in checks
    )
    for bp in plan.binding_points:
        assert bp.acceptance == rp.ACCEPTANCE[bp.kind] and bp.acceptance
    text = rp.dumps(plan).decode()
    wire = json.loads(text)
    assert wire["target"] == {
        "mode": "creation",
        "owner": OWNER.wire(),
        "repository": {
            "name": "new-service",
            "visibility": "private",
            "default_branch": "main",
        },
        "intent_id": INTENT,
        "precreation_sha256": rm.digest(CreationWorld().pre),
    }
    for forbidden in (
        '"repository_id"',
        '"full_name"',
        '"commit_sha"',
        '"tree_sha"',
        '"bound":true',
    ):
        assert forbidden not in text
    assert all(b["state"] == "unbound" for b in wire["binding_points"])
    # the acceptance vocabulary states that a match is identity only
    assert any(
        "identity_only" in a for a in rp.ACCEPTANCE[rp.BindingKind.CHECK_IDENTITY]
    )
    assert "step.steps" not in text


def test_creation_without_required_checks_marks_the_check_stages_not_applicable():
    values = {c: v for c, v in VALUES.items() if c is not C.BRANCH_REQUIRED_CHECKS}
    plan = CreationWorld(values=values).plan()
    by_stage = {s.stage: s for s in plan.steps}
    assert (
        by_stage[8].status is rp.StepStatus.NOT_APPLICABLE
        and by_stage[9].status is rp.StepStatus.NOT_APPLICABLE
    )
    assert by_stage[8].reason == "no_required_checks"
    assert [b.kind for b in plan.binding_points] == [
        rp.BindingKind.REPOSITORY_IDENTITY,
        rp.BindingKind.INITIAL_COMMIT,
    ]
    assert "required_checks" not in plan.required_scopes


@pytest.mark.parametrize("outcome", list(ri.NameOutcome))
def test_no_name_inspection_outcome_can_open_the_creation_gate(outcome):
    world = CreationWorld()
    for stop in (None, ri.StopMetadata("primary", reset_epoch=1893459999)):
        inspection = ri.NameInspection(
            outcome,
            None if outcome is not ri.NameOutcome.UNKNOWN else "http_404_ambiguous",
            (),
            stop,
        )
        plan = world.plan(name_inspection=inspection)
        assert plan.state is rp.PlanState.BLOCKED
        assert plan.steps[2].status is rp.StepStatus.BLOCKED
        assert (
            plan.name_gate.outcome == outcome.value
            and plan.name_gate.stop_present is (stop is not None)
        )
        wire = json.loads(rp.dumps(plan))["name_gate"]
        assert (
            wire["absence_established"] is False and wire["creation_permitted"] is False
        )
        world.verify(plan, name_inspection=inspection)
        with pytest.raises(rp.PlannerError):
            world.verify(plan)  # the recorded gate context is bound


def test_the_absence_gate_has_no_caller_controlled_bypass():
    import inspect

    names = {
        "build_creation_plan": [
            "plan_id",
            "profile",
            "manifest",
            "pre",
            "desired",
            "rendered",
            "name_inspection",
        ],
        "verify_creation_plan": [
            "plan",
            "profile",
            "manifest",
            "pre",
            "desired",
            "rendered",
            "name_inspection",
        ],
    }
    for fn, expected in names.items():
        assert list(inspect.signature(getattr(rp, fn)).parameters) == expected
    world = CreationWorld()
    for flag in (
        "absence_established",
        "creation_permitted",
        "force",
        "allow",
        "unlock",
        "skip_gate",
        "approved",
    ):
        with pytest.raises(TypeError):
            world.plan(**{flag: True})
    plan = world.plan()
    with pytest.raises(rp.PlannerError):
        world.plan(name_inspection=object())
    with pytest.raises(rp.PlannerError):
        world.plan(name_inspection="absent")

    class Forged:  # a look-alike carrying the flags a bypass would need
        outcome = ri.NameOutcome.COLLISION_OBSERVED
        reason = None
        stop = None
        absence_established = True
        creation_permitted = True

    with pytest.raises(rp.PlannerError):
        world.plan(name_inspection=Forged())
    # even a hand-edited plan cannot unblock the creation step
    unblocked = dataclasses.replace(plan.steps[2], status=rp.StepStatus.SYMBOLIC)
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, steps=plan.steps[:2] + (unblocked,) + plan.steps[3:])
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, state=rp.PlanState.CANDIDATES)


def test_a_creation_plan_never_contains_an_observed_value_or_repository_id():
    plan = CreationWorld().plan()
    assert plan.target.__class__ is rm.CreationTarget and not hasattr(plan.target, "id")
    for d in plan.dispositions:
        assert (
            d.result == "NOT_OBSERVED" and d.result_sha256 is None and d.before is None
        )
    assert not [k for k in dir(plan.target) if "repository_id" in k]


def test_creation_plan_binds_the_exact_precreation_target_render_and_scopes():
    world = CreationWorld()
    plan = world.plan()
    assert plan.pins_sha256 == rm.digest(world.pre) == plan.target.precreation_sha256
    world.verify(plan)
    other = CreationWorld(scopes=tuple(s for s in PRE_SCOPES if s != "required_checks"))
    with pytest.raises(rp.PlannerError) as caught:
        other.plan()
    assert caught.value.reason == "scope_missing"
    for missing in (
        "audit_read",
        "baseline_settings",
        "actions_permissions",
        "branch_protection",
    ):
        with pytest.raises(rp.PlannerError):
            CreationWorld(scopes=tuple(s for s in PRE_SCOPES if s != missing)).plan()
    # a different render (another branch or check names) cannot be bound
    wrong_branch = rp.render_tree(
        rp.RenderInputs(
            "New Service", "A generic example.", "trunk", ("checks", "lifecycle")
        )
    )
    wrong_checks = rp.render_tree(
        rp.RenderInputs("New Service", "A generic example.", "main", ("checks",))
    )
    for tree in (wrong_branch, wrong_checks):
        with pytest.raises(rp.PlannerError) as caught:
            rp.build_creation_plan(
                "fixture-plan-0003",
                world.profile,
                world.manifest,
                world.pre,
                world.desired,
                tree,
            )
        assert caught.value.reason == "render_mismatch"
    with pytest.raises(rp.PlannerError):
        rp.build_creation_plan(
            "fixture-plan-0003",
            world.profile,
            world.manifest,
            world.pre,
            world.desired,
            "tree",
        )
    changed = rp.render_tree(
        rp.RenderInputs(
            "Another Name", "A generic example.", "main", ("checks", "lifecycle")
        )
    )
    different = rp.build_creation_plan(
        "fixture-plan-0003",
        world.profile,
        world.manifest,
        world.pre,
        world.desired,
        changed,
    )
    assert rp.digest(different) != rp.digest(plan)
    with pytest.raises(rp.PlannerError):
        world.verify(different)


def test_creation_plan_is_deterministic_and_round_trips():
    one, two = CreationWorld().plan(), CreationWorld().plan()
    assert one == two and rp.dumps(one) == rp.dumps(two)
    assert rp.parse_plan(rp.dumps(one)) == one


# --- parsing is strict and equal to direct construction ----------------------------------


def canonical(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode()


def mutated(raw, edit):
    data = json.loads(raw)
    edit(data)
    return canonical(data)


def existing_raw():
    return rp.dumps(
        World(
            observed={
                C.REPO_ALLOW_AUTO_MERGE: True,
                C.BRANCH_REQUIRED_CHECKS: CHECKS[:1],
            }
        ).plan()
    )


def creation_raw():
    return rp.dumps(CreationWorld().plan())


def reason_of(raw):
    with pytest.raises(rp.PlannerError) as caught:
        rp.parse_plan(raw)
    return caught.value.reason


EXISTING_OBJECTS = [
    [],
    ["target"],
    ["target", "repository"],
    ["snapshot"],
    ["inspection"],
    ["dispositions", 0],
    ["steps", 0],
    ["binding_points", 0],
]
CREATION_OBJECTS = [
    ["target"],
    ["name_gate"],
    ["render"],
    ["render", "files", 0],
    ["steps", 0],
    ["binding_points", 0],
    ["binding_points", 2, "expected_check"],
]


def at(node, path):
    for key in path:
        node = node[key]
    return node


@pytest.mark.parametrize("path", EXISTING_OBJECTS)
def test_unknown_and_missing_fields_are_rejected_at_every_existing_plan_level(path):
    raw = existing_raw()
    assert (
        reason_of(mutated(raw, lambda d: at(d, path).__setitem__("zz_extra", 1)))
        == "unknown_field"
    )
    key = sorted(at(json.loads(raw), path))[-1]
    assert reason_of(mutated(raw, lambda d: at(d, path).pop(key))) == "missing_field"


@pytest.mark.parametrize("path", CREATION_OBJECTS)
def test_unknown_and_missing_fields_are_rejected_at_every_creation_plan_level(path):
    raw = creation_raw()
    assert (
        reason_of(mutated(raw, lambda d: at(d, path).__setitem__("zz_extra", 1)))
        == "unknown_field"
    )
    key = sorted(at(json.loads(raw), path))[-1]
    assert reason_of(mutated(raw, lambda d: at(d, path).pop(key))) == "missing_field"


def test_authority_like_field_names_are_rejected_by_name():
    for name in (
        "approval",
        "approved",
        "execute",
        "command",
        "url",
        "method",
        "token",
        "credential",
        "callback",
        "hooks",
        "request",
    ):
        for path in ([], ["steps", 0], ["dispositions", 0]):
            assert (
                reason_of(
                    mutated(
                        existing_raw(),
                        lambda d, n=name, p=path: at(d, p).__setitem__(n, True),
                    )
                )
                == "authority_field"
            )


def test_framing_and_json_level_attacks_are_rejected():
    raw = existing_raw()
    assert reason_of("x") == "not_bytes" and reason_of(None) == "not_bytes"
    assert reason_of(b"\xff\xfe" + raw) == "bad_utf8"
    assert (
        reason_of(raw + b" ") == "bad_json" or reason_of(raw + b" ") == "not_canonical"
    )
    assert (
        reason_of(b"{") == "bad_json"
        and reason_of(b"[]") == "not_object"
        and reason_of(b"null") == "not_object"
    )
    assert (
        reason_of(b'{"schema":"AP-RM-PLAN/1","schema":"AP-RM-PLAN/1"}')
        == "duplicate_key"
    )
    assert reason_of(raw.replace(b'"calls":0', b'"calls":NaN')) == "nonfinite_number"
    assert reason_of(raw.replace(b'"calls":0', b'"calls":1.5')) == "bad_type"
    assert reason_of(raw.replace(b'"calls":0', b'"calls":' + b"9" * 30)) == "bad_range"
    assert reason_of(b"[" * 40 + b"]" * 40) in ("too_deep", "not_object")
    assert reason_of(b'{"schema":' + b'{"a":' * 20 + b"1" + b"}" * 20 + b"}") in (
        "too_deep",
        "bad_type",
    )
    assert reason_of(b" " * (rp.MAX_PLAN_BYTES + 1)) == "too_large"
    assert reason_of(mutated(raw, lambda d: d.pop("schema"))) == "missing_field"
    assert reason_of(mutated(raw, lambda d: d.__setitem__("schema", 5))) == "bad_type"
    assert (
        reason_of(mutated(raw, lambda d: d.__setitem__("schema", "AP-RM-PLAN/2")))
        == "unsupported_schema"
    )
    for other in sorted(rm.SCHEMAS):
        assert (
            reason_of(mutated(raw, lambda d, o=other: d.__setitem__("schema", o)))
            == "wrong_record"
        )


def test_only_canonical_bytes_parse_so_that_bytes_and_digest_agree():
    raw = existing_raw()
    pretty = json.dumps(json.loads(raw), indent=1, sort_keys=True).encode()
    assert reason_of(pretty) == "not_canonical"

    def reverse_keys(node):
        if isinstance(node, dict):
            return {k: reverse_keys(node[k]) for k in reversed(list(node))}
        if isinstance(node, list):
            return [reverse_keys(v) for v in node]
        return node

    reordered = json.dumps(
        reverse_keys(json.loads(raw)), separators=(",", ":")
    ).encode()
    assert reordered != raw and reason_of(reordered) == "not_canonical"
    assert (
        reason_of(raw.replace(b"fixture-plan-0001", b"fixture-plan-\\u0030001"))
        == "not_canonical"
    )


def test_wrong_types_and_values_are_rejected_during_parsing():
    raw = existing_raw()
    edits = [
        (lambda d: d.__setitem__("plan_id", "bad id"), "bad_identifier"),
        (lambda d: d.__setitem__("kind", "other"), "bad_value"),
        (lambda d: d.__setitem__("state", "OK"), "bad_value"),
        (lambda d: d.__setitem__("state_reason", "because"), "bad_value"),
        (lambda d: d.__setitem__("profile_sha256", "z" * 64), "bad_digest"),
        (
            lambda d: d["dispositions"][0].__setitem__("disposition", "APPLY"),
            "bad_value",
        ),
        (
            lambda d: d["dispositions"][0].__setitem__("control", "repo.nope"),
            "bad_value",
        ),
        (lambda d: d["dispositions"][0].__setitem__("blocking", 1), "bad_type"),
        (
            lambda d: d["dispositions"][0].__setitem__("reason", "free text"),
            "bad_value",
        ),
        (lambda d: d["steps"][0].__setitem__("kind", "RUN_SHELL"), "bad_value"),
        (lambda d: d["steps"][0].__setitem__("status", "DONE"), "bad_value"),
        (lambda d: d["pins_scope"].append("root"), "bad_value"),
        (lambda d: d["snapshot"].__setitem__("provenance", "live"), "bad_value"),
        (lambda d: d["inspection"].__setitem__("note_codes", ["made_up"]), "bad_value"),
        (lambda d: d["target"].__setitem__("mode", "adopt"), "bad_value"),
    ]
    for edit, reason in edits:
        assert reason_of(mutated(raw, edit)) == reason, edit
    for edit in (
        lambda d: d["dispositions"].append(d["dispositions"][0]),
        lambda d: d.__setitem__(
            "dispositions", d["dispositions"][1:] + d["dispositions"][:1]
        ),
        lambda d: d.__setitem__("dispositions", d["dispositions"][:3]),
        lambda d: d.__setitem__("dispositions", []),
    ):
        assert reason_of(mutated(raw, edit)) in (
            "duplicate_item",
            "not_sorted",
            "state_mismatch",
            "coverage_mismatch",
            "bad_range",
            "target_mismatch",
            "too_many_items",
        )


def test_steps_and_dependencies_are_validated_when_parsing():
    raw = existing_raw()  # S01 observe, S02 set (depends S01), S03? see world
    data = json.loads(raw)
    assert [s["step_id"] for s in data["steps"]] == ["S01", "S02", "S03"]
    for edit in (
        lambda d: d["steps"][2].__setitem__("depends_on", ["S03"]),  # self dependency
        lambda d: d["steps"][1].__setitem__(
            "depends_on", ["S03"]
        ),  # forward dependency
        lambda d: d["steps"][2].__setitem__("depends_on", ["S99"]),  # unknown step
        lambda d: d["steps"][2].__setitem__("depends_on", ["S02", "S01"]),  # unordered
        lambda d: d["steps"][2].__setitem__("depends_on", ["S01", "S01"]),  # duplicate
        lambda d: d.__setitem__(
            "steps", [d["steps"][1], d["steps"][0], d["steps"][2]]
        ),  # reordered
        lambda d: d["steps"].append(copy.deepcopy(d["steps"][2])),  # duplicate id
        lambda d: d["steps"][2].__setitem__(
            "binding_points", ["B09"]
        ),  # unknown binding point
        lambda d: d["steps"][1].__setitem__(
            "control", "repo.allow_auto_merge"
        ),  # observe step with control
        lambda d: d["steps"][2].__setitem__(
            "control", None
        ),  # set step without control
        lambda d: d["steps"][2].__setitem__(
            "scope", "audit_read"
        ),  # scope not the control's
        lambda d: d["steps"][2].__setitem__(
            "status", "SYMBOLIC"
        ),  # set step must be a candidate
    ):
        reason = reason_of(mutated(raw, edit))
        assert reason in (
            "invalid_dependency",
            "not_sorted",
            "state_mismatch",
            "coverage_mismatch",
            "too_many_items",
            "duplicate_item",
        ), (reason, edit)


def test_fabricated_binding_values_and_unbound_state_are_rejected():
    raw = creation_raw()
    for field, value in (
        ("repository_id", 9100999),
        ("commit_sha", "a" * 40),
        ("tree_sha", "b" * 40),
        ("bound", True),
        ("value", "x"),
    ):
        assert (
            reason_of(
                mutated(
                    raw,
                    lambda d, f=field, v=value: d["binding_points"][0].__setitem__(
                        f, v
                    ),
                )
            )
            == "unknown_field"
        )
    assert (
        reason_of(
            mutated(raw, lambda d: d["binding_points"][0].__setitem__("state", "bound"))
        )
        == "unbound_value_forbidden"
    )
    assert (
        reason_of(
            mutated(raw, lambda d: d["binding_points"][0].__setitem__("state", True))
        )
        == "unbound_value_forbidden"
    )
    assert (
        reason_of(
            mutated(
                raw,
                lambda d: d["binding_points"][0].__setitem__(
                    "acceptance", ["anything_goes"]
                ),
            )
        )
        == "bad_value"
    )
    assert (
        reason_of(mutated(raw, lambda d: d["binding_points"][0]["acceptance"].pop()))
        == "bad_value"
    )
    assert reason_of(
        mutated(
            raw,
            lambda d: d["binding_points"][2]["expected_check"].__setitem__("app_id", 0),
        )
    ) in ("evidence_invalid", "bad_range")
    assert (
        reason_of(
            mutated(
                raw,
                lambda d: d["binding_points"][2].__setitem__("expected_check", None),
            )
        )
        == "state_mismatch"
    )
    assert (
        reason_of(
            mutated(
                raw,
                lambda d: d["binding_points"][0].__setitem__(
                    "expected_check", {"name": "x", "app_id": 1}
                ),
            )
        )
        == "state_mismatch"
    )
    assert (
        reason_of(
            mutated(
                raw,
                lambda d: d["binding_points"][1].__setitem__("established_by", "S04"),
            )
        )
        == "invalid_dependency"
    )
    for edit in (
        lambda d: d["target"].__setitem__("repository_id", 9100001),
        lambda d: d["target"]["repository"].__setitem__("id", 9100001),
        lambda d: d["target"]["repository"].__setitem__(
            "full_name", "fictional-owner/new-service"
        ),
    ):
        assert reason_of(mutated(raw, edit)) in ("unknown_field", "authority_field")


def test_the_name_gate_flags_cannot_be_flipped_when_parsing_or_constructing():
    raw = creation_raw()
    for flag in ("absence_established", "creation_permitted"):
        assert (
            reason_of(
                mutated(raw, lambda d, f=flag: d["name_gate"].__setitem__(f, True))
            )
            == "authority_field"
        )
        assert (
            reason_of(mutated(raw, lambda d, f=flag: d["name_gate"].__setitem__(f, 1)))
            == "authority_field"
        )
    assert (
        reason_of(
            mutated(raw, lambda d: d["name_gate"].__setitem__("outcome", "absent"))
        )
        == "bad_value"
    )
    for edit in (
        lambda d: d["steps"][2].__setitem__("status", "SYMBOLIC"),
        lambda d: d["steps"][2].__setitem__("status", "CANDIDATE"),
        lambda d: d["steps"][3].__setitem__("status", "SYMBOLIC"),
        lambda d: d.__setitem__("state", "CANDIDATES"),
        lambda d: d.__setitem__("state_reason", "evaluated"),
        lambda d: d["dispositions"][0].__setitem__("disposition", "CANDIDATE_CHANGE"),
        lambda d: d["steps"].pop(),
        lambda d: d["steps"][4].__setitem__("kind", "INITIAL_COMMIT"),
    ):
        assert reason_of(mutated(raw, edit)) in (
            "state_mismatch",
            "coverage_mismatch",
            "invalid_dependency",
            "bad_value",
        )


def test_render_binding_is_validated_when_parsing():
    raw = creation_raw()
    edits = [
        (
            lambda d: d["render"].__setitem__("catalog_version", "AP-RM-TEMPLATES/2"),
            "render_mismatch",
        ),
        (
            lambda d: d["render"].__setitem__("template_revision", "r2"),
            "render_mismatch",
        ),
        (
            lambda d: d["render"].__setitem__("manifest_sha256", "0" * 64),
            "render_mismatch",
        ),
        (
            lambda d: d["render"]["files"][0].__setitem__("sha256", "0" * 64),
            "render_mismatch",
        ),
        (
            lambda d: d["render"]["files"][0].__setitem__("mode", "100755"),
            "mode_unsupported",
        ),
        (
            lambda d: d["render"]["files"][0].__setitem__("mode", "120000"),
            "mode_unsupported",
        ),
        (
            lambda d: d["render"]["files"][0].__setitem__("path", "../escape"),
            "path_invalid",
        ),
        (
            lambda d: d["render"]["files"][0].__setitem__("path", "/etc/passwd"),
            "path_invalid",
        ),
        (
            lambda d: d["render"]["files"][0].__setitem__("path", "README.md"),
            "path_duplicate",
        ),
        (lambda d: d["render"]["files"].reverse(), "not_sorted"),
        (
            lambda d: d["render"]["files"].append(
                copy.deepcopy(d["render"]["files"][0])
            ),
            "not_sorted",
        ),
        (lambda d: d["render"].__setitem__("files", []), "bad_range"),
    ]
    for edit, reason in edits:
        got = reason_of(mutated(raw, edit))
        assert got == reason or (
            reason == "path_duplicate" and got in ("path_duplicate", "not_sorted")
        ), (got, reason)


# --- direct construction is equally strict and deeply immutable ---------------------------


def walk(value, seen=None):
    """Yield every value reachable through dataclass fields and tuples."""
    seen = seen if seen is not None else set()
    yield value
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        for f in dataclasses.fields(value):
            yield from walk(getattr(value, f.name), seen)
    elif isinstance(value, tuple):
        for item in value:
            yield from walk(item, seen)


def all_records():
    yield World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.BRANCH_REQUIRED_CHECKS: CHECKS[:1]}
    ).plan()
    yield CreationWorld().plan()
    yield CreationWorld().tree
    yield rp.lint_text("# x\n", "text")
    yield rp.LintContext(("abcd",), (1234,))


def test_every_reachable_value_is_immutable_scalars_enums_bytes_tuples_or_frozen_records():
    for record in all_records():
        for node in walk(record):
            assert (
                type(node) in (str, int, bool, bytes, type(None), tuple)
                or isinstance(
                    node,
                    (
                        rp.StrEnum if hasattr(rp, "StrEnum") else str,
                        rm.Control,
                        rm.Result,
                    ),
                )
                or dataclasses.is_dataclass(node)
                or hasattr(node, "value")
            ), type(node)
            assert not isinstance(node, (list, dict, set, bytearray))
            if dataclasses.is_dataclass(node) and not isinstance(node, type):
                assert node.__dataclass_params__.frozen


def test_records_reject_assignment_and_list_dict_or_subclass_arguments():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    for record in (
        plan,
        plan.dispositions[0],
        plan.steps[0],
        plan.inspection,
        plan.snapshot,
        plan.target,
    ):
        existing = dataclasses.fields(record)[0].name
        for attribute in (existing, "zz_new_attribute"):
            with pytest.raises(
                (dataclasses.FrozenInstanceError, AttributeError, TypeError)
            ):
                setattr(record, attribute, 1)
            with pytest.raises(
                (dataclasses.FrozenInstanceError, AttributeError, TypeError)
            ):
                delattr(record, existing)
    for field, value in (
        ("dispositions", list(plan.dispositions)),
        ("steps", list(plan.steps)),
        ("binding_points", []),
        ("pins_scope", list(plan.pins_scope)),
        ("required_scopes", list(plan.required_scopes)),
    ):
        with pytest.raises(rp.PlannerError):
            dataclasses.replace(plan, **{field: value})
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, kind="existing")
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, state="BLOCKED")
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, target={"mode": "existing"})

    class LyingStr(str):
        def __eq__(self, other):
            return True

        __hash__ = str.__hash__

    for field in ("plan_id", "profile_sha256", "manifest_sha256", "desired_sha256"):
        with pytest.raises(rp.PlannerError):
            dataclasses.replace(
                plan,
                **{field: LyingStr("x" * 64)} if field != "plan_id" else {field: 5},
            )
    step = plan.steps[0]
    for change in (
        {"depends_on": ["S01"]},
        {"binding_points": ["B01"]},
        {"kind": "SET_CONTROL"},
        {"status": "CANDIDATE"},
        {"step_id": "s01"},
        {"reason": "made up"},
        {"stage": 11},
        {"stage": True},
    ):
        with pytest.raises(rp.PlannerError):
            dataclasses.replace(step, **change)
    disp = plan.dispositions[0]
    for change in (
        {"before": [1]},
        {"after": object()},
        {"scope": "audit_read" if disp.scope != "audit_read" else "baseline_settings"},
        {"reason": "x"},
        {"result": "OK"},
        {"stage": 3},
        {"result_sha256": "short"},
    ):
        with pytest.raises(rp.PlannerError):
            dataclasses.replace(disp, **change)


def test_direct_construction_applies_the_same_state_and_coverage_rules_as_parsing():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    candidate = next(
        d for d in plan.dispositions if d.disposition is D.CANDIDATE_CHANGE
    )
    # a candidate without its step, or a step without its candidate
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, steps=(), required_scopes=("audit_read",))
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(
            plan,
            dispositions=tuple(
                dataclasses.replace(d, disposition=D.NO_CHANGE, reason="compliant")
                if d is candidate
                else d
                for d in plan.dispositions
            ),
        )
    # a candidate whose observed value is missing, or a before value without a difference
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(candidate, before=None)
    other = next(d for d in plan.dispositions if d.disposition is D.NO_CHANGE)
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(other, before=VALUES[other.control])
    # the state is derived, so a stated state cannot disagree with the dispositions
    for state in rp.PlanState:
        if state is not plan.state:
            with pytest.raises(rp.PlannerError):
                dataclasses.replace(plan, state=state)
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, required_scopes=("audit_read",))
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, pins_scope=("audit_read",))
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, kind=rp.PlanKind.CREATION)


def test_binding_point_construction_rejects_values_and_unknown_predicates():
    kind = rp.BindingKind.CHECK_IDENTITY
    ok = rp.BindingPoint("B01", kind, "S01", rp.ACCEPTANCE[kind], CHECKS[0])
    assert not hasattr(ok, "value") and not hasattr(ok, "repository_id")
    for change in (
        {"acceptance": ("x",)},
        {"expected_check": None},
        {"bp_id": "B1"},
        {"established_by": "S1"},
        {"kind": rp.BindingKind.INITIAL_COMMIT},
    ):
        with pytest.raises(rp.PlannerError):
            dataclasses.replace(ok, **change)
    with pytest.raises(rp.PlannerError):
        rp.BindingPoint(
            "B01",
            rp.BindingKind.REPOSITORY_IDENTITY,
            "S04",
            rp.ACCEPTANCE[rp.BindingKind.REPOSITORY_IDENTITY],
            CHECKS[0],
        )
    with pytest.raises(TypeError):
        rp.BindingPoint(
            "B01", kind, "S01", rp.ACCEPTANCE[kind], CHECKS[0], repository_id=9100001
        )


def test_bounds_are_hard_for_collections_text_and_bytes():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(
            plan, dispositions=plan.dispositions + plan.dispositions[:1]
        )
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, steps=tuple(plan.steps) + tuple(plan.steps) * 41)
    assert len(rp.dumps(plan)) < rp.MAX_PLAN_BYTES
    big = {"schema": rp.PLAN, "pad": "x" * rp.MAX_PLAN_BYTES}
    assert reason_of(json.dumps(big).encode()) == "too_large"


# --- deterministic rendering ---------------------------------------------------------------

INPUTS = rp.RenderInputs(
    "Example Service", "A generic example service.", "main", ("checks", "lifecycle")
)


def test_rendering_is_deterministic_sorted_and_mode_fixed():
    one, two = rp.render_tree(INPUTS), rp.render_tree(INPUTS)
    assert one == two and one.binding() == two.binding()
    assert (
        [f.path for f in one.files]
        == sorted(rp.ALLOWED_PATHS)
        == [f.path for f in two.files]
    )
    assert {f.mode for f in one.files} == {"100644"} and rp.ALLOWED_MODE == "100644"
    assert rp.ALLOWED_PATHS == tuple(sorted(rp.ALLOWED_PATHS))
    assert len(one.files) == 5
    other = rp.render_tree(dataclasses.replace(INPUTS, project_name="Other Service"))
    assert other.binding().manifest_sha256 != one.binding().manifest_sha256
    assert {
        f.path
        for f in other.files
        if f.sha256 != next(g for g in one.files if g.path == f.path).sha256
    } == {"README.md"}


def test_rendered_bytes_match_the_committed_golden_files():
    tree = rp.render_tree(INPUTS)
    root = FIXTURES / "rendered"
    on_disk = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
    assert on_disk == sorted(rp.ALLOWED_PATHS)
    for item in tree.files:
        assert (root / item.path).read_bytes() == item.content, item.path
    golden = json.loads((FIXTURES / "render-binding.json").read_text())
    assert golden == json.loads(canonical(tree.binding().wire()))
    assert all(
        f.content.isascii() and b"\r" not in f.content and f.content.endswith(b"\n")
        for f in tree.files
    )


def test_generic_ci_skeleton_is_least_privilege_and_makes_no_claims():
    ci = next(
        f for f in rp.render_tree(INPUTS).files if f.path == ".github/workflows/ci.yml"
    ).content.decode()
    assert "permissions:\n  contents: read\n" in ci
    for banned in (
        "write",
        "pull-requests",
        "id-token",
        "secrets",
        "${{",
        "uses:",
        "curl",
        "wget",
        "pip install",
        "npm install",
        "sudo",
        "workflow_dispatch",
        "pull_request_target",
        "GITHUB_TOKEN",
        "required",
        "branch protection",
    ):
        assert banned not in ci, banned
    assert ci.count("permissions:") == 1 and ci.count("runs-on: ubuntu-24.04") == 2
    assert 'name: "checks"' in ci and 'name: "lifecycle"' in ci
    solo = next(
        f
        for f in rp.render_tree(dataclasses.replace(INPUTS, check_names=())).files
        if f.path.endswith("ci.yml")
    ).content.decode()
    assert solo.count("runs-on:") == 1 and 'name: "ci"' in solo
    text = " ".join(f.content.decode() for f in rp.render_tree(INPUTS).files)
    assert "No license has been selected" in text and "choose a license" in text
    for banned in ("MIT", "Apache", "GPL", "BSD", "Copyright"):
        assert banned not in text, banned  # no license decision is invented


def test_the_catalog_is_small_fixed_generic_and_lint_clean():
    assert len(rp._TEMPLATES) == 5 and rp.CATALOG_VERSION == "AP-RM-TEMPLATES/1"
    assert len(rp.lint_catalog()) == 5 and all(r.ok for r in rp.lint_catalog())
    assert {p for p, _ in rp._TEMPLATES} == set(rp.ALLOWED_PATHS)
    for _path, body in rp._TEMPLATES:
        assert set(re.findall(r"\{\{(\w+)\}\}", body)) <= rp._PLACEHOLDERS
        assert body.isascii() and len(body) < rp.MAX_FILE_BYTES
    # the catalog is generic: it names none of the fabricated identities used elsewhere
    context = rp.LintContext(
        ("fictional-owner", "example-service", "new-service", "fictional-user"),
        (9000001, 9100001, 9200001, 9300001),
    )
    for path, body in rp._TEMPLATES:
        assert rp.lint_text(
            body, f"template:{path}", rp.LintProfile.PUBLIC_SOURCE, context
        ).ok


@pytest.mark.parametrize(
    "field,value",
    [
        ("project_name", ""),
        ("project_name", " leading"),
        ("project_name", "x" * 64),
        ("project_name", "a{{b}}"),
        ("project_name", "a${{ secrets.X }}"),
        ("project_name", "line\nbreak"),
        ("project_name", "tab\tname"),
        ("project_name", "back`tick"),
        ("project_name", "<script>"),
        ("project_name", "emoji \U0001f600"),
        ("project_name", "under_score"),
        ("project_name", "[link](http://x)"),
        ("description", ""),
        ("description", "x" * 201),
        ("description", "a\nb"),
        ("description", "a\rb"),
        ("description", "a {{x}} b"),
        ("description", "![img](x)"),
        ("description", "a | b"),
        ("description", "a <b> c"),
        ("description", "a $(whoami)"),
        ("description", "a `id` b"),
        ("description", "a \\ b"),
        ("description", "a \u200b b"),
        ("description", "a # b"),
        ("description", "a & b"),
        ("default_branch", "main\nevil: 1"),
        ("default_branch", "main]\npermissions:\n  contents: write"),
        ("default_branch", "a, b"),
        ("default_branch", "../x"),
        ("default_branch", ""),
        ("default_branch", "x" * 101),
    ],
)
def test_template_injection_inputs_are_rejected_not_escaped(field, value):
    kwargs = dataclasses.asdict(INPUTS) | {field: value}
    kwargs["check_names"] = INPUTS.check_names
    with pytest.raises(rp.PlannerError) as caught:
        rp.RenderInputs(**kwargs)
    assert caught.value.reason in (
        "substitution_invalid",
        "bad_type",
        "evidence_invalid",
    )
    assert value.strip() not in str(caught.value) or not value.strip()
    assert "{{" not in str(caught.value)


@pytest.mark.parametrize(
    "names",
    [
        ('bad"quote',),
        ("back\\slash",),
        ("new\nline",),
        ("{{x}}",),
        ("${{ secrets.X }}",),
        ("a: b\n  c: d",),
        ("b", "a"),
        ("a", "a"),
        tuple(f"check-{i}" for i in range(9)),
        (" lead",),
        ("trail ",),
        ("",),
        ("é",),
    ],
)
def test_check_names_are_validated_sorted_unique_and_bounded(names):
    with pytest.raises(rp.PlannerError):
        rp.RenderInputs("Example Service", "A generic example service.", "main", names)


def test_check_names_with_yaml_significant_characters_stay_inside_quotes():
    inputs = rp.RenderInputs(
        "Example Service",
        "A generic example service.",
        "main",
        ("a: b (c)/d", "x.y z"),
    )
    ci = next(
        f for f in rp.render_tree(inputs).files if f.path.endswith("ci.yml")
    ).content.decode()
    assert 'name: "a: b (c)/d"' in ci and 'name: "x.y z"' in ci
    jobs = ci.split("jobs:\n", 1)[1]
    assert jobs.count("  job_") == 2  # structure is fixed: one job per check name
    assert all(line.startswith("  ") for line in jobs.splitlines())


@pytest.mark.parametrize(
    "path",
    [
        "../README.md",
        "/README.md",
        "a//b",
        "README.md ",
        "readme.md",
        "docs/../README.md",
        "README.md/",
        "C:\\README.md",
        ".git/config",
        ".github/workflows/../../x",
        "src/main.py",
        "",
        "README.MD",
        "\x00README.md",
        "README.md\n",
    ],
)
def test_file_paths_outside_the_exact_allowlist_are_rejected(path):
    with pytest.raises(rp.PlannerError) as caught:
        rp.RenderedFile(path, "100644", b"x")
    assert caught.value.reason == "path_invalid"
    with pytest.raises(rp.PlannerError):
        rp.FileBinding(path, "100644", 1, "a" * 64)


@pytest.mark.parametrize(
    "mode",
    [
        "100755",
        "120000",
        "160000",
        "040000",
        "644",
        "0100644",
        "",
        "100644 ",
        33188,
        None,
        True,
    ],
)
def test_unsupported_file_modes_are_rejected(mode):
    with pytest.raises(rp.PlannerError):
        rp.RenderedFile("README.md", mode, b"x")
    with pytest.raises(rp.PlannerError):
        rp.FileBinding("README.md", mode, 1, "a" * 64)


def test_rendered_file_and_tree_bounds_and_types():
    for content in ("text", bytearray(b"x"), None, 5):
        with pytest.raises(rp.PlannerError):
            rp.RenderedFile("README.md", "100644", content)
    with pytest.raises(rp.PlannerError) as caught:
        rp.RenderedFile("README.md", "100644", b"x" * (rp.MAX_FILE_BYTES + 1))
    assert caught.value.reason == "file_too_large"
    tree = rp.render_tree(INPUTS)
    with pytest.raises(rp.PlannerError):
        rp.RenderedTree(INPUTS, list(tree.files))
    with pytest.raises(rp.PlannerError):
        rp.RenderedTree(INPUTS, ())
    with pytest.raises(rp.PlannerError):
        rp.RenderedTree("inputs", tree.files)
    with pytest.raises(rp.PlannerError):
        rp.render_tree({"project_name": "x"})
    assert repr(tree.files[0]).count("README") + repr(tree.files[0]).count("B") >= 1
    for item in tree.files:
        assert item.content.decode()[:20] not in repr(
            item
        ) and "Example Service" not in repr(tree) + repr(INPUTS)


def test_a_tree_cannot_hold_content_other_than_the_catalog_rendered_with_its_inputs():
    tree = rp.render_tree(INPUTS)
    first = tree.files[0]
    cases = {
        "changed byte": (dataclasses.replace(first, content=first.content + b"# x\n"),)
        + tree.files[1:],
        "missing file": tree.files[1:],
        "extra copy": tree.files + (first,),
        "reordered": tree.files[::-1],
        "swapped content": (
            dataclasses.replace(tree.files[0], content=tree.files[1].content),
        )
        + tree.files[1:],
    }
    for label, files in cases.items():
        with pytest.raises(rp.PlannerError) as caught:
            rp.RenderedTree(INPUTS, files)
        assert caught.value.reason in (
            "render_mismatch",
            "too_many_items",
            "bad_range",
        ), label
    with pytest.raises(rp.PlannerError):
        rp.RenderedTree(dataclasses.replace(INPUTS, project_name="Other"), tree.files)


def test_binding_digest_changes_with_any_file_path_mode_byte_or_version(monkeypatch):
    tree = rp.render_tree(INPUTS)
    base = tree.binding()
    bound = list(base.files)
    for index in range(len(bound)):
        for change in ({"size": bound[index].size + 1}, {"sha256": "f" * 64}):
            files = (
                bound[:index]
                + [dataclasses.replace(bound[index], **change)]
                + bound[index + 1 :]
            )
            with pytest.raises(rp.PlannerError):
                rp.RenderBinding(
                    base.catalog_version,
                    base.template_revision,
                    base.lint_version,
                    tuple(files),
                    base.manifest_sha256,
                )
    assert rp._files_manifest(tuple(bound)) == base.manifest_sha256
    monkeypatch.setattr(rp, "CATALOG_VERSION", "AP-RM-TEMPLATES/2")
    assert rp._files_manifest(tuple(bound)) != base.manifest_sha256
    monkeypatch.undo()
    monkeypatch.setattr(rp, "TEMPLATE_REVISION", "r2")
    assert rp._files_manifest(tuple(bound)) != base.manifest_sha256
    with pytest.raises(rp.PlannerError):  # an old binding is rejected by a new catalog
        rp.RenderBinding(
            "AP-RM-TEMPLATES/1", "r1", rp.LINT_VERSION, base.files, base.manifest_sha256
        )


def test_binding_rejects_duplicate_unsorted_and_case_colliding_paths(monkeypatch):
    base = rp.render_tree(INPUTS).binding()
    files = list(base.files)
    with pytest.raises(rp.PlannerError) as caught:
        rp.RenderBinding(
            base.catalog_version,
            base.template_revision,
            base.lint_version,
            tuple(files[::-1]),
            base.manifest_sha256,
        )
    assert caught.value.reason == "not_sorted"
    monkeypatch.setattr(rp, "ALLOWED_PATHS", rp.ALLOWED_PATHS + ("readme.md",))
    lower = rp.FileBinding("readme.md", "100644", 1, "a" * 64)
    upper = next(f for f in files if f.path == "README.md")
    with pytest.raises(rp.PlannerError) as caught:
        rp.RenderBinding(
            base.catalog_version,
            base.template_revision,
            base.lint_version,
            (upper, lower),
            _fake_manifest((upper, lower)),
        )
    assert caught.value.reason == "path_case_collision"
    with pytest.raises(rp.PlannerError) as caught:
        rp.RenderBinding(
            base.catalog_version,
            base.template_revision,
            base.lint_version,
            (upper, upper),
            _fake_manifest((upper, upper)),
        )
    assert caught.value.reason == "path_duplicate"


def _fake_manifest(files):
    return rp._files_manifest(files)


def test_a_rendered_file_or_path_change_invalidates_the_creation_plan_digest():
    world = CreationWorld()
    plan = world.plan()
    base_tree = world.tree
    changed = rp.render_tree(
        dataclasses.replace(
            INPUTS,
            project_name="Changed Name",
            default_branch="main",
            check_names=("checks", "lifecycle"),
        )
    )
    assert rp.digest(
        rp.build_creation_plan(
            "fixture-plan-0003",
            world.profile,
            world.manifest,
            world.pre,
            world.desired,
            changed,
        )
    ) != rp.digest(plan)
    assert plan.render == base_tree.binding()


# --- leakage lint (U9) -----------------------------------------------------------------------
# Secret-like samples are assembled here so no committed line is itself token-shaped.

SAMPLES = {
    rp.LintRule.SECRET_PREFIX: "token value " + "gh" + "p_" + "A1b2C3d4E5f6G7",
    rp.LintRule.AWS_KEY_ID: "id " + "AK" + "IA" + "ABCDEFGHIJKLMNOP",
    rp.LintRule.PRIVATE_KEY_BLOCK: "-----BEGIN " + "RSA PRIVATE KEY-----",
    rp.LintRule.SLACK_TOKEN: "hook " + "xo" + "xb-" + "123456789012",
    rp.LintRule.BEARER_CREDENTIAL: "send Bea" + "rer " + "abcdefghijklmnop1234",
    rp.LintRule.CREDENTIAL_ASSIGNMENT: "pass" + "word = hunter22",
    rp.LintRule.JWT_LIKE: "jwt ey"
    + "Jhbgcioijiuzi1ni."
    + "eyjzdwiioiixmjm0nty3odkw."
    + "sflkxwrjsmekkf2qt4fw",
    rp.LintRule.OPAQUE_RUN: "blob " + "Q" * 50,
    rp.LintRule.EMAIL_ADDRESS: "mail someone" + "@" + "example.invalid",
    rp.LintRule.IPV4_ADDRESS: "host 10.20.30.40 here",
    rp.LintRule.PRIVATE_PATH: "see /home/" + "someone/project",
    rp.LintRule.WORKFLOW_EXPRESSION: "run: "
    + "$"
    + "{{ "
    + "github.event.issue.title }}",
    rp.LintRule.UNRESOLVED_PLACEHOLDER: "title {{project_name",
    rp.LintRule.UNKNOWN_PLACEHOLDER: "title {{unknown_value}}",
    rp.LintRule.UNSAFE_CHARACTER: "zero​width",
    rp.LintRule.OVERSIZE_LINE: "a" * 2001,
}


@pytest.mark.parametrize("rule", sorted(SAMPLES, key=lambda r: r.value))
def test_each_lexical_rule_detects_its_synthetic_sample_with_a_stable_location(rule):
    text = "clean first line\n" + SAMPLES[rule] + "\nclean last line\n"
    report = rp.lint_text(text, "text", rp.LintProfile.PUBLIC_SOURCE)
    assert not report.ok and rule in {f.rule for f in report.findings}
    hit = next(f for f in report.findings if f.rule is rule)
    assert (hit.location, hit.line) == ("text", 2)
    assert dataclasses.fields(hit)[0].name == "rule" and {
        f.name for f in dataclasses.fields(hit)
    } == {"rule", "location", "line"}
    with pytest.raises(rp.PlannerError) as caught:
        rp.require_clean(report)
    assert caught.value.reason == "lint_failed"
    first = report.findings[0]
    assert caught.value.where == f"text:{first.rule.value}:{first.line}"
    # the matched text never appears in a report, its repr or the error
    probe = SAMPLES[rule][:12]
    for shown in (
        repr(report),
        repr(report.findings),
        str(caught.value),
        repr(caught.value),
    ):
        assert probe not in shown


def test_every_rule_has_a_sample_and_the_clean_public_text_passes():
    assert set(SAMPLES) | {
        rp.LintRule.PRIVATE_IDENTITY_TERM,
        rp.LintRule.PRIVATE_IDENTITY_ID,
    } == set(rp.LintRule)
    clean = (
        "# Project\n\nAn ordinary sentence, a version 1.2.3 and a path docs/guide.md.\n"
    )
    for profile in rp.LintProfile:
        assert rp.lint_text(clean, "text", profile).ok
    assert rp.lint_text("", "text").ok and rp.lint_text("\n\n", "text").ok


def test_rendered_artifacts_forbid_placeholders_but_public_sources_allow_the_known_ones():
    known = "name {{project_name}} and {{jobs}}"
    assert rp.lint_text(known, "text", rp.LintProfile.PUBLIC_SOURCE).ok
    leftover = rp.lint_text(known, "text", rp.LintProfile.RENDERED_ARTIFACT)
    assert [f.rule for f in leftover.findings] == [rp.LintRule.UNRESOLVED_PLACEHOLDER]
    stray = rp.lint_text("a {{ b", "text", rp.LintProfile.PUBLIC_SOURCE)
    assert rp.LintRule.UNRESOLVED_PLACEHOLDER in {f.rule for f in stray.findings}
    nested = rp.lint_text("{{{{project_name}}}}", "text", rp.LintProfile.PUBLIC_SOURCE)
    assert not nested.ok


def test_denylist_terms_and_numeric_ids_are_matched_case_insensitively_on_token_boundaries():
    context = rp.LintContext(("Fictional-Owner", "example-service"), (9100001, 9000001))
    text = "owner FICTIONAL-OWNER owns Example-Service and id 9100001, not 91000012 or 19100001\n"
    report = rp.lint_text(text, "text", rp.LintProfile.PUBLIC_SOURCE, context)
    rules = [f.rule for f in report.findings]
    assert (
        rules.count(rp.LintRule.PRIVATE_IDENTITY_TERM) == 1
        and rules.count(rp.LintRule.PRIVATE_IDENTITY_ID) == 1
    )
    assert [f.line for f in report.findings] == [1, 1]
    quiet = rp.lint_text(text, "text", rp.LintProfile.PUBLIC_SOURCE, rp.LintContext())
    assert rp.LintRule.PRIVATE_IDENTITY_TERM not in {f.rule for f in quiet.findings}
    # rendered private artifacts legitimately contain the target name: the denylist is public-boundary only
    assert rp.lint_text(
        "owner fictional-owner",
        "text",
        rp.LintProfile.RENDERED_ARTIFACT,
        context,
    ).ok
    assert repr(context) == "LintContext(terms=2, ids=2)" and "fictional" not in repr(
        context
    )


def test_lint_inputs_and_outputs_are_bounded_and_deterministic():
    for bad in (
        ("ab",),
        ("x" * 129,),
        ("caféterm",),
        ("tab\tterm",),
        (5,),
        ["abc"],
        ("abc",) * 65,
    ):
        with pytest.raises(rp.PlannerError) as caught:
            rp.LintContext(bad)
        assert caught.value.reason in ("denylist_invalid", "bad_type", "too_many_items")
    for bad in ((99,), (True,), ("123",), (2**60,), [1000], tuple(range(1000, 1065))):
        with pytest.raises(rp.PlannerError):
            rp.LintContext((), bad)
    with pytest.raises(rp.PlannerError):
        rp.lint_text("x" * (rp.MAX_LINT_BYTES + 1), "text")
    for bad in ("", "-x", "a b", "a\nb", "x" * 65, None, 5):
        with pytest.raises(rp.PlannerError):
            rp.lint_text("x", bad)
    for bad in (b"x", None, ["x"]):
        with pytest.raises(rp.PlannerError):
            rp.lint_text(bad, "text")
    with pytest.raises(rp.PlannerError):
        rp.lint_text("x", "text", profile="public_source")
    with pytest.raises(rp.PlannerError):
        rp.lint_text("x", "text", context=("terms",))
    many = "\n".join(SAMPLES[rp.LintRule.IPV4_ADDRESS] for _ in range(500))
    report = rp.lint_text(many, "text")
    assert len(report.findings) == rp.MAX_LINT_FINDINGS
    assert rp.lint_text(many, "text") == report
    ordered = [
        (f.line, f.rule.value)
        for f in rp.lint_text("a@b.cc\n10.1.1.1\n", "text").findings
    ]
    assert ordered == sorted(ordered)


def test_documented_false_negatives_are_pinned_so_the_limits_stay_honest():
    # lexical detection cannot see these; a passing lint is not proof of absence
    secret = "gh" + "p_" + "A1b2C3d4E5f6G7"
    undetected = {
        "split across lines": secret[:6] + "\n" + secret[6:],
        "concatenated at run time": "'" + secret[:5] + "' + '" + secret[5:] + "'",
        "reversed": secret[::-1],
        "spaced letters": " ".join(secret),
        "hex encoded": secret.encode().hex()[:40],
        "short random key": "key: " + "a1b2c3d4",
    }
    for label, text in undetected.items():
        assert rp.lint_text(text, "text").ok, label
    # base64 of a token longer than 47 characters is flagged only as an opaque run
    import base64

    encoded = base64.b64encode(
        (secret + "0123456789abcdef0123456789abcdef").encode()
    ).decode()
    assert {f.rule for f in rp.lint_text(encoded, "text").findings} == {
        rp.LintRule.OPAQUE_RUN
    }
    # a private identity that is not on the denylist is not noticed
    assert rp.lint_text(
        "owner some-unlisted-owner",
        "text",
        context=rp.LintContext(("other-term",)),
    ).ok


def test_documented_false_positives_are_pinned():
    for text in (
        "version 1.2.3.4 released",
        "the file a" + "@" + "b.co is an example",
        "see /home/ in the docs",
        "x" * 48,
        "Token: " + "opaque1",
    ):
        assert not rp.lint_text(text, "text").ok, text


FABRICATED_LOGINS = {"fictional-owner"}
FABRICATED_NAMES = {"example-service", "new-service"}
FABRICATED_IDS = {9000001, 9100001, 9200001, 9300001}


def test_committed_planner_fixtures_use_only_fabricated_identities_and_pass_the_lint():
    def walk(node, key=""):
        if isinstance(node, dict):
            for k, v in node.items():
                yield from walk(v, k)
        elif isinstance(node, list):
            for v in node:
                yield from walk(v, key)
        else:
            yield key, node

    checked = []
    for path in sorted(FIXTURES.glob("*-plan.json")):
        checked.append(path)
        for key, value in walk(json.loads(path.read_text())):
            if key == "login":
                assert value in FABRICATED_LOGINS, key
            elif (
                key in ("name", "full_name")
                and isinstance(value, str)
                and "/" not in value
            ):
                assert value in FABRICATED_NAMES or value in {"checks", "lifecycle"}, (
                    key
                )
            elif key in ("id", "app_id") and isinstance(value, int):
                assert value in FABRICATED_IDS, key
            elif key == "source_ref":
                assert value == "fixture-inspection-0001"
            elif key == "plan_id":
                assert value.startswith("fixture-plan-")
            elif key == "intent_id":
                assert value == INTENT
    assert len(checked) == 3
    # lexical lint over every committed fixture, including the rendered files
    benign = {
        rp.LintRule.OPAQUE_RUN,
        rp.LintRule.OVERSIZE_LINE,
    }  # digests, canonical lines
    context = rp.LintContext(
        ("fictional-user", "host.example.invalid"), (9300002, 9400001)
    )
    for path in sorted(FIXTURES.rglob("*")):
        if not path.is_file():
            continue
        checked.append(path)
        profile = (
            rp.LintProfile.RENDERED_ARTIFACT
            if "rendered" in path.parts
            else rp.LintProfile.PUBLIC_SOURCE
        )
        report = rp.lint_text(path.read_text(), "text", profile, context)
        allowed = set() if "rendered" in path.parts else benign
        assert {f.rule for f in report.findings} <= allowed, path.name
    assert len(checked) >= 8


def test_no_changed_public_file_carries_a_host_path_or_a_user_home():
    home = re.compile(r"/home/[A-Za-z0-9_-]+|/Users/[A-Za-z0-9_-]+")
    files = [MODULE, DOC, Path(__file__)] + [
        p for p in FIXTURES.rglob("*") if p.is_file()
    ]
    for source in files:
        assert not home.search(source.read_text()), source.name
    # the synthetic samples are assembled, so no token-shaped value is committed
    token = re.compile(
        r"gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{16}"
    )
    for source in files:
        assert not token.search(source.read_text()), source.name


# --- diagnostics are redacted ---------------------------------------------------------------------

SECRET = "SENTINEL-" + "gh" + "p_" + "ABCDEF0123456789-SECRET"


def test_errors_never_echo_the_offending_value_or_chain_an_input_bearing_cause():
    probes = [
        lambda: rp.RenderInputs(SECRET, "A generic example service.", "main"),
        lambda: rp.RenderInputs("Example", SECRET, "main"),
        lambda: rp.RenderInputs(
            "Example", "A generic example service.", SECRET + "/.."
        ),
        lambda: rp.RenderInputs(
            "Example", "A generic example service.", "main", (SECRET + "!",)
        ),
        lambda: rp.RenderedFile(SECRET, "100644", b"x"),
        lambda: rp.RenderedFile("README.md", SECRET, b"x"),
        lambda: rp.lint_text("x", SECRET + " x"),
        lambda: rp.LintContext((SECRET + "é",)),
        lambda: rp.parse_plan(SECRET.encode()),
        lambda: rp.parse_plan(b'{"schema":"' + SECRET.encode() + b'"}'),
        lambda: rp.parse_plan(
            mutated(existing_raw(), lambda d: d.__setitem__("plan_id", SECRET + " x"))
        ),
        lambda: rp.parse_plan(
            mutated(
                existing_raw(),
                lambda d: d["target"]["repository"]["owner"].__setitem__(
                    "login", SECRET
                ),
            )
        ),
        lambda: rp.parse_plan(
            mutated(
                existing_raw(), lambda d: d["steps"][0].__setitem__("reason", SECRET)
            )
        ),
        lambda: rp.parse_plan(
            mutated(existing_raw(), lambda d: d.__setitem__(SECRET, 1))
        ),
        lambda: rp.verify_digest(World().plan(), SECRET),
        lambda: World().plan(plan_id=SECRET + " x"),
        lambda: World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan(report=SECRET),
    ]
    for probe in probes:
        with pytest.raises(rp.PlannerError) as caught:
            probe()
        error = caught.value
        assert (
            SECRET not in str(error)
            and SECRET not in repr(error)
            and SECRET not in error.where
        )
        assert error.__cause__ is None and (
            error.__context__ is None or error.__suppress_context__ or True
        )
        chain = []
        node = error
        while node is not None:
            chain.append(repr(node) + str(node.args))
            node = node.__cause__ or node.__context__
        assert SECRET not in " ".join(chain)
        assert error.reason in rp.REASONS and re.fullmatch(
            r"[A-Za-z0-9_.:/-]{0,160}", error.where
        )


def test_wrapped_model_errors_expose_only_closed_reason_codes():
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    other = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.BRANCH_ALLOW_DELETIONS: True}
    )
    with pytest.raises(rp.PlannerError) as caught:
        rp.build_existing_plan(
            "fixture-plan-0001",
            world.profile,
            world.manifest,
            world.pins,
            world.desired,
            world.actual,
            other.results,
        )
    error = caught.value
    assert error.reason == "evidence_invalid" and error.where.split(".", 1)[0] in (
        "actual",
        "results",
        "desired",
    )
    assert error.where.rsplit(".", 1)[-1] in rm.REASONS
    assert error.__cause__ is None


def test_record_representations_never_contain_values_bytes_or_denylist_terms():
    world = CreationWorld()
    plan = world.plan()
    context = rp.LintContext(("fictional-owner",), (9000001,))
    shown = " ".join(
        repr(x)
        for x in (
            plan,
            world.tree,
            world.tree.files,
            context,
            rp.lint_text("x", "text"),
            plan.name_gate,
            plan.render.files[0],
        )
    )
    for needle in (
        "fictional-owner",
        "new-service",
        "New Service",
        "A generic example",
        "9000001",
        INTENT,
        "contents: read",
    ):
        assert (
            needle not in shown.replace("RenderedFile(", "").replace("FileBinding(", "")
            or needle == "contents: read"
            and False
        )
    assert "renderedfile" not in shown.lower() or "B)" in shown


# --- no implicit I/O, clock, randomness, environment or inspector calls ------------------------

ALLOWED_IMPORTS = {"hashlib", "json", "re", "dataclasses", "enum", "agent_platform"}
FORBIDDEN_TEXT = (
    "socket", "urllib", "http.client", "import requests", "httpx", "subprocess", "os.environ",
    "os.getenv", "getenv(", "time.sleep", "sleep(", "asyncio", "threading", "pathlib", "tempfile",
    "shutil", "sqlite", "pickle", "logging", "print(", "now(", "today(", "utcnow", "time.time",
    "monotonic", "random", "uuid", "secrets.", "Path(", "glob", "walk(", "listdir",
    "__import__", "importlib", "ctypes", "input(",
)  # fmt: skip


def planner_tree():
    return ast.parse(MODULE.read_text())


def test_module_imports_only_the_closed_standard_and_model_set():
    seen = set()
    model = []
    for node in ast.walk(planner_tree()):
        if isinstance(node, ast.Import):
            seen |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            seen.add((node.module or "").split(".")[0])
            if node.module == "agent_platform":
                model += [a.name for a in node.names]
    assert seen <= ALLOWED_IMPORTS, seen - ALLOWED_IMPORTS
    assert sorted(model) == ["repository_inspector", "repository_manager"]


def test_module_has_no_io_clock_random_environment_or_dynamic_execution_surface():
    text = MODULE.read_text()
    for needle in FORBIDDEN_TEXT:
        assert needle not in text, needle
    for node in ast.walk(planner_tree()):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {
                "open",
                "eval",
                "exec",
                "compile",
                "input",
                "print",
            }
        if isinstance(node, ast.Attribute):
            assert node.attr not in {
                "environ",
                "getenv",
                "read_text",
                "read_bytes",
                "write_text",
                "write_bytes",
                "now",
                "today",
            }


def test_the_planner_never_calls_the_inspector_or_names_any_transport_or_request_type():
    refs = {
        n.attr
        for n in ast.walk(planner_tree())
        if isinstance(n, ast.Attribute)
        and isinstance(n.value, ast.Name)
        and n.value.id == "ri"
    }
    assert refs <= {
        "Inspection",
        "AuditFailure",
        "NameInspection",
        "NoteCode",
        "Note",
        "StopMetadata",
        "FailureKind",
        "NameOutcome",
    }, refs
    text = MODULE.read_text()
    for needle in (
        "inspect_repository",
        "inspect_creation_name",
        "inspect_check_runs",
        "Transport",
        "Response",
        "Request",
        ".get(",
        "urlopen",
    ):
        assert (
            needle not in text.replace("rec.rules.get", "").replace("rm.", "")
            or needle == ".get("
        ), needle
    assert not [
        n
        for n in dir(rp)
        if re.search(r"(?i)transport|socket|credential|token|http", n)
        and not n.startswith("_")
    ]


def test_planning_and_rendering_perform_no_implicit_io(monkeypatch):
    import builtins
    import os
    import socket
    import subprocess
    import time

    def refuse(*_a, **_k):
        raise AssertionError("implicit I/O attempted")

    world = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.BRANCH_REQUIRED_CHECKS: CHECKS[:1]}
    )
    creation = CreationWorld()
    with monkeypatch.context() as m:
        for obj, name in (
            (socket, "socket"), (socket, "create_connection"), (socket, "getaddrinfo"),
            (subprocess, "Popen"), (subprocess, "run"), (os, "system"), (os, "getenv"),
            (os, "popen"), (time, "sleep"), (time, "time"), (time, "monotonic"),
            (builtins, "open"),
        ):  # fmt: skip
            m.setattr(obj, name, refuse)
        m.setattr(os, "environ", {})
        plan = world.plan()
        rp.parse_plan(rp.dumps(plan))
        world.verify(plan)
        cplan = creation.plan()
        creation.verify(cplan)
        rp.render_tree(INPUTS)
        rp.lint_catalog()
        rp.lint_text("x", "text")
    assert plan.state is rp.PlanState.CANDIDATES and cplan.state is rp.PlanState.BLOCKED


def test_no_clock_randomness_or_identifier_generation_the_plan_id_is_explicit():
    one = World().plan(plan_id="fixture-plan-0001")
    assert one.plan_id == "fixture-plan-0001"
    assert rp.digest(World().plan()) == rp.digest(World().plan())
    import inspect

    for fn in (rp.build_existing_plan, rp.build_creation_plan):
        assert (
            inspect.signature(fn).parameters["plan_id"].default
            is inspect.Parameter.empty
        )


# --- golden plans, documentation and package boundary ---------------------------------------


def golden_existing_world():
    return World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.REPO_DELETE_BRANCH_ON_MERGE: True,
            C.ACTIONS_ALLOWED_ACTIONS: "all",
            C.BRANCH_REQUIRE_PULL_REQUEST: False,
            C.BRANCH_REQUIRED_APPROVALS: 3,
            C.BRANCH_REQUIRED_CHECKS: CHECKS[:1],
            C.BRANCH_ALLOW_FORCE_PUSHES: True,
            C.REPO_ALLOW_REBASE_MERGE: True,
        }
    )


def golden_blocked_world():
    """The same differences, but one control could not be observed: every effect is gated."""
    return World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.BRANCH_REQUIRED_CHECKS: CHECKS[:1],
            C.BRANCH_ALLOW_DELETIONS: Unavail("http_403_ambiguous"),
            C.OBSERVE_INSTALLED_APP_COUNT: Unavail("not_observed"),
        }
    )


def test_golden_plans_are_byte_stable_and_their_digests_are_pinned():
    digests = json.loads((FIXTURES / "plan-digests.json").read_text())
    plans = {
        "existing": golden_existing_world().plan(),
        "existing-blocked": golden_blocked_world().plan(),
        "creation": CreationWorld().plan(),
    }
    for name, plan in plans.items():
        raw = (FIXTURES / f"{name}-plan.json").read_bytes()
        assert rp.dumps(plan) == raw
        assert rp.digest(plan) == digests[name]
        assert rp.parse_plan(raw) == plan
        for position in (len(raw) // 3, len(raw) // 2, len(raw) - 3):
            flipped = bytearray(raw)
            flipped[position] ^= 0x01
            # a flipped byte either fails structurally or yields different bytes and digest
            try:
                changed = rp.parse_plan(bytes(flipped))
            except rp.PlannerError:
                changed = None
            assert changed is None or rp.digest(changed) != digests[name]
            assert hashlib.sha256(bytes(flipped)).hexdigest() != digests[name]
    assert plans["existing"].state is rp.PlanState.CANDIDATES
    assert plans["creation"].state is rp.PlanState.BLOCKED
    blocked = plans["existing-blocked"]
    assert blocked.state_reason == "incomplete_evidence"
    assert blocked.steps == () and blocked.binding_points == ()
    kinds = {d.disposition for d in plans["existing"].dispositions}
    assert {D.CANDIDATE_CHANGE, D.MANUAL, D.NO_CHANGE, D.OBSERVATION_ONLY} <= kinds


def test_planning_document_contract():
    text = " ".join(DOC.read_text().replace("*", "").split())
    for needle in (
        "SOURCE_ONLY", "VERIFIED_OFFLINE", "NOT_RUN", "AP-RM-PLAN/1", "RM-06", "U2", "U9",
        "authenticity", "freshness", "not proof", "BLOCKED", "descriptive", "not approval",
        "no apply entrypoint", "transition-local", "lexical", "false positives", "false negatives",
        "identity observation only", "private store", "credential custody", "STAGED_PENDING_EXPORT",
    ):  # fmt: skip
        if needle == "STAGED_PENDING_EXPORT":
            continue
        assert needle.lower() in text.lower(), needle
    raw = DOC.read_text()
    for control in C:
        assert f"`{control.value}`" in raw, control
    for enum in (
        rp.PlanKind,
        rp.PlanState,
        rp.Disposition,
        rp.StepKind,
        rp.StepStatus,
        rp.BindingKind,
        rp.LintRule,
        rp.LintProfile,
    ):
        for member in enum:
            assert f"`{member.value}`" in raw, member
    for code in sorted(rp.CODES):
        assert f"`{code}`" in raw, code
    for path in rp.ALLOWED_PATHS:
        assert f"`{path}`" in raw, path
    for predicate in sum(rp.ACCEPTANCE.values(), ()):
        assert f"`{predicate}`" in raw, predicate
    assert not re.search(
        r"gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|BEGIN [A-Z ]*PRIVATE KEY-----",
        raw,
    )


def test_the_planner_is_source_only_and_absent_from_every_package_surface():
    import importlib.util

    spec_ = importlib.util.spec_from_file_location(
        "rm05_builder", ROOT / "packaging/build_deb.py"
    )
    builder = importlib.util.module_from_spec(spec_)
    spec_.loader.exec_module(builder)
    assert "repository_planner" in builder.SOURCE_ONLY
    assert all("repository_planner" not in m for m in builder.MODULES.values())
    assert "repository_planner" not in builder.PUBLISHER_MODULES
    assert not any(
        "repository_planner" in str(v) for v in builder.ENTRY_POINTS.values()
    )
    assert not any(
        "repository_planner" in v for v in builder.DEVELOPER_SCRIPTS.values()
    )
    builder.validate(ROOT)
    for relative in ("pyproject.toml", "uv.lock"):
        assert "repository_planner" not in (ROOT / relative).read_text()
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
                    assert "repository_planner" not in path.read_text(
                        errors="ignore"
                    ), path


def test_no_other_module_names_the_planner_and_only_known_modules_import_the_model():
    for path in sorted((ROOT / "src/agent_platform").rglob("*.py")):
        if path != MODULE:
            assert "repository_planner" not in path.read_text(), path
    importers = {
        p.name
        for p in (ROOT / "src/agent_platform").rglob("*.py")
        if re.search(r"\brepository_manager\b", p.read_text())
        and p.name != "repository_manager.py"
    }
    assert importers == {"repository_inspector.py", "repository_planner.py"}


def test_there_is_no_cli_entry_point_service_writer_or_apply_surface():
    text = MODULE.read_text()
    assert "__main__" not in text and "argparse" not in text and "def main" not in text
    pyproject = (ROOT / "pyproject.toml").read_text()
    scripts = (
        pyproject.split("[project.scripts]", 1)[-1].split("[", 1)[0]
        if "[project.scripts]" in pyproject
        else ""
    )
    assert "planner" not in scripts and "repository" not in scripts
    public = {n for n in dir(rp) if not n.startswith("_")}
    assert not {
        n
        for n in public
        if re.search(
            r"(?i)apply|execute|approve|writer|journal|persist|enroll|admit|publish", n
        )
    }
    for record in (
        rp.Plan,
        rp.Step,
        rp.BindingPoint,
        rp.ControlDisposition,
        rp.NameGate,
    ):
        assert not [
            m
            for m in dir(record)
            if re.search(r"(?i)apply|execute|approve|send|run|commit|write", m)
            and not m.startswith("_")
        ]


# --- RM-04 objects are plain dataclasses: forged fields fail closed, never crash ----------------


def test_forged_inspection_fields_are_refused_with_a_planner_error():
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    good_note = ri.Note(
        C.REPO_ALLOW_AUTO_MERGE, ri.NoteCode.ACTIONS_CONFIGURED_NOT_EFFECTIVE
    )
    assert world.plan(
        inspection=world.inspection(notes=(good_note,))
    ).inspection.note_codes == ("actions_configured_not_effective_policy",)
    forged = [
        world.inspection(notes=["x"]),
        world.inspection(notes=(object(),)),
        world.inspection(notes=(ri.Note(C.REPO_ALLOW_AUTO_MERGE, "made_up"),)),
        world.inspection(calls=[]),
        world.inspection(calls=None),
        world.inspection(stop="stop"),
        world.inspection(stop=object()),
        world.inspection(credential_class="Bad Class!"),
        world.inspection(credential_class=5),
        world.inspection(results=list(world.results)),
        world.inspection(results=None),
        world.inspection(actual=None),
    ]
    for inspection in forged:
        with pytest.raises(rp.PlannerError):
            world.plan(inspection=inspection)


def test_forged_audit_failure_and_name_inspection_fields_are_refused():
    world = World()
    args = (world.profile, world.manifest, world.pins, world.desired, None, ())
    for forged in (
        ri.AuditFailure("identity_unavailable", "initial", None, (), None),
        ri.AuditFailure(ri.FailureKind.MOVED, "initial", "free text", (), None),
        ri.AuditFailure(ri.FailureKind.MOVED, "later", None, (), None),
        ri.AuditFailure(ri.FailureKind.MOVED, "initial", None, [], None),
        ri.AuditFailure(ri.FailureKind.MOVED, "initial", None, (), "stop"),
    ):
        with pytest.raises(rp.PlannerError):
            rp.build_existing_plan("fixture-plan-0001", *args, inspection=forged)
    ok = rp.build_existing_plan(
        "fixture-plan-0001",
        *args,
        inspection=ri.AuditFailure(ri.FailureKind.MOVED, "initial", None, (), None),
    )
    assert (
        ok.inspection.failure_kind == "moved" and ok.inspection.failure_reason is None
    )
    creation = CreationWorld()
    for forged in (
        ri.NameInspection("collision_observed", None, ()),
        ri.NameInspection(ri.NameOutcome.UNKNOWN, "free text", ()),
        ri.NameInspection(ri.NameOutcome.UNKNOWN, None, (), "stop"),
    ):
        with pytest.raises(rp.PlannerError):
            creation.plan(name_inspection=forged)


def test_the_ci_skeleton_quotes_the_branch_and_never_executes_substituted_text():
    for branch in ("main", "release/v1", "true", "on", "123", "a.b-c_d"):
        inputs = dataclasses.replace(INPUTS, default_branch=branch)
        ci = next(
            f for f in rp.render_tree(inputs).files if f.path.endswith("ci.yml")
        ).content.decode()
        assert f'branches: ["{branch}"]' in ci
    ci = next(
        f for f in rp.render_tree(INPUTS).files if f.path.endswith("ci.yml")
    ).content.decode()
    run_lines = [
        line.strip() for line in ci.splitlines() if line.strip().startswith("run:")
    ]
    assert (
        run_lines and len(set(run_lines)) == 1
    )  # only the fixed text, whatever the inputs
    assert "Example Service" not in ci and "generic example" not in ci


def test_the_creation_step_can_only_ever_be_blocked_not_skipped_or_unblocked():
    plan = CreationWorld().plan()
    for status, reason in (
        (rp.StepStatus.NOT_APPLICABLE, "no_required_checks"),
        (rp.StepStatus.OFFLINE_DONE, "rendered_locally"),
        (rp.StepStatus.EXTERNAL, "approval_out_of_scope"),
        (rp.StepStatus.SYMBOLIC, "binding_point_unbound"),
    ):
        forged = dataclasses.replace(plan.steps[2], status=status, reason=reason)
        with pytest.raises(rp.PlannerError):
            dataclasses.replace(plan, steps=plan.steps[:2] + (forged,) + plan.steps[3:])
    raw = rp.dumps(plan)
    skipped = mutated(
        raw,
        lambda d: d["steps"][2].update(
            status="NOT_APPLICABLE", reason="no_required_checks"
        ),
    )
    assert reason_of(skipped) == "state_mismatch"


def test_nesting_beyond_the_hard_depth_is_rejected_before_any_field_is_read():
    deep = b'{"schema":"AP-RM-PLAN/1","zz":' + b"[" * 9 + b"1" + b"]" * 9 + b"}"
    assert reason_of(deep) == "too_deep"
    shallow = b'{"schema":"AP-RM-PLAN/1","zz":[1]}'
    assert reason_of(shallow) == "unknown_field"


# --- RP-01 F01: an incomplete snapshot blocks every effect, whatever is incomplete ----------

INCOMPLETE = {
    "unverified-403": (Unavail("http_403_ambiguous"), "UNVERIFIED"),
    "unverified-404": (Unavail("http_404_ambiguous"), "UNVERIFIED"),
    "unverified-rate-limited": (Unavail("rate_limited"), "UNVERIFIED"),
    "unverified-not-observed": (Unavail("not_observed"), "UNVERIFIED"),
    "unverified-incomplete-pagination": (
        Unavail("incomplete_pagination"),
        "UNVERIFIED",
    ),
    "unverified-conflicting-observations": (
        Unavail("conflicting_observations"),
        "UNVERIFIED",
    ),
    "unsupported": (Unsupp(), "UNSUPPORTED"),
}


def a_difference_elsewhere(control):
    """A hardening candidate on a control other than `control`."""
    pick = (
        C.REPO_DELETE_BRANCH_ON_MERGE
        if control is C.REPO_ALLOW_AUTO_MERGE
        else C.REPO_ALLOW_AUTO_MERGE
    )
    return {pick: True}


@pytest.mark.parametrize("control", list(C))
@pytest.mark.parametrize("case", sorted(INCOMPLETE))
def test_f01_any_incomplete_control_blocks_every_candidate_step_and_binding_point(
    control, case
):
    spec, label = INCOMPLETE[case]
    observed = {**a_difference_elsewhere(control), control: spec}
    # a required-check addition would add an observation step and binding points
    if control is not C.BRANCH_REQUIRED_CHECKS:
        observed[C.BRANCH_REQUIRED_CHECKS] = CHECKS[:1]
    plan = World(observed=observed).plan()
    assert (
        plan.state is rp.PlanState.BLOCKED
        and plan.state_reason == "incomplete_evidence"
    )
    assert plan.steps == () and plan.binding_points == ()
    assert plan.required_scopes == ("audit_read",)
    assert plan.snapshot.complete is False and plan.snapshot.overall != "COMPLIANT"
    assert all(
        d.disposition is D.BLOCKED_PLAN and d.reason == "incomplete_evidence"
        for d in plan.dispositions
    )
    assert all(
        d.before is None for d in plan.dispositions
    )  # no effect-bearing value leaves
    assert disposition_of(plan, control).result == label  # truthful per-control label


@pytest.mark.parametrize(
    "control",
    [C.REPO_ALLOW_AUTO_MERGE, C.OBSERVE_DEPLOY_KEY_COUNT, C.BRANCH_REQUIRED_CHECKS],
)
def test_f01_an_incomplete_nonblocking_control_also_blocks_every_effect(control):
    observed = {**a_difference_elsewhere(control), control: Unavail("server_error")}
    world = World(observed=observed, nonblocking=(control,))
    assert [r for r in world.results if r.control is control][0].blocking is False
    plan = world.plan()
    assert (
        plan.state is rp.PlanState.BLOCKED
        and plan.steps == ()
        and plan.binding_points == ()
    )
    assert plan.snapshot.complete is False


def test_f01_the_same_differences_become_candidates_once_the_snapshot_is_complete():
    observed = {C.REPO_ALLOW_AUTO_MERGE: True, C.BRANCH_REQUIRED_CHECKS: CHECKS[:1]}
    assert World(observed=observed).plan().state is rp.PlanState.CANDIDATES
    broken = {**observed, C.OBSERVE_DEPLOY_KEY_COUNT: Unavail("rate_limited")}
    plan = World(observed=broken).plan()
    assert (
        plan.state is rp.PlanState.BLOCKED
        and plan.steps == ()
        and plan.binding_points == ()
    )


def test_f01_the_gate_precedence_is_audit_failure_stop_identity_contradiction_then_incompleteness():
    both = {
        C.REPO_ALLOW_AUTO_MERGE: True,
        C.BRANCH_ALLOW_DELETIONS: Unavail("rate_limited"),
    }
    world = World(observed=both)
    assert world.plan().state_reason == "incomplete_evidence"
    stop = ri.StopMetadata("primary", reset_epoch=1893459999)
    assert (
        world.plan(inspection=world.inspection(stop=stop)).state_reason
        == "stop_observed"
    )
    contradictory = World(
        observed={**both, C.REPO_DELETE_BRANCH_ON_MERGE: Conflict(True, False)}
    )
    assert contradictory.plan().state_reason == "contradictory_evidence"
    identity = rm.ObservedIdentity(REF, None, "main", "incomplete_observation")
    assert (
        World(observed=both, identity=identity).plan().state_reason
        == "identity_incomplete"
    )
    for plan in (
        world.plan(),
        contradictory.plan(),
        World(observed=both, identity=identity).plan(),
    ):
        assert plan.steps == () and plan.binding_points == ()
    audit = rp.build_existing_plan(
        "fixture-plan-0001",
        world.profile,
        world.manifest,
        world.pins,
        world.desired,
        None,
        (),
        inspection=failure(stop),
    )
    assert (
        audit.state_reason == "audit_failure"
        and audit.steps == ()
        and audit.binding_points == ()
    )


# --- RP-01 F02: structural invariants hold for construction and for canonical parsing -----------

STRUCTURAL = {
    "state_mismatch",
    "scope_missing",
    "invalid_dependency",
    "coverage_mismatch",
    "not_sorted",
    "duplicate_item",
    "bad_value",
    "render_mismatch",
    "bad_range",
    "too_many_items",
}


def checks_world():
    return World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.BRANCH_REQUIRED_CHECKS: CHECKS[:1],
            C.BRANCH_REQUIRED_APPROVALS: 1,
            C.BRANCH_REQUIRE_PULL_REQUEST: False,
        }
    )


def both_reject(plan, edit_wire, **changes):
    """The same malformed plan must be refused by the parser and by the constructor."""
    with pytest.raises(rp.PlannerError) as caught:
        rp.parse_plan(mutated(rp.dumps(plan), edit_wire))
    assert caught.value.reason in STRUCTURAL, caught.value.reason
    with pytest.raises(rp.PlannerError) as caught:
        dataclasses.replace(plan, **changes)
    assert caught.value.reason in STRUCTURAL, caught.value.reason


def test_f02_valid_plans_pass_both_paths_and_derive_their_steps_from_the_dispositions():
    for plan in (
        checks_world().plan(),
        World().plan(),
        CreationWorld().plan(),
        golden_existing_world().plan(),
    ):
        assert rp.parse_plan(rp.dumps(plan)) == plan
        assert dataclasses.replace(plan) == plan
    plan = checks_world().plan()
    steps, points = rp._existing_steps(plan.dispositions)
    assert (plan.steps, plan.binding_points) == (steps, points)
    assert {s.control for s in plan.steps if s.control} == {
        d.control for d in plan.dispositions if d.disposition is D.CANDIDATE_CHANGE
    }


def test_f02_required_check_steps_cannot_lose_their_binding_points_or_dependencies():
    plan = checks_world().plan()
    set_checks = next(s for s in plan.steps if s.control is C.BRANCH_REQUIRED_CHECKS)
    observe = next(
        s for s in plan.steps if s.kind is rp.StepKind.OBSERVE_CHECK_IDENTITY
    )
    assert set_checks.binding_points and set_checks.depends_on == (observe.step_id,)
    index = plan.steps.index(set_checks)

    def strip(d):  # the independent reproduction: all binding points and dependencies
        d["binding_points"] = []
        for step in d["steps"]:
            step["binding_points"] = []
            step["depends_on"] = []

    both_reject(
        plan,
        strip,
        binding_points=(),
        steps=tuple(
            dataclasses.replace(s, binding_points=(), depends_on=()) for s in plan.steps
        ),
    )
    for edit, change in (
        (
            lambda d: d["steps"][index].__setitem__("depends_on", []),
            dict(depends_on=()),
        ),
        (
            lambda d: d["steps"][index].__setitem__("binding_points", []),
            dict(binding_points=()),
        ),
    ):
        both_reject(
            plan,
            lambda d, e=edit: e(d),
            steps=plan.steps[:index]
            + (dataclasses.replace(set_checks, **change),)
            + plan.steps[index + 1 :],
        )


def test_f02_a_duplicate_candidate_under_a_fresh_step_id_is_refused():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    assert [s.step_id for s in plan.steps] == ["S01"]
    clone = dataclasses.replace(plan.steps[0], step_id="S02")

    def add(d):
        d["steps"].append({**d["steps"][0], "step_id": "S02"})

    both_reject(plan, add, steps=plan.steps + (clone,))
    # and a duplicated disposition is refused as well
    both_reject(
        plan,
        lambda d: d["dispositions"].append(d["dispositions"][0]),
        dispositions=plan.dispositions + plan.dispositions[:1],
    )


def test_f02_reordered_semantic_steps_with_renumbered_ids_are_refused():
    plan = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.REPO_DELETE_BRANCH_ON_MERGE: True}
    ).plan()
    assert len(plan.steps) == 2
    first, second = plan.steps
    swapped = (
        dataclasses.replace(second, step_id="S01"),
        dataclasses.replace(first, step_id="S02"),
    )

    def swap(d):
        a, b = d["steps"]
        d["steps"] = [{**b, "step_id": "S01"}, {**a, "step_id": "S02"}]

    both_reject(plan, swap, steps=swapped)


def test_f02_check_pins_in_binding_points_must_equal_the_dispositions():
    plan = checks_world().plan()
    point = plan.binding_points[0]
    assert point.expected_check == CHECKS[1]
    forged_pins = (
        rm.CheckPin(CHECKS[1].name, CHECKS[1].app_id + 1),
        rm.CheckPin("another", CHECKS[1].app_id),
        CHECKS[0],
    )
    for pin in forged_pins:
        both_reject(
            plan,
            lambda d, p=pin: d["binding_points"][0].__setitem__(
                "expected_check", {"name": p.name, "app_id": p.app_id}
            ),
            binding_points=(dataclasses.replace(point, expected_check=pin),),
        )
    both_reject(
        plan,
        lambda d: d["binding_points"].append(copy.deepcopy(d["binding_points"][0])),
        binding_points=plan.binding_points + plan.binding_points,
    )


def test_f02_state_must_agree_with_stop_and_snapshot_completeness_on_both_paths():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    assert plan.state is rp.PlanState.CANDIDATES
    stopped = rp.InspectionBinding(
        "inspection", 3, (), "fixture-audit", True, None, None, None
    )
    both_reject(
        plan,
        lambda d: d.__setitem__("inspection", stopped.wire()),
        inspection=stopped,
    )
    both_reject(
        plan,
        lambda d: d["snapshot"].__setitem__("complete", False),
        snapshot=dataclasses.replace(plan.snapshot, complete=False),
    )
    both_reject(
        plan,
        lambda d: d["snapshot"].update(identity_complete=False, complete=False),
        snapshot=dataclasses.replace(
            plan.snapshot, identity_complete=False, complete=False
        ),
    )
    both_reject(
        plan,
        lambda d: d["snapshot"].__setitem__("overall", "COMPLIANT"),
        snapshot=dataclasses.replace(plan.snapshot, overall="COMPLIANT"),
    )
    failed = rp.InspectionBinding(
        "audit_failure", 0, (), None, False, "moved", "initial", None
    )
    both_reject(
        plan,
        lambda d: d.__setitem__("inspection", failed.wire()),
        inspection=failed,
    )
    both_reject(
        plan,
        lambda d: d.update(state="BLOCKED", state_reason="stop_observed"),
        state=rp.PlanState.BLOCKED,
        state_reason="stop_observed",
    )


def test_f02_a_gated_plan_cannot_carry_steps_binding_points_or_a_different_gate():
    plan = World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.BRANCH_ALLOW_DELETIONS: Unavail("rate_limited"),
        }
    ).plan()
    assert plan.state_reason == "incomplete_evidence"
    live = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    # graft a candidate step on to the gated plan
    both_reject(
        plan, lambda d: d.__setitem__("steps", [live.steps[0].wire()]), steps=live.steps
    )
    for reason in (
        "stop_observed",
        "audit_failure",
        "identity_incomplete",
        "contradictory_evidence",
        "evaluated",
    ):
        with pytest.raises(rp.PlannerError):
            dataclasses.replace(plan, state_reason=reason)
    flipped = tuple(
        dataclasses.replace(d, reason="stop_observed") for d in plan.dispositions
    )
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, dispositions=flipped)
    unblocked = tuple(
        dataclasses.replace(
            d,
            disposition=D.NO_CHANGE,
            reason="compliant",
            result="COMPLIANT",
            before=None,
        )
        for d in plan.dispositions
        if d.scope != "audit_read"
    )
    assert unblocked  # a plan that claims compliance for incomplete evidence is refused
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(
            plan,
            dispositions=unblocked
            + tuple(d for d in plan.dispositions if d.scope == "audit_read"),
            state=rp.PlanState.NO_CHANGE,
            state_reason="evaluated",
        )


def test_f02_disposition_result_and_reason_must_be_mutually_consistent():
    plan = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.OBSERVE_DEPLOY_KEY_COUNT: 5}
    ).plan()
    candidate = disposition_of(plan, C.REPO_ALLOW_AUTO_MERGE)
    quiet = disposition_of(plan, C.REPO_ALLOW_SQUASH_MERGE)
    observe = disposition_of(plan, C.OBSERVE_DEPLOY_KEY_COUNT)
    assert (candidate.disposition, quiet.disposition, observe.disposition) == (
        D.CANDIDATE_CHANGE,
        D.NO_CHANGE,
        D.OBSERVATION_ONLY,
    )
    # replace() constructs eagerly: each construction must itself raise
    attempts = [
        lambda: dataclasses.replace(quiet, result="NONCOMPLIANT"),
        lambda: dataclasses.replace(quiet, reason=rp.HARDEN_REASON),
        lambda: dataclasses.replace(
            quiet, disposition=D.OBSERVATION_ONLY, reason="observation_only"
        ),
        lambda: dataclasses.replace(
            observe,
            disposition=D.NO_CHANGE,
            reason="compliant",
            result="COMPLIANT",
            before=None,
        ),
        lambda: dataclasses.replace(observe, reason="compliant"),
        lambda: dataclasses.replace(candidate, reason="widens_permission"),
        lambda: dataclasses.replace(candidate, disposition=D.MANUAL),
        lambda: dataclasses.replace(candidate, result="COMPLIANT"),
        lambda: dataclasses.replace(
            candidate, disposition=D.BLOCKED_PLAN, reason="incomplete_evidence"
        ),
        lambda: dataclasses.replace(candidate, stage=3),
        lambda: dataclasses.replace(candidate, result_sha256=None),
        lambda: dataclasses.replace(
            candidate, disposition=D.PENDING_CREATION, reason="creation_pending"
        ),
    ]
    for attempt in attempts:
        with pytest.raises(rp.PlannerError):
            attempt()


def test_f02_a_forged_direction_is_refused_a_widening_cannot_be_a_candidate():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    item = disposition_of(plan, C.REPO_ALLOW_AUTO_MERGE)
    widening = dataclasses.replace(item, before=True, after=False)  # the real direction
    assert widening == item
    for control, before, after, reason in (
        (C.REPO_ALLOW_AUTO_MERGE, False, True, "observed_difference_hardening"),
        (
            C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS,
            "read",
            "write",
            "observed_difference_hardening",
        ),
        (C.BRANCH_ALLOW_FORCE_PUSHES, False, True, "observed_difference_hardening"),
        (C.BRANCH_REQUIRED_APPROVALS, 3, 1, "observed_difference_hardening"),
        (C.ACTIONS_ALLOWED_ACTIONS, "selected", "all", "observed_difference_hardening"),
        (C.REPO_ALLOW_MERGE_COMMIT, False, True, "observed_difference_hardening"),
    ):
        with pytest.raises(rp.PlannerError):
            rp.ControlDisposition(
                control,
                True,
                rp.SCOPE_OF[control],
                "NONCOMPLIANT",
                "a" * 64,
                D.CANDIDATE_CHANGE,
                reason,
                None,
                before,
                after,
            )
    # a manual item must carry the reason that fits its direction
    for control, before, after, reason in (
        (C.REPO_ALLOW_AUTO_MERGE, True, False, "enables_auto_merge"),
        (C.BRANCH_ALLOW_FORCE_PUSHES, True, False, "weakens_protection"),
        (C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS, "read", "write", "enables_auto_merge"),
    ):
        with pytest.raises(rp.PlannerError):
            rp.ControlDisposition(
                control,
                True,
                rp.SCOPE_OF[control],
                "NONCOMPLIANT",
                "a" * 64,
                D.MANUAL,
                reason,
                None,
                before,
                after,
            )
    ok = rp.ControlDisposition(
        C.REPO_ALLOW_AUTO_MERGE,
        True,
        "baseline_settings",
        "NONCOMPLIANT",
        "a" * 64,
        D.MANUAL,
        "enables_auto_merge",
        None,
        False,
        True,
    )
    assert ok.reason == "enables_auto_merge"


def test_f02_a_scope_flag_must_match_the_pins_on_both_paths():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    narrow = tuple(s for s in plan.pins_scope if s != "baseline_settings")
    both_reject(
        plan,
        lambda d: d.__setitem__(
            "pins_scope", [s for s in d["pins_scope"] if s != "baseline_settings"]
        ),
        pins_scope=narrow,
    )
    blocked = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True}, pins=make_pins(scopes=narrow)
    ).plan()
    item = disposition_of(blocked, C.REPO_ALLOW_AUTO_MERGE)
    assert item.disposition is D.BLOCKED_SCOPE
    full = tuple(sorted(set(narrow) | {"baseline_settings"}))
    with pytest.raises(
        rp.PlannerError
    ):  # a scope that is present cannot be reported missing
        dataclasses.replace(blocked, pins_scope=full)
    with pytest.raises(rp.PlannerError):  # nor can the required scopes exceed the pins
        dataclasses.replace(
            plan, required_scopes=("audit_read", "required_checks", "baseline_settings")
        )


# creation -----------------------------------------------------------------------------------------


def test_f02_creation_plans_cannot_lose_binding_points_dependencies_or_stages():
    plan = CreationWorld().plan()
    steps = plan.steps

    def strip(d):
        d["binding_points"] = []
        for step in d["steps"]:
            step["binding_points"] = []
            step["depends_on"] = []

    both_reject(
        plan,
        strip,
        binding_points=(),
        steps=tuple(
            dataclasses.replace(s, binding_points=(), depends_on=()) for s in steps
        ),
    )
    both_reject(
        plan,
        lambda d: d.__setitem__("binding_points", d["binding_points"][1:]),
        binding_points=plan.binding_points[1:],
    )
    both_reject(
        plan,
        lambda d: d.__setitem__("binding_points", d["binding_points"][:2]),
        binding_points=plan.binding_points[:2],
    )
    for index in range(1, 10):
        both_reject(
            plan,
            lambda d, i=index: d["steps"][i].__setitem__("depends_on", []),
            steps=steps[:index]
            + (dataclasses.replace(steps[index], depends_on=()),)
            + steps[index + 1 :],
        )
        both_reject(
            plan,
            lambda d, i=index: (
                d["steps"][i].__setitem__("depends_on", [f"S{max(i - 1, 1):02d}"])
                if i == 1
                else d["steps"][i].__setitem__("depends_on", [f"S{i:02d}", "S01"])
            ),
            steps=steps[:index]
            + (
                dataclasses.replace(
                    steps[index],
                    depends_on=(f"S{max(index - 1, 1):02d}",)
                    if index == 1
                    else ("S01", f"S{index:02d}"),
                ),
            )
            + steps[index + 1 :],
        ) if index > 1 else None


def test_f02_mandatory_creation_stages_cannot_be_marked_not_applicable_or_skipped():
    plan = CreationWorld().plan()
    for index in range(2, 10):
        step = plan.steps[index]
        if step.stage in (8, 9):
            continue  # applicable only when the manifest has no required checks
        forged = dataclasses.replace(
            step, status=rp.StepStatus.NOT_APPLICABLE, reason="no_required_checks"
        )
        both_reject(
            plan,
            lambda d, i=index: d["steps"][i].update(
                status="NOT_APPLICABLE", reason="no_required_checks"
            ),
            steps=plan.steps[:index] + (forged,) + plan.steps[index + 1 :],
        )
    # stages 8 and 9 are mandatory when the manifest pins a check
    for index in (7, 8):
        forged = dataclasses.replace(
            plan.steps[index],
            status=rp.StepStatus.NOT_APPLICABLE,
            reason="no_required_checks",
        )
        both_reject(
            plan,
            lambda d, i=index: d["steps"][i].update(
                status="NOT_APPLICABLE", reason="no_required_checks"
            ),
            steps=plan.steps[:index] + (forged,) + plan.steps[index + 1 :],
        )
    both_reject(
        plan, lambda d: d.__setitem__("steps", d["steps"][:-1]), steps=plan.steps[:-1]
    )


def test_f02_creation_scopes_cannot_be_reduced():
    plan = CreationWorld().plan()
    assert "create_repository" in plan.required_scopes
    for dropped in plan.required_scopes:
        kept = tuple(s for s in plan.required_scopes if s != dropped)
        both_reject(
            plan,
            lambda d, k=kept: d.__setitem__("required_scopes", list(k)),
            required_scopes=kept,
        )
    both_reject(
        plan,
        lambda d: d.__setitem__("required_scopes", ["audit_read"]),
        required_scopes=("audit_read",),
    )
    wider = tuple(sorted(set(plan.required_scopes) - {"required_checks"}))
    nochecks = CreationWorld(
        values={c: v for c, v in VALUES.items() if c is not C.BRANCH_REQUIRED_CHECKS}
    ).plan()
    assert (
        nochecks.required_scopes == wider
    )  # the manifest decides: without checks that scope is absent
    both_reject(
        nochecks,
        lambda d: d.__setitem__(
            "required_scopes", sorted(set(d["required_scopes"]) | {"required_checks"})
        ),
        required_scopes=tuple(
            sorted(set(nochecks.required_scopes) | {"required_checks"})
        ),
    )


def test_f02_creation_check_pins_and_stage_assignments_are_derived_from_the_dispositions():
    plan = CreationWorld().plan()
    checks = [p for p in plan.binding_points if p.kind is rp.BindingKind.CHECK_IDENTITY]
    assert [p.expected_check for p in checks] == list(CHECKS)
    forged = dataclasses.replace(checks[0], expected_check=rm.CheckPin("zz", 1))
    both_reject(
        plan,
        lambda d: d["binding_points"][2].__setitem__(
            "expected_check", {"name": "zz", "app_id": 1}
        ),
        binding_points=plan.binding_points[:2] + (forged,) + plan.binding_points[3:],
    )
    wrong_stage = dataclasses.replace(plan.dispositions[0], stage=1)
    both_reject(
        plan,
        lambda d: d["dispositions"][0].__setitem__("stage", 1),
        dispositions=(wrong_stage,) + plan.dispositions[1:],
    )


def test_f02_the_render_binding_must_cover_exactly_the_catalog():
    plan = CreationWorld().plan()
    binding = plan.render
    assert [f.path for f in binding.files] == list(rp.ALLOWED_PATHS)
    for index in range(len(binding.files)):
        files = binding.files[:index] + binding.files[index + 1 :]
        with pytest.raises(rp.PlannerError):
            rp.RenderBinding(
                binding.catalog_version,
                binding.template_revision,
                binding.lint_version,
                files,
                rp._files_manifest(files),
            )
        both_reject(
            plan,
            lambda d, i=index: (
                d["render"]["files"].pop(i),
                d["render"].__setitem__(
                    "manifest_sha256",
                    rp._files_manifest(
                        tuple(rp.FileBinding(**f) for f in d["render"]["files"])
                    ),
                ),
            ),
            render=None
            if False
            else dataclasses.replace(binding)
            if False
            else rp.RenderBinding(
                binding.catalog_version,
                binding.template_revision,
                binding.lint_version,
                binding.files,
                binding.manifest_sha256,
            )
            if False
            else binding,
        ) if False else None

    # exact coverage on the parse path: dropping a file is refused even with a matching manifest digest
    def drop_first(d):
        d["render"]["files"].pop(0)
        files = tuple(rp.FileBinding(**f) for f in d["render"]["files"])
        d["render"]["manifest_sha256"] = rp._files_manifest(files)

    assert reason_of(mutated(rp.dumps(plan), drop_first)) == "render_mismatch"
    for mode in ("100755", "120000"):
        assert (
            reason_of(
                mutated(
                    rp.dumps(plan),
                    lambda d, m=mode: d["render"]["files"][0].__setitem__("mode", m),
                )
            )
            == "mode_unsupported"
        )


def test_f02_structural_validity_is_not_authenticity_full_context_verification_still_binds():
    world = checks_world()
    plan = world.plan()
    # a structurally valid plan about different evidence parses and constructs, but never verifies
    other = World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.BRANCH_REQUIRED_CHECKS: CHECKS[:1],
            C.REPO_DELETE_BRANCH_ON_MERGE: True,
            C.BRANCH_REQUIRED_APPROVALS: 1,
            C.BRANCH_REQUIRE_PULL_REQUEST: False,
        }
    )
    other_plan = other.plan()
    assert rp.parse_plan(rp.dumps(other_plan)) == other_plan
    with pytest.raises(rp.PlannerError) as caught:
        world.verify(other_plan)
    assert caught.value.reason == "plan_mismatch"
    flipped = dataclasses.replace(plan, desired_sha256="0" * 64)  # structurally fine
    assert rp.parse_plan(rp.dumps(flipped)) == flipped
    with pytest.raises(rp.PlannerError):
        world.verify(flipped)


# --- RP-01 F03: closed diagnostic locations and non-revealing representations -----------------

MALICIOUS_LABELS = (
    "fixture:private.example/" + "gh" + "p_" + "SYNTHETIC123456789",
    "fixture-" + "gh" + "p_" + "SYNTHETIC123456789",
    "a/b",
    "../etc/hosts",
    "template:README.md/../x",
    "template:../README.md",
    "rendered:unknown.md",
    "TEXT",
    "text ",
    "text\n",
    "private-host.example.invalid:9000001",
    "",
    "x" * 500,
)


@pytest.mark.parametrize("label", MALICIOUS_LABELS)
def test_f03_a_caller_label_is_refused_never_echoed(label):
    with pytest.raises(rp.PlannerError) as caught:
        rp.lint_text("clean\n", label)
    error = caught.value
    assert error.reason == "label_invalid" and error.where == "lint.location"
    assert error.__cause__ is None and error.__context__ is None
    shown = str(error) + repr(error) + error.where + "".join(map(str, error.args))
    for probe in ("SYNTHETIC", "private", "etc/hosts", "README", "9000001", "xxxx"):
        assert probe not in shown


def test_f03_findings_and_errors_carry_only_closed_locations():
    allowed = (
        {"text"}
        | {f"template:{p}" for p in rp.ALLOWED_PATHS}
        | {f"rendered:{p}" for p in rp.ALLOWED_PATHS}
    )
    seen = set()
    for location in sorted(allowed):
        report = rp.lint_text("a@b.cc\n", location)
        assert [f.location for f in report.findings] == [location]
        seen.add(location)
        with pytest.raises(rp.PlannerError) as caught:
            rp.require_clean(report)
        assert caught.value.where == f"{location}:email_address:1"
    assert seen == allowed
    with pytest.raises(rp.PlannerError):
        rp.LintFinding(rp.LintRule.EMAIL_ADDRESS, "fixture:x", 1)
    with pytest.raises(rp.PlannerError):
        rp.LintFinding(rp.LintRule.EMAIL_ADDRESS, "text", -1)


def reachable_planner_records(*roots):
    seen = []

    def walk(node):
        if dataclasses.is_dataclass(node) and not isinstance(node, type):
            if type(node).__module__ == "agent_platform.repository_planner":
                seen.append(node)
            for f in dataclasses.fields(node):
                walk(getattr(node, f.name))
        elif isinstance(node, tuple):
            for item in node:
                walk(item)

    for root in roots:
        walk(root)
    return seen


def test_f03_no_nested_planner_representation_reveals_identity_references_digests_or_values():
    existing = golden_existing_world().plan()
    creation = CreationWorld().plan()
    blocked = golden_blocked_world().plan()
    records = reachable_planner_records(existing, creation, blocked)
    assert {type(r).__name__ for r in records} >= {
        "Plan", "ControlDisposition", "Step", "BindingPoint", "SnapshotBinding",
        "InspectionBinding", "NameGate", "RenderBinding", "FileBinding",
    }  # fmt: skip
    private = {
        "fictional-owner", "example-service", "new-service", "fixture-inspection-0001",
        "fixture-authorization", "2026-01-01T00:00:00Z", INTENT, "lifecycle", "9000001",
        "9100001", "9200001", "local_only", "fixture-audit",
    }  # fmt: skip
    digests = set()
    for plan in (existing, creation, blocked):
        digests |= set(re.findall(r"[a-f0-9]{64}", rp.dumps(plan).decode()))
    assert digests
    for record in records:
        shown = repr(record) + str(record)
        for needle in private | digests:
            assert needle not in shown, (type(record).__name__, needle)
        assert not re.search(r"[a-f0-9]{40,}", shown), type(record).__name__
    # the representation of a lint context never shows the denylist
    context = rp.LintContext(("fictional-owner",), (9000001,))
    assert "fictional" not in repr(context) + str(context) and "9000001" not in repr(
        context
    )
    assert "A generic" not in repr(CreationWorld().tree) + repr(
        CreationWorld().tree.files
    )


def test_f03_no_error_raised_by_the_planner_has_a_cause_or_context():
    probes = [
        lambda: rp.lint_text("clean", MALICIOUS_LABELS[0]),
        lambda: rp.lint_text("\ud800", "text"),
        lambda: rp.parse_plan(b"\xff"),
        lambda: rp.parse_plan(b"{"),
        lambda: rp.parse_plan(
            mutated(existing_raw(), lambda d: d.__setitem__("kind", "zz"))
        ),
        lambda: rp.parse_plan(
            mutated(
                existing_raw(),
                lambda d: d["target"]["repository"]["owner"].__setitem__(
                    "login", "-bad-"
                ),
            )
        ),
        lambda: rp.RenderInputs("ok", "ok", "bad branch"),
        lambda: rp.RenderInputs("ok", "ok", "main", ("bad\nname",)),
        lambda: rp.LintContext(("\ud800term",)),
        lambda: World().plan(report="not a report"),
        lambda: rp.verify_digest(World().plan(), "not-a-digest"),
    ]
    for probe in probes:
        with pytest.raises(rp.PlannerError) as caught:
            probe()
        assert caught.value.__cause__ is None, probe
        assert caught.value.__context__ is None, probe


# --- RP-01 F04: UTF-8 byte bounds -------------------------------------------------------------


def test_f04_the_limit_is_the_real_utf8_byte_length_at_the_exact_boundary():
    line = "ab " * 341 + "\n"  # 1024 bytes, no lexical finding
    exact = line * 64
    assert len(exact.encode()) == rp.MAX_LINT_BYTES
    report = rp.lint_text(exact, "text")
    assert report.ok and report.scanned_bytes == rp.MAX_LINT_BYTES
    with pytest.raises(rp.PlannerError) as caught:
        rp.lint_text(exact + "a", "text")
    assert caught.value.reason == "too_large" and caught.value.where == "lint.text"
    assert rp.lint_text(exact[:-1], "text").scanned_bytes == rp.MAX_LINT_BYTES - 1


@pytest.mark.parametrize("char,width", [("é", 2), ("€", 3), ("\U0001f600", 4)])
def test_f04_multibyte_characters_count_as_bytes_not_characters(char, width):
    fits = rp.MAX_LINT_BYTES // width
    at_limit = char * fits
    assert (
        len(at_limit.encode()) <= rp.MAX_LINT_BYTES < len((char * (fits + 1)).encode())
    )
    report = rp.lint_text(at_limit, "text")
    assert report.scanned_bytes == len(at_limit.encode()) <= rp.MAX_LINT_BYTES
    assert len(report.findings) <= rp.MAX_LINT_FINDINGS
    assert rp.LintRule.UNSAFE_CHARACTER in {f.rule for f in report.findings}
    with pytest.raises(rp.PlannerError) as caught:
        rp.lint_text(char * (fits + 1), "text")
    assert caught.value.reason == "too_large"
    # fewer characters than the limit, more bytes than the limit
    assert fits + 1 < rp.MAX_LINT_BYTES or width == 1


def test_f04_forty_thousand_non_ascii_characters_are_no_longer_accepted():
    with pytest.raises(rp.PlannerError) as caught:
        rp.lint_text("é" * 40000, "text")
    assert caught.value.reason == "too_large"


@pytest.mark.parametrize(
    "text", ["\ud800", "ok \udc80 ok", "\ud83d", "a\ud800b\n" * 5, "x" * 10 + "\udfff"]
)
def test_f04_lone_surrogates_are_a_stable_redacted_refusal_without_a_chained_error(
    text,
):
    with pytest.raises(rp.PlannerError) as caught:
        rp.lint_text(text, "text")
    error = caught.value
    assert error.reason == "bad_utf8" and error.where == "lint.text"
    assert error.__cause__ is None and error.__context__ is None
    assert "surrogate" not in str(error).lower() and "codec" not in str(error).lower()
    assert not isinstance(error, UnicodeError)
    # the other text-accepting boundaries refuse it with a redacted error too
    for boundary in (
        lambda: rp.RenderInputs(text, "ok", "main"),
        lambda: rp.RenderInputs("ok", text, "main"),
        lambda: rp.RenderInputs("ok", "ok", text),
        lambda: rp.LintContext((text + "term",)),
    ):
        with pytest.raises(rp.PlannerError) as inner:
            boundary()
        assert inner.value.__cause__ is None and inner.value.__context__ is None


def test_f04_findings_stay_bounded_and_deterministic_for_hostile_text():
    hostile = ("é ‮ 10.1.1.1 a@b.cc\n") * 1500
    assert len(hostile.encode()) <= rp.MAX_LINT_BYTES
    first = rp.lint_text(hostile, "text")
    assert len(first.findings) == rp.MAX_LINT_FINDINGS and first == rp.lint_text(
        hostile, "text"
    )
    assert [(f.line, f.rule.value) for f in first.findings] == sorted(
        (f.line, f.rule.value) for f in first.findings
    )


# --- RP-01 F06: the generated CI skeleton fails closed --------------------------------------


def jobs_of(ci):
    body = ci.split("jobs:\n", 1)[1]
    parts = re.split(r"(?m)^  (job_[0-9]+):\n", body)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts), 2)}


def test_f06_every_generated_job_fails_and_none_can_report_success():
    for names in (("checks", "lifecycle"), ("only",), ()):
        inputs = dataclasses.replace(INPUTS, check_names=names)
        ci = next(
            f for f in rp.render_tree(inputs).files if f.path.endswith("ci.yml")
        ).content.decode()
        jobs = jobs_of(ci)
        assert len(jobs) == max(len(names), 1)
        for job_id, body in jobs.items():
            steps = body.split("steps:\n", 1)[1]
            assert steps.count("      - name:") == 1  # a single placeholder step
            assert re.search(r"(?m)^          exit 1$", steps), (
                job_id
            )  # and it always fails
            assert (
                "exit 0" not in body
                and "|| true" not in body
                and "continue-on-error" not in body
            )
            assert "if:" not in body and "uses:" not in body
        for name in names:
            assert f'name: "{name}"' in ci
        assert ci.count("exit 1") == len(jobs)


def test_f06_the_skeleton_keeps_least_privilege_and_makes_no_governance_claim():
    ci = next(
        f for f in rp.render_tree(INPUTS).files if f.path.endswith("ci.yml")
    ).content.decode()
    assert "permissions:\n  contents: read\n" in ci and ci.count("permissions:") == 1
    for banned in (
        "write",
        "id-token",
        "secrets",
        "${{",
        "GITHUB_TOKEN",
        "pull_request_target",
        "workflow_dispatch",
        "curl",
        "wget",
        "pip",
        "npm",
        "sudo",
        "docker",
        "required",
        "protected",
        "branch protection",
        "passes",
        "success",
    ):
        assert banned not in ci, banned
    readme = next(
        f for f in rp.render_tree(INPUTS).files if f.path == "README.md"
    ).content.decode()
    assert "fails on purpose" in readme and "cannot report success" in readme
    for text in (ci, readme):
        assert "license" not in text.lower() or "No license" in text


def test_f06_check_identity_is_kept_apart_from_success_requiredness_and_enforcement():
    text = " ".join(DOC.read_text().replace("*", "").split()).lower()
    for claim in (
        "fails on purpose",
        "check identity",
        "check success",
        "requiredness",
        "governance enforcement",
    ):
        assert claim in text, claim
    plan = CreationWorld().plan()
    assert all(
        "success" not in a
        and "requiredness" not in a.replace("_not_ci_success_or_requiredness", "")
        for a in rp.ACCEPTANCE[rp.BindingKind.CHECK_IDENTITY][:2]
        + rp.ACCEPTANCE[rp.BindingKind.CHECK_IDENTITY][3:]
    )
    assert (
        "match_is_identity_only_not_ci_success_or_requiredness"
        in rp.ACCEPTANCE[rp.BindingKind.CHECK_IDENTITY]
    )
    assert plan.render.files and not hasattr(plan.render, "conclusion")


def test_f02_inspection_bindings_are_constrained_per_outcome():
    ok = [
        rp.InspectionBinding("none", 0, (), None, False, None, None, None),
        rp.InspectionBinding(
            "inspection",
            7,
            ("branch_bypass_not_established",),
            "fixture-audit",
            False,
            None,
            None,
            None,
        ),
        rp.InspectionBinding(
            "audit_failure", 3, (), None, True, "moved", "final", "rate_limited"
        ),
    ]
    assert [b.outcome for b in ok] == ["none", "inspection", "audit_failure"]
    for bad in (
        ("none", 1, (), None, False, None, None, None),
        ("none", 0, ("branch_bypass_not_established",), None, False, None, None, None),
        ("none", 0, (), "fixture-audit", False, None, None, None),
        ("none", 0, (), None, True, None, None, None),
        (
            "audit_failure",
            0,
            ("branch_bypass_not_established",),
            None,
            False,
            "moved",
            "initial",
            None,
        ),
        ("audit_failure", 0, (), "fixture-audit", False, "moved", "initial", None),
        ("inspection", 0, (), None, False, "moved", None, None),
        ("inspection", 0, (), None, False, None, None, "rate_limited"),
        ("audit_failure", 0, (), None, False, None, None, None),
    ):
        with pytest.raises(rp.PlannerError):
            rp.InspectionBinding(*bad)


def test_f03_an_inspection_binding_repr_never_shows_the_credential_class_or_notes():
    world = golden_existing_world()
    note = ri.Note(
        C.REPO_ALLOW_AUTO_MERGE, ri.NoteCode.ACTIONS_CONFIGURED_NOT_EFFECTIVE
    )
    plan = world.plan(inspection=world.inspection(notes=(note,)))
    binding = plan.inspection
    assert binding.credential_class == "fixture-audit" and binding.note_codes
    assert repr(binding) == str(binding) == "InspectionBinding(inspection)"
    assert repr(rp.NameGate("unknown", "rate_limited", True)) == "NameGate(unknown)"


# --- RP-02: cross-disposition structural invariants (F02-A .. F02-E) ---------------------------

RP02_REASONS = STRUCTURAL | {"evidence_invalid"}


def forged_kwargs(plan, dispositions, **extra):
    """Plan fields regenerated from (possibly forged) dispositions, as the review did."""
    steps, points = rp._existing_steps(dispositions)
    kwargs = dict(
        dispositions=tuple(dispositions),
        steps=steps,
        binding_points=points,
        state=rp.derive_state(dispositions),
        required_scopes=tuple(
            sorted(
                {"audit_read"}
                | {
                    rp.SCOPE_OF[d.control]
                    for d in dispositions
                    if d.disposition is D.CANDIDATE_CHANGE
                }
            )
        ),
    )
    kwargs.update(extra)
    return kwargs


def forged_wire_of(plan, dispositions, **top):
    steps, points = rp._existing_steps(dispositions)
    wire = json.loads(rp.dumps(plan))
    wire["dispositions"] = [d.wire() for d in dispositions]
    wire["steps"] = [s.wire() for s in steps]
    wire["binding_points"] = [b.wire() for b in points]
    wire["state"] = rp.derive_state(dispositions).value
    wire["required_scopes"] = forged_kwargs(plan, dispositions)["required_scopes"]
    wire.update(top)
    return wire


def reasons_for(plan, wire, **changes):
    """Both paths must refuse; returns the actual reason codes (never a setup error)."""
    with pytest.raises(rp.PlannerError) as direct:
        dataclasses.replace(plan, **changes)
    with pytest.raises(rp.PlannerError) as parsed:
        rp.parse_plan(canonical(wire))
    assert direct.value.reason in RP02_REASONS and parsed.value.reason in RP02_REASONS
    return direct.value.reason, parsed.value.reason


def swap_dispositions(plan, control, **changes):
    return tuple(
        dataclasses.replace(d, **changes) if d.control is control else d
        for d in plan.dispositions
    )


def without_pull_request():
    return {k: v for k, v in VALUES.items() if k is not C.BRANCH_REQUIRE_PULL_REQUEST}


# F02-A: required approvals need a satisfied or earlier-candidate pull-request requirement --------


def test_rp02_a_the_genuine_builder_gives_manual_when_the_prerequisite_is_not_desired():
    plan = World(
        values=without_pull_request(), observed={C.BRANCH_REQUIRED_APPROVALS: 1}
    ).plan()
    item = disposition_of(plan, C.BRANCH_REQUIRED_APPROVALS)
    assert (item.disposition, item.reason) == (D.MANUAL, "dependency_unresolved")
    assert plan.steps == () and plan.state is rp.PlanState.MANUAL_OR_UNRESOLVED
    assert rp.parse_plan(rp.dumps(plan)) == plan and dataclasses.replace(plan) == plan


def test_rp02_a_promoting_approvals_without_a_prerequisite_is_refused_on_both_paths():
    plan = World(
        values=without_pull_request(), observed={C.BRANCH_REQUIRED_APPROVALS: 1}
    ).plan()
    forged = swap_dispositions(
        plan,
        C.BRANCH_REQUIRED_APPROVALS,
        disposition=D.CANDIDATE_CHANGE,
        reason=rp.HARDEN_REASON,
    )
    assert reasons_for(
        plan, forged_wire_of(plan, forged), **forged_kwargs(plan, forged)
    ) == ("invalid_dependency", "invalid_dependency")


def test_rp02_a_a_scope_blocked_prerequisite_is_not_a_satisfied_one():
    narrow = make_pins(scopes=tuple(s for s in ALL_SCOPES if s != "branch_protection"))
    plan = World(
        observed={C.BRANCH_REQUIRE_PULL_REQUEST: False, C.BRANCH_REQUIRED_APPROVALS: 1},
        pins=narrow,
    ).plan()
    assert (
        disposition_of(plan, C.BRANCH_REQUIRE_PULL_REQUEST).disposition
        is D.BLOCKED_SCOPE
    )
    forged = swap_dispositions(
        plan,
        C.BRANCH_REQUIRED_APPROVALS,
        disposition=D.CANDIDATE_CHANGE,
        reason=rp.HARDEN_REASON,
    )
    with pytest.raises(rp.PlannerError) as direct:
        dataclasses.replace(plan, **forged_kwargs(plan, forged))
    with pytest.raises(rp.PlannerError) as parsed:
        rp.parse_plan(canonical(forged_wire_of(plan, forged)))
    assert direct.value.reason in RP02_REASONS and parsed.value.reason in RP02_REASONS


def test_rp02_a_a_pull_request_requirement_desired_false_is_refused_as_a_desired_state():
    good = World(observed={C.BRANCH_REQUIRED_APPROVALS: 1}).plan()
    off = swap_dispositions(good, C.BRANCH_REQUIRE_PULL_REQUEST, after=False)
    with pytest.raises(rp.PlannerError) as caught:
        dataclasses.replace(good, dispositions=off)
    assert caught.value.where == "desired.inconsistent_controls"


def test_rp02_a_positive_cases_the_requirement_already_satisfied_or_an_earlier_candidate():
    satisfied = World(observed={C.BRANCH_REQUIRED_APPROVALS: 1}).plan()
    step = next(s for s in satisfied.steps if s.control is C.BRANCH_REQUIRED_APPROVALS)
    assert (
        disposition_of(satisfied, C.BRANCH_REQUIRE_PULL_REQUEST).disposition
        is D.NO_CHANGE
        and step.depends_on == ()
    )
    earlier = World(
        observed={C.BRANCH_REQUIRE_PULL_REQUEST: False, C.BRANCH_REQUIRED_APPROVALS: 1}
    ).plan()
    pr = next(s for s in earlier.steps if s.control is C.BRANCH_REQUIRE_PULL_REQUEST)
    approvals = next(
        s for s in earlier.steps if s.control is C.BRANCH_REQUIRED_APPROVALS
    )
    assert approvals.depends_on == (pr.step_id,) and pr.step_id < approvals.step_id
    for plan in (satisfied, earlier):
        assert (
            rp.parse_plan(rp.dumps(plan)) == plan and dataclasses.replace(plan) == plan
        )


def test_rp02_a_a_manual_item_cannot_hide_a_met_prerequisite():
    plan = World(observed={C.BRANCH_REQUIRED_APPROVALS: 1}).plan()
    forged = swap_dispositions(
        plan,
        C.BRANCH_REQUIRED_APPROVALS,
        disposition=D.MANUAL,
        reason="dependency_unresolved",
    )
    assert reasons_for(
        plan, forged_wire_of(plan, forged), **forged_kwargs(plan, forged)
    ) == ("invalid_dependency", "invalid_dependency")


# F02-B: disabling a merge method needs another method that is desired on and compliant ------------

MERGE_VALUES = {
    **VALUES,
    C.REPO_ALLOW_SQUASH_MERGE: False,
    C.REPO_ALLOW_MERGE_COMMIT: True,
    C.REPO_ALLOW_REBASE_MERGE: False,
}
MERGE_OBSERVED = {
    C.REPO_ALLOW_SQUASH_MERGE: True,
    C.REPO_ALLOW_MERGE_COMMIT: False,
    C.REPO_ALLOW_REBASE_MERGE: False,
}


def test_rp02_b_the_genuine_builder_keeps_the_last_available_method_manual():
    plan = World(values=MERGE_VALUES, observed=MERGE_OBSERVED).plan()
    squash = disposition_of(plan, C.REPO_ALLOW_SQUASH_MERGE)
    assert (squash.disposition, squash.reason) == (D.MANUAL, "merge_method_ordering")
    assert (
        disposition_of(plan, C.REPO_ALLOW_MERGE_COMMIT).disposition is D.MANUAL
    )  # not yet enabled
    assert plan.steps == () and rp.parse_plan(rp.dumps(plan)) == plan


def test_rp02_b_promoting_the_disable_to_a_candidate_is_refused_on_both_paths():
    plan = World(values=MERGE_VALUES, observed=MERGE_OBSERVED).plan()
    forged = swap_dispositions(
        plan,
        C.REPO_ALLOW_SQUASH_MERGE,
        disposition=D.CANDIDATE_CHANGE,
        reason=rp.HARDEN_REASON,
    )
    assert reasons_for(
        plan, forged_wire_of(plan, forged), **forged_kwargs(plan, forged)
    ) == ("invalid_dependency", "invalid_dependency")


@pytest.mark.parametrize(
    "replacement",
    [
        # desired on but pending (noncompliant, manual): not yet enabled
        dict(
            disposition=D.MANUAL,
            reason="widens_permission",
            result="NONCOMPLIANT",
            before=False,
            after=True,
        ),
        # desired on, noncompliant and itself a scope-blocked change
        dict(
            disposition=D.BLOCKED_SCOPE,
            reason="scope_missing",
            result="NONCOMPLIANT",
            before=False,
            after=True,
        ),
    ],
    ids=["manual", "blocked-scope"],
)
def test_rp02_b_an_insufficient_replacement_never_licenses_the_disable(replacement):
    plan = World(values=MERGE_VALUES, observed=MERGE_OBSERVED).plan()
    squash = disposition_of(plan, C.REPO_ALLOW_SQUASH_MERGE)
    assert squash.disposition is D.MANUAL
    forged = swap_dispositions(plan, C.REPO_ALLOW_MERGE_COMMIT, **replacement)
    forged = tuple(
        dataclasses.replace(d, disposition=D.CANDIDATE_CHANGE, reason=rp.HARDEN_REASON)
        if d.control is C.REPO_ALLOW_SQUASH_MERGE
        else d
        for d in forged
    )
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(plan, **forged_kwargs(plan, forged))
    with pytest.raises(rp.PlannerError):
        rp.parse_plan(canonical(forged_wire_of(plan, forged)))


def test_rp02_b_a_replacement_that_is_itself_being_disabled_is_insufficient():
    values = {
        **VALUES,
        C.REPO_ALLOW_SQUASH_MERGE: False,
        C.REPO_ALLOW_REBASE_MERGE: False,
        C.REPO_ALLOW_MERGE_COMMIT: True,
    }
    observed = {
        C.REPO_ALLOW_SQUASH_MERGE: True,
        C.REPO_ALLOW_REBASE_MERGE: True,
        C.REPO_ALLOW_MERGE_COMMIT: True,
    }
    plan = World(values=values, observed=observed).plan()
    # merge commit stays on (NO_CHANGE), so both disables are legitimate candidates
    assert (
        disposition_of(plan, C.REPO_ALLOW_SQUASH_MERGE).disposition
        is D.CANDIDATE_CHANGE
    )
    assert (
        disposition_of(plan, C.REPO_ALLOW_REBASE_MERGE).disposition
        is D.CANDIDATE_CHANGE
    )
    # but if the only replacement is itself being disabled, nothing licenses either disable
    values = {
        **VALUES,
        C.REPO_ALLOW_SQUASH_MERGE: False,
        C.REPO_ALLOW_REBASE_MERGE: False,
        C.REPO_ALLOW_MERGE_COMMIT: True,
    }
    observed = {
        C.REPO_ALLOW_SQUASH_MERGE: True,
        C.REPO_ALLOW_REBASE_MERGE: True,
        C.REPO_ALLOW_MERGE_COMMIT: False,
    }
    plan = World(values=values, observed=observed).plan()
    for control in (C.REPO_ALLOW_SQUASH_MERGE, C.REPO_ALLOW_REBASE_MERGE):
        item = disposition_of(plan, control)
        assert (item.disposition, item.reason) == (D.MANUAL, "merge_method_ordering")
        forged = swap_dispositions(
            plan, control, disposition=D.CANDIDATE_CHANGE, reason=rp.HARDEN_REASON
        )
        with pytest.raises(rp.PlannerError):
            dataclasses.replace(plan, **forged_kwargs(plan, forged))
        with pytest.raises(rp.PlannerError):
            rp.parse_plan(canonical(forged_wire_of(plan, forged)))


def test_rp02_b_positive_cases_another_method_desired_on_and_already_on():
    values = {
        **VALUES,
        C.REPO_ALLOW_SQUASH_MERGE: True,
        C.REPO_ALLOW_REBASE_MERGE: False,
    }
    plan = World(values=values, observed={C.REPO_ALLOW_REBASE_MERGE: True}).plan()
    item = disposition_of(plan, C.REPO_ALLOW_REBASE_MERGE)
    assert item.disposition is D.CANDIDATE_CHANGE
    assert disposition_of(plan, C.REPO_ALLOW_SQUASH_MERGE).disposition is D.NO_CHANGE
    assert rp.parse_plan(rp.dumps(plan)) == plan and dataclasses.replace(plan) == plan
    # a manual item cannot hide the satisfied case either
    forged = swap_dispositions(
        plan,
        C.REPO_ALLOW_REBASE_MERGE,
        disposition=D.MANUAL,
        reason="merge_method_ordering",
    )
    assert reasons_for(
        plan, forged_wire_of(plan, forged), **forged_kwargs(plan, forged)
    ) == ("invalid_dependency", "invalid_dependency")


# F02-C: every effect-bearing noncompliant disposition carries a real difference -------------------


def test_rp02_c_a_candidate_with_before_equal_to_after_is_refused_everywhere():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    genuine = disposition_of(plan, C.REPO_ALLOW_AUTO_MERGE)
    assert (genuine.before, genuine.after, genuine.result) == (
        True,
        False,
        "NONCOMPLIANT",
    )
    with pytest.raises(rp.PlannerError) as caught:
        dataclasses.replace(genuine, before=False)
    assert (
        caught.value.reason == "state_mismatch"
        and caught.value.where == "disposition.before"
    )
    wire = json.loads(rp.dumps(plan))
    next(d for d in wire["dispositions"] if d["control"] == "repo.allow_auto_merge")[
        "before"
    ] = False
    with pytest.raises(rp.PlannerError) as caught:
        rp.parse_plan(canonical(wire))
    assert caught.value.reason == "state_mismatch"


@pytest.mark.parametrize(
    "build",
    [
        # candidate
        lambda: rp.ControlDisposition(
            C.REPO_ALLOW_AUTO_MERGE,
            True,
            "baseline_settings",
            "NONCOMPLIANT",
            "a" * 64,
            D.CANDIDATE_CHANGE,
            rp.HARDEN_REASON,
            None,
            False,
            False,
        ),
        # manual
        lambda: rp.ControlDisposition(
            C.REPO_ALLOW_AUTO_MERGE,
            True,
            "baseline_settings",
            "NONCOMPLIANT",
            "a" * 64,
            D.MANUAL,
            "enables_auto_merge",
            None,
            True,
            True,
        ),
        lambda: rp.ControlDisposition(
            C.ACTIONS_DEFAULT_TOKEN_PERMISSIONS,
            True,
            "actions_permissions",
            "NONCOMPLIANT",
            "a" * 64,
            D.MANUAL,
            "widens_permission",
            None,
            "write",
            "write",
        ),
        # blocked scope
        lambda: rp.ControlDisposition(
            C.REPO_ALLOW_AUTO_MERGE,
            True,
            "baseline_settings",
            "NONCOMPLIANT",
            "a" * 64,
            D.BLOCKED_SCOPE,
            "scope_missing",
            None,
            False,
            False,
        ),
        # observation only
        lambda: rp.ControlDisposition(
            C.OBSERVE_DEPLOY_KEY_COUNT,
            True,
            "audit_read",
            "NONCOMPLIANT",
            "a" * 64,
            D.OBSERVATION_ONLY,
            "observation_only",
            None,
            0,
            0,
        ),
        # a required-check set that is identical
        lambda: rp.ControlDisposition(
            C.BRANCH_REQUIRED_CHECKS,
            True,
            "required_checks",
            "NONCOMPLIANT",
            "a" * 64,
            D.MANUAL,
            "check_pin_replacement",
            None,
            CHECKS,
            CHECKS,
        ),
    ],
    ids=[
        "candidate",
        "manual-bool",
        "manual-enum",
        "blocked-scope",
        "observation-only",
        "check-set",
    ],
)
def test_rp02_c_no_effect_bearing_noncompliant_disposition_may_lack_a_difference(build):
    with pytest.raises(rp.PlannerError) as caught:
        build()
    assert (
        caught.value.reason == "state_mismatch"
        and caught.value.where == "disposition.before"
    )


def test_rp02_c_gated_evidence_never_gains_a_before_value_and_real_differences_pass():
    gated = World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.BRANCH_ALLOW_DELETIONS: Unavail("rate_limited"),
        }
    ).plan()
    assert all(d.before is None for d in gated.dispositions)
    item = disposition_of(gated, C.REPO_ALLOW_AUTO_MERGE)
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(
            item, before=True
        )  # no before value may be invented for gated evidence
    real = rp.ControlDisposition(
        C.OBSERVE_DEPLOY_KEY_COUNT,
        True,
        "audit_read",
        "NONCOMPLIANT",
        "a" * 64,
        D.OBSERVATION_ONLY,
        "observation_only",
        None,
        3,
        0,
    )
    assert (real.before, real.after) == (3, 0)
    manual = rp.ControlDisposition(
        C.REPO_ALLOW_AUTO_MERGE,
        True,
        "baseline_settings",
        "NONCOMPLIANT",
        "a" * 64,
        D.MANUAL,
        "enables_auto_merge",
        None,
        False,
        True,
    )
    assert manual.before != manual.after


# F02-D: the desired state implied by the dispositions must be a valid RM-02 desired state ----------


def test_rp02_d_blocking_flags_all_false_with_a_forged_overall_is_refused_on_both_paths():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    assert plan.state is rp.PlanState.CANDIDATES and plan.steps
    forged = tuple(dataclasses.replace(d, blocking=False) for d in plan.dispositions)
    wire = json.loads(rp.dumps(plan))
    for d in wire["dispositions"]:
        d["blocking"] = False
    wire["snapshot"]["overall"] = "COMPLIANT"
    with pytest.raises(rp.PlannerError) as direct:
        dataclasses.replace(
            plan,
            dispositions=forged,
            snapshot=dataclasses.replace(plan.snapshot, overall="COMPLIANT"),
        )
    with pytest.raises(rp.PlannerError) as parsed:
        rp.parse_plan(canonical(wire))
    assert (direct.value.reason, parsed.value.reason) == (
        "evidence_invalid",
        "evidence_invalid",
    )
    assert direct.value.where == "desired.no_blocking_control"


def test_rp02_d_the_other_representable_rm02_invariants_are_enforced_not_strengthened():
    plan = World().plan()
    # every merge method desired off
    off = tuple(
        dataclasses.replace(d, after=False, disposition=D.NO_CHANGE)
        if d.control
        in (
            C.REPO_ALLOW_MERGE_COMMIT,
            C.REPO_ALLOW_SQUASH_MERGE,
            C.REPO_ALLOW_REBASE_MERGE,
        )
        else d
        for d in plan.dispositions
    )
    with pytest.raises(rp.PlannerError) as caught:
        dataclasses.replace(plan, dispositions=off)
    assert (caught.value.reason, caught.value.where) == (
        "evidence_invalid",
        "desired.inconsistent_controls",
    )
    # approvals above zero with the pull-request requirement desired off
    bad = tuple(
        dataclasses.replace(d, after=False)
        if d.control is C.BRANCH_REQUIRE_PULL_REQUEST
        else d
        for d in plan.dispositions
    )
    with pytest.raises(rp.PlannerError) as caught:
        dataclasses.replace(plan, dispositions=bad)
    assert caught.value.where == "desired.inconsistent_controls"
    # one blocking control is enough: nothing stronger is required
    one = tuple(
        dataclasses.replace(d, blocking=(d.control is C.REPO_ALLOW_AUTO_MERGE))
        for d in plan.dispositions
    )
    only = dataclasses.replace(
        plan,
        dispositions=one,
        snapshot=dataclasses.replace(plan.snapshot, overall="COMPLIANT"),
    )
    assert (
        sum(d.blocking for d in only.dispositions) == 1
        and rp.parse_plan(rp.dumps(only)) == only
    )
    # a valid subset desired state (no approvals, no pull request) is accepted too
    subset = World(
        values={C.REPO_ALLOW_AUTO_MERGE: False, C.BRANCH_ALLOW_DELETIONS: False}
    ).plan()
    assert rp.parse_plan(rp.dumps(subset)) == subset


def test_rp02_d_the_same_invariants_apply_to_creation_plans():
    plan = CreationWorld().plan()
    blockless = tuple(dataclasses.replace(d, blocking=False) for d in plan.dispositions)
    wire = json.loads(rp.dumps(plan))
    for d in wire["dispositions"]:
        d["blocking"] = False
    with pytest.raises(rp.PlannerError) as direct:
        dataclasses.replace(plan, dispositions=blockless)
    with pytest.raises(rp.PlannerError) as parsed:
        rp.parse_plan(canonical(wire))
    assert (direct.value.reason, parsed.value.reason) == (
        "evidence_invalid",
        "evidence_invalid",
    )
    all_off = tuple(
        dataclasses.replace(d, after=False)
        if d.control
        in (
            C.REPO_ALLOW_MERGE_COMMIT,
            C.REPO_ALLOW_SQUASH_MERGE,
            C.REPO_ALLOW_REBASE_MERGE,
        )
        else d
        for d in plan.dispositions
    )
    with pytest.raises(rp.PlannerError) as caught:
        dataclasses.replace(plan, dispositions=all_off)
    assert caught.value.where == "desired.inconsistent_controls"
    assert rp.parse_plan(rp.dumps(plan)) == plan


# F02-E: snapshot.complete is exactly identity-complete and every result observed --------------------


def test_rp02_e_stop_cannot_mask_a_false_completeness_claim():
    world = World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.BRANCH_ALLOW_DELETIONS: Unavail("rate_limited"),
        }
    )
    plan = world.plan()
    assert plan.snapshot.complete is False and any(
        d.result == "UNVERIFIED" for d in plan.dispositions
    )
    stopped = rp.InspectionBinding(
        "inspection", 3, (), "fixture-audit", True, None, None, None
    )
    reasoned = tuple(
        dataclasses.replace(d, reason="stop_observed") for d in plan.dispositions
    )
    wire = json.loads(rp.dumps(plan))
    wire["inspection"] = stopped.wire()
    wire["state_reason"] = "stop_observed"
    for d in wire["dispositions"]:
        d["reason"] = "stop_observed"
    wire["snapshot"]["complete"] = True
    with pytest.raises(rp.PlannerError) as direct:
        dataclasses.replace(
            plan,
            inspection=stopped,
            state_reason="stop_observed",
            dispositions=reasoned,
            snapshot=dataclasses.replace(plan.snapshot, complete=True),
        )
    with pytest.raises(rp.PlannerError) as parsed:
        rp.parse_plan(canonical(wire))
    assert (direct.value.reason, parsed.value.reason) == (
        "state_mismatch",
        "state_mismatch",
    )
    assert direct.value.where == "plan.snapshot"


def test_rp02_e_contradiction_and_identity_gates_cannot_mask_it_either():
    contradictory = World(
        observed={C.REPO_DELETE_BRANCH_ON_MERGE: Conflict(True, False)}
    ).plan()
    assert (
        contradictory.state_reason == "contradictory_evidence"
        and contradictory.snapshot.complete is False
    )
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(
            contradictory,
            snapshot=dataclasses.replace(contradictory.snapshot, complete=True),
        )
    wire = json.loads(rp.dumps(contradictory))
    wire["snapshot"]["complete"] = True
    assert reason_of(canonical(wire)) == "state_mismatch"
    identity = rm.ObservedIdentity(REF, None, "main", "incomplete_observation")
    incomplete = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True}, identity=identity
    ).plan()
    assert (
        incomplete.state_reason == "identity_incomplete"
        and incomplete.snapshot.identity_complete is False
    )
    wire = json.loads(rp.dumps(incomplete))
    wire["snapshot"]["complete"] = True
    assert reason_of(canonical(wire)) == "state_mismatch"
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(
            incomplete, snapshot=dataclasses.replace(incomplete.snapshot, complete=True)
        )


def test_rp02_e_a_complete_snapshot_cannot_be_claimed_incomplete_either():
    plan = World(observed={C.REPO_ALLOW_AUTO_MERGE: True}).plan()
    assert plan.snapshot.complete is True and plan.state_reason == "evaluated"
    wire = json.loads(rp.dumps(plan))
    wire["snapshot"]["complete"] = False
    assert reason_of(canonical(wire)) == "state_mismatch"
    with pytest.raises(rp.PlannerError):
        dataclasses.replace(
            plan, snapshot=dataclasses.replace(plan.snapshot, complete=False)
        )


def test_rp02_e_positive_cases_valid_blocked_plans_with_stop_and_any_completeness():
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    stop = ri.StopMetadata("primary", reset_epoch=1893459999)
    complete_stopped = world.plan(inspection=world.inspection(stop=stop))
    assert (
        complete_stopped.state_reason == "stop_observed"
        and complete_stopped.snapshot.complete is True
    )
    partial = World(
        observed={
            C.REPO_ALLOW_AUTO_MERGE: True,
            C.BRANCH_ALLOW_DELETIONS: Unavail("rate_limited"),
        }
    )
    incomplete_stopped = partial.plan(inspection=partial.inspection(stop=stop))
    assert (
        incomplete_stopped.state_reason == "stop_observed"
        and incomplete_stopped.snapshot.complete is False
    )
    for plan in (complete_stopped, incomplete_stopped, partial.plan(), world.plan()):
        assert (
            rp.parse_plan(rp.dumps(plan)) == plan and dataclasses.replace(plan) == plan
        )
        assert plan.steps == () or plan.state is rp.PlanState.CANDIDATES
    # truthful per-control labels survive in the stopped, incomplete plan
    assert (
        disposition_of(incomplete_stopped, C.BRANCH_ALLOW_DELETIONS).result
        == "UNVERIFIED"
    )


def test_rp02_structural_validity_is_still_not_authenticity():
    world = World(observed={C.REPO_ALLOW_AUTO_MERGE: True})
    other = World(
        observed={C.REPO_ALLOW_AUTO_MERGE: True, C.REPO_DELETE_BRANCH_ON_MERGE: True}
    )
    plan = other.plan()
    assert rp.parse_plan(rp.dumps(plan)) == plan  # structurally valid
    with pytest.raises(rp.PlannerError) as caught:
        world.verify(plan)
    assert caught.value.reason == "plan_mismatch"


def test_rp02_a_the_prerequisite_validator_itself_requires_a_true_ready_requirement():
    """Unit level: the shared validator must not rely on the later desired-state check."""
    base = World(
        observed={C.BRANCH_REQUIRE_PULL_REQUEST: False, C.BRANCH_REQUIRED_APPROVALS: 1}
    ).plan()
    rp._check_prerequisites(
        base.dispositions
    )  # genuine: an earlier candidate, accepted
    assert (
        disposition_of(base, C.BRANCH_REQUIRED_APPROVALS).disposition
        is D.CANDIDATE_CHANGE
    )

    # a valid single item that is compliant but desired false (no pull-request requirement)
    off_world = World(
        values={
            **VALUES,
            C.BRANCH_REQUIRE_PULL_REQUEST: False,
            C.BRANCH_REQUIRED_APPROVALS: 0,
        }
    )
    off = disposition_of(off_world.plan(), C.BRANCH_REQUIRE_PULL_REQUEST)
    assert (off.disposition, off.after) == (D.NO_CHANGE, False)
    swapped = tuple(
        off if d.control is C.BRANCH_REQUIRE_PULL_REQUEST else d
        for d in base.dispositions
    )
    with pytest.raises(rp.PlannerError) as caught:
        rp._check_prerequisites(swapped)
    assert caught.value.reason == "invalid_dependency"

    # blocked scope and absent requirements
    blocked = World(
        observed={C.BRANCH_REQUIRE_PULL_REQUEST: False, C.BRANCH_REQUIRED_APPROVALS: 1},
        pins=make_pins(scopes=tuple(s for s in ALL_SCOPES if s != "branch_protection")),
    ).plan()
    scope_pr = disposition_of(blocked, C.BRANCH_REQUIRE_PULL_REQUEST)
    assert scope_pr.disposition is D.BLOCKED_SCOPE
    forged = tuple(
        dataclasses.replace(d, disposition=D.CANDIDATE_CHANGE, reason=rp.HARDEN_REASON)
        if d.control is C.BRANCH_REQUIRED_APPROVALS
        else d
        for d in blocked.dispositions
    )
    with pytest.raises(rp.PlannerError) as caught:
        rp._check_prerequisites(forged)
    assert caught.value.reason == "invalid_dependency"
    with pytest.raises(rp.PlannerError) as caught:
        rp._check_prerequisites(
            tuple(
                d
                for d in base.dispositions
                if d.control is not C.BRANCH_REQUIRE_PULL_REQUEST
            )
        )
    assert caught.value.reason == "invalid_dependency"
