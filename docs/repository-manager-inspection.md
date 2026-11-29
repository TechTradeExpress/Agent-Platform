# Repository Manager: offline GitHub read-only inspection (RM-04)

Status: **SOURCE_ONLY**, evidence ceiling **VERIFIED_OFFLINE**. This document
describes `src/agent_platform/repository_inspector.py`, the offline boundary that
turns synthetic GitHub REST responses into structurally verified RM-02
observations. It is not live proof, not an authorization policy and not a
production capability. Automated repository creation stays **BLOCKED**
(RM-03 §9.1); no administrative writer exists.

The module consumes the RM-02 model (`docs/repository-manager-configuration.md`)
and the RM-03 feasibility findings
(`docs/repository-manager-backend-feasibility.md`). Where they differ, the RM-02
validators and the stricter rule win.

## 1. Boundary

- There is **no production HTTP** client, socket, credential or environment
  discovery, subprocess, sleep, clock, file, persistence, CLI or entry point. The
  caller injects a `transport(Request) -> Response` callable; tests inject
  synthetic fixtures. A real transport is a later, separately reviewed task.
- `Request` is a closed, validated, deeply immutable value: `GET` only, fixed
  origin `api.github.com`, `X-GitHub-Api-Version: 2022-11-28`, `Accept:
  application/vnd.github+json`, no `Authorization` header, no free query, no
  generic escape hatch. Direct construction enforces the same invariants as the
  `request()` builder: the path and query are tuples of exact
  `(str, scalar)` tuples (nested lists, `str`/`int` subclasses and objects with
  custom comparison are rejected, not copied), values use exact types, branch
  names reject dot segments, empty segments and ambiguous forms, and pagination
  (`with_page`) and `dataclasses.replace` re-run the same validation. Credentials
  are never selected, named or accepted here.
- The module is **SOURCE_ONLY**: classified in `packaging/build_deb.py`, absent
  from every payload, entry point, dependency and service.
- Observations carry `synthetic_fixture` provenance. Nothing here produces
  `provider_read` evidence; that needs a separately authorized live read.

## 2. Request vocabulary

The allowlist is RM-03 §14.1 narrowed to the reads below. Path parameters are
validated before use; branch names are percent-encoded (a slash becomes `%2F`);
traversal, empty segments, ambiguous encodings and control characters are
rejected. Redirects are never followed.

| Operation | Request |
| --- | --- |
| `USER_BY_LOGIN` | `GET /users/{username}` |
| `USER_BY_ID` | `GET /user/{account_id}` |
| `REPOSITORY` | `GET /repos/{owner}/{repo}` |
| `ACTIONS_PERMISSIONS` | `GET /repos/{owner}/{repo}/actions/permissions` |
| `ACTIONS_WORKFLOW` | `GET /repos/{owner}/{repo}/actions/permissions/workflow` |
| `BRANCH_PROTECTION` | `GET /repos/{owner}/{repo}/branches/{branch}/protection` |
| `BRANCH_RULES` | `GET /repos/{owner}/{repo}/rules/branches/{branch}` |
| `RULESET` | `GET /repos/{owner}/{repo}/rulesets/{ruleset_id}` |
| `COLLABORATORS` | `GET /repos/{owner}/{repo}/collaborators` |
| `DEPLOY_KEYS` | `GET /repos/{owner}/{repo}/keys` |
| `CHECK_SUITES` | `GET /repos/{owner}/{repo}/commits/{ref}/check-suites` (unfiltered, so its `total_count` is the whole population on the reference) |
| `CHECK_RUNS` | `GET /repos/{owner}/{repo}/commits/{ref}/check-runs` |

Deliberately **not** requested, with the reason:

- GraphQL, writes (`POST`, `PUT`, `PATCH`, `DELETE`), transfers, generation: out
  of scope and unauthorized.
- The ruleset list and organization rulesets: the allowlisted detail read is the
  only way to see `bypass_actors`; organization rulesets therefore cannot
  establish bypass absence and never support a restriction claim.
- `/branches/{branch}`, selected-actions, organization Actions policy,
  `/rate_limit`, `/apps/{slug}`, installations: not needed for any of the 19
  controls, or not authoritative (see §6).

## 3. Identity binding

`inspect_repository(pins, desired, transport, context, budgets=None)` first
validates that `ExistingPins` and the desired state name the same exact target
and that `audit_read` is in scope. It then independently reads the owner by
login, the owner by numeric ID, and the repository, and compares IDs, login and
type, repository ID, name, full name, visibility and default branch with the
pins. The observed identity is built from responses only, never copied from the
pins, and it must be complete: a repository response without `visibility` or
`default_branch` is an `AuditFailure` before any control request (and, at the
final revalidation, before the snapshot is built). An observed field that
differs from the pin is still reported as a mismatch first. The same three reads
repeat after inspection; `inspect_check_runs` applies the same gate. Failures return a typed
`AuditFailure` (no snapshot is fabricated): `identity_unavailable`,
`owner_mismatch`, `repository_mismatch`, `moved`, `identity_contradictory`,
`identity_changed`, `reverification_unavailable`, `snapshot_inconsistent`. A
downstream read is issued only after the initial identity is established.

Creation-name inspection (`inspect_creation_name`) reports only
`collision_observed`, `owner_mismatch`, `moved` or `unknown`. It never reports
absence, `creation_permitted` and `absence_established` are always false, and a
`404` is `unknown` (`http_404_ambiguous`): a creation attempt is not an
availability probe and creation stays BLOCKED.

## 4. Control mapping

All 19 RM-02 controls are covered (asserted equal to the model's `Control`
set). Extra response fields carry no authority; consumed fields that are absent
or ill-typed make the observation unavailable, never a default.

| Control | Source | Rule |
| --- | --- | --- |
| `repo.allow_merge_commit` | repository | read twice (initial/final); disagreement is `CONTRADICTORY` |
| `repo.allow_squash_merge` | repository | same |
| `repo.allow_rebase_merge` | repository | same |
| `repo.allow_auto_merge` | repository | same |
| `repo.delete_branch_on_merge` | repository | same |
| `actions.allowed_actions` | actions permissions | configured repository value; note `actions_configured_not_effective_policy` |
| `actions.default_token_permissions` | workflow permissions | configured value |
| `actions.can_approve_pull_requests` | workflow permissions | configured value |
| `branch_protection.require_pull_request` | classic + rules | restriction union, see §5 |
| `branch_protection.required_approvals` | classic + rules | maximum of bypass-free known sources |
| `branch_protection.require_conversation_resolution` | classic + rules | restriction union |
| `branch_protection.require_up_to_date_branch` | classic + rules | restriction union |
| `branch_protection.require_linear_history` | classic + rules | restriction union |
| `branch_protection.allow_force_pushes` | classic + rules | permissive value needs every mechanism known |
| `branch_protection.allow_deletions` | classic + rules | same |
| `branch_protection.required_checks` | classic + rules | exact names with numeric App IDs |
| `observe.collaborator_count` | collaborators | only with attested complete visibility |
| `observe.installed_app_count` | none | always unverified (`not_observed`) |
| `observe.deploy_key_count` | deploy keys | after complete pagination |

`observe.installed_app_count` has no authoritative allowlisted source; its
result is always `UNVERIFIED`, so a full 19-control inspection can never be
overall `COMPLIANT`. Collaborator counts are never inferred from a visible or
empty list; the caller must attest complete visibility, otherwise the control is
unverified (`collaborators_visibility_unattested`). Deploy-key counts are valid
only after pagination completed; an empty list is a real zero.

## 5. Branch protection composition

**Classic branch protection** and rulesets are distinct mechanisms and are never
merged by name. A classic `404` is ambiguous and is never read as "no
protection" (`classic_absence_not_established`). A restriction is claimed only
when the evidence for it is bypass-free and consistent; a missing field is
unknown, never proof of absence.

Classic protection establishes a restriction only when `enforce_admins.enabled`
is true. The pull-request controls (`branch_protection.require_pull_request`,
`branch_protection.required_approvals`) additionally need
`required_pull_request_reviews.bypass_pull_request_allowances` to be present with
empty `users`, `teams` and `apps` lists; a non-empty list, a missing list or an
absent field leaves them unverified.

A rule from the effective-rules read (`BRANCH_RULES`) establishes a restriction
only when all of the following hold (`ruleset_evidence_inconsistent` is noted
otherwise):

- `ruleset_source_type` is `Repository` and `ruleset_source` equals the pinned
  `full_name` (a rule naming another repository, or an organization, never
  establishes anything; organization bypass cannot be read with the allowlist);
- the repository ruleset detail read (`RULESET`) returns the same `id`,
  `source_type` `Repository`, `source` equal to the pinned `full_name`,
  `enforcement` `active` and `target` `branch`;
- the detail lists the rule type exactly once, and every consumed parameter
  agrees with the effective rule (`required_approving_review_count`,
  `required_review_thread_resolution`, `strict_required_status_checks_policy`
  and the exact `(context, integration_id)` set);
- `bypass_actors` is present and empty.

| Control | Established when |
| --- | --- |
| `branch_protection.require_pull_request` | a bypass-free classic review object (above) or a consistent bypass-free `pull_request` rule |
| `branch_protection.required_approvals` | both mechanisms known; the maximum over consistent sources, none of them bypassable when above zero |
| `branch_protection.require_conversation_resolution` | classic `required_conversation_resolution` with `enforce_admins`, or a consistent bypass-free `pull_request` rule with thread resolution |
| `branch_protection.require_up_to_date_branch` | classic `strict` with `enforce_admins`, or a consistent bypass-free `required_status_checks` rule with strict policy |
| `branch_protection.require_linear_history` | classic flag with `enforce_admins`, or a consistent bypass-free `required_linear_history` rule |
| `branch_protection.allow_force_pushes` | `false` from classic with `enforce_admins` or a consistent bypass-free `non_fast_forward` rule; `true` only with both mechanisms known |
| `branch_protection.allow_deletions` | the same with `deletion` |
| `branch_protection.required_checks` | both mechanisms known; exact names and numeric App IDs from every source, bypass-free when non-empty |

Reconciliation runs in **both directions** for every repository ruleset that
contributed at least one effective rule (the branch-specific effective read is
what establishes that the ruleset applies; no detail of an unrelated ruleset is
read or used, and the ruleset `conditions` are not interpreted):

- every consumed effective rule must appear exactly once in the detail with equal
  consumed parameters (an extra effective rule or a duplicated detail record is
  inconsistent);
- every consumed rule type the detail lists must appear in the effective read; one
  that the effective read **omitted** makes the whole ruleset inconsistent and
  blocks every control of that rule type, even when the effective read kept only
  **unconsumed** rule types for that ruleset;
- the detail identity (id, source type, source, enforcement, target) must match;
- source identity is **ruleset-wide**: every effective record that carries one
  ruleset ID, consumed or unconsumed, on any page and in any order, must carry one
  source type and one source name. A ruleset whose records disagree is a single
  inconsistent evidence group: no detail is read for it, none of its rules
  establishes anything, no independent classic protection masks it for the controls
  of its rule types, and the controls stay `UNVERIFIED` with
  `ruleset_evidence_inconsistent` (an identity disagreement never produces a
  `CONTRADICTORY` value). Other rulesets keep their own standing.

An inconsistent ruleset leaves every affected control `UNVERIFIED`
(`ruleset_evidence_inconsistent`); presence, identity and duplicate problems never
produce `CONTRADICTORY`. A disagreement on a parameter the control itself consumes
(thread resolution, strict policy, approval count, check list) between the
effective-rules call and the ruleset detail call is a **contradiction inside one
ruleset**: it is `CONTRADICTORY`, bound to those two actual calls and their
observed values, and it is **never hidden** by a separate positive source such as
classic protection. A disagreement on a parameter a control does not consume does
not block it. Independent mechanisms (classic protection and a consistent,
bypass-free ruleset) compose as complementary restrictions only while the
evidence of each is consistent. A cross-mechanism check name with different
numeric App IDs is `CONTRADICTORY` with the classic call and the specific
effective-rules page that returned the clashing rule. Complementary bypass-free
rulesets compose; one bypassable ruleset never lends or borrows another's
exemption status. Incomplete or inconsistent evidence can never produce an
overall `COMPLIANT`. Branch-protection evidence from the GitHub API is
operator-attested at the repository level and is **not** claimed as
API-verified by this task.

## 6. Failure classification, rate limits and pagination

Statuses map to the RM-02 unavailable reasons: `http_404_ambiguous`,
`http_403_ambiguous`, `permission_missing`, `rate_limited`, `transport_error`,
`server_error`, `incomplete_pagination`, `incomplete_observation`,
`not_observed`, `conflicting_observations`. `UNSUPPORTED` is produced only from
an explicitly supplied, independently corroborated `Limitation` in the
`InspectionContext` (`limitation_context_applied`), and only for ambiguous or
permission-class unavailability, never for transient failures or observed values.

A supplied `Limitation` is only reconciled with an observation when it is
coherent with it: the control and repository match, its endpoint is an
allowlisted read of that very control (checked before any request), its
`documentation_version` is the API version in use, and its `observed_at` does not
postdate the snapshot (no freshness TTL is imposed). At application time the
failing call that produced the observation must be exactly the one the evidence
names and its failure must be ambiguous or permission-class
(`http_403_ambiguous`, `http_404_ambiguous`, `permission_missing`); malformed,
transient or incomplete observations are never reconciled
(`limitation_context_not_applicable`). The underlying call and reason are kept in
`Inspection.limitation_bindings`. References in a `Limitation` are structural:
nothing here authenticates them. `observe.installed_app_count` has no allowlisted
call, so no limitation can bind to it.

There are **zero automatic retries**. HTTP `429` always fails closed, even when
its headers are malformed, duplicated, oversized or over the header budget: valid
retry/reset facts are kept, invalid ones are dropped and never trusted, and a
`429` with no usable fact is a lower-evidence `bare_429` with a minimum wait. The
response envelope keeps a known HTTP status whatever happens to its metadata:
`Response` refuses only an invalid status (no observed HTTP result, so the call is
a `transport_error`); headers beyond 64, oversized or ill-typed headers, ill-typed
or oversized bodies are dropped within hard bounds and recorded as `degraded`,
and header names are lower-cased so repeated names are detected
case-insensitively. A `403` stops only on affirmative evidence (an exhausted
primary limit, a secondary-limit message or `retry-after`) or on repeated
affirmative indicators that cannot be reconciled (`conflicting`, lower evidence,
bounded minimum wait); ordinary rate-limit headers alone never prove rate
limiting, repeated non-affirmative values are ambiguity, and a `403` whose
metadata is degraded without such evidence is unusable
(`incomplete_observation`), not a rate limit. Primary STOP metadata
carries the reset epoch and/or retry-after, or a bounded minimum wait when
neither is valid. After a STOP no request is issued, including the final identity
reads (the audit then returns `reverification_unavailable` with the STOP).
Nothing sleeps.

Pagination follows RM-03 §5.5: a missing `Link` is a valid single page; the
`next` link must be on `api.github.com`, the same path, exactly the next page
and canonical query; loops, skips, duplicates, over-budget chains and untrusted
URLs are `incomplete_pagination`. An empty list never implies a permission
cause. Defaults: 60 requests, 10 pages, 1000 items, 256 KiB bodies.

## 7. Check runs

`inspect_check_runs(pins, transport, *, ref, check_name, app_id, filter,
context, budgets=None)` requires `audit_read` before any request, the exact
40-hex SHA, an explicit `filter`, the check name and a numeric App ID. It reads
and verifies the full pinned identity before the evidence and again after it
(`identity_not_verified` otherwise, with the typed failure), and the result is
bound to the pinned target (`target_sha256`), repository ID, full name and the
caller-supplied `observed_at` and `source_ref`.

The unfiltered suite listing must be complete: a `total_count` that reaches or
exceeds the documented 1000-suite limit is `incomplete_observation` (a count at
the boundary does not establish complete visibility: the first page's count stops
the read, the run listing is not read, and no per-suite fallback exists), every
suite must carry the requested `head_sha`, and counts must agree across pages.
Every run must carry the requested `head_sha`, a name inside the filter and a
non-null `check_suite` that appears in the suite listing. A positive suite/run
relationship needs the App identity of **both** observations: a run whose suite
reports a different App is `evidence_mismatch`, while a run whose suite App is
null or missing is `incomplete_observation` (unavailable identity is not a
conflict, and it is not a match). Outcomes: `matched`, `app_mismatch`, `not_seen_not_absent`, `incomplete_observation`,
`incomplete_pagination`, `evidence_mismatch`, `identity_not_verified`,
`unavailable`. A match shows only that a check run with this exact name and
numeric App ID exists on the exact commit: conclusions are never read, so it is
not evidence of success, requiredness or governance enforcement
(`ci_success_established` and `governance_enforced` are always false). "Not seen"
is never absence; fork pushes are flagged as not detected. No credential is
chosen.

## 8. Evidence, diagnostics and limits

- Output types are immutable; `repr`, notes and call records carry bounded
  typed metadata only, never bodies, headers, messages or credentials.
- Notes: `collaborators_visibility_unattested`,
  `installed_apps_no_authoritative_endpoint`,
  `actions_configured_not_effective_policy`, `branch_bypass_not_established`,
  `limitation_context_applied`, `classic_absence_not_established`,
  `ruleset_evidence_inconsistent`, `limitation_context_not_applicable`.
- Observation time and source refs are supplied by the caller; the clock is
  never read.

**NOT_RUN** (by design): live GitHub reads, real transport, credentials, effective
organization Actions policy, installed-App enumeration, organization-ruleset
bypass, GraphQL, any write or apply path, packaging payload or CI changes.

## 9. RM-05 handoff

RM-05 may build on the typed `Inspection` / `AuditFailure` outputs, the closed
`Request` vocabulary and the `COVERAGE` map. It must add any real transport,
credential custody and live evidence separately, keep creation BLOCKED until its
gate is independently reviewed, and must not widen the allowlist implicitly.
