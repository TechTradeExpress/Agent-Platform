# Repository Manager: offline plan and template rendering (RM-05)

Status: **SOURCE_ONLY**, evidence ceiling **VERIFIED_OFFLINE**. This document
describes `src/agent_platform/repository_planner.py`: the pure, offline planning
and rendering boundary that consumes the RM-02 model and the RM-04 inspection
output and produces a closed, digest-bound **description** of what an operator
might later review. It performs no live read and no write, holds no credential and
decides nothing: automated repository creation stays **BLOCKED** (ADR 012 section
10, RM-03 section 9.1) and RM-06 owns the administrative writer and approval
contract.

Normative inputs: ADR 012 sections 5, 8 to 10 and 15 to 19
(`repository-manager-architecture.md`), the RM-02 configuration contract
(`repository-manager-configuration.md`), the RM-03 feasibility findings
(`repository-manager-backend-feasibility.md`) and the RM-04 inspector
(`repository-manager-inspection.md`). Where they differ, the RM-02 validators and
the stricter rule win.

## 1. What a plan is, and what it is not

A plan (`AP-RM-PLAN/1`) is **descriptive data**. It is not approval, not authority,
not an executable request, not a release and not evidence of live state.

- There is no apply entrypoint, no approval verification, no journal, no writer, no
  signer, no persistence and no retry in this module. A plan contains no request
  method, path, URL, header, command, callback or hook, and the parser rejects such
  field names by name.
- A digest shows **integrity of the exact bytes** only. It is neither
  **authenticity** (who produced them) nor **freshness** (when the underlying
  observation was true). No TTL is introduced: freshness is **transition-local**
  (AP-TB/1), so a future writer must revalidate pins and state immediately before
  each effect (ADR 012 section 9).
- RM-04 `Inspection` and `AuditFailure` objects are **input data, not
  authenticated evidence**. The planner never calls the inspector or any
  transport; it recomputes everything it uses from the RM-02 records.
- Scope tokens (`audit_read`, `baseline_settings`, `actions_permissions`,
  `branch_protection`, `required_checks`, `create_repository`) are necessary
  conditions for a candidate, never an authorization.

## 2. Record, serialization and bounds

The top-level record is closed and immutable (frozen dataclasses of exact types,
tuples only). Direct construction and `parse_plan` apply the same validators.

| Field | Content |
| --- | --- |
| `plan_id` | explicit caller identifier (reference pattern); no clock or random ID |
| `kind` | `existing` or `creation` |
| `state`, `state_reason` | derived, never trusted: `NO_CHANGE`, `CANDIDATES`, `MANUAL_OR_UNRESOLVED`, `BLOCKED` |
| `target` | the exact RM-02 target: an existing repository with its pins digest, or a creation target with its pre-creation digest and **no repository ID** |
| `profile_sha256`, `manifest_sha256`, `pins_sha256`, `desired_sha256` | digests of the exact validated records (the pins digest includes the origin) |
| `snapshot` | existing only: actual snapshot digest, provenance, source reference, observation time, identity and snapshot completeness, recomputed overall result, report digest if consumed |
| `inspection` | existing only: descriptive RM-04 metadata (call count, note codes, credential-class label, STOP presence, failure kind/stage/reason) |
| `name_gate` | creation only: the recorded NameInspection outcome; `absence_established` and `creation_permitted` are always `false` |
| `render` | creation only: catalog version, template revision, lint version, exact path/mode/size/hash per file and a manifest digest |
| `pins_scope`, `required_scopes` | administrative scopes granted by the pins, and those the candidates need |
| `dispositions`, `steps`, `binding_points` | see sections 3 to 5 |

Canonical serialization is the RM-02 rule (sorted keys, compact, ASCII, no
newline). `parse_plan` accepts **only canonical bytes**, so the bytes and the digest
cannot disagree. Parsing rejects unknown, missing and duplicate fields, wrong types,
non-finite numbers, excess depth (8), excess size (`MAX_PLAN_BYTES` = 131072),
unsorted or duplicate collections, invalid dependencies, authority-like field names
and any binding-point value. Hard bounds: at most 19 dispositions, 40 steps, 20
binding points, 8 rendered files, 16 KiB per file, 64 KiB per tree.

**Structural invariants hold on both paths.** Direct construction and canonical
parsing derive and compare, without any outside context: the exact steps and
binding points from the dispositions (for an existing repository) or from the
dispositions' required-check pins (for a creation plan: the exact stage sequence,
statuses, dependencies, binding points and required scopes); the gate implied by
the recorded evidence (`audit_failure`, `stop_observed`, `identity_incomplete`,
`contradictory_evidence`, `incomplete_evidence`, else `evaluated`) against the state
and reason; that no candidate, step or binding point exists in a gated plan; the
recomputed overall result; that every disposition's result label, reason and
direction fit its disposition (a candidate must narrow, a manual item must carry the
reason that fits its direction); unique controls; scope tokens against the pins; and
that the render binding covers exactly the catalog. Cross-disposition rules are
checked too, so that regenerating steps from forged dispositions cannot make a
malformed plan valid:

- a required-approvals candidate needs the pull-request requirement represented in
  the plan as desired on and either already compliant or an earlier candidate (the
  exact dependency is derived with the steps); a manual `dependency_unresolved` item
  may not hide a met prerequisite;
- disabling a merge method needs another merge method that is desired on **and**
  already observed on (a compliant `NO_CHANGE` item); a desired replacement that is
  pending, manual, blocked or itself being disabled is insufficient, and a manual
  `merge_method_ordering` item may not hide a satisfied case;
- a `NONCOMPLIANT` disposition that carries an observed `before` value must differ
  from `after` (candidate, manual, blocked-scope and observation-only alike); gated
  evidence carries no `before` value and none is invented;
- the desired state implied by the dispositions must be a valid RM-02 desired state
  (at least one blocking control, not every merge method disabled, approvals only
  with a pull-request requirement; nothing stronger), for existing and creation plans;
- `snapshot.complete` is exactly `identity_complete` and every result being
  `COMPLIANT` or `NONCOMPLIANT`, independent of gate precedence, so STOP,
  contradictory evidence or an incomplete identity cannot mask a false completeness
  claim; the per-control result labels stay truthful.

A plan that is structurally valid is **not** authentic, fresh or authority to
execute: only full-context verification binds it to its evidence, and that
verification stays mandatory before any later approval or write design.

Verification **rebuilds** the plan from the authoritative inputs and compares it
(`verify_existing_plan`, `verify_creation_plan`); `verify_digest` compares a pinned
digest. A caller-supplied overall label, report, summary or digest is never trusted
by itself.

## 3. Existing repositories

`build_existing_plan(plan_id, profile, manifest, pins, desired, actual, results, *,
inspection=None, report=None)` recomputes, with the RM-02 verifiers, that the
desired state is the composition of the profile, manifest and exact pins (including
the origin), that the snapshot belongs to that desired state, repository and scope,
that **every** desired control has exactly one verified result (blocking or not),
the overall result, and the report if consumed. `audit_read` must be in the pins.
Cross-target, cross-intent, cross-scope and cross-snapshot substitution fail as
`evidence_invalid` or `target_mismatch`. A supplied `Inspection` must be the same
actual, results, overall and report; any difference is `evidence_mismatch`.

### Plan-wide gates

| Condition | Plan | Per-control result |
| --- | --- | --- |
| RM-04 `AuditFailure` (no snapshot) | `BLOCKED`, reason `audit_failure` | `BLOCKED_PLAN`, result `NOT_OBSERVED` |
| `Inspection` carrying STOP metadata | `BLOCKED`, `stop_observed` | `BLOCKED_PLAN` |
| observed identity incomplete | `BLOCKED`, `identity_incomplete` | `BLOCKED_PLAN` |
| any `CONTRADICTORY` result (possible drift during the read) | `BLOCKED`, `contradictory_evidence` | `BLOCKED_PLAN` |
| any other incomplete snapshot (an `UNVERIFIED` or `UNSUPPORTED` control, rate limit, ambiguous 403 or 404, incomplete pagination, conflicting observations labelled unverified), blocking or not | `BLOCKED`, `incomplete_evidence` | `BLOCKED_PLAN` |

The precedence is the order of the rows. Incompleteness of **any** control, whether
or not it is blocking, gates the whole plan: no candidate step and no binding point
exists, whatever else was observed, because the plan could otherwise propose an
effect on a state the audit did not fully see. A blocked plan carries no step, no
binding point and no effect-bearing `before` value; the per-control result labels
(`UNVERIFIED`, `UNSUPPORTED`, `CONTRADICTORY`, `NONCOMPLIANT`, `COMPLIANT`) stay
truthful and distinct.

### Disposition matrix

Only an **affirmative observed difference** can become a `CANDIDATE_CHANGE`; a
`before` value is never invented from an unavailable observation. Everything that
widens a permission, weakens or removes a protection, changes branch deletion
behavior, depends on an unresolved ordering or replaces a set is `MANUAL`.

| Control | Scope | Candidate (hardening) | `MANUAL` |
| --- | --- | --- | --- |
| `repo.allow_merge_commit` | `baseline_settings` | `true` to `false` while another method stays on | enabling (`widens_permission`); no method stays (`merge_method_ordering`) |
| `repo.allow_squash_merge` | `baseline_settings` | same | same |
| `repo.allow_rebase_merge` | `baseline_settings` | same | same |
| `repo.allow_auto_merge` | `baseline_settings` | `true` to `false` | enabling (`enables_auto_merge`) |
| `repo.delete_branch_on_merge` | `baseline_settings` | `true` to `false` | enabling (`branch_deletion_behavior`) |
| `actions.allowed_actions` | `actions_permissions` | `all` to `local_only` | any change involving `selected` (`selected_actions_policy`); widening |
| `actions.default_token_permissions` | `actions_permissions` | `write` to `read` | `read` to `write` (`widens_permission`) |
| `actions.can_approve_pull_requests` | `actions_permissions` | `true` to `false` | `false` to `true` (`widens_permission`) |
| `branch_protection.require_pull_request` | `branch_protection` | `false` to `true` | disabling (`weakens_protection`) |
| `branch_protection.required_approvals` | `branch_protection` | an increase, after its pull-request prerequisite | a decrease (`approvals_decrease`); prerequisite unresolved (`dependency_unresolved`) |
| `branch_protection.require_conversation_resolution` | `branch_protection` | `false` to `true` | disabling |
| `branch_protection.require_up_to_date_branch` | `branch_protection` | `false` to `true` | disabling |
| `branch_protection.require_linear_history` | `branch_protection` | `false` to `true` | disabling |
| `branch_protection.allow_force_pushes` | `branch_protection` | `true` to `false` | enabling |
| `branch_protection.allow_deletions` | `branch_protection` | `true` to `false` | enabling |
| `branch_protection.required_checks` | `required_checks` | additions only (each added pin waits for a check-identity binding point) | removal or replacement (`check_pin_replacement`) |
| `observe.collaborator_count` | `audit_read` | never | `OBSERVATION_ONLY` for every result |
| `observe.installed_app_count` | `audit_read` | never | `OBSERVATION_ONLY` for every result |
| `observe.deploy_key_count` | `audit_read` | never | `OBSERVATION_ONLY` for every result |

Other dispositions are fixed by the result: `COMPLIANT` is `NO_CHANGE`; a result that
is not `COMPLIANT` or `NONCOMPLIANT` means an unobserved control and therefore a
`BLOCKED_PLAN` gate (the label stays on the disposition and never becomes
compliant); a candidate whose scope token is not in the pins is `BLOCKED_SCOPE`
(`scope_missing`). A plan whose observation-only controls are not all compliant is
never `NO_CHANGE`. `observe.installed_app_count` is always unverified under RM-04,
so a desired state that includes it can only ever produce a gated plan; this is the
RM-04 limitation, preserved, not weakened.

Never planned, even as `MANUAL` steps: adoption, transfer, rename, visibility
change, deletion, force push, history rewrite, access grants, collaborator, App or
deploy-key changes, and unreviewed full replacement of protection or rulesets. The
selection of the GitHub mechanism (classic protection or rulesets) and the
avoidance of a full replacement are RM-06 writer concerns; a step names a control
and a closed intent, not a request.

## 4. Steps, dependencies and binding points

A step has a closed `kind` (`SET_CONTROL`, `OBSERVE_CHECK_IDENTITY`, `RENDER_LOCAL`,
`OPERATOR_APPROVAL`, `CREATE_REPOSITORY`, `VERIFY_BIND_REPOSITORY`,
`BASELINE_CONFIGURATION`, `INITIAL_COMMIT`, `INITIAL_PROTECTION`,
`CONFIGURE_REQUIRED_CHECKS`, `FINAL_VERIFICATION`), a closed `status`
(`CANDIDATE`, `SYMBOLIC`, `OFFLINE_DONE`, `EXTERNAL`, `BLOCKED`, `NOT_APPLICABLE`),
a closed reason code and explicit dependencies. Step IDs are `S01`, `S02`, ...
in order, dependencies point only to earlier steps and are ascending and unique.

A **binding point** names a future value that is deliberately unknown at planning
time. It has **no value field**: its state is always `unbound`, and the parser
rejects any value, flag or reference. It carries only closed acceptance predicates.

| Kind | Established by | Acceptance predicates (closed) |
| --- | --- | --- |
| `repository_identity` | `VERIFY_BIND_REPOSITORY` | `binding_provenance_is_independent_of_the_creation_effect`, `owner_id_login_type_equal_precreation`, `repository_id_positive_integer_from_independent_read`, `repository_name_equals_precreation`, `visibility_and_default_branch_equal_precreation` |
| `initial_commit` | `INITIAL_COMMIT` | `commit_observed_by_independent_read_not_echoed`, `single_initial_commit_on_the_default_branch`, `tree_files_equal_the_bound_render_manifest` |
| `check_identity` | `OBSERVE_CHECK_IDENTITY` | `app_id_positive_integer_equals_manifest_pin`, `check_name_exact_equals_manifest_pin`, `match_is_identity_only_not_ci_success_or_requiredness`, `observation_status_matched_at_an_exact_commit` |

A check-run `MATCHED` result is an **identity observation only**, never evidence of
CI success, requiredness or governance enforcement. The planner generates no
binding record and echoes no repository ID, commit, tree or check observation.

## 5. Creation plans

`build_creation_plan(plan_id, profile, manifest, pre, desired, rendered, *,
name_inspection=None)` binds the exact `PreCreation`, the creation target and the
rendered tree, and describes ADR 012 section 10 stages 1 to 10 as symbolic steps:

| Stage | Step kind | Status | Notes |
| --- | --- | --- | --- |
| 1 | `RENDER_LOCAL` | `OFFLINE_DONE` | `rendered_locally`; the only completed step |
| 2 | `OPERATOR_APPROVAL` | `EXTERNAL` | `approval_out_of_scope`; no approval is implemented or verified (RM-06) |
| 3 | `CREATE_REPOSITORY` | `BLOCKED` | `creation_blocked_name_absence_unestablished` |
| 4 | `VERIFY_BIND_REPOSITORY` | `BLOCKED` | binding point `B01` |
| 5 | `BASELINE_CONFIGURATION` | `BLOCKED` | repository and Actions controls; observation controls |
| 6 | `INITIAL_COMMIT` | `BLOCKED` | binding point `B02`; delivery mechanism U5 deferred |
| 7 | `INITIAL_PROTECTION` | `BLOCKED` | branch controls without check identity |
| 8 | `OBSERVE_CHECK_IDENTITY` | `BLOCKED` or `NOT_APPLICABLE` | one binding point per manifest check pin |
| 9 | `CONFIGURE_REQUIRED_CHECKS` | `BLOCKED` or `NOT_APPLICABLE` | `no_required_checks` when the manifest has none |
| 10 | `FINAL_VERIFICATION` | `BLOCKED` | |

Every control is `PENDING_CREATION` with its stage and result `NOT_OBSERVED`. There
is no stage 11: enrollment and admission are separate decisions and not plan steps.

**The creation gate has no bypass.** A `NameInspection` is never authoritative
absence: `collision_observed`, `owner_mismatch`, `moved`, `unknown` (404, 403,
STOP, any ambiguity) and the absence of an inspection all leave the creation step
and everything depending on it `BLOCKED`, and the recorded outcome is descriptive
only. No parameter, flag or field can establish absence or open the gate; the
signature admits only `name_inspection`, whose type is checked exactly, and the
state and step statuses are re-derived and validated. An alternative creation
contract is an ADR 012 change outside this task.

Required scopes for a creation plan include `create_repository`, `audit_read` and
the scope of every desired control; a missing one is `scope_missing` before any
plan exists.

## 6. Template rendering (public catalog, private artifacts)

`render_tree(RenderInputs)` renders a small, fixed, generic catalog into bounded,
immutable in-memory file records for operator review. Nothing is written to disk
and no engine, include, command, hook, expression or target-repository input
exists.

| Path | Content |
| --- | --- |
| `.github/workflows/ci.yml` | **fail-closed** CI skeleton: `permissions: contents: read`, one placeholder job per manifest check name whose only step always exits non-zero, no actions, no installs, no secrets, no substituted `run` text, no claim that any check is required |
| `.gitignore` | generic ignore list |
| `CONTRIBUTING.md` | generic contribution text |
| `LICENSE-PLACEHOLDER.md` | states that no license has been chosen; no license decision is invented |
| `README.md` | project name, description, default branch and a note that the CI workflow fails on purpose |

The path allowlist is exact; the only mode is `100644`. Traversal, absolute and
backslash paths, duplicates, case collisions and any other mode are rejected.
**The generated workflow fails on purpose.** A job that is named after a manifest
check but runs only an echo would later report a *successful* check identity with no
project validation. Each placeholder job therefore ends in `exit 1` and cannot
conclude successfully until a separately reviewed implementation replaces it. This
keeps four things apart: **check identity** (a name and a numeric App ID, observed
only), **check success** (the conclusion of a real run, never read or claimed here),
**requiredness** (a protection rule, a separate bypass-gated question) and
**governance enforcement** (never claimed). No real project workflow logic, license
decision, unpinned tool, additional privilege or credential is generated.

Substitutions are explicit and bounded: the project name and description use
restricted character classes (no markup, newline, brace or `$`), the default branch
and check names use the RM-02 patterns, and a value that does not fit is **rejected,
not escaped**; check names are placed only inside a double-quoted YAML scalar whose
allowed characters cannot close it. A `RenderedTree` cannot hold other bytes than
the catalog rendered with exactly its inputs.

The plan binds `catalog_version` (`AP-RM-TEMPLATES/1`), `template_revision`, the
lint version and each file's exact path, mode, size and SHA-256, plus a manifest
digest over them. Any changed file, path, mode, byte or version changes the digest.
This is **not** a commit SHA or Git tree claim.

Classes: the generic public catalog, source and committed fixtures are public and
contain only fabricated values; rendered target artifacts and plans are **private**
(they contain target identity and expected policy), are not public evidence and must
not be logged or exported by default. `repr` and errors of these records never show
identity, bytes or digests.

## 7. Leakage lint (U9)

`lint_text` is a bounded, deterministic **lexical** lint with two profiles:
`public_source` for the catalog, public source and fixture inputs, and
`rendered_artifact` for private rendered files, where the denylist and placeholder
rules differ. It
reports only a rule, a **closed location** (`text`, `template:<catalog path>` or
`rendered:<catalog path>`) and a line number, never matched text. A caller-supplied
label is refused (`label_invalid`), not echoed, so a path, name or token embedded in a
label can never reach a finding, an error or a `repr`.

| Rule | Detects (examples are synthetic) |
| --- | --- |
| `secret_prefix` | GitHub token prefixes with a body, `github_pat_` |
| `aws_key_id` | `AKIA` plus 16 characters |
| `private_key_block` | a PEM private key header |
| `slack_token` | `xox?-` tokens |
| `bearer_credential` | `Bearer` followed by a long opaque value |
| `credential_assignment` | `password`, `secret`, `token`, `api_key` followed by `:` or `=` and a value |
| `jwt_like` | three dot-separated base64url segments starting with `eyJ` |
| `opaque_run` | a run of 48 or more base64-like characters |
| `email_address` | an e-mail address |
| `ipv4_address` | a dotted IPv4 address |
| `private_path` | `/home/`, `/Users/`, `/root/`, `/srv/`, Windows user paths |
| `workflow_expression` | `${{`, which would allow expression injection |
| `unresolved_placeholder` | a leftover `{{` or `}}` (and any in rendered output) |
| `unknown_placeholder` | a `{{name}}` that is not a catalog placeholder |
| `unsafe_character` | control, bidirectional and zero-width characters and any non-ASCII text |
| `oversize_line` | a line over 2000 characters (the rest of the line is truncated for scanning) |
| `private_identity_term` | a caller-supplied denylist term (case-insensitive substring) |
| `private_identity_id` | a caller-supplied numeric ID as a whole token |

The denylist (`LintContext`) is explicit, bounded (64 terms of 3 to 128 printable
ASCII characters, 64 IDs) and never stored in a plan; the module reads no
environment, file or private configuration and traverses no filesystem path. Hard
bounds: 64 KiB of **UTF-8 bytes** per text (checked on the encoded length before any
scanning; multibyte text counts per byte), 64 findings. Text that is not valid
Unicode (for example a lone surrogate) is refused with the stable reason `bad_utf8`
and no chained error.

**Limits.** A clean result is **not proof** that no secret or private identity is
present, and is not a sanitization of a repository. False positives include
version-like four-part numbers, an e-mail-shaped example, `/home/` in prose, any
48-character word and every 64-character SHA-256 digest (committed JSON plan and
digest fixtures are therefore only checked for the other rules). False negatives include secrets split across lines or
concatenated, reversed or spaced-out values, hex or short random values, base64 of a
token below the opaque-run threshold, homoglyphs, any non-listed secret format and
any private identity that is not on the denylist; these are pinned by tests.

## 8. Custody boundaries (U2)

The planner retains only **explicit caller-supplied validated records and bytes**.
The proposed logical custody is: public MIT source (catalog, code, fabricated
fixtures) in this repository; the **private store** (profiles, manifests, pins,
plans, rendered artifacts, denylists) outside public source and not writable by any
worker, Publisher or runtime component; and **credential custody** outside both. The
digest is an integrity check of exact bytes. No concrete location, permissions,
loader, storage backend or integrity or authentication mechanism is decided here
(U2 stays open for the operator and RM-06), and no private configuration file is
added.

## 9. Diagnostics and bounds

Every error is a `PlannerError` with a closed reason code (`bad_type`,
`target_mismatch`, `evidence_invalid`, `evidence_mismatch`, `plan_mismatch`,
`digest_mismatch`, `scope_missing`, `render_mismatch`, `lint_failed`, ...) and a
schema-defined location; wrapped RM-02 failures expose only their closed RM-02
reason and are never chained. No value, secret, raw payload, header or private path
appears in an error, `repr` or lint finding, and every planner record has a
concise `repr` that shows no identity, reference, digest or policy value (only
closed labels such as a control name, a disposition or a step kind). The module performs no I/O, reads no
clock, generates no identifier and calls no inspector or transport.

## 10. Reason codes

Closed codes used by dispositions, steps and states: `compliant`, `evaluated`,
`observation_only`, `observed_difference_hardening`, `widens_permission`,
`weakens_protection`, `enables_auto_merge`, `branch_deletion_behavior`,
`selected_actions_policy`, `check_pin_replacement`, `merge_method_ordering`,
`dependency_unresolved`, `approvals_decrease`, `scope_missing`, `audit_failure`,
`stop_observed`, `identity_incomplete`, `contradictory_evidence`,
`incomplete_evidence`, `creation_pending`, `rendered_locally`, `approval_out_of_scope`,
`creation_blocked_name_absence_unestablished`, `blocked_by_dependency`,
`binding_point_unbound`, `no_required_checks`.

## 11. RM-06 handoff and NOT_RUN

RM-06 owns the approval contract, the intent journal, the writer principal and the
credential custody (U3, U5, U6). It must treat a plan as input to its own
validation, revalidate pins and state before each effect (no invented TTL), require
`provider_read` provenance where it matters (this module records the provenance but
does not require it), never act on a `MANUAL` or blocked item and keep creation
blocked until the absence gate is independently reviewed.

**NOT_RUN** (by design): live GitHub reads and writes, any transport or credential,
any approval or apply mechanism, the intent journal, persistence, a CLI or service,
package payload changes, a real private store, mechanism selection for branch
protection, ruleset condition evaluation, and any claim about CI success or
governance enforcement. The packaging classification is `SOURCE_ONLY` in
`packaging/build_deb.py`; the module is in no role payload, entry point or
dependency.
