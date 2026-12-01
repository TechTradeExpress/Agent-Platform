# Repository Manager administrative writer, plan approval and intent journal contract (RM-06)

Specification: **AP-RM-WRITER/0.1**, Issue #222 (RM-06), 2026-11-30, **revision RP-01**
(corrections after the independent security review; section 18 records the disposition of
each finding). Status: **PROPOSED / DESIGN_ONLY / NO_LIVE / REQUIRES_INDEPENDENT_REVIEW**.
Integration base: `feature/repository-manager` at `7864c6d8b3637e3959f7d20b12e1fa8f5f3826b8`
(tree `c9db7b611f81dbe9ee4131facc79622160bbd850`), which contains the merged RM-02, RM-03,
RM-04 and RM-05 sources. Issue text and remote snapshots describe scope, not authority.

This document is the security contract that RM-07 (controlled apply against synthetic
fakes) must satisfy before any administrative executor is written. It adds no code, test,
schema accepted by a loader, dependency, package, CI step, host change, credential use,
approval record, journal, socket or provider interaction. Every protocol example is
synthetic and every identifier in it is fabricated. **No recommendation below is an
operator-approved architecture amendment**; each one is a PROPOSED choice with
alternatives, and each unresolved requirement stays BLOCKED (section 3 and section 17).

## 0. Evidence labels and unchanged barriers

| Label | Meaning here |
| --- | --- |
| **EXISTING** | A fact taken from a current source file or document on the integration base, cited by path. Not re-decided here. |
| **PROPOSED** | Design offered for independent review. Not a schema, API, loader, service or accepted wire format. |
| **ASSUMPTION** | Believed, not verified. Carries a named proof obligation (`WT-nn` in section 15, or `T-nn` in [RM-03](repository-manager-backend-feasibility.md)). Provider behavior is only ever an ASSUMPTION or a documented-source fact, never a verified one. |
| **DECISION** | Needs a later explicit operator decision before the dependent work may start. |
| **BLOCKED** | A required gate is known unsatisfied; dependent effects are forbidden. |
| **NOT_RUN** | An experiment, probe or action was not performed; no positive or negative result is implied. |

The evidence levels of [AP-TB/1](architecture-trust-boundaries.md) apply. Absent evidence is
UNKNOWN or NOT_RUN, never PASS.

**Unchanged by this document (EXISTING):** `SUBSCRIPTION_ISOLATION_BLOCKED` and public
`run`/`resume`/`doctor` exit 13; `LIVE_NO_GO`; Gate #73; exactly two Debian role packages
([AP-PKG/2](debian-role-package-architecture.md)); [AP-TP/1](target-project-policy.md)
pins, receipts and UNKNOWN-journal rules; AP-TB/1 trust domains; [AP-SM/2](solo-maintainer-policy.md)
human-only merge; [ADR 012](repository-manager-architecture.md) (no normative amendment is
made here); worker-specific identities (ADR 006) and one active harness per worker (ADR 008).
Supervised-development authority in [AGENTS.md](../AGENTS.md) never transfers to the product
components this document describes.

### Non-goals

No automatic apply, no automatic approval, no generic GitHub client, no destructive
remediation, no adoption of existing objects, no repository creation by this contract, no
enrollment or admission, no GitHub App factory, no token minter in RM, no OpenTofu backend
(RM-03: native REST remains the default), and no change to RM-05 plan semantics. RM-07 owns
the controlled apply implementation against synthetic fakes; RM-08 owns the CLI and Control
package integration; RM-09 owns the first live validation on disposable repositories.

## 1. Authority model in one page

1. **A plan is not authority.** An RM-05 `Plan` is an immutable, digest-bound description.
   The digest is integrity of exact bytes, not authenticity, freshness or approval
   ([planning section 1](repository-manager-planning.md)).
2. **Five separate grants**, each needing its own evidence and each unable to imply the
   next: *G1 plan approval* (an authenticated operator decision about exact bytes), *G2
   credential acquisition* (a **current, atomically consumed, anchor-issued mint window** for
   a verifier-signed credential intent, never a historical acknowledgement), *G3 effect authorization* (a transition-local
   decision, immediately before one effect, that the observed world still matches the
   approved step), *G4 intent consumption* (a durable, anchored, one-use commitment to a
   specific step) and *G5 dispatch authorization* (a bounded window, issued by the anchor at
   dispatch time and enforced by the gate's own pre-request monotonic deadline, during which
   exactly one request may leave the dispatch boundary). Section 5.
3. **Local dispatch authorization is not remote arrival.** G5 says that a request was
   *permitted to be sent* inside a stated interval. It does not say that the request was
   sent, arrived, was applied, was applied once, or by whom. After G5 the outcome of the
   step is `UNKNOWN` until an independent read and the transport result together justify
   something narrower, and even then the outcome is a statement about **state**, not
   attribution (section 8.2).
4. **Only `CANDIDATE_CHANGE` steps can ever be authorized.** `MANUAL`, `BLOCKED_SCOPE`,
   `BLOCKED_PLAN`, `OBSERVATION_ONLY`, `PENDING_CREATION`, unsupported operations and
   anything not named by an approved step produce no effect, whatever an approval says
   (section 7).
5. **Valid approval cannot unblock creation.** The creation plan's absence gate has no
   open state in RM-05, and an approval is not an absence observation (section 11).
6. **Parse success, digest equality, a GitHub comment, an Issue, a model result, an
   authorization reference or a caller-supplied boolean is never an approval.** An approval
   is a signature, by an operator-held key pinned in a root-managed trust root that the
   independent anchor holds authoritatively, over canonical bytes that bind the plan, the
   target, the exact allowed steps **with their values** and the journal state it was issued
   against (section 4).
7. **An uncertain write outcome is `UNKNOWN`** and consumes the attempt. A new epoch, a
   released lock, a dead process, an expired or revoked token, a restart, a complete HTTP
   response, a finite wait or a read that shows the previous value never independently
   establishes the absence of a remote effect, and no finite wait is quiescence: a window that
   does not end `CONFIRMED` leaves the repository **`HELD`** until the BLOCKED incident gate
   (sections 8.3 and 10).
8. **Provider permission granularity is not application confinement.** The provider can only
   refuse what its permission model distinguishes; the closed operation catalog is enforced
   by RM code, the dispatch boundary, process isolation and the journal. Narrowing a token to
   one repository is not narrowing it to one operation. Activating any write operation
   therefore needs an explicit, signed operator risk acceptance **and** independent
   confinement or provider proof; otherwise the operation is `MANUAL` or `BLOCKED`. **No
   operation in this document is eligible for live execution by default** (section 6.4), and **live
   dispatch, mint, revoke and follow-on same-target effects stay BLOCKED** until an enforceable
   lifetime (G-LIFE) and an outstanding-effect or exclusivity policy (G-OUT) are independently
   established or separately decided (section 8.3); a signed activation does not supply that
   missing proof.

## 2. Established source facts (EXISTING)

Each row was read from the integration-base source or document named in the last column.
Rows are facts about this repository, not about GitHub.

| # | Fact | Source |
| --- | --- | --- |
| F-01 | `Plan` is a closed, deeply immutable record, `AP-RM-PLAN/1`; canonical bytes via `rm.dumps`; `digest(plan)` is the SHA-256 of those bytes. The parser accepts canonical bytes only. A structurally valid plan is **not** authentic, fresh or execution authority. | `src/agent_platform/repository_planner.py` (`Plan`, `dumps`, `digest`, `parse_plan`); [planning](repository-manager-planning.md) section 2 |
| F-02 | `verify_existing_plan(plan, profile, manifest, pins, desired, actual, results, *, inspection, report)` and `verify_creation_plan(...)` rebuild the plan from authoritative inputs and compare. Structural parsing and digest equality are weaker and are not substitutes. | `repository_planner.py` |
| F-03 | Only `Disposition.CANDIDATE_CHANGE` produces a `SET_CONTROL` step with status `CANDIDATE`. `MANUAL`, `BLOCKED_SCOPE`, `BLOCKED_PLAN`, `OBSERVATION_ONLY` and `PENDING_CREATION` produce none. A candidate must narrow (a hardening change); anything that widens, weakens protection, replaces a set or depends on an unresolved ordering is `MANUAL`. | `repository_planner.py` (`_mutation`, `_DISPOSITION_RULES`); planning section 3 |
| F-04 | Plan-wide gates in precedence `audit_failure`, `stop_observed`, `identity_incomplete`, `contradictory_evidence`, `incomplete_evidence`: a gated plan has no candidate, step or binding point. Any unobserved control, blocking or not, gates the whole plan. | `repository_planner.py` (`_gate`, `Plan._check_existing`); planning "Plan-wide gates" |
| F-05 | `build_creation_plan` always yields a `BLOCKED` plan with ten symbolic stages and reason `creation_blocked_name_absence_unestablished`. The absence gate has no open state. | `repository_planner.py` (`NameGate`, `_creation_steps`); planning section 5 |
| F-06 | Binding points (`repository_identity`, `initial_commit`, `check_identity`) have no value field. Closed acceptance predicates are the tuples in `ACCEPTANCE`; nothing is bound by the plan. | `repository_planner.py` (`BindingKind`, `ACCEPTANCE`) |
| F-07 | Snapshot provenance is one of `provider_read`, `operator_reported`, `synthetic_fixture`. The plan records provenance but does not require `provider_read`. | `repository_manager.py` (`PROVENANCES`); planning section 11 |
| F-08 | The RM-04 inspector is a closed vocabulary of validated **GET** `Request`s with no raw URL, method, header or credential field. Its outputs are plain data and are never authenticated. `observe.installed_app_count` has no documented per-repository endpoint and is always `UNVERIFIED`. | `repository_inspector.py` (`Request`, `COVERAGE`); [inspection](repository-manager-inspection.md) |
| F-09 | RM-02 pins carry an opaque `authorization_ref` (a reference, not an authenticator). An existing-repository pin set carries a nullable `origin` (null means merely designated). `verify_binding` is consistency only. An `Enrollment.decision_ref` must differ from the evidence reference and from the plan authorization reference; enrollment is not admission. | `repository_manager.py`; [configuration](repository-manager-configuration.md) |
| F-10 | AP-AJ/1 `SQLiteJournal`: explicit directory, `StoreIdentity` and `Anchor` supplied on every open; `mode=rw`; rollback `journal_mode=DELETE`, `synchronous=EXTRA`; full-session directory `flock`; 128 events, 2 KiB per event; commit then DB and directory fsync then exact readback; unexpected failure poisons the session; the session's own anchor is a **local** value and not an independent anti-rollback anchor; the independent continuity producer is NOT_IMPLEMENTED. Its `Event` schema is the AP-AL/1 token-lease schema. | [custody journal](custody-journal-and-host-isolation.md) |
| F-11 | CP-02: a publisher ledger is **separate** from task checkpoints and the AP-AJ metadata-token journal; schemas are not implicitly reused or extended. Each effect is `UNKNOWN`-before-attempt then `CONFIRMED` only with exact remote evidence; no blind retry, replay, reset, eviction, force update or presumed revocation from expiry; stale processes cannot dispatch (authenticated fencing). | [CP-02](github-app-publisher-contract.md) "Bootstrap, replay, recovery and audit" |
| F-12 | AP-TB/1: freshness is transition-local; reread immediately before each authorized effect and compare the entire pinned snapshot; no TTL makes old facts safe; expiry is an upper bound, never a replacement for rereads. A `HumanDecision` envelope names a scoped operation, provenance and expiry/one-use reference; hashes and numeric IDs are not identity proof. | [AP-TB/1](architecture-trust-boundaries.md) |
| F-13 | CP-01: distinct principals; pinned UID/GID; SO_PEERCRED on both ends; same-UID `0700` and environment filtering are not isolation; `LoadCredential=` copies are readable by every process under that unit's UID, so it is not separation between co-located processes; no credential FDs, argv or environment. | [CP-01](control-plane-host-contract.md) |
| F-14 | RM-03: REST has no existence or name-availability endpoint and `404` is ambiguous; a creation attempt is an effect, not an availability probe; administrative writes are documented with `administration:write` (and `contents:write`, `workflows:write` for files); the credential class for check-run listing and the initial-commit mechanism are UNVERIFIED; classic protection and rulesets are different mechanisms with an effective union. | [backend feasibility](repository-manager-backend-feasibility.md) sections 4, 5, 9, 11 |
| F-15 | `cryptography` is an existing pinned dependency and Ed25519 verification is already used in-tree for a different purpose (worker publication observation). That use gives no operator or approval authority and its keys must never be reused. | `pyproject.toml`; `src/agent_platform/worker_publish_observer.py` |
| F-16 | ADR 012 section 10 stages 1 to 11; section 9 rules 1 to 7; section 6 four-identity separation; section 18 unresolved decisions U1a, U2, U3, U5, U6. | [ADR 012](repository-manager-architecture.md) |
| F-17 | The RM-04 inspector's complete request vocabulary is the twelve GETs `USER_BY_LOGIN`, `USER_BY_ID`, `REPOSITORY`, `ACTIONS_PERMISSIONS`, `ACTIONS_WORKFLOW`, `BRANCH_PROTECTION`, `BRANCH_RULES`, `RULESET` (by a **known** ruleset ID), `COLLABORATORS`, `DEPLOY_KEYS`, `CHECK_SUITES` and `CHECK_RUNS` (the last two by a known ref). It does **not** read branch lists, commits, trees, file contents, ruleset lists, workflow definitions, workflow runs or logs, installations or organizations, and the allowlist is not widened implicitly. | `repository_inspector.py` (`Operation`); [inspection](repository-manager-inspection.md) section 2 |
| F-18 | An RM-05 **existing**-repository plan carries no render binding (`render` is `None`); only a creation plan has one. The repository's checkout-identity evidence (`AP-CI-CHECKOUT-EVIDENCE/1`, `exact_head`, `checkout_identity_only`) proves which commit a CI job checked out and nothing about check success, requiredness or governance. | `repository_planner.py` (`Plan.__post_init__`); `tests/test_ci_checkout_identity.py` |

## 3. Decision register

Every decision below is **PROPOSED** and needs a later operator acceptance (the "Owner"
column) before dependent work starts. "Evidence" is what must exist before activation, not
before RM-07 may implement against fakes. The recommendation is a single choice; the
alternatives are the ones the issue asks to compare. **No decision listed here changes ADR
012 or any other normative document.**

| ID | Question (ADR 012 ref) | Recommended (PROPOSED) | Main alternatives | Evidence required before activation | Owner and separate approvals |
| --- | --- | --- | --- | --- | --- |
| WD-01 | How is the operator authenticated for plan approval, and with which signature profile? (U3, section 9 rule 1) | A1: detached signature by an operator-held, ideally hardware-backed key, over domain-separated canonical bytes. **The profile is a closed choice between two distinct protocols**, `ed25519-raw/1` and `sshsig/1` (section 4.4); proposed default `ed25519-raw/1`; **the choice is BLOCKED (B-02)** until the verifier, the operator signing tool and the key custody for the chosen profile are reviewed | A2 local confirmation; A3 GitHub-hosted approval; A4 chat transport; A5 two-person rule | Key custody evidence; verifier and signing-tool negative tests (WT-01..WT-13); independent security review | Operator; separate review of verifier, tool and any packaging |
| WD-02 | Trust root, key roles, rotation, revocation (U2 dependency) | Root-managed `AP-RM-TRUSTROOT/1` with operator roles `plan_approver`, `recovery_authorizer`, `revoker`, `trust_admin` and service roles `observer`, `verifier`, `anchor`, `custody`, `gate`; the **anchor holds the authoritative current trust-root and revocation digests** and refuses rollback or substitution (section 4.6) | Keys in the private configuration repository; keys in the package | Provisioning runbook; rollback and substitution tests | Operator and host root |
| WD-03 | Approval window and clock (no TTL as freshness) | `expires_at` is an upper bound on authority, ceiling proposed at 4 hours; the anchor holds a monotonic high-water time; clock failure stops; dispatch is re-checked at dispatch time (section 4.7, 8.3) | Short fixed TTL as freshness; no expiry | Clock-source review; rollback and skew tests | Operator |
| WD-04 | Principal and UID layout (U1a) | Eight logical roles including a separate **dispatch gate** that alone holds the write credential (section 6.1) | Single `ap-repo` principal; reuse `ap-custody`; writer holds the token | OS isolation evidence plan (section 6.8) on a disposable host | Operator; CP-01 amendment review; RM-08 manifest |
| WD-05 | Credential class, delivery channel and mint authorization (U3) | C2: a dedicated, separately registered administrative GitHub App; `ap-rm-cred` mints only against a verifier-signed `AP-RM-CREDENTIAL-INTENT/1` (stored by the anchor at `OpenSession`, carrying the **derived** permission set) **and** a **current** mint window that it obtains from the anchor itself immediately before the provider call; a historical acknowledgement is never authorization; the token is delivered to the gate, never to the writer (section 6.3, 8.3) | C1 operator short-lived token (interim, disposable only, still delivered to the gate); C3 owner-level identity; C4 interactive entry; C5 ambient `gh` | Permission-to-operation proof (WT-20..WT-24); token-narrowing proof (WT-21) | Operator (registers any App manually); independent security review |
| WD-06 | Permission, scope and operation matrix; fallback when narrowness cannot be shown | Section 6.4 and 7.2: **provider permission class and application confinement are separate**; any operation whose confinement or provider narrowness is unproven is `MANUAL` or `BLOCKED`; activation needs a signed `AP-RM-ACTIVATION/1` risk acceptance (section 6.4) | Run with the broadest token the provider requires | Per-operation provider proof; independent confinement proof | Operator |
| WD-07 | Private store form and integrity for writer inputs (U2) | Logical separation of public source, private operator configuration, approvals, journal, anchor and credentials (section 6.5); concrete paths and IDs stay PROPOSED/BLOCKED | Single private repository holding everything | Store integrity design review; negative probes of writability | Operator |
| WD-08 | Operation allowlist and branch-protection mechanism support | Closed operations of section 7; classic and ruleset branch-protection writes **not** supported for existing repositories until atomic or narrow-update and ownership proofs exist (section 7.4) | Support classic protection by whole-object replacement | WT-30..WT-34 | Operator; separate RM-07 scope approval |
| WD-09 | Journal store technology (U6) | J2: a new store reusing AP-AJ **patterns** (not its token-lease schema) with its own namespace, file and UID (section 9.2) | J1 reuse `SQLiteJournal` unchanged; J3 append-only file; J4 remote ledger | Durability tests on a disposable host; schema review | Operator; independent review |
| WD-10 | Independent anchor authority (U6) | K2 minimum (separate anchor principal, own storage, fencing epoch, issuance of every window) plus K1 operator-supplied expected head at every apply start; K3 (separate host or operator-held countersignature) before any non-disposable repository (section 9.3) | K1 only; K4 GitHub-hosted anchor | Anchor protocol tests (WT-40..WT-49, WT-58..WT-66); rollback-with-snapshot analysis | Operator; CP-01 continuity gate |
| WD-11 | Creation contract (U5) | **Automated creation stays BLOCKED.** CR-B is a *proposed separate* manual-creation and existing-repository designation flow, **not** a completed creation MVP; adopting it as an RM-09 milestone changes the ADR 012 creation-capability contract and needs separate architectural review and operator approval (section 11.3) | CR-A automated creation (BLOCKED); CR-C attestation; CR-D owner-scoped listing | Separate ADR review for any alternative; disposable validation | Operator and separate architectural review |
| WD-12 | Initial-commit mechanism (U5) | A separate signed manual commit decision `AP-RM-COMMIT-DECISION/1` binding the exact reviewed render; verification **BLOCKED** until a read contract for commits and trees exists (section 11.5) | `auto_init`; template generation; contents API; Git Data API | RM-03 T-07; a separately authorized RM-04 successor read contract | Operator |
| WD-13 | Developer and worker access gating | No development agent, worker, Publisher or per-worker App has any access before verified governance and a separate operator approval; stages that depend on complete writer visibility stay BLOCKED (section 11.7) | Early access with monitoring | Writer observation proof (collaborators, Apps, deploy keys) | Operator |
| WD-14 | Installed-App count (control 18) is always `UNVERIFIED` | Operator decision required before any bootstrap can claim COMPLIANT; do not omit the control to claim success (section 11.8) | Add an operator-attested observation source to RM-02; accept UNVERIFIED as a permanent bootstrap blocker | RM-02 amendment review if attested source chosen | Operator |
| WD-15 | Recovery authorization and incident roles | Separate `recovery_authorizer` key role and signed `AP-RM-RECOVERY/1` with the closed actions `FREEZE_SESSION`, `NORMALIZE_JOURNAL`, `RECORD_OBSERVATION`, `CANCEL_UNDISPATCHED_INTENT`, `CLOSE_SESSION` and the BLOCKED `ACCEPT_UNRESOLVED_AND_CLOSE`; the model, the writer, the gate, custody and the audit principal can never authorize (section 10.5) | Same key as plan approval | Recovery tabletop on fakes | Operator |
| WD-16 | CLI, manifest and package placement (U1) | Deferred to RM-08; nothing here edits a manifest | n/a | ADR 007 amendment | Maintainer, human merge |
| WD-17 | Dispatch boundary, window and hold | A single dispatch gate holds the credential; every request needs an anchor-issued window obtained **at dispatch time**, enforced by a **pre-request local monotonic deadline** measured from before the anchor call; **no quiescence and no exposure bound is claimed and no finite wait unlocks anything**: a window that does not end `CONFIRMED` leaves the repository `HELD`; **live dispatch, mint, revoke and follow-on effects stay BLOCKED by G-LIFE and G-OUT (B-16, B-17)** (section 8.3, 5.2, 10) | Writer holds the token and checks an epoch locally; a finite settling wait as proof | Gate and anchor protocol tests (WT-58..WT-66, WT-73); isolation probes proving the writer cannot reach the provider; the clock assumptions A-CLK1..A-CLK3 | Operator; independent security review |
| WD-18 | Incident gate for a held repository | A signed `AP-RM-RECOVERY/1` with `ACCEPT_UNRESOLVED_AND_CLOSE` plus an independent incident review record is required before any new same-target effect after a hold; **the review process itself is undefined, so the gate is BLOCKED and the repository stays held (B-12)** | Automatic release after a wait | Operator-defined incident review procedure | Operator; separate review |
| WD-19 | Activation of any write operation | A signed `AP-RM-ACTIVATION/1` risk acceptance per operation class, credential class and repository set, referencing the independent confinement or provider proof (section 6.4) | Treating every operation listed in section 7.2 as eligible | The proofs named per operation class | Operator; independent review |

## 4. Authenticated plan approval

### 4.1 What an approval must establish

An approval is accepted only if all of the following are independently true: an operator
decision was made by the holder of a pinned key; it was made about the exact validated plan,
the exact values of each approved step and the exact set of excluded candidates; the plan
still verifies in full context; the approval is inside its validity window, not revoked and
not previously used; and it was issued against the current journal and anchor state. A
string, an `authorization_ref`, a comment, an Issue, a model output, a boolean argument or a
self-signed receipt carrying its own trust root establishes none of these
([AP-TB/1](architecture-trust-boundaries.md) `HumanDecision`). Neither a host, a UID nor a
hash is an approval.

### 4.2 Operator authentication alternatives (WD-01)

| Option | What authenticates the operator | Why it is or is not acceptable |
| --- | --- | --- |
| **A1** detached signature by an operator-held key (recommended) | Possession of a private key held outside the writer host, preferably in a hardware-backed token requiring user presence; the verifier holds only the public key | Authenticates a key, not a person, but the key never touches the writer, gate, worker or model hosts, so a host compromise cannot mint an approval. Needs trust-root provisioning, rotation and a signing tool. No new cryptographic primitive is designed. **The signature profile is a closed, gated choice** (section 4.4) |
| A2 local confirmation by a controller UID | A prompt on a trusted local terminal; peer UID via SO_PEERCRED | Authenticates a process and a UID, not human intent (CP-01). Acceptable only as an additional presence check, never as the approval |
| A3 GitHub-hosted (PR review, comment, label, protected-environment reviewer) | GitHub account credential | GitHub cannot distinguish human intent from credential possession (ADR 012 section 6 rule 6). Rejected as a trust root; notification only |
| A4 chat or Telegram transport | A bot token and numeric IDs | Numeric IDs are not identity proof (AP-TB/1 R10); no authenticated transport exists. Rejected |
| A5 two-person approval | Two distinct humans | Not available under AP-SM/2 solo maintainer; noted for a future team setting. A1 does not preclude it |

**Recommendation (PROPOSED):** A1. The signing tool lives on the operator's workstation, not
on the writer, gate, worker or any model-accessible host, and obeys the contract of section
4.4. This is a trust assumption on the operator's workstation, stated in L-02.

### 4.3 Closed record `AP-RM-APPROVAL/1` (PROPOSED)

Canonical encoding is the existing RM rule: UTF-8, ASCII-only escapes, sorted keys, compact
separators, no floats, integers only, duplicate keys and unknown fields rejected, at most
**16 KiB**. Timestamps are `YYYY-MM-DDTHH:MM:SSZ` UTC. Digests are 64 lowercase hex.
`<id32>` is 32 lowercase hex. All collections are bounded and sorted. A **typed value** is
exactly one of: a boolean, an integer, a closed enum string, or (only for
`branch_protection.required_checks`) a list of at most 8 `{name, app_id}` pairs.

| Field | Type and bound | Rule |
| --- | --- | --- |
| `schema` | const `AP-RM-APPROVAL/1` | exact |
| `approval_id` | `<id32>` | one-use nonce generated by the signing tool (CSPRNG); never derived from the plan. It is the **primary replay identity** |
| `issued_at`, `not_before`, `expires_at` | UTC stamps | `issued_at <= not_before < expires_at`; `expires_at - not_before <= MAX_APPROVAL_WINDOW` (PROPOSED 4 hours, WD-03). An upper bound on authority, **not** observation freshness |
| `audience` | `{writer_principal, gate_principal, host_id, environment}` | must equal **an entry of the `audiences` list of the anchor-authoritative trust root** (section 4.6): the labels are not operator free text; `environment` is one of `synthetic`, `disposable`, `managed`; a `synthetic` approval is refused by any build or host that holds a real credential or transport |
| `operator` | `{key_id, profile, trust_root_sha256, trust_root_generation, role}` | `role` const `plan_approver`; `profile` is `ed25519-raw/1` or `sshsig/1` and must equal the profile registered for `key_id` |
| `plan` | `{schema, kind, plan_id, sha256, state, state_reason}` | `schema` const `AP-RM-PLAN/1`; `sha256` equals `digest(plan)` (F-01); `kind` is `existing`; `state` const `CANDIDATES`; `state_reason` const `evaluated`. A creation plan is refused (section 11) |
| `repository` | `{owner_id, owner_login, owner_type, repository_id, full_name}` | all five equal the plan's target pins; an ID or name substitution refuses |
| `context` | `{profile_sha256, manifest_sha256, pins_sha256, desired_sha256, snapshot_sha256, snapshot_observation_sha256, snapshot_observed_at, designation_sha256, activation_sha256}` | the first four and `snapshot_sha256` equal the plan's recorded digests; `snapshot_observation_sha256` is the digest of the signed `AP-RM-OBSERVATION/1` (section 4.9) over that snapshot; provenance is **derived** from a verifiable observer signature, never taken from a label; `designation_sha256` is the digest of the signed `AP-RM-DESIGNATION/1` and is required for a bootstrap run on an operator-created repository, otherwise null; `activation_sha256` is the digest of the signed `AP-RM-ACTIVATION/1` covering every operation class used (section 6.4) |
| `scopes` | sorted subset of the plan's `required_scopes`, at most 6 | never contains `create_repository`; `audit_read` is always present |
| `steps` | at most 40 entries `{step_id, kind, control, scope, op_id, before, after, depends_on, binding_points}` | **exactly** the plan's `CANDIDATE` steps the operator approves; `kind` const `SET_CONTROL`; `op_id` from the closed catalog (section 7); **`before` and `after` are typed values** equal to the plan's dispositions for that control (not digests); dependencies are those of the plan; a dependency that is not itself approved is a refusal, never an implicit inclusion |
| `excluded` | at most 40 entries `{step_id, control, reason}` | **every** plan candidate step that is not approved, with `reason` from `operator_excluded`, `operation_unsupported`, `activation_missing`. Together with `steps` this equals the plan's full candidate set |
| `nonstep_summary` | `{no_change, manual, blocked_scope, blocked_plan, observation_only}` integer counts | equal to the plan's disposition counts; binds the signer's view to the whole plan |
| `binding_acceptance` | list `{binding_id, kind, predicates_sha256}` | for each binding point attached to an approved step: the digest of the closed `ACCEPTANCE` tuple (F-06). The approval carries no bound value |
| `policy` | `{writer_contract, op_catalog_sha256, planner_schema, verify_rules, signing_view}` | must equal the **single `policy` pin of the anchor-authoritative trust root** (section 4.6): `writer_contract` const `AP-RM-WRITER/1`; `op_catalog_sha256` is the digest of the closed catalog (section 7); `planner_schema` const `AP-RM-PLAN/1`; `verify_rules` const `AP-RM-VERIFY/1`, the version of the ordered checks V1 to V13; `signing_view` const `AP-RM-APPROVAL-VIEW/1` (section 4.4). The installed writer, gate and custody must carry the identical values |
| `limits` | `{max_steps, effects_in_flight}` | `max_steps` equals `len(steps)`; `effects_in_flight` const 1 |
| `continuity` | `{journal_event_count, journal_head_sha256, anchor_epoch, anchor_ledger_head_sha256, trust_root_generation, revocation_generation, revocation_sha256}` | the operator's out-of-band expectation of journal, anchor and generation state (K1). Any intervening event changes it, so a stale approval fails (INV-A09) |
| `revocation` | `{handle}` | `<id32>` listed in a signed revocation record to cancel the approval |

The approval carries **no credential, token, key, path, command, URL, free text or model
output**. The detached envelope is not part of the signed bytes:

```json
{"approval": "<canonical AP-RM-APPROVAL/1 bytes>",
 "signature": {"profile": "ed25519-raw/1", "purpose": "approval", "value": "<base64>"}}
```

`approval_sha256` is the SHA-256 of the canonical approval bytes. **Replay identity:** the
anchor keeps a used-approval index keyed by `approval_id` **and** by `approval_sha256`; a
second use of either is `approval_replayed`. The journal records both, as typed fields
(section 9.4). A digest alone is never the replay identity.

### 4.4 Signature profiles, signing input and the operator signing tool

**Two distinct protocols.** Raw Ed25519 and OpenSSH SSHSIG are different protocols with
different keys, wire formats, hashing and parsing. They are **never interchangeable**; a
record names exactly one profile, a registered key accepts exactly one profile, and a
verifier implements exactly the profile selected by decision B-02.

| Profile | Signing input | Signature and key encoding | `key_id` | Verifier |
| --- | --- | --- | --- | --- |
| `ed25519-raw/1` (proposed default) | `S = "AP-RM-SIGN/1" 0x00 purpose 0x00 len8(canonical) canonical`, where `purpose` is an ASCII purpose label from the closed set below and `len8` is the 8-byte big-endian length | pure Ed25519 (RFC 8032) signature, 64 bytes; public key 32 raw bytes; both base64 in records | SHA-256 over `"AP-RM-KEY/1" 0x00 "ed25519-raw/1" 0x00` and the 32 public-key bytes | Ed25519 verification from the already pinned `cryptography` dependency (F-15), in a credential-free principal |
| `sshsig/1` (alternative) | the canonical bytes as the SSHSIG message with namespace `ap-rm-<purpose>@1` and hash algorithm `sha512` (OpenSSH PROTOCOL.sshsig) | SSHSIG blob and an SSH public-key blob; hardware `sk-` keys possible | SHA-256 over `"AP-RM-KEY/1" 0x00 "sshsig/1" 0x00` and the SSH public-key blob | OpenSSH `ssh-keygen -Y` run with a fixed argument vector by a credential-free principal, or a reviewed in-tree SSHSIG parser |

Closed `purpose` set (domain separation): `approval`, `revocation`, `trustroot`,
`designation`, `recovery`, `activation`, `commit_decision`, `ci_attestation`,
`observation`, `verifier_facts`, `credential_intent`, `custody_report`, `gate_report`, `anchor_issue`, `anchor_ack`. A
signature for any purpose cannot verify as another, and no signature verifies under the
other profile (INV-A02, INV-A13).

**Unresolved verifier selection is gated, not assumed.** Selecting the profile, the
verifier implementation (library, subprocess or in-tree parser), the operator-side tool and
the key custody for that profile is decision **B-02**. Until it is made and independently
reviewed, the RM-07 **verifier implementation** is BLOCKED; RM-07 may still define the
verifier interface and test it against an in-test fake that implements the chosen profile's
*interface* only. Hardware-backed raw Ed25519 signing is not established for any device;
this is part of B-02, not an assumption.

**Operator signing-tool contract (PROPOSED; WT-13).** The tool is the only producer of an
approval and obeys all of:

| # | Requirement |
| --- | --- |
| T1 | Runs only on the operator's workstation; never on the writer, gate, worker or any model-accessible host |
| T2 | Loads the **full plan bytes**, the retained evidence bundle and the private inputs, and runs the same full-context rebuild as V8 itself; it refuses on any failure, gated plan, non-`CANDIDATES` state, non-`provider_read`-derived snapshot or missing observer signature |
| T3 | **Derives** the approval record from the verified plan; the operator's only input is the selection of which candidate steps to approve, an expiry and the audience. The tool never signs a hand-edited or imported record |
| T4 | Renders the display document `AP-RM-APPROVAL-VIEW/1` as a pure function of the derived record and the verified plan: target owner and repository (IDs and names), each approved step with control, scope, operation, typed `before` and `after` values and dependencies, **every excluded candidate with its reason**, the counts and RM-05 reason codes of manual, blocked and no-change items, scopes, audience, expiry, trust-root generation and continuity |
| T5 | The signed bytes and the display come from the **same in-memory canonical record**; the tool prints `approval_sha256` and requires an explicit user-presence confirmation of the displayed document before signing |
| T6 | Everything the operator sees that affects authority is bound by the signature: target, values, steps, exclusions, scopes, audience and expiry are all fields of the signed record |
| T7 | Never signs under a purpose other than the one requested; never reuses `approval_id`; never signs when the clock is untrusted |
| T8 | Key custody is outside the tool's address space where the device allows it; B-02 |

The verifier **independently re-derives** the record from the verified plan and the
`steps` and `excluded` selection and requires byte equality (V9). A divergence between what
a signing tool displayed and what it signed is a tool defect covered by WT-13; it cannot be
detected by the writer beyond that equality.

### 4.5 Verification procedure (verifier side, ordered, fail-closed)

The verifier is a credential-free, network-free principal (section 6). Each step has a
closed reason code; the first failure refuses and records a bounded diagnostic with no value
echo.

| # | Check | Reason on failure |
| --- | --- | --- |
| V1 | canonical bytes, size, closed fields, unknown or duplicate keys, typed values | `approval_malformed` |
| V2 | the profile equals the registered profile of `key_id`; the signature over the input of section 4.4 verifies with a key in the trust root whose role is `plan_approver`, status active and window valid | `approval_signature_invalid` |
| V3 | the loaded trust root **equals the anchor's authoritative current trust root** (digest **and** generation equality, not "at least") | `trust_root_mismatch` |
| V4 | `audience` equals an entry of the trust root's `audiences` list **and** this writer principal, gate principal, host label and environment | `approval_audience_mismatch` |
| V5 | `not_before <= now < expires_at` using the anchor's clock (section 4.7) | `approval_not_yet_valid`, `approval_expired`, `clock_untrusted` |
| V6 | the presented revocation list **equals the anchor's authoritative current list** (digest and generation equality); the approval handle, the operator `key_id`, and the digest of every record the approval names (designation, activation) are not listed | `approval_revoked`, `revocation_stale` |
| V7 | neither `approval_id` nor `approval_sha256` is in the anchor's used-approval index | `approval_replayed` |
| V8 | the plan bytes retrieved from the private store hash to `plan.sha256`, parse as `AP-RM-PLAN/1`, and equal the plan **rebuilt** by `verify_existing_plan` from the authoritative private inputs and the retained evidence bundle | `plan_mismatch`, `digest_mismatch`, `plan_context_mismatch` |
| V9 | the record equals the record **re-derived** from the verified plan and the selection: `repository`, `context`, `scopes`, typed step values, `excluded`, `nonstep_summary`, `binding_acceptance`, `policy`; the step set is a dependency-closed subset of the plan's `CANDIDATE` steps; no `MANUAL`, `BLOCKED_*`, `OBSERVATION_ONLY`, `PENDING_CREATION`, observe-control or unsupported `op_id` appears | `step_not_approved`, `scope_missing`, `operation_unsupported`, `dependency_unmet`, `plan_context_mismatch` |
| V10 | `snapshot_observation_sha256` is the digest of a valid signed observation of variant `snapshot` by an `observer` key (section 4.9), **every comparison of the table in section 4.9.1 holds** against the plan and the retained verified evidence, and in the `synthetic` environment only a synthetic observer key registered in a synthetic trust root is accepted | `evidence_incomplete`, `provenance_untrusted` |
| V11 | `continuity` equals the live journal head and count, the anchor ledger head and epoch, and the generations | `continuity_mismatch`, `anchor_stale` |
| V12 | `environment` is compatible with the credential and transport the writer and gate hold (no `synthetic` with a real credential; no `managed` on a disposable-only deployment), **and a `disposable` or `managed` approval is refused while the live gates G-LIFE and G-OUT (B-16, B-17) are open** | `approval_audience_mismatch`, `live_gate_blocked` |
| V13 | `designation_sha256` (when required) and `activation_sha256` resolve to valid signed records whose contents match this approval's repository and operation classes | `designation_missing`, `activation_missing` |

Passing V1 to V13 yields a **verified approval**, which still authorizes nothing by itself
(section 5). Full-context verification (V8) is mandatory in this and every later design,
including an eventual approval gate; parse success or digest equality alone is a defect
(INV-A05).

**Trusted verification input.** The inputs to V8 (profile, manifest, pins, desired state,
retained `ActualState`, results, `Inspection` and report) come from the private operator
store and an evidence bundle retained for the plan, never from the approval, the plan file
or the repository being managed. The bundle's integrity is the digest chain the plan already
records; its **origin** is established only through the observer signature of V10, and the
effect-time reread of section 8 re-establishes the before value from the provider
immediately before each effect.

### 4.6 Trust root, revocation, designation and recovery records (WD-02, closed and bounded)

All records use the canonical encoding of section 4.3, are at most **8 KiB**, reject unknown
and duplicate fields, and are signed under the purpose named in the first column with the
role named in the second.

| Record (purpose, signing role) | Closed fields | Rules |
| --- | --- | --- |
| `AP-RM-TRUSTROOT/1` (`trustroot`, `trust_admin` of the **previous** generation) | `schema`, `generation` (int), `previous_sha256` (digest of the previous root; zero digest for generation 1), `issued_at`, `keys` (at most 16 entries `{key_id, profile, role, public_key, not_before, not_after, status}`), `audiences` (at most 8 entries `{writer_principal, gate_principal, host_id, environment}`), `policy` (exactly one `{writer_contract, op_catalog_sha256, planner_schema, verify_rules, signing_view}`) | roles are `plan_approver`, `recovery_authorizer`, `revoker`, `trust_admin`, `observer`, `verifier`, `anchor`, `custody`, `gate`; `status` is `active` or `retired`; no private material; the **`audiences` and `policy` pins are part of the signed root**, so an approval cannot name an audience or policy the operator did not pin; the anchor accepts only generation = current + 1 with `previous_sha256` equal to its current digest and a valid signature from a `trust_admin` key of the **previous** root. Generation 1 is accepted only at anchor provisioning by the host root (root of trust; B-13). **Rollback** (lower generation), **substitution** (wrong `previous_sha256`) and a self-signed new root are refused. A key is registered for one profile and a closed role set |
| `AP-RM-REVOCATION/1` (`revocation`, `revoker`) | `schema`, `generation`, `previous_sha256`, `issued_at`, `revokes` (at most 32 entries `{kind, id}`, `kind` in `approval`, `key`, `recovery`, `designation`, `activation`) | strictly increasing `generation` chained by `previous_sha256`; the anchor stores the authoritative current digest; consumers require **digest and generation equality** with it. A lower generation is rollback and refused; a different digest at the same generation is substitution and refused |
| `AP-RM-DESIGNATION/1` (`designation`, `plan_approver`) | `schema`, `designation_id`, `issued_at`, `expires_at`, `audience`, `pins_sha256` (the `ExistingPins` digest), `repository` `{owner_id, owner_login, owner_type, repository_id, full_name, visibility, default_branch}`, `identity_observation_sha256`, `pristine` (at most 12 entries `{item, status, observation_sha256}`, `status` in `OBSERVED_OK`, `OBSERVED_DEVIATION`, `UNOBSERVED`), `creation_declaration` `{method}` const `operator_manual`, `statement_sha256`, `continuity` | `repository` equals the pins and an independently signed identity observation (section 11.4); items that the RM-04 inspector cannot read are `UNOBSERVED`, never omitted or defaulted (F-17); designation is not adoption and never marks anything RM-owned; `origin` of the pins stays `null` |
| `AP-RM-RECOVERY/1` (`recovery`, `recovery_authorizer`) | `schema`, `recovery_id`, `issued_at`, `expires_at`, `audience`, `journal` `{event_count, head_sha256}`, `anchor` `{epoch, ledger_head_sha256}`, `subject` `{session_id, intent_id, credential_intent_id}` (each nullable, at least one non-null), `observation_sha256` (nullable, a signed observation), `action`, `risk_statement_sha256` (nullable), `incident_review_sha256` (nullable) | `action` is one of `FREEZE_SESSION`, `NORMALIZE_JOURNAL`, `RECORD_OBSERVATION`, `CANCEL_UNDISPATCHED_INTENT`, `CLOSE_SESSION`, `ACCEPT_UNRESOLVED_AND_CLOSE`; `ACCEPT_UNRESOLVED_AND_CLOSE` requires non-null `risk_statement_sha256` and `incident_review_sha256`; there is **no** `RETRY`, `RESEND`, `ROLLBACK`, `ADOPT`, `DELETE`, `REPAIR` or `MINT` action. A recovery is valid for exactly the journal and anchor state it names |
| `AP-RM-ACTIVATION/1` (`activation`, `plan_approver`) | `schema`, `activation_id`, `issued_at`, `expires_at`, `environment`, `op_classes` (at most 6 catalog IDs), `credential_class` (`C1`, `C2`), `repositories` (at most 8 repository IDs), `lifetime_enforcement` (const `gate_code_only`: the operator acknowledges that window and credential lifetime are enforced by the gate and custody code, not by a provider-enforced expiry; any other value is unsupported and keeps dispatch BLOCKED), `risk_statement_sha256`, `confinement_proofs` (at most 8 digests of the independent proof reports, section 15.3) | proves that the operator accepted the residual authority of the provider permission (section 6.4) and that the named proofs exist; without it every write operation is `BLOCKED` |
| `AP-RM-COMMIT-DECISION/1` (`commit_decision`, `plan_approver`) | `schema`, `decision_id`, `issued_at`, `expires_at`, `repository`, `render_binding_sha256` (digest of the reviewed RM-05 `RenderBinding`), `render_tree_sha256`, `object_format`, `expected_blob_ids` (at most 8 entries `{path, blob_id}`), `statement_sha256`, `continuity` | binds the exact reviewed render to a **separate manual** initial-commit decision (section 11.5); it authorizes nothing in RM |
| `AP-RM-CI-ATTESTATION/1` (`ci_attestation`, `plan_approver`) | `schema`, `attestation_id`, `issued_at`, `expires_at`, `repository`, `revision` (full commit SHA, exact default-branch tip at attestation), `workflow_blobs` (at most 8 entries `{path, blob_id}`), `skeleton_differs` (bool), `checkout_evidence_sha256`, `check` `{name, app_id, run_id, conclusion}` | gate CI-1 of section 11.6; an operator statement until a read contract exists (B-08) |

### 4.7 Expiry, clock failure and no freshness TTL (WD-03)

`expires_at` bounds how long a signature may still start or continue a run; it says nothing
about whether the repository still looks as it did when the plan was made (F-12). The writer
rereads before every effect regardless of expiry. The trusted clock is the **anchor's** clock
checked against a monotonic **high-water time** held by the anchor (the largest time ever
accepted). A wall time below the high-water mark minus a small proposed skew, an unreadable
clock or a step beyond that bound is `clock_untrusted` and stops. The high-water mark
prevents a rolled-back clock from reviving an expired approval; it does not prevent a fast
clock from expiring one early (a safe failure). Expiry, revocation and clock state are
**re-evaluated by the anchor at dispatch time** (section 8.3), not only at session open.

### 4.8 What an approval can never do

- Approve a `MANUAL`, `BLOCKED_*`, `OBSERVATION_ONLY`, `PENDING_CREATION` or unsupported
  operation, or an observe control (INV-O01).
- Add a step, widen a value, reorder or skip a dependency, change a byte of an approved
  value, or change repository, owner or scope (INV-A06).
- Be used on a second run, a second repository, a second writer or after a journal event
  other than those it was issued against (INV-A09).
- Unblock repository creation or substitute for an absence observation (INV-C01).
- Authorize credential acquisition by itself, recovery, activation or enrollment: those are
  separate records.

### 4.9 Signed observation records, request context and nonce consumption

**What exists today and what is proposed.** RM-04 returns plain, unauthenticated `Inspection`
and `AuditFailure` data (F-08); it signs nothing and this document changes nothing in it. The
**signed observation** below is a PROPOSED wrapper that the audit principal would produce
around those typed results. Audit evidence is bound to a trusted independent source by **a
signature over a complete canonical record**, not by a label, a caller-supplied digest or the
channel alone.

`AP-RM-OBSERVATION/1` is one closed record with a `kind` discriminator (purpose `observation`,
role `observer`, at most 6 KiB). Every variant carries the **common fields**; the **variant
fields** are required (`R`) or must be absent (`-`) as shown.

| Common field | Meaning |
| --- | --- |
| `schema`, `observation_id` (`<id32>`), `observer_key_id`, `kind` | record identity; `kind` is `snapshot`, `identity`, `g3`, `readafter`, `pristine` or `protection` |
| `repository` | the **full observed identity** from the responses, never copied from the pins: `{owner_id, owner_login, owner_type, repository_id, full_name, visibility, default_branch}` |
| `scope` | the **administrative scope tokens** the reads ran under (sorted, RM-02 `ADMIN_SCOPES`; the value of `ExistingPins.admin_scope`), always including `audit_read`. **Scope is not control coverage** |
| `controls` | the **control coverage**: the exact sorted list of RM-02 controls that this observation covers (at most 19; the value of `ActualState.scope`, which is a tuple of `Control` members, **not** administrative tokens), for the variants that observe controls |
| `requests_sha256`, `calls` | the digest of the closed RM-04 `Request` set that was performed and the bounded call count; nothing outside the RM-04 vocabulary (F-17) can be claimed |
| `complete`, `identity_complete` | booleans, true only if every covered control and the identity gate were observed completely |
| `inspection` | `{outcome, calls, note_codes, credential_class, stop_present}`: the RM-04 outcome metadata, **named after the fields of RM-05 `InspectionBinding`** (a STOP is `stop_present`, not a field of `SnapshotBinding`) |
| `observed_at` | the observer clock |
| `request_context_sha256`, `request_issued_at`, `requester_role` | the digest of the **request context** (below) and the typed issuance time and requester role echoed from it |
| `request_nonce` | `<id32>` chosen by the requester and echoed |

| Variant fields | `snapshot` | `identity` | `g3` | `readafter` | `pristine` | `protection` |
| --- | --- | --- | --- | --- | --- | --- |
| `actual_sha256` (RM-02 digest of the `ActualState`) | R | - | R | R | - | - |
| `results_sha256` and `results` (at most 19 `{control, result, typed value or null}`) | R | - | R | R | - | - |
| `report_sha256` (the digest of the independently rebuilt RM-02 `ComplianceReport`; present **iff** the plan's `SnapshotBinding.report_sha256` is not null) | N | - | - | - | - | - |
| `identity_reads` (the owner-by-login, owner-by-ID and repository reads, each with its outcome) | R | R | R | R | - | - |
| `expected_sha256` (the expected state the requester **declared**; the observer reports values and does not judge them) | - | - | R | R | - | - |
| `step_id`, `intent_id` | - | - | R, null | R, R | - | - |
| `items` (at most 12 `{item, status, evidence_sha256}`) | - | - | - | - | R | - |
| `protection` (classic, effective-rules and known-ruleset reads with outcomes and RM-04 notes) | - | - | - | - | - | R |
| `session_id`, `epoch` | - | - | R | R | - | - |

**`results_sha256` (canonical digest).** It is the SHA-256 of the canonical JSON array (sorted
ascending, compact, ASCII) of `rm.digest(r)` for every retained verified RM-02 `ControlResult`
`r`: **exactly the construction of `ComplianceReport.result_digests`** (`tuple(sorted(digest(r)
for r in results))`), so it binds the exact per-control result tuple, including each result's
desired and actual digests and evidence. It is defined for the controls in `controls`, no
others.

**Request context.** The requester sends the audit principal `{kind, the seven repository
identity pins, scope, controls, session_id, epoch, step_id, intent_id, expected_sha256,
request_nonce, issued_at, requester_role}`. **`issued_at` is a required typed UTC stamp** and
`requester_role` is one of `verifier`, `writer`, `operator_tool`; a context without either is
malformed. The audit principal signs an observation whose `request_context_sha256` is the
digest of exactly that context, so an observation requested for another step, session, epoch,
repository, control set, expectation, **time or requester** cannot be reused.

**Verification by a consumer (read-only and idempotent):** valid signature by an `observer`
key of the anchor-authoritative trust root; `kind` as expected; the `repository` identity
equals the pins (all seven fields); `scope` equals the expected scope **and `controls` equals
the expected control coverage independently** (a matching scope never implies coverage);
`complete`, `identity_complete` are true and `inspection.stop_present` is false wherever
completeness is required; `request_context_sha256` equals the recomputed context digest,
`request_issued_at` equals the context's `issued_at`, and `requester_role` equals the role
that the use allows (a `snapshot` is requested by the `verifier` or the `operator_tool`; a
`g3` or `readafter` by the `writer`); `request_issued_at <= observed_at <=` the consumer's
trusted time. **A consumer that is not the anchor never consumes a nonce**, so the verifier,
the gate and custody can each verify the same valid observation without rejecting it as a
replay.

**Nonce consumption happens exactly once, at the anchor.** The anchor consumes an
`observation_id` and its `request_nonce` when it accepts the **journal event or issuance that
cites the observation** (`SESSION_OPENED` for the `snapshot`; `STEP_INTENT` for `g3`;
`STEP_OUTCOME` for `readafter`; `BINDING_ACCEPTED` and `OBSERVATION_RECORDED` for theirs). A
second citation of the same `observation_id` or nonce is `observation_replayed`. The
provenance `provider_read` is **derived** from a valid observer signature over a record whose
`requests_sha256` is within the RM-04 vocabulary; `operator_reported` and `synthetic_fixture`
are never upgraded. The audit principal is trusted to report what the provider returned; a
compromised audit principal can forge observations that every consumer accepts (L-09).

#### 4.9.1 The V10 comparisons, against the existing RM-05 and RM-02 APIs

The verifier compares the signed `snapshot` observation with the plan and with the **retained,
verified** evidence bundle (the `ActualState` bytes, the per-control `ControlResult` tuple and
the `InspectionBinding` metadata). Every right-hand reference below is an **existing** field
or function (the accepted planner blob `d8fcd7ca3b4d6a6194cb6ce39ab597b1b3e1fac3` and the
accepted RM-02 module); nothing here assumes a field that RM-05 does not have.

| Signed field | Compared with | Existing API |
| --- | --- | --- |
| `repository` (seven identity fields) | the plan's target pins and the retained `ActualState` | `Plan.target`, `ActualState.repository` |
| `actual_sha256` | the plan's snapshot digest **and** the RM-02 digest of the retained `ActualState` bytes | `SnapshotBinding.actual_sha256`, `rm.digest` |
| `results_sha256` | the **canonical results-array digest** recomputed from the retained `ControlResult` tuple (the SHA-256 of the sorted array of `rm.digest(r)`); **it is not a field of any RM-05 record and is never compared with `SnapshotBinding.report_sha256`** | `ControlResult`, `rm.digest` |
| `report_sha256` (optional) | the digest of the **independently rebuilt** `ComplianceReport` (`rm.digest(build_compliance(...))`), compared with `SnapshotBinding.report_sha256`; present in the observation **iff** that field is not null, and absent otherwise | `ComplianceReport`, `SnapshotBinding.report_sha256` |
| `controls` (coverage) | **exactly** the controls of `ActualState.scope`, of the plan's dispositions and of the retained results (no more, no fewer), as `Control` members, **independently of `scope`** | `ActualState.scope`, `Plan.dispositions`, `ControlResult.control` |
| `identity_complete`, `complete` | the plan's recorded booleans | `SnapshotBinding.identity_complete`, `SnapshotBinding.complete` |
| `inspection.outcome`, `inspection.calls`, `inspection.note_codes`, `inspection.credential_class`, `inspection.stop_present` | the plan's recorded inspection metadata; **`outcome` must be `inspection` and `stop_present` must be false** | `InspectionBinding.outcome`, `InspectionBinding.calls`, `InspectionBinding.note_codes`, `InspectionBinding.credential_class`, `InspectionBinding.stop_present` |
| `observed_at` | the plan's recorded observation time | `SnapshotBinding.observed_at` |
| the overall result | recomputed from the retained desired state, `ActualState` and results | `rm.summarize`, `SnapshotBinding.overall` |
| `scope` | the **administrative scope tokens** of the pins; **a separate comparison from `controls`** (the two sets are different kinds of value: tokens versus `Control` members) | `ExistingPins.admin_scope` |
| `request_context_sha256`, `request_issued_at`, `requester_role`, `request_nonce` | the **injected** expected request context: its digest, its typed issuance time, the role that the use allows (a `snapshot` is requested by `verifier` or `operator_tool`, never by `writer`) and its nonce | the request context of 4.9 (no RM-05 field) |
| time | `request_issued_at <= observed_at <= the consumer's injected trusted time` | `SnapshotBinding.observed_at` |

A failure of any row is `evidence_incomplete` (a missing or incomplete part) or
`provenance_untrusted` (a signature or key failure). Substituting, adding or removing a
control in `controls`, or changing `scope` alone, therefore fails a different row.

### 4.10 Minimal closed signed payloads relied on by the current protocol

Only the records that the protocol actually relies on are defined here. They use the
canonical encoding of section 4.3, reject unknown fields, carry no credential, token, header
or body, and are signed under the purpose and role named. **No signature profile is selected
and no cryptography is implemented here (B-02 stays blocked).**

**`AP-RM-VERIFIED-FACTS/1`** (purpose `verifier_facts`, role `verifier`, at most 8 KiB), the
facts that `OpenSession`, the gate and custody rely on:

| Field | Binding |
| --- | --- |
| `schema`, `facts_id` (`<id32>`), `issued_at` (the verifier clock), `verify_rules` | identity and **time** of the verification; `verify_rules` const `AP-RM-VERIFY/1` |
| `approval_id`, `approval_sha256`, `plan_sha256`, `environment` | the approval and plan verified (**context**); the environment the verification ran for |
| `repository` (seven identity fields), `audience` (a trust-root entry) | **identity** and audience |
| `approved_steps` (at most 40 `{step_id, control, op_id, before, after, depends_on}`, typed values) and `approved_steps_sha256` | the exact values the gate and the anchor recompute request digests from |
| `trust_root` `{sha256, generation}`, `revocation` `{sha256, generation}` | the authoritative generations the verification used |
| `snapshot_observation_sha256`, `designation_sha256` (nullable), `activation_sha256` (nullable) | the evidence the verification relied on |
| `expires_at` | the **window** bound: no window may end after it |

**`AP-RM-GATE-REPORT/1`** (purpose `gate_report`, role `gate`, at most 4 KiB), the report that
`DISPATCH_REPORT` and `CONFIRMED` rely on:

| Field | Binding |
| --- | --- |
| `schema`, `report_id` (`<id32>`) | identity |
| `issue_sha256`, `session_id`, `epoch`, `intent_id`, `request_sha256`, `gate_nonce` | the exact **context and window**: the dispatch issuance this report answers, echoing the gate's own nonce |
| `started` (bool), `send_started_at` (realtime stamp, null iff `started` is false), `completed_at` | the **times** |
| `boot_elapsed_ms`, `real_elapsed_ms` | the clock-agreement evidence of X5 |
| `result` | `RESPONSE_2XX`, `RESPONSE_OTHER`, `TIMEOUT`, `TRANSPORT_ERROR` or `REFUSED_AT_GATE` |
| `http_status` (R iff `RESPONSE_*`), `response_sha256` (R iff `RESPONSE_*`, a digest of the bounded response bytes retained outside the journal), `refusal` (R iff `REFUSED_AT_GATE`, a closed code) | the **result** |

**`AP-RM-CUSTODY-REPORT/1`** (purpose `custody_report`, role `custody`, at most 4 KiB), the
report that `CRED_MINT_OUTCOME` and `CRED_REVOKE_OUTCOME` rely on:

| Field | Binding |
| --- | --- |
| `schema`, `report_id` (`<id32>`), `kind` (`MINT`, `REVOKE`) | identity |
| `issue_sha256`, `session_id`, `epoch`, `credential_intent_id`, `custody_nonce` | the exact **context and window**: the mint or revoke issuance this report answers |
| `app` `{app_id, installation_id}`, `permissions_sha256` | the **identity** and the permission set actually requested, which the verifier-signed intent must equal |
| `started`, `provider_call_started_at`, `completed_at`, `boot_elapsed_ms`, `real_elapsed_ms` | the **times** and clock agreement |
| `result` | `MINTED`, `REVOKED` or `REFUSED_AT_CUSTODY` (a timeout or transport error produces **no** custody report: the mint or revoke is unknown by absence) |
| `lease_label` and `token_expires_at` (both R iff `MINTED`; the expiry is provider-reported), `refusal` (R iff `REFUSED_AT_CUSTODY`) | the **result** |

The anchor's own records are the issuance `AP-RM-ISSUE/1` and the acknowledgement
`AP-RM-ACK/1` of section 9.4.1. The consumers verify these records by key role and by the
echoed context before they cite them in a journal event.

## 5. Separating approval, credential acquisition, effect authorization, consumption and dispatch

### 5.1 The five grants

| Grant | Produced by | Establishes | Does **not** establish | Lifetime |
| --- | --- | --- | --- | --- |
| **G1 plan approval** | Operator signature, verified by V1..V13 | An authenticated operator decision about exact plan bytes, exact step values and the exact exclusions | Fresh observation, a credential, permission to send any request | Until `expires_at`, revocation, or the run's end; one run |
| **G2 credential acquisition** | The **anchor**, at the moment of the mint (`BeginMint`), for the verifier-signed credential intent that the anchor stored at `OpenSession` | A **current, atomically consumed** mint window `[t0, t1]` for exactly this intent, session and epoch (section 8.3) | That a token exists, is narrow enough, or may be used | The window; the intent is consumed once |
| **G3 effect authorization** | Writer, immediately before one step, from a signed fresh observation; the **anchor re-verifies the step-specific part** when it accepts `STEP_INTENT` (signature, request context, identity equal to the pins, completeness, and that the step's control shows the approved `before` value) | The observed world matched the approved step at the observation time: pins, dependencies, before value, no unrelated drift. The unrelated-drift comparison itself is made by the writer from the signed observation and is **not** independently recomputed by the anchor (L-08) | A durable commitment | One step, seconds |
| **G4 intent consumption** | `STEP_INTENT` journaled, then acknowledged by the anchor | A durable, anchored, one-use commitment to attempt **this** step; the attempt is consumed even if nothing is ever sent | **Any dispatch authority** | Permanent |
| **G5 dispatch authorization** | The **anchor**, at dispatch time (`BeginDispatch`) | A bounded window `[t0, t1]` for one request built from the closed catalog, current at the moment it is issued (section 8.3) | That the request was sent, arrived, was applied, was applied once, or by whom | The window; then the repository is **HELD** if the step does not end `CONFIRMED` |

G2 and G5 use **the same mechanism**: a current, anchor-issued, durably recorded window that
the executing principal (custody, gate) must obtain immediately before the effect and must
honor with its own pre-request monotonic deadline. A historical acknowledgement is never
authorization. A writer that paused after G4 holds no authority (section 10.2, CW3).

### 5.2 State dimensions

The state of a run is **six independent dimensions**. The anchor holds the authoritative
copy of every dimension except the writer's local process state.

**Approval (anchor, keyed by `approval_id` and `approval_sha256`):**

| State | Entered by | Allowed next |
| --- | --- | --- |
| `PRESENTED`, `VERIFIED` | (not recorded) the verifier's work | `BOUND`, `REFUSED` |
| `BOUND` | `OpenSession` succeeds; both identifiers enter the used-approval index | `RUN_COMPLETE`, `STOPPED`, `EXPIRED`, `REVOKED` |
| `RUN_COMPLETE` | `SESSION_CLOSED` with the terminal predicate of section 5.3 | none |
| `STOPPED`, `EXPIRED`, `REVOKED`, `REFUSED` | a stop condition, expiry or revocation observed by the anchor, or a failed V-check | none; **the approval is spent** and never resumed (INV-A10) |

**Session (anchor-held; the writer's `POISONED` is process-local and not durable):**

| State | Meaning | Allowed next |
| --- | --- | --- |
| `OPEN` | issued by `OpenSession`; the anchor accepts writer events and issues windows | `STOPPED`: by the writer's `SESSION_STOPPED`, by an authorized `FREEZE_SESSION`, or **by the anchor itself, atomically at the acknowledgement of an uncertain or refused outcome (a `STEP_OUTCOME` of `UNKNOWN` or `MISMATCH`, a refused mint, a refused revoke), with no cooperation from the writer**; `CLOSED` (normal predicate) |
| `STOPPED` | no new issuance, no new intent; epoch advanced when stopped by freeze | `CLOSED` (signed `CLOSE_SESSION` or `ACCEPT_UNRESOLVED_AND_CLOSE`) |
| `CLOSED` | terminal | none |

**Credential (per `credential_intent_id`):**

| State | Entered by | Allowed next |
| --- | --- | --- |
| `NONE` | the intent stored at `OpenSession` | `MINT_WINDOW` |
| `MINT_WINDOW` | `BeginMint` issued (mirror event `CRED_MINT_WINDOW`) | `MINTED`, `REFUSED`; **without a custody-signed report it stays `MINT_WINDOW`, which means mint outcome unknown** |
| `MINTED` | `CRED_MINT_OUTCOME` with a custody-signed `MINTED` report | `REVOKE_WINDOW` |
| `REFUSED` | `CRED_MINT_OUTCOME` with a custody-signed refusal (no provider call) | none |
| `REVOKE_WINDOW` | `BeginRevoke` issued (mirror `CRED_REVOKE_WINDOW`) | `REVOKED`; without a signed report it stays `REVOKE_WINDOW` = revoke outcome unknown |
| `REVOKED` | `CRED_REVOKE_OUTCOME` with a custody-signed `REVOKED` report | none |

No state "unknown" is ever written: **unknown is the absence of a signed report** for an
issued window, and it is derived, never fabricated (section 9.4).

**Step (per approved `step_id`):**

| State | Entered by | Allowed next |
| --- | --- | --- |
| `APPROVED` | in the verified approval; stored at `OpenSession` | `INTENT_ANCHORED` once dependencies are `CONFIRMED` |
| `INTENT_ANCHORED` | `STEP_INTENT` journaled **and acknowledged** | `WINDOW_OPEN`, `CANCELLED` |
| `WINDOW_OPEN` | `BeginDispatch` issued (mirror `DISPATCH_WINDOW`) | `REPORTED`, `CONFIRMED`, `MISMATCH`, `UNKNOWN` |
| `REPORTED` | `DISPATCH_REPORT` with a gate-signed report | `CONFIRMED`, `MISMATCH`, `UNKNOWN` |
| `CONFIRMED` | `STEP_OUTCOME(CONFIRMED)`: gate report `RESPONSE_2XX` and a valid signed read-after equal to the expected state | none |
| `MISMATCH` | `STEP_OUTCOME(MISMATCH)` | none |
| `UNKNOWN` | **recorded**: a `STEP_OUTCOME(UNKNOWN)` event (the anchor stops the session at its acknowledgement); **derived**: a window with no outcome event, which keeps the step in flight (see below) | none |
| `CANCELLED` | recovery `CANCEL_UNDISPATCHED_INTENT` (no window ever issued), or the normalization of an unacknowledged `STEP_INTENT` under `FREEZE_SESSION` or `NORMALIZE_JOURNAL` | none |

**Two kinds of unknown, and why no effect can slip between them.** A *recorded* unknown is a
`STEP_OUTCOME(UNKNOWN)` event: the anchor accepts it and, **in the same acknowledgement,**
stops the session and evaluates the hold, so the next `STEP_INTENT`, `Begin*` or window is
refused (`session_not_open`, `fence_lost`) whether the step is independent of the unknown step
or depends on it, and whether the next effect is a step, a mint or a revoke. A *derived*
unknown is a window with no report or outcome event (a crashed or silent executor): the step
stays `WINDOW_OPEN` or `REPORTED`, which is **in flight**, and the anchor refuses every
`STEP_INTENT` and `BeginRevoke` while any step is in flight and `BeginMint` while the
credential is not `NONE`; nothing depends on a timer or on the writer later appending
`SESSION_STOPPED`. In both cases the only way forward is the recovery of section 10.5.

**Repository hold (anchor):** `FREE` or `HELD(reason)`. A repository becomes `HELD` when a
session stops or closes while any step is `WINDOW_OPEN`, `REPORTED`, `MISMATCH` or `UNKNOWN`,
or any credential is `MINT_WINDOW`, `MINTED` (not revoked) or `REVOKE_WINDOW`. While `HELD`
the anchor refuses `OpenSession`, `BeginMint`, `BeginDispatch` and `BeginRevoke` for the
repository (`repository_held`). **No finite wait releases a hold.** The only release is the
incident gate `ACCEPT_UNRESOLVED_AND_CLOSE`, which is **BLOCKED** (B-12). A hold is never
created by a step that was cancelled before a window was issued.

**Journal and anchor relation (section 9.6)** is the sixth dimension: `S0`..`S3`.

### 5.3 Valid terminal predicate

A session may be `CLOSED` with the approval `RUN_COMPLETE` **iff all** of: every approved
step is `CONFIRMED`; the credential is `REVOKED`; no pending issuance exists; the journal and
the anchor are in `S0`; and the repository is not `HELD`. Any other end is `STOPPED`, then
`CLOSED` only by a signed recovery with `terminal_ok` false.

### 5.4 Concurrency, revocation, rotation, replay and substitution

| Case | Handling (PROPOSED) |
| --- | --- |
| Concurrent runs, same repository | The anchor holds one session and at most one in-flight intent and one open window per repository and refuses a second (`concurrent_effect`); a writer-local lock is advisory only (F-10, F-11) |
| Concurrent runs, different repositories | Allowed only with separate sessions; one effect in flight per repository; no queue |
| Revocation observed mid-run | Evaluated by the anchor at each `Begin*`; an issued window is **not** recalled, and **no exposure bound is claimed** (section 8.3, A-CLK3) |
| Trust-root rotation mid-run | The anchor's authoritative generation changes; the next `Begin*` fails `trust_root_mismatch` and the run stops |
| Replay of a signed envelope | V7 `approval_replayed` using the anchor index; also `continuity_mismatch` after any intervening event |
| Approval substitution (valid signature, other plan, repository, step set, values or policy) | V8, V9, V4: each bound field is compared to the full-context rebuild, never trusted |
| Stale evidence | An approval over a plan derived from an older snapshot is allowed only if the effect-time reread passes; otherwise `unrelated_drift` or `pin_mismatch` stops it |
| Clock failure | `clock_untrusted` at every `Begin*`; never proceeds on an unreadable or regressed clock |
| Self-signed or caller-chosen trust root | Refused: the root is loaded from the root-managed path **and** must equal the anchor's authoritative digest |

## 6. Principals, custody and credential delivery (U1a, U3, U2 dependencies)

### 6.1 Roles and the minimal principal matrix (PROPOSED)

All names are logical and **not** provisioned UIDs. Concrete IDs, paths and units stay
PROPOSED/BLOCKED and need a CP-01 amendment review and a host runbook that this document
does not write.

| Role | OS principal (proposed) | Holds | May do | Must never |
| --- | --- | --- | --- | --- |
| Human operator | not a host UID; a workstation and signing keys | `plan_approver`, `recovery_authorizer`, `revoker`, `trust_admin` private keys | author and sign approvals, designations, activations, commit decisions, CI attestations, recovery and revocation records; register any GitHub App; provision the trust root | have a private key placed on any RM host or model-accessible host |
| Audit | `ap-rm-audit` | read-only credential; the `observer` signing key | RM-04 bounded GETs to a pinned repository; emit signed observations | write to GitHub; hold a write token; hold any other role's key |
| Approval verifier | `ap-rm-verify` | public trust root; the `verifier` signing key | pure verification V1..V13 and full-context plan rebuild; sign credential intents | network access; any provider credential; write the trust root or store |
| Administrative writer | `ap-rm-writer` | **no credential of any kind**; its own journal files | orchestrate a run, evaluate G3, own and append the journal, ask the gate to dispatch, send the signed approval facts | hold a signing key, an App key or a token; reach GitHub; accept a request from a worker, Publisher, CP runtime or model |
| Credential custody | `ap-rm-cred` | the App private key (C2) or the operator-provisioned credential (C1); the `custody` signing key | mint a narrowed token **only** against a verifier-signed credential intent **and** a current mint window that it obtains from the anchor itself immediately before the provider call; hand the token to the gate; revoke it under a revoke window; sign custody reports | see plans or evidence; reach GitHub except the token endpoints; serve any caller but the writer; mint on a historical acknowledgement, a digest or a peer UID; expose a general mint endpoint |
| Dispatch gate | `ap-rm-gate` | the minted token in memory; the `gate` signing key | build **the** request from the closed catalog, obtain a dispatch window from the anchor, send exactly one request, report the transport result | hold a signing key for any other role; send without a window; send a request not derivable from a catalog entry; follow redirects, use a proxy or reuse a connection across steps |
| Independent anchor | `ap-rm-anchor` | anchor ledger, fencing epoch, monotonic time, trust-root and revocation digests, used-approval and nonce indexes; the `anchor` signing key | validate and acknowledge advances, issue dispatch windows, hold quiescence | share a UID, filesystem or backup with the writer; derive its value from the journal; accept an unsigned report |
| Output | `ap-rm-out` (optional, later) | none | receive a redacted final result | receive credentials, journal handles or raw responses |

**Minimal viable set for a disposable-repository MVP:** audit, verifier, writer, **gate**,
anchor, with the interim credential C1 delivered by the operator **to the gate** (no
`ap-rm-cred`), and the anchor on a separate UID on the same VM plus K1. This is explicitly
weaker (limits L-03, L-04). **Without a separate gate holding the token and a separate
anchor, the dispatch exclusion of section 8.3 cannot be established, and every write
operation stays BLOCKED**: a writer that holds a usable token and checks an epoch locally
is exactly the counterexample of CW3. A managed (non-disposable) repository needs the full
set and K3.

**Hard separations (CP-01 and ADR 012 section 6, EXISTING):** none of these principals is
`ap-admission`, `ap-custody`, `ap-signer` or the Publisher/worker identity; none shares a
credential, App key, journal, socket or state directory with them; the Orchestrator,
Scheduler, Worker Manager, admission, custody and signer code never import RM modules
(ADR 012 section 11); package lifecycle never creates, adopts, repairs or deletes any RM
credential, plan, journal, anchor or enrollment record. **The writer, verifier and audit
principals have no network route to the provider write endpoints; the gate is the only
principal whose egress reaches them** (P09).

### 6.2 Data-flow matrix (PROPOSED)

| Flow | Payload | Authentication | Denied reverse or alternate path |
| --- | --- | --- | --- |
| operator -> verifier | approval envelope (a file placed by the operator) | signature V2 | any path from the writer, gate or a model host into an operator key |
| verifier -> writer | verified-approval facts (digests, step list, scopes, expiry, generations), signed by the `verifier` key | fixed AF_UNIX with SO_PEERCRED pin on both ends **and** the verifier signature | writer-initiated approval or trust-root edits |
| verifier -> gate, anchor | the same verified-approval facts (the approved steps with their **typed values**, the catalog digest, the epoch), signed by the `verifier` key | fixed AF_UNIX, SO_PEERCRED pin **and** the verifier signature | the writer relaying or editing them: the gate and the anchor accept only the verifier-signed copy, so a writer-supplied value that differs is refused |
| writer -> verifier | a request to sign a credential intent for a named session and epoch | same | caller-chosen scope: the intent is derived by the verifier from the verified approval only |
| writer -> anchor | `OpenSession` (the verifier-signed facts and credential intent) and `Advance` (one journal event with the expected previous head) | fixed AF_UNIX, SO_PEERCRED | the anchor deriving its value from a writer-supplied head alone |
| writer -> cred | the verifier-signed credential intent, as a **conduit only** | custody validates the verifier signature and re-derives the permission set (section 6.3); the peer UID is routing only | any other caller; a bare digest and session ID; a writer-relayed acknowledgement of any kind |
| cred -> anchor | `BeginMint`, `BeginRevoke` with a custody-chosen nonce | fixed AF_UNIX, SO_PEERCRED plus the `custody` signature | the writer speaking for custody |
| cred -> gate | the token, once, in memory | fixed AF_UNIX, SO_PEERCRED pin | persistence, logging, argv, env, any other process; **never the writer** |
| writer -> gate | a dispatch request `{intent_id, epoch, descriptor}` | fixed AF_UNIX, SO_PEERCRED | any raw URL, method, header or body |
| gate -> anchor | `BeginDispatch` with a gate-chosen nonce | fixed AF_UNIX, SO_PEERCRED plus the `gate` signature | the writer speaking for the gate |
| gate -> GitHub | the closed requests of section 7 | TLS to one numeric peer, fixed Host/SNI/CA, no redirect, proxy or DNS fallback, bounded deadline | any generic request path |
| audit -> GitHub | RM-04 GETs | read-only credential | writes |
| audit -> writer, verifier, anchor | signed observations as data | observer signature (section 4.9) | any consumer trusting a caller-chosen digest or provenance label |

No general IPC, no shared socket directory that a worker can reach, no abstract sockets, no
`SCM_RIGHTS`, and no credential-bearing inherited FDs, argv, environment or core dumps
(CP-01, EXISTING). SO_PEERCRED authenticates **a peer process**; it never authenticates that
peer's *authority* to mint, dispatch or observe. Authority is always a signature or an
anchor-issued window over a closed record. Bounded authenticated IPC is used only where a
role boundary requires it.

### 6.3 Credential alternatives (U3, WD-05) and mint authorization

| Option | Description | Strengths | Weaknesses | Verdict |
| --- | --- | --- | --- | --- |
| C1 operator-controlled short-lived fine-grained token per repository | Operator creates a token scoped to one repository with a short expiry and places it in a root-owned credential file read once **by the gate** | No new App; per-repository scope documented; operator controls lifetime | Acts as the operator's identity; no automatic revocation; scope precision unproven; operator handles a secret | Interim only, disposable repositories (PROPOSED) |
| **C2 dedicated administrative GitHub App** | A separately registered App (never the Publisher or worker Apps) installed on selected repositories; `ap-rm-cred` mints an installation token narrowed to one repository and a permission subset per approved run | Per-repository narrowing and short lifetime are documented provider capabilities (ASSUMPTION WT-21); distinct actor identity; revocable | App registration is a manual operator step (ADR 012 non-goal "GitHub App factory"); key custody and a signer principal modeled on AP-AS but separate | **Recommended steady state** (PROPOSED) |
| C3 owner-level bootstrap identity | Account or organization credential used only to create a repository | Needed only if RM creates repositories | Broad by nature; creation is BLOCKED and CR-B avoids it | Not used in the MVP (section 11) |
| C4 interactive per-step credential entry | Operator types a token for each step | No stored secret | Secret in terminal, shell history and argv risk | Rejected |
| C5 ambient `gh` or other login | Reuse an existing login on the host | Convenient | Inherits an unrelated identity and scope; forbidden by ADR 012 and AGENTS.md | Rejected |

**Mint authorization (`AP-RM-CREDENTIAL-INTENT/1`, PROPOSED, purpose `credential_intent`,
signed by the `verifier`).** Custody never infers authorization from a writer-supplied
digest, a session identifier, a historical acknowledgement or a peer identity. The intent
carries the **static, independently verified facts** and is stored by the anchor at
`OpenSession`; the **current** authorization is a separate window issued by the anchor at
the moment of the mint. Closed fields, at most 4 KiB: `schema`, `credential_intent_id`
(`<id32>`), `approval_id`, `approval_sha256`, `plan_sha256`, `repository`
`{owner_id, repository_id, full_name}`, `app` `{app_id, installation_id,
registration_owner_id}`, `op_classes` (at most 6 catalog operation IDs, equal to those of
the approved steps), `permissions` (at most 8 `{name, level}` entries, the **derived**
set), `catalog_sha256` (the digest of the closed catalog), `activation_sha256`,
`approval_expires_at`, `repository_ids` (exactly one), `audience` `{gate_principal,
host_id}`, `not_after` (not later than `approval_expires_at`), `nonce` (`<id32>`).

Custody holds **its own copy of the closed catalog**, including the fixed mapping from each
operation class to its permission set, so it can verify the derivation rather than trust it.
Custody exposes exactly one operation (mint for one credential intent); there is **no
general mint endpoint**. It refuses with a closed reason unless all of the following hold:

| # | Check | Reason |
| --- | --- | --- |
| CV1 | the verifier signature and key role are valid and the trust-root generation equals the anchor's (routing: the caller is the writer) | `credential_intent_invalid` |
| CV2 | `catalog_sha256` equals custody's own catalog digest, and `permissions` **equals the set that custody itself derives from `op_classes`** (exact set equality, nothing broader); `repository_ids` is exactly the pinned repository | `credential_scope_excess` |
| CV3 | `repository`, `app` and the installation equal custody's own root-managed pins, never the request's | `pin_mismatch` |
| CV4 | `audience` is the gate | `credential_peer_mismatch` |
| CV5 | custody records a local monotonic mark `m0`, then calls `BeginMint(credential_intent_id, custody_nonce)` **itself**; the anchor's signed mint window must echo the intent, `custody_nonce`, session and epoch and satisfy `t1 <= not_after` | `credential_intent_unanchored`, `fence_lost` |
| CV6 | the provider call must **start** before `m0 + D` and complete before `m0 + D + T_req`; otherwise custody refuses and signs a refusal report (section 8.3) | `credential_window_elapsed` |
| CV7 | the intent is **consumed once, atomically, by the anchor at `BeginMint`**; a second `BeginMint` for the same intent is refused | `credential_intent_consumed` |
| CV8 | the token is delivered only to the gate over the fixed channel; never to the writer | n/a (structural) |

What the anchor checks at `BeginMint` (current facts, not historical ones): the session is
`OPEN` and the epoch is current; the approval is unexpired for the whole window and not
revoked by the **current** revocation digest; the activation and designation records are not
revoked; the trust-root generation is unchanged; the repository is not `HELD`; no other
window or pending issuance exists; the intent is unconsumed. This resolves the paused-custody
case: custody that paused after CV1 to CV4 and resumes much later obtains its window only
at that later time, or is refused.

Minting and revoking are **separate bounded effects**, each with its own anchor-issued window,
journal events, derived uncertain-outcome state and the repository hold of section 5.2
(sections 8.3, 9.4, 10.4).

### 6.4 Provider permission granularity versus application confinement (WD-06, WD-19)

Two different things must not be conflated.

- **Provider permission granularity** is what the credential can do as far as the provider
  can tell. It is a property of the provider's permission model and of the token class.
- **Application confinement** is what RM code, the dispatch gate, process isolation, the
  anchor and the journal allow the credential to do. It is a property of this contract's
  implementation.

Per-repository token narrowing (WT-21) limits **which repository** a token reaches. It does
not limit **which operation** the provider accepts. The provider names permission classes
(for example `administration`), not the individual operations of section 7. The permission
classes that RM-03 documents for the write endpoints are `administration:write`, with
`contents:write` for merge-related settings and `contents:write*`/`workflows:write*` for
file delivery (F-14). Whether a token holding `administration:write` can also perform
destructive repository administration (deletion, transfer, visibility change, access
grants, branch-protection removal; RM-03 section 8 lists the corresponding endpoints
without stating their permissions) is an **ASSUMPTION that this contract makes
conservatively**: until WT-24 shows otherwise, a token that can perform any operation of
section 7 can perform them.

| Operation class (section 7) | Documented permission class (RM-03) | Per-repository narrowing | Per-operation provider enforcement | Application confinement that remains | Eligibility |
| --- | --- | --- | --- | --- | --- |
| repository settings (controls 1 to 5) | `administration:write` (+`contents:write` for merge fields) | ASSUMPTION WT-21 | **None documented** | closed catalog in the gate; one request per window; no `DELETE`, transfer or visibility request is constructible | **BLOCKED** until WD-19 |
| Actions permissions (controls 6 to 8) | `administration:write` | ASSUMPTION WT-21 | **None documented** | same | **BLOCKED** until WD-19 and WT-22, WT-23 |
| branch protection / rulesets (controls 9 to 16) | `administration:write` | ASSUMPTION WT-21 | **None documented** | same, plus WD-08 | **BLOCKED** (WD-08) |
| initial commit (not automated) | `contents:write*`, `workflows:write*` (repository-wide, not branch-scoped, CP-02) | n/a | n/a | the operator performs it manually (WD-12) | **MANUAL** |
| creation (BLOCKED) | owner-level `repository_creation:write*`, `administration:write*` | n/a | n/a | n/a | **BLOCKED** (WD-11) |
| audit reads | `metadata:read`, `administration:read`; the check-run credential class is UNVERIFIED | partly | partly | separate read principal | read-only |

**Residual authority.** A compromise of the gate (the only holder of the token) is a
compromise of **every operation the token's permission class allows at the provider**, not
only the catalog. A compromise of custody under C2 exposes the App private key, which can
mint tokens for every installation of that App with every permission it holds, so the App's
installation set and permission set are themselves part of the risk the operator accepts.
Application confinement limits what a *correct* implementation does; it is not a provider
guarantee (L-01).

**Activation requires all of:**

1. a signed `AP-RM-ACTIVATION/1` (section 4.6) per operation class, credential class and
   repository set, containing the operator's explicit acceptance of the residual authority
   above, the repository IDs and an expiry;
2. the independent confinement or provider proof it references (WT-21, WT-24 and the
   class-specific WT-20/22/23 results, produced on a disposable owner and reviewed
   independently);
3. the verified approval of section 4 naming the activation by digest (V13).

Without all three the operation is `MANUAL` or `BLOCKED` (`activation_missing`). **An
operation is not "eligible" merely by being listed**: an entry in section 7.2 means a
candidate mapping exists, not that live execution is permitted.

### 6.5 Logical custody of data (U2 dependencies; concrete paths BLOCKED)

| Store | Content | Writable by | Readable by | Integrity | Never contains |
| --- | --- | --- | --- | --- | --- |
| Public source | code, catalogs, this contract, synthetic fixtures | reviewed source workflow | anyone | Git review, human merge | real owner or repository IDs, keys, plans, denylists |
| Private operator configuration | profiles, manifests, pins, denylists, evidence bundles, designations, activations | operator only | verifier, audit (read) | operator process; hash recorded in each plan | credentials; anything writable by writer, gate, worker, Publisher or CP runtime |
| Approvals, revocations, attestations | signed envelopes | operator only | verifier | signature | private keys |
| Trust root | public keys, generation, previous digest | root/operator | verifier, writer, gate (read) | root ownership; **anchor-held authoritative digest and generation** | private keys |
| Journal | `AP-RM-JOURNAL/1` events | writer only | audit (read), operator | hash chain plus independent anchor | credentials, request or response bodies, headers |
| Anchor ledger | head, count, epoch, sessions, in-flight records, dispatch windows, used-approval and nonce indexes, high-water time, generations | anchor only | operator, writer and gate (query) | separate UID, storage and backup; K3 for managed | journal content beyond digests and bounded events |
| Credentials | App key or token | operator and custody only; the **gate** holds the minted token in memory | as designed | root-managed, never in dpkg payload | anything else |
| Outputs | redacted results | writer | operator | redaction schema | any value, path, token, raw error or header |

### 6.6 Secret handling

No key, token, JWT, header or secret appears in a plan, approval, journal, anchor, log,
diagnostic, public fixture or output. Diagnostics carry closed reason codes and
schema-defined locations only (as RM-05). The token exists only in the memory of the gate
(and custody while it is minted), zeroization is best effort (Python cannot guarantee it,
CP-01), it is disposed when the session ends, and `REVOKE_UNKNOWN` is recorded if revocation
cannot be confirmed. **The writer never holds a token** (P04). Core dumps, swap and `/proc`
cross-principal access follow the CP-01 negative-probe requirements.

### 6.7 OS-enforced isolation versus same-UID permissions versus logical records

| Property | OS-enforced (needs separate UIDs, MAC, tested) | Same-UID file mode only | Logical (a record or a check) |
| --- | --- | --- | --- |
| writer cannot read the App key or the token | yes, if `ap-rm-cred` and `ap-rm-gate` are separate UIDs | no | n/a |
| writer cannot reach the provider write endpoints | yes, by egress policy per UID (host and firewall), tested | no | n/a |
| only the gate can send writes | yes, same policy | no | the catalog and the window |
| writer cannot rewrite the trust root | yes, root-owned | no if the same UID owns it | n/a |
| worker cannot reach RM credentials or sockets | yes (CP-01 denies) | no | n/a |
| anchor survives writer compromise | only for separate UID and storage | no | n/a |
| approval binds the exact plan and values | n/a | n/a | logical (signature and digest) |
| one effect in flight and no dispatch after a lost epoch | n/a | advisory `flock` | logical plus **anchor-held window** |

A claim may only cite "OS-enforced" after the real negative probes of section 6.8.

### 6.8 Isolation evidence plan (NOT_RUN)

On a disposable VM only, with separate approval: effective UID/GID and groups for each
principal; no shared secret-bearing UID; socket directory ownership and `SO_PEERCRED` pin
checks, including a connect from the wrong UID; **the writer, verifier and audit UIDs cannot
open a connection to the provider write endpoints and the writer cannot read the gate's
memory, environment or credential**; denial of `ptrace`, `process_vm_readv` and
`/proc/<pid>/{mem,environ,fd}` across principals; no credential in argv, environment,
inherited FDs or core; verifier cannot open a network socket; gate's egress limited to the
one peer; worker cannot read any RM path or reach any RM socket; package upgrade, removal
and purge leave RM state untouched; immutable installed code and no untrusted import path
(`PYTHONPATH`, `.pth`, current directory). Mocks and unit tests are not isolation evidence.

## 7. The closed writer operation contract

### 7.1 Principles

1. A writer operation is a **semantic** closed catalog entry, not a URL, method, header or
   body. The catalog digest `op_catalog_sha256` is bound by the approval (section 4.3). The
   **gate** builds every request from a catalog entry and the approved step; the writer
   supplies values, not requests.
2. Each operation changes exactly **one control** from an observed `before` to the approved
   `after`, and nothing else. Every other observed control and identity pin must be equal
   after the effect.
3. Only `CANDIDATE_CHANGE` hardening steps map to operations (F-03). The writer never
   widens, weakens, replaces sets, deletes, transfers, renames, changes visibility, disables
   protection, merges, grants access or adopts an object it did not create.
4. **Read-before, preserve, write, read-after is not an update protocol.** A whole-object
   request that re-submits the values read earlier can silently overwrite a concurrent
   change to an unrelated field, and the read-after then shows the re-submitted values and
   looks unchanged (section 7.7). An operation is therefore supportable only if a **narrow
   update that names only the control being changed** (or a provider-conditional update) is
   demonstrated (WT-20, WT-22, WT-23, WT-27), or if an **independently enforceable
   exclusivity premise** holds. Otherwise it is `MANUAL` or `BLOCKED`
   (`operation_unsupported`).
5. Being listed in section 7.2 does **not** make an operation eligible for live execution.
   Every write operation is `BLOCKED` until the activation of section 6.4 exists.
6. Provider behavior stated below is a documented-source fact or an ASSUMPTION, never an
   invented guarantee (WT-20 to WT-34).

### 7.2 Mapping of the 19 controls (existing-repository plans)

The candidate shapes, manual reasons, scopes and stages below were **cross-checked against
the accepted RM-05 source** (`repository_planner._mutation`, `SCOPE_OF`, `STAGE_OF`), and
the validation of section 17.5 re-derives them from the source. A control the writer may
ever narrow is a *hardening* change only (F-03). `Operation and status` uses `BLOCKED
(WD-19)` for "a candidate mapping exists, activation is required" and `BLOCKED (WD-08)` for
branch-protection mechanisms.

| # | Control (RM-02) | Stage, scope | Operation and status | Candidate shape (RM-05) | Prerequisites checked at G3 | Update shape required | Otherwise (RM-05 reason) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `repo.allow_merge_commit` | 5, `baseline_settings` | `OP-REPO-SETTING-NARROW`, BLOCKED (WD-19) | `true -> false` only if another merge method is desired on **and** is a `NO_CHANGE` item observed on | the other method is still observed `true` at G3 and stays enabled after the change | narrow update naming only this field (WT-20) | `false -> true`: MANUAL `widens_permission`; `true -> false` without a staying method: MANUAL `merge_method_ordering` |
| 2 | `repo.allow_squash_merge` | 5, `baseline_settings` | `OP-REPO-SETTING-NARROW`, BLOCKED (WD-19) | `true -> false` only if another merge method is desired on **and** is a `NO_CHANGE` item observed on | the other method is still observed `true` at G3 and stays enabled after the change | narrow update naming only this field (WT-20) | `false -> true`: MANUAL `widens_permission`; `true -> false` without a staying method: MANUAL `merge_method_ordering` |
| 3 | `repo.allow_rebase_merge` | 5, `baseline_settings` | `OP-REPO-SETTING-NARROW`, BLOCKED (WD-19) | `true -> false` only if another merge method is desired on **and** is a `NO_CHANGE` item observed on | the other method is still observed `true` at G3 and stays enabled after the change | narrow update naming only this field (WT-20) | `false -> true`: MANUAL `widens_permission`; `true -> false` without a staying method: MANUAL `merge_method_ordering` |
| 4 | `repo.allow_auto_merge` | 5, `baseline_settings` | `OP-REPO-SETTING-NARROW`, BLOCKED (WD-19) | `true -> false` | none | narrow update naming only this field (WT-20) | `false -> true`: MANUAL `enables_auto_merge` |
| 5 | `repo.delete_branch_on_merge` | 5, `baseline_settings` | `OP-REPO-SETTING-NARROW`, BLOCKED (WD-19) | `true -> false` | none | narrow update naming only this field (WT-20) | `false -> true`: MANUAL `branch_deletion_behavior` |
| 6 | `actions.allowed_actions` | 5, `actions_permissions` | `OP-ACTIONS-POLICY-NARROW`, BLOCKED (WD-19, WT-22) | `all -> local_only` only | policy observed `all`; `selected` is never touched | a request naming only the policy field, without re-submitting `enabled` or unrelated fields (WT-22); otherwise BLOCKED | `local_only -> all`: MANUAL `widens_permission`; anything involving `selected`: MANUAL `selected_actions_policy` |
| 7 | `actions.default_token_permissions` | 5, `actions_permissions` | `OP-WORKFLOW-PERM-NARROW`, BLOCKED (WD-19, WT-23) | `write -> read` | observed `write` | a request naming only this field; if the endpoint requires the sibling field, **BLOCKED** (lost-update risk, section 7.7) | `read -> write`: MANUAL `widens_permission` |
| 8 | `actions.can_approve_pull_requests` | 5, `actions_permissions` | `OP-WORKFLOW-PERM-NARROW`, BLOCKED (WD-19, WT-23) | `true -> false` | observed `true` | a request naming only this field; if the endpoint requires the sibling field, **BLOCKED** (section 7.7) | `false -> true`: MANUAL `widens_permission` |
| 9 | `branch_protection.require_pull_request` | 7, `branch_protection` | `OP-BRANCH-PROTECTION-NARROW`, BLOCKED (WD-08) | `false -> true` | complete classic **and** ruleset observation, no bypass ambiguity | provable narrow update or created-object ownership (7.4) | `true -> false`: MANUAL `weakens_protection` |
| 10 | `branch_protection.required_approvals` | 7, `branch_protection` | `OP-BRANCH-PROTECTION-NARROW`, BLOCKED (WD-08) | increase only (`seen < wanted`) | the pull-request requirement is **desired true** and is a `NO_CHANGE` item or an earlier approved candidate | provable narrow update or plan-named object (7.4) | decrease: MANUAL `approvals_decrease`; unmet prerequisite: MANUAL `dependency_unresolved` |
| 11 | `branch_protection.require_conversation_resolution` | 7, `branch_protection` | `OP-BRANCH-PROTECTION-NARROW`, BLOCKED (WD-08) | `false -> true` | as 9 | provable narrow update or plan-named object (7.4) | `true -> false`: MANUAL `weakens_protection` |
| 12 | `branch_protection.require_up_to_date_branch` | 7, `branch_protection` | `OP-BRANCH-PROTECTION-NARROW`, BLOCKED (WD-08) | `false -> true` | as 9 | provable narrow update or plan-named object (7.4) | `true -> false`: MANUAL `weakens_protection` |
| 13 | `branch_protection.require_linear_history` | 7, `branch_protection` | `OP-BRANCH-PROTECTION-NARROW`, BLOCKED (WD-08) | `false -> true` | as 9 | provable narrow update or plan-named object (7.4) | `true -> false`: MANUAL `weakens_protection` |
| 14 | `branch_protection.allow_force_pushes` | 7, `branch_protection` | `OP-BRANCH-PROTECTION-NARROW`, BLOCKED (WD-08) | `true -> false` | as 9 | provable narrow update or plan-named object (7.4) | `false -> true`: MANUAL `weakens_protection` |
| 15 | `branch_protection.allow_deletions` | 7, `branch_protection` | `OP-BRANCH-PROTECTION-NARROW`, BLOCKED (WD-08) | `true -> false` | as 9 | provable narrow update or plan-named object (7.4) | `false -> true`: MANUAL `weakens_protection` |
| 16 | `branch_protection.required_checks` | 9, `required_checks` | `OP-REQUIRED-CHECKS-ADD`, BLOCKED (WD-08, B-08) | additions only: the seen pins are a subset of the wanted pins | gate CI-1 holds for the exact current tip revision (section 11.6) | provable narrow update or plan-named object (7.4) | removal or replacement: MANUAL `check_pin_replacement` |
| 17 | `observe.collaborator_count` | 5, `audit_read` | none (observation only) | never a step | n/a | n/a | RM-05 `OBSERVATION_ONLY` |
| 18 | `observe.installed_app_count` | 5, `audit_read` | none (observation only) | never a step; always `UNVERIFIED` (F-08) | n/a | n/a | RM-05 `OBSERVATION_ONLY`; blocker WD-14 |
| 19 | `observe.deploy_key_count` | 5, `audit_read` | none (observation only) | never a step | n/a | n/a | RM-05 `OBSERVATION_ONLY` |

### 7.3 Mapping of RM-05 dispositions to the writer

| RM-05 disposition | Plan artifact | Writer action | Reason code if an approval nevertheless names it |
| --- | --- | --- | --- |
| `NO_CHANGE` | no step | none; included in the revalidation baseline | `step_not_approved` |
| `CANDIDATE_CHANGE` | `SET_CONTROL` step, `CANDIDATE` | eligible only if the operation's activation exists (section 6.4), the approval names the step, G3 and G4 complete and G5 is granted at dispatch time | `operation_unsupported` if the op is unsupported |
| `MANUAL` | no step | never; listed in the operator report with the RM-05 reason | `step_not_approved` |
| `BLOCKED_SCOPE` | no step | never; scope token missing in the pins | `scope_missing` |
| `BLOCKED_PLAN` | no step | never; plan-wide gate | `evidence_incomplete` |
| `OBSERVATION_ONLY` | no step | never; observation only | `step_not_approved` |
| `PENDING_CREATION` | symbolic `BLOCKED` stage | never | `creation_blocked` |

### 7.4 Branch protection mechanism, ownership and rulesets (WD-08)

Classic protection and rulesets are different mechanisms with an effective union; absence of
one is not absence of restriction (F-14). The writer therefore:

1. never infers an absent protection from a `404`, an unreadable `403` or an empty list
   (`classic_absence_not_established` is an RM-04 note);
2. never overwrites an unknown setting: a protection or ruleset it did not create is
   preserved, and if the effective union cannot be read completely the step is `BLOCKED`
   (`evidence_incomplete`);
3. modifies only objects that the plan **names explicitly with exact current content**; no
   object-ownership event exists in `AP-RM-JOURNAL/1` in this version, so created-object
   ownership is **not** a basis for modification (a future version needs its own reviewed
   record type, B-14); an adopted ruleset, an organization-level ruleset or a bypass-actor
   list is never modified;
4. treats whole-object replacement semantics as unsupported unless every unrelated field is
   preserved and proven (principle 4);
5. keeps bypass actors, enforce-admins and restrictions outside the RM-02 vocabulary: they
   are neither written nor claimed (RM-03 section 11).

**Recommendation (PROPOSED):** the first writer scope considered for activation is limited to
controls 1 to 8, and only after section 6.4. Branch protection and required-check
configuration are performed manually by the operator following
[github-governance.md](github-governance.md) and **verified** by the audit principal using
only the reads RM-04 supports; automation of controls 9 to 16 is considered only after WT-30
to WT-34 show a narrow or conditional update for one chosen mechanism and the exclusivity or
ownership premise of section 7.1 item 4. This keeps the unprotected-`main` window short by
operator action, not by an unproven API assumption.

### 7.5 Required-check binding and the separation of CI facts

Four facts are **separate** and none implies another: **check identity** (a check with a
pinned name and numeric App ID exists at an exact commit), **check success** (a run of the
real workflow concluded `success` at that exact commit), **requiredness** (the pair is
required by the effective protection) and **effective governance** (the effective union of
classic protection and rulesets, with bypass, enforces it). A `CHECK_IDENTITY` binding point
is satisfied only by an independent signed observation (section 4.9) binding the target
repository ID, the exact trusted commit SHA, the check name, the numeric App ID equal to the
manifest pin and status `MATCHED` (predicates of `ACCEPTANCE[check_identity]`).
**`MATCHED` proves identity only.**

The RM-05 fail-closed CI skeleton (`exit 1` in every job) exists to make an unvalidated
repository unable to merge. It cannot satisfy real validation. The pre-configuration real-CI
gate **CI-1** and the post-configuration requiredness and governance gate **CI-2** are
defined in section 11.6; `OP-REQUIRED-CHECKS-ADD` requires CI-1 for the **exact current
tip revision**, never for an ancestor, and CI-2 is verified only **after** the configuration
exists. There is no circular prerequisite: CI-1 depends on a real workflow run and a signed
attestation, not on the required-check configuration (INV-O08, INV-C10).

### 7.6 Operations that do not exist

There is no operation for: `DELETE` of anything, transfer, rename, visibility or
default-branch change, archive, collaborator or key mutation, App installation changes,
secret or variable writes, workflow dispatch, merge, review, branch or ref writes, ruleset
deletion, disabling protection, permission broadening, `OP-CREATE-REPOSITORY` (BLOCKED,
section 11) or a generic request client. A request not derivable from a catalog entry and
an approved step is not constructible (INV-O02, INV-O03).

### 7.7 Read-before-write, lost updates and remote races

A read before a write does not make the write conditional, and a read after a write cannot
prove that nothing was lost. The failure that matters most is the **lost update**:

1. G3 reads an object `O` with fields `a`, `b`.
2. An external actor changes `b` to `b'`.
3. The writer re-submits a whole-object request with `a'` (the approved change) and the
   stale `b`.
4. The read-after shows `a'` and `b`, which is exactly what the writer believes it wrote.
   The change to `b` is lost **and the read-after looks clean**.

So read-before, full-object replacement and read-after prove neither "no unrelated drift"
nor "no lost update". The contract therefore requires, for every operation, **either** (a) a
**narrow or conditional update** whose preservation of every other field is demonstrated
against the provider (the request names only the control being changed, or carries a
provider-enforced precondition; WT-20, WT-22, WT-23, WT-27, WT-34), **or** (b) an
**independently enforceable exclusivity premise** (no other principal can write the object
during the window, established by evidence the writer cannot forge). Neither (b) nor, for
now, (a) is established: the installed-App set is unobservable (F-08) and no compare-and-set
is documented (ASSUMPTION WT-27). Therefore every operation whose update shape is not
demonstrated is `MANUAL` or `BLOCKED` and stays so.

For a demonstrated narrow update, the residual **same-field** race remains: an external
change to the same control between the G3 read and the dispatch cannot be detected before
the effect, and a concurrent change that happens to equal the approved `after` value is
indistinguishable from ours (L-07, L-14). The contract shortens the window (G3, journal
commit, anchor, window, one request, read, in that order, each bounded), classifies any
read-after difference other than the one approved delta as `MISMATCH`, treats an unrelated
control that changed at read-after as `unrelated_drift`, never re-reads and re-sends, and
states the residual instead of closing it.

## 8. Transition-local revalidation, dispatch authorization and independent verification

### 8.1 G3 algorithm (before every effect)

1. The audit principal performs a **fresh, complete** RM-04 observation of the pinned
   repository for the same control set and identity pins as the plan's snapshot (no
   `audit_failure`, no `STOP`, identity complete, no contradiction, every desired control
   observed) and returns it as a **signed** `AP-RM-OBSERVATION/1` with `kind=g3` bound to the
   session, epoch and step (section 4.9). A caller-supplied digest or label is not accepted.
2. Derive the expected state: the plan's baseline with the `before -> after` deltas of every
   step already `CONFIRMED` in this session applied.
3. Compare the entire observed state with the expected state. **Planned drift** (the delta
   of an earlier approved step now visible) is expected. **Unrelated drift** (any other
   control, identity pin, visibility, default branch, owner or repository ID difference)
   stops the run: `unrelated_drift` or `pin_mismatch`.
4. The step's own control must equal its approved `before` exactly; a value already equal to
   `after` is `MISMATCH` (nothing to do; stop and report, do not "treat as done").
5. Dependencies in the approval are `CONFIRMED`; the prerequisite observations of section
   7.2 hold in the **fresh** observation, not the plan.
6. The session is `OPEN`, the credential is `MINTED`, no effect is in flight, and the
   writer's local view of expiry, revocation and clock is trusted. These local checks are
   an early refusal only; **they are repeated authoritatively by the anchor at dispatch
   time** (section 8.3) because they can change after this point.

Only then does the writer enter G4 (section 9.5). Incomplete evidence for a single
unrelated control (for example installed-App count, always `UNVERIFIED`) cannot be
"ignored" by the writer: if the plan's control set contains it, the plan was already gated
by F-04; if it does not, it is outside the revalidation set and its drift is outside the
guarantee (L-08).

### 8.2 Independent verification after the effect, and what it establishes

The write response is never evidence. After the request the **audit** principal performs a
fresh read and returns a signed `kind=readafter` observation bound to the step. The writer
may record `CONFIRMED` only if **all** of the following hold:

- the gate-signed report says the provider returned a complete `RESPONSE_2XX` for the single
  request; a non-2xx response, a timeout, a transport error or no report is never
  `CONFIRMED` (a missing report is `UNKNOWN`, whatever a later read shows);
- the control equals the approved `after` value and every other observed control and
  identity pin equals the pre-effect observation;
- the observation is complete, signed and later than the end of the response.

`CONFIRMED` is a statement about **state at the observation time**: the repository then showed
the expected state and the provider had answered the request. It is **not proof that no
provider-side processing remains outstanding** (a `2xx` can precede asynchronous processing),
so the contract makes no quiescence claim from it; later processing is detected only because
every later G3 and the final verification reread the earlier controls (section 8.3). It is
**not attribution**. That the state
was *caused* by our request rests on the exclusivity premise of section 7.7, which the
contract does not establish, so a `CONFIRMED` step records "state observed equal to
expectation" and carries the standing residual L-07. The same holds, more strongly, for any
observation made after an uncertain dispatch: **an observed `after` value establishes state,
not attribution**, and **an observed `before` value never establishes that the effect did not
and will not happen** (section 10.3). The writer cannot mark a step `CONFIRMED` on its own
authority: the confirming observation is produced by a different principal and its digest is
recorded in the `STEP_OUTCOME` event.

### 8.3 Dispatch and credential windows: the timing contract and the hold

**Defects this section removes.** (1) Fencing only journal appends does not stop a request that
bypasses the anchor. (2) A monotonic timer that starts when a signed window is *received*
lets a delayed acknowledgement outlive the window. (3) A finite operator-selected wait
(`D`, `T_req` or any "settling margin") was treated as evidence of quiescence. None of these
is acceptable, and the contract below states what it does **not** prove.

**Common mechanism (mint, dispatch, revoke).** The executing principal (custody for a mint or
a revoke, the gate for a request) obtains a **current, durably recorded window from the anchor
immediately before the effect**, then enforces its own **pre-request local monotonic
deadline**. Parameters `D` (the longest time from the executor's mark to the **start** of the
provider request) and `T_req` (the request deadline; the CP-02 per-request ceiling is the
proposed ceiling) are **enforcement limits** inside the executor. They are operator-set and
PROPOSED. They are **not** proofs about the provider or the network.

**Executor procedure (the gate is shown; custody is identical with its own nonce and limits):**

| # | Step |
| --- | --- |
| X1 | choose a random `gate_nonce`; read the monotonic boot clock `m0` and the realtime clock `r0` **before** writing the `BeginDispatch` request to the anchor |
| X2 | the anchor runs BD1..BD9 and **persists and fsyncs the issuance before replying**; its window is `[t0, t1]` with `t0` its clock at persistence and `t1 = t0 + D + T_req`; the signed reply echoes `gate_nonce`, the intent, the request digest, the epoch and the session |
| X3 | the executor verifies the signature, the echoes and `t1` |
| X4 | **the local deadline is measured from `m0`, not from receipt**: `start_by = m0 + D`. A delayed reply consumes the window instead of extending it |
| X5 | the executor starts the provider request **only if** `now_boot <= start_by` **and** `now_real <= t1` **and** the elapsed boot time since `m0` agrees with the elapsed realtime since `r0` within the tolerance `epsilon`; otherwise it sends nothing and signs a refusal report |
| X6 | it sends **exactly one** request on a fresh connection, aborts at `m0 + D + T_req`, never retries, never follows a redirect, then closes the connection |
| X7 | it signs a report (`RESPONSE_2XX`, `RESPONSE_OTHER`, `TIMEOUT`, `TRANSPORT_ERROR`, or a refusal) and returns it to the writer; a crash produces **no** report |

Because the anchor persists the window after it received the executor's request, and the
executor's mark `m0` precedes that request, the executor's deadline `m0 + D + T_req` is not
later than `t1` in true time: the **reply delay can only shorten the usable window**.

**Anchor checks at `BeginMint`, `BeginDispatch` and `BeginRevoke` (all evaluated at this time):**

| # | Check | Reason |
| --- | --- | --- |
| BD1 | the request is signed by the expected role key and names an existing object in the required state: for a dispatch, an intent in `INTENT_ANCHORED` whose `request_sha256` equals the digest recomputed from the **verifier-signed approved step values**; for a mint, the credential intent stored at `OpenSession` and unconsumed; for a revoke, a credential in `MINTED` | `step_not_approved`, `plan_context_mismatch`, `credential_intent_unanchored`, `credential_intent_consumed` |
| BD2 | the object's epoch equals the anchor's **current** epoch, the session is `OPEN`, the object is not cancelled | `fence_lost` |
| BD3 | the anchor clock is trusted and not below its high-water mark; the high-water is advanced | `clock_untrusted` |
| BD4 | the approval is unexpired **for the whole window** (`t0 + D + T_req <= expires_at`) and not revoked by the anchor's **current** revocation digest, and the named designation and activation records are not revoked | `approval_expired`, `approval_revoked` |
| BD5 | the trust-root generation is unchanged since the session opened | `trust_root_mismatch` |
| BD6 | no issuance is pending (state `S0`), and no other window is open for the repository | `anchor_stale`, `concurrent_effect` |
| BD7 | for a dispatch or a revoke: the credential is `MINTED` and its provider-reported expiry is not earlier than `t1` plus a margin | `credential_expired` |
| BD8 | the repository is not `HELD` | `repository_held` |
| BD9 | the session's environment is `synthetic`; **or** the live gates G-LIFE and G-OUT below are recorded as closed by a separately reviewed decision pinned in the trust-root policy (not possible while B-16 and B-17 are open). The activation's `lifetime_enforcement` is a **necessary** acknowledgement and is **not** sufficient. Only then does the anchor issue the signed issuance record `AP-RM-ISSUE/1` (section 9.4) | `live_gate_blocked`, `activation_missing` |

**Approval expiry, revocation and clock changes between issuance and dispatch.** A window
never extends past the approval's expiry (BD4). A revocation, a trust-root change or a clock
regression that happens **after** the window was issued **cannot recall it**, and the next
`Begin*` fails. The executor's deadline and clock-agreement check would bound the remaining
exposure to `D + T_req` **only if A-CLK3 held**, and A-CLK3 is **not established**. **This
contract therefore claims no exposure bound for a live window**, for dispatch, mint or revoke.

**Clock and transport assumptions (explicit, not proven):**

- **A-CLK1.** The gate, custody and the anchor run on one host and read the same kernel
  realtime and boot clock sources. If they do not, a separately reviewed clock bound is
  required and **dispatch stays BLOCKED**.
- **A-CLK2.** The rate error between the boot and realtime clocks over `D + T_req` is bounded
  by `epsilon`; a violation is detected by the X5 agreement check and refuses.
- **A-CLK3.** No process stop or virtual-machine pause occurs between the last check of X5
  and the kernel send for longer than the remaining window. **This cannot be proven.**
- **A-NET.** A request that left the gate may still be in transit or be processed by the
  provider after the executor gave up. **No finite bound is established.**

**No quiescence is claimed, and no finite wait unlocks anything.** The contract does **not**
define a settling interval, and a "quiescence elapsed" condition is **not** used anywhere. A
complete HTTP response is **not** proof that no provider-side processing remains
outstanding. Instead:

1. If the step reaches `CONFIRMED` (a gate-signed `RESPONSE_2XX` plus a valid signed
   read-after equal to the expected state), the **synthetic** sequence of section 14 continues
   to the next step **under the explicitly injected assumptions** of this section. Later G3
   observations re-verify the earlier controls, so a late change *could be noticed*, but a
   reread **cannot exclude a delayed change that lands after the last read**, and neither the
   `2xx` nor the matching read-after proves that no provider-side processing remains. In a
   **live** environment the follow-on effect is therefore BLOCKED by the gate **G-OUT** below.
2. If a window was issued and the step does **not** reach `CONFIRMED` (no report, a non-2xx
   or transport result, a mismatch), or a mint or revoke window has no confirming
   custody-signed report, the repository becomes **`HELD`** (section 5.2). The hold is
   released **only** by the incident gate `ACCEPT_UNRESOLVED_AND_CLOSE`, which is
   **BLOCKED** (B-12). Observations recorded meanwhile (section 10.3) are evidence and
   release nothing.
3. If **no window was ever issued** for the intent, the anchor can state that the gate had no
   authority; `CANCEL_UNDISPATCHED_INTENT` records that and creates no hold (section 10.5).

**Live gates that stay BLOCKED (and are not solved here).** Two requirements must be
independently established, or an explicit and separately reviewed architectural decision must
resolve the residual risk, before any **live** dispatch, mint, revoke or follow-on same-target
effect:

- **G-LIFE (enforceable lifetime).** The window and the credential lifetime must be enforced
  by something that survives a stall of the executor between X5 and the kernel send (A-CLK3).
  The contract defines no such mechanism and does not design another one; the gate's own code
  is **not** an enforceable bound against its own stall (B-16).
- **G-OUT (outstanding effects and exclusivity).** Something must establish that no
  provider-side processing of an earlier request remains outstanding, or that no other actor
  can change the same objects, before a follow-on effect. A `2xx`, a matching read-after and
  any later reread do not establish it (B-17).

**A signed activation does not establish either proof.** It is the operator's acceptance of a
residual risk and a prerequisite, not a substitute for the missing technical evidence. In the
`synthetic` environment the whole protocol runs on the RM-07 fakes with the clock, lifetime
and outstanding-effect behavior **injected** by the test, and that is all this contract
asserts about it.

**Dispatch (and mint, and revoke) is BLOCKED, never degraded, when** any of the following
holds: the anchor is unreachable or stale; the gate does not hold the only token or the OS
egress boundary of section 6.7 is not demonstrated; A-CLK1 or A-CLK2 is not established; the
environment is not `synthetic` while G-LIFE or G-OUT is open; the activation lacks
`lifetime_enforcement`; the repository is `HELD`; or an unmirrored issuance exists. There is no weaker fallback (INV-J13).

**Local dispatch authorization is not remote arrival, and there is no exactly-once claim.** A
window states that one request was *permitted to be sent inside an interval*; it does not say
that the request was sent, arrived, was applied, was applied once, or by whom.

## 9. Durable intent journal and independent anchor (U6)

### 9.1 What AP-AJ/1 provides and what it does not (EXISTING, F-10)

Reusable **patterns**: explicit operator-supplied directory, store identity and anchor on
every open; no default path, implicit create or in-memory fallback; descriptor-walk path
checks; single-link regular `0600` file; full-session non-blocking directory `flock`;
rollback journal with `synchronous=EXTRA` verified on every operation; fixed parameterized
SQL; bounded events; commit, fsync of database and directory, exact readback; poison on any
unexpected failure; pre-existing sidecars block rather than being recovered.

**Not reusable as is:** the `Event` schema and transition rules are the AP-AL/1 token-lease
state machine (`UNKNOWN -> ISSUED -> REVOKE_UNKNOWN -> REVOKED`); the library's own `anchor`
is the newly confirmed **local** history, not an independent anti-rollback anchor; the
independent continuity producer is NOT_IMPLEMENTED and a DB-derived replacement anchor is
explicitly not independent evidence. CP-02 requires a separate ledger and forbids implicit
reuse or extension of those schemas (F-11).

### 9.2 Journal storage alternatives (WD-09)

| Option | Description | For | Against | Verdict |
| --- | --- | --- | --- | --- |
| J1 reuse `SQLiteJournal` unchanged | Store RM events through the AP-AL/1 interface | Existing reviewed durability code | Wrong schema and state machine; shares namespace and risk with the metadata-token journal; CP-02 forbids implicit reuse | Rejected |
| **J2 new store reusing AP-AJ patterns** | A new SQLite store with its own namespace, store ID, directory, file and UID, a closed `AP-RM-JOURNAL/1` schema and its own transition checks | Proven durability patterns, no schema coupling, separate UID and namespace, small reviewed surface | New code to review and test; new state machine | **Recommended** (PROPOSED) |
| J3 append-only hash-chained file | One file with fsynced appended records | Simple, easily exported | No transactional single-writer check, torn-write handling is bespoke, partial-record recovery is risk | Not recommended |
| J4 remote ledger (for example in a GitHub repository) | Events committed to a repository | Off-host | Same credential domain and provider as the effect; not independent; secret-adjacent | Rejected |

Limits proposed to mirror AP-AJ/1: at most **128 retained events per store**, **2 KiB per
event**, bounded rollback sidecar; no compaction or eviction. When the cap is reached the
store is full: `STOPPED`, an operator archives the closed store and provisions a new
namespace with an independent approval that must account for the old store's history
(a fresh namespace must not be usable to hide unresolved old history; a local library
cannot prove global absence of other stores, F-10).

### 9.3 Independent anchor alternatives, state and operations (WD-10)

An **independent anchor** is a record kept **outside the writer's mutable DB and UID**,
advanced only by validated, signed transitions, and supplied independently on every open.
A hash derived from the journal itself is not an anchor (F-10). The anchor holds, per
namespace, exactly these items and nothing else:

| Anchor item | Meaning |
| --- | --- |
| **acknowledged journal prefix** `(n_a, h_a)` | the count and head digest of the journal prefix the anchor has acknowledged. This is the **only** counter that is compared with the journal's length |
| **issuance sequence** `issued_seq` and **pending issuance** | a monotone counter of anchor-originated records ever issued, and at most **one** issued record that the journal has not yet mirrored (`kind`, `issue_seq`, `issue_sha256`). It is **independent of `n_a`**: an issuance is not a journal event until it is mirrored |
| epoch, trust-root and revocation digests and generations, high-water time | the fencing and authority state of sections 4.6 and 4.7 |
| indexes | used approvals (by `approval_id` and `approval_sha256`), consumed observations (by `observation_id` and nonce), consumed credential intents, intent IDs |
| per repository | the session (`OPEN`, `STOPPED`, `CLOSED`), approved step values, credential state, step states, the open window, the **hold** and any freeze obligation |

| Option | Description | Protects against | Does not protect against |
| --- | --- | --- | --- |
| K1 operator-retained | After each run the operator records `(count, head)` out of band and supplies the expected value at the next apply (and signs it into `continuity` of the next approval) | A silent rollback or truncation the operator would notice | Operator error; no fencing; no windows |
| **K2 separate anchor principal on the same VM** | `ap-rm-anchor` UID with its own storage and backup; validates each event and signature; issues the epoch and every window | Writer-UID compromise rewriting history; a zombie writer (fencing at issuance time); stale restore of the writer's files alone | Root or hypervisor compromise; a snapshot restore of the **whole VM** (journal and anchor together) |
| **K3 separate host or operator-held countersignature** | A witness on another host, append-only or WORM storage, or an operator-held hardware key countersigning the head at run end | Whole-VM snapshot restore; host compromise | Operator compromise; availability of the witness; needs a reviewed clock bound between executors and anchor (A-CLK1) |
| K4 GitHub-hosted anchor | A commit or issue holding the head | Convenience | Same provider and credential domain as the effect; not independent |

**Recommendation (PROPOSED):** K2 plus K1 as the minimum for disposable repositories in
RM-09; K3 before any non-disposable repository (L-03).

**Closed anchor operations (fixed AF_UNIX, one synchronous request at a time):**

| Operation | Caller | Precondition (all checked) | Effect |
| --- | --- | --- | --- |
| `OpenSession` | writer (conduit) with verifier-signed facts, credential intent and signed snapshot observation | state `S0`, no session for the repository, V3, V6, V7, V10, V11, repository not `HELD` | consumes the approval identifiers and the snapshot observation; stores the approved step values and the credential intent; issues kind `SESSION` |
| `Advance` | writer, with the journal event **and the signed artifacts it cites as attachments** (observations, gate and custody reports, recovery records), which the anchor checks against the digests in the event | the journal event at position `n_a + 1` is valid per section 9.4, the chain link equals `h_a`, embedded signatures verify, nonces unconsumed, the anchor-held state permits it | acknowledges the prefix (`S1` or `S3` to `S0`); applies the event's state effect; for `STEP_INTENT` also recomputes `request_sha256` from the **stored approved step** and re-verifies the signed G3 observation |
| `BeginMint`, `BeginRevoke` | custody | section 8.3, BD1..BD9 | issues kind `MINT` or `REVOKE` with a window |
| `BeginDispatch` | gate | section 8.3, BD1..BD9 | issues kind `DISPATCH` with a window |
| `Recover` | recovery tool carrying one signed `AP-RM-RECOVERY/1` | section 10.5 | one closed action |
| `Query` | any principal | none | read-only state |

There is no generic write, no unsigned report and no operation that sets a head to a caller
value. `Begin*` and `OpenSession` are refused while an issuance is pending.

### 9.4 Closed records, one transition table and digest scopes (PROPOSED)

All records use the canonical encoding of section 4.3, are at most 2 KiB (events) or 4 KiB
(issuance, acknowledgement, reports), reject unknown fields and carry **no credential,
token, header, request body or response body**. `R` means required and non-null; `N`
means nullable with the stated condition; a field not listed for a type must be absent.

#### 9.4.1 Anchor issuance record `AP-RM-ISSUE/1` and acknowledgement `AP-RM-ACK/1`

An **issuance record** is signed by the anchor (purpose `anchor_issue`) **before** any
journal event exists for it. `issue_sha256` is the SHA-256 of its canonical bytes **without**
the signature. Common fields: `schema`, `kind` (`SESSION`, `MINT`, `DISPATCH`, `REVOKE`,
`RECOVER`), `issue_seq`, `session_id`, `epoch`, `approval_id`, `approval_sha256`,
`plan_sha256`, `repository_id`, `prefix` `{n, head_sha256}` (the acknowledged journal prefix at
issuance), `issued_at` (the anchor clock). Kind-specific fields:

| `kind` | Fields |
| --- | --- |
| `SESSION` | `trust_root_sha256`, `trust_root_generation`, `revocation_sha256`, `revocation_generation`, `approved_steps_sha256`, `credential_intent_sha256`, `snapshot_observation_sha256` |
| `MINT` | `credential_intent_id`, `requester_nonce` (custody), `window_start`, `window_end` |
| `DISPATCH` | `intent_id`, `request_sha256`, `requester_nonce` (gate), `window_start`, `window_end` |
| `REVOKE` | `credential_intent_id`, `lease_label`, `requester_nonce` (custody), `window_start`, `window_end` |
| `RECOVER` | `recovery_id`, `recovery_sha256`, `action`, `target_intent_id` (null unless `CANCEL_UNDISPATCHED_INTENT`) |

An **acknowledgement** is signed by the anchor (purpose `anchor_ack`) **after** it validated
the journal event at position `n`. Fields: `schema`, `n`, `head_sha256` (the digest of that
event), `issued_seq`, `pending_sha256` (the digest of the still-pending issuance or the zero
digest), `epoch`, `session_state`. **No journal event ever contains an acknowledgement
digest.**

#### 9.4.2 Journal event `AP-RM-JOURNAL/1`

`event_sha256` is the SHA-256 of the event's canonical bytes (which include `prev_sha256`);
the journal head is the `event_sha256` of the last event. Common fields: `schema`,
`namespace_sha256`, `store_id`, `seq` (from 1, strictly +1), `prev_sha256` (zero digest for
`seq` 1), `type`, `session_id`, `epoch` (the epoch the event was produced under),
`approval_id`, `approval_sha256`, `plan_sha256`, `repository_id`, `recorded_at` (writer
clock), `reason` (a closed code), `evidence_ref` (bounded `[A-Za-z0-9._:/-]{1,128}` or null).
The `intent_id` is the first 128 bits of SHA-256 over `AP-RM-INTENT/1`, `approval_sha256`,
`step_id` and `epoch`: a **correlation label**, not a secret. **No payload field of any
pre-dispatch event contains a dispatch time.**

**Origin** is `W` (writer-originated: journaled first, acknowledged second) or `M:KIND` (the
**mirror** of an anchor issuance of that kind: the issuance exists first, the journal event
copies it, and every copied field must equal the issuance record). **Available from** names
the artifacts that exist **before** the event is created; an event may not require a field
whose artifact is created later.

| `type` | Origin | Payload fields | Available from |
| --- | --- | --- | --- |
| `SESSION_OPENED` | `M:SESSION` | `issue_seq`, `issue_sha256`, `trust_root_sha256`, `trust_root_generation`, `revocation_sha256`, `revocation_generation`, `approved_steps_sha256`, `credential_intent_sha256` (all R); `recovery_sha256` N (R iff mirrored under a recovery) | issuance record |
| `CRED_MINT_WINDOW` | `M:MINT` | `issue_seq`, `issue_sha256`, `credential_intent_id`, `requester_nonce`, `window_start`, `window_end` (all R); `recovery_sha256` N | issuance record |
| `CRED_MINT_OUTCOME` | `W` | `credential_intent_id` R, `window_issue_sha256` R, `outcome` R (`MINTED`, `REFUSED_AT_CUSTODY`), `lease_label` N (R iff `MINTED`), `token_expires_at` N (R iff `MINTED`), `custody_report_sha256` R | mint issuance record, custody-signed report |
| `BINDING_ACCEPTED` | `W` | `binding_id` R, `binding_kind` R, `step_id` R, `predicates_sha256` R, `observation_sha256` R (a signed observation; **no value is bound**) | verified approval, signed observation |
| `STEP_INTENT` | `W` | `step_id` R, `op_id` R, `intent_id` R, `request_sha256` R, `before_observation_sha256` R (the signed G3 observation), `lease_label` R | verified approval, signed G3 observation, credential outcome |
| `DISPATCH_WINDOW` | `M:DISPATCH` | `issue_seq`, `issue_sha256`, `intent_id`, `request_sha256`, `requester_nonce`, `window_start`, `window_end` (all R); `recovery_sha256` N | issuance record |
| `DISPATCH_REPORT` | `W` | `intent_id` R, `window_issue_sha256` R, `gate_result` R (`RESPONSE_2XX`, `RESPONSE_OTHER`, `TIMEOUT`, `TRANSPORT_ERROR`, `REFUSED_AT_GATE`), `gate_report_sha256` R | dispatch issuance record, **gate-signed report (exists only if the gate produced one)** |
| `STEP_OUTCOME` | `W` | `intent_id` R, `outcome` R (`CONFIRMED`, `MISMATCH`, `UNKNOWN`), `report_sha256` N (R iff a `DISPATCH_REPORT` event exists for the intent), `after_observation_sha256` N (R iff `CONFIRMED` or `MISMATCH`), `reason` R | the report event, the signed read-after observation |
| `OBSERVATION_RECORDED` | `W` | `subject_kind` R (`step`, `credential`), `subject_id` R, `observed_relation` R (`BEFORE_OBSERVED`, `AFTER_OBSERVED`, `OTHER_OBSERVED`, `INCOMPLETE`), `observation_sha256` R, `recovery_sha256` R | signed recovery record, signed observation |
| `CRED_REVOKE_WINDOW` | `M:REVOKE` | `issue_seq`, `issue_sha256`, `credential_intent_id`, `lease_label`, `requester_nonce`, `window_start`, `window_end` (all R); `recovery_sha256` N | issuance record |
| `CRED_REVOKE_OUTCOME` | `W` | `credential_intent_id` R, `window_issue_sha256` R, `outcome` R (`REVOKED`, `REFUSED_AT_CUSTODY`), `custody_report_sha256` R | revoke issuance record, custody-signed report |
| `SESSION_STOPPED` | `W` | `stop_reason` R (a closed code, including `frozen_by_recovery`), `recovery_sha256` N (R iff `frozen_by_recovery`), `new_epoch` N (R iff `frozen_by_recovery`). **The exact identity of the frozen-stop event is `(SESSION_STOPPED, frozen_by_recovery, recovery_sha256)`; a recovery record produces at most one** (section 10.5) | local state or the signed recovery record |
| `SESSION_CLOSED` | `W` | `steps_confirmed` R, `credential_revoked` R, `held` R, `terminal_ok` R; `recovery_sha256` N (R iff closed by recovery) | journal and anchor state, the signed recovery record |
| `RECOVERY_RECORDED` | `M:RECOVER` | `issue_seq`, `issue_sha256`, `recovery_id`, `recovery_sha256`, `action` (`CANCEL_UNDISPATCHED_INTENT`, `ACCEPT_UNRESOLVED_AND_CLOSE`), `target_intent_id` N (R iff `CANCEL_UNDISPATCHED_INTENT`) | issuance record, signed recovery record |

**A missing report is never fabricated.** There is no event type that records a gate or
custody crash. If the gate or custody produced no signed report, the journal simply has no
`DISPATCH_REPORT` or `*_OUTCOME` event for that window, and the state is **unknown by
absence**. A refusal **by the anchor** is not a window and creates no event; it ends in
`SESSION_STOPPED` with the refusal code in `reason`. A refusal **by the executor after a
window was issued** is a signed `REFUSED_AT_GATE` or `REFUSED_AT_CUSTODY` report, which
exists only if the executor produced it.

#### 9.4.3 One transition table

`J/A` is the relation of section 9.6. Session, credential and step states are the anchor-held
states of section 5.2. "Hold" is the repository hold. **Every effect on a state takes place
at the acknowledgement of the event** (a writer event) or at the issuance (an anchor
record), as stated in the last column.

| Event or operation | Origin | Allowed `J/A` before | Required state | State effect |
| --- | --- | --- | --- | --- |
| `OpenSession` then `SESSION_OPENED` | `M:SESSION` | issue: `S0`; mirror: `S2` | no session; repository not held; V-checks passed | at issue: session `OPEN`, epoch set, steps `APPROVED`, credential `NONE` |
| `BeginMint` then `CRED_MINT_WINDOW` | `M:MINT` | issue: `S0`; mirror: `S2` | session `OPEN`; credential `NONE`; not held | at issue: credential `MINT_WINDOW` |
| `CRED_MINT_OUTCOME` | `W` | `S0` | credential `MINT_WINDOW` and the window mirrored; custody-signed report | at ack: `MINTED`; a custody-signed refusal gives `REFUSED` and **stops the session atomically** (no credential can exist) |
| `BINDING_ACCEPTED` | `W` | `S0` | session `OPEN`; credential `MINTED`; step `APPROVED` owning the binding point | none (evidence) |
| `STEP_INTENT` | `W` | `S0` | session `OPEN`; credential `MINTED`; **no** step in `INTENT_ANCHORED`, `WINDOW_OPEN`, `REPORTED`; step `APPROVED` with dependencies `CONFIRMED` | at ack: step `INTENT_ANCHORED` |
| `BeginDispatch` then `DISPATCH_WINDOW` | `M:DISPATCH` | issue: `S0`; mirror: `S2` | session `OPEN`; step `INTENT_ANCHORED`; credential `MINTED`; not held | at issue: step `WINDOW_OPEN` |
| `DISPATCH_REPORT` | `W` | `S0` | step `WINDOW_OPEN` and the window mirrored; a gate-signed report | at ack: step `REPORTED` |
| `STEP_OUTCOME` | `W` | `S0` | `CONFIRMED`: step `REPORTED` with `RESPONSE_2XX` and a valid signed read-after; `MISMATCH`: step `REPORTED` and a complete different read-after; `UNKNOWN`: step `WINDOW_OPEN` or `REPORTED` | at ack: `CONFIRMED`; **`MISMATCH` and `UNKNOWN` additionally stop the session atomically and evaluate the hold in the same acknowledgement** |
| `BeginRevoke` then `CRED_REVOKE_WINDOW` | `M:REVOKE` | issue: `S0`; mirror: `S2` | session `OPEN`; credential `MINTED`; no step in `INTENT_ANCHORED`, `WINDOW_OPEN` or `REPORTED` | at issue: credential `REVOKE_WINDOW` |
| `CRED_REVOKE_OUTCOME` | `W` | `S0` | credential `REVOKE_WINDOW`; custody-signed report | at ack: `REVOKED`; a custody-signed refusal leaves `REVOKE_WINDOW` and **stops the session atomically** (the credential stays unrevoked) |
| `SESSION_STOPPED` | `W` | `S0` | session `OPEN` (or the frozen obligation of section 10.5) | at ack: session `STOPPED`; the hold is evaluated |
| `SESSION_CLOSED` | `W` | `S0` | normal: session `OPEN`, every step `CONFIRMED`, credential `REVOKED`, not held; recovery: session `STOPPED` and a signed `CLOSE_SESSION` | at ack: session `CLOSED` |
| `OBSERVATION_RECORDED` | `W` | `S0` | session `STOPPED`; a signed `RECORD_OBSERVATION` recovery | none (evidence only) |
| `Recover(CANCEL_UNDISPATCHED_INTENT)` then `RECOVERY_RECORDED` | `M:RECOVER` | issue: `S0`; mirror: `S2` | session `STOPPED`; step `INTENT_ANCHORED` (no window ever issued) | at issue: step `CANCELLED` |
| `Recover(FREEZE_SESSION)`, `Recover(NORMALIZE_JOURNAL)` | recovery | any of `S0`..`S3` for `FREEZE_SESSION`; `S1`..`S3` for `NORMALIZE_JOURNAL` | section 10.5 | section 10.5 |

**Admission rule (authoritative, evaluated by the anchor).** After the anchor-held session is
no longer `OPEN`, the anchor accepts **no writer event** except the closed expressions of a
recovery (`SESSION_STOPPED(frozen_by_recovery)`, `OBSERVATION_RECORDED`, `SESSION_CLOSED`, the
mirrors of section 10.5), and refuses every `Begin*` and `OpenSession` that the hold or the
session state forbids. The refusal reasons are `session_not_open` for a writer event and
`fence_lost` or `repository_held` for an issuance. A later `SESSION_STOPPED` by the writer is
therefore **not required** when the anchor already stopped the session: the stop is effective
at the acknowledgement of the uncertain outcome.

#### 9.4.4 Digest scopes (noncircular by construction)

Every signature or digest covers only artifacts that already exist when it is made. The
table is the complete dependency list; it is acyclic, and the validation of section 17.5
checks that.

| Artifact | Signer (purpose) | Covers (all created earlier) |
| --- | --- | --- |
| signed observation | `observer` (`observation`) | request context, observed identity, controls |
| approval | operator (`approval`) | plan, signed snapshot observation, designation, activation, trust-root pins |
| verifier-signed facts | `verifier` (`verifier_facts`) | approval, plan, signed snapshot observation |
| credential intent | `verifier` (`credential_intent`) | approval, plan, verifier-signed facts |
| issuance record | `anchor` (`anchor_issue`) | journal prefix head, verifier-signed facts, signed snapshot observation, credential intent, requester nonce, recovery record |
| journal event | none (hash chain) | previous journal event; for a mirror, the issuance record; for a writer event, the signed observations, reports and recovery records that it cites |
| gate report | `gate` (`gate_report`) | issuance record of the dispatch window |
| custody report | `custody` (`custody_report`) | issuance record of the mint or revoke window |
| acknowledgement | `anchor` (`anchor_ack`) | journal event (its digest becomes the head), issuance record still pending |
| recovery record | `recovery_authorizer` (`recovery`) | journal head, anchor state digest, signed observation |

### 9.5 Protocols (before any remote effect)

**Rule of order.** A **writer event** (`W`) is journaled first (commit, fsync, readback) and
acknowledged second. An **anchor issuance** is persisted first and mirrored second. A failure
at any numbered step sets the writer process `POISONED` (process-local), stops, and **sends
nothing**; there is no retry through that process. The relation of the journal and the anchor
is exactly section 9.6.

**Session open.** The verifier verifies the approval (V1..V13) and signs the facts and the
credential intent. The writer calls `OpenSession`; the anchor consumes the approval
identifiers and the snapshot observation, stores the approved values and the intent, and
issues kind `SESSION` (state `S2`). The writer appends the mirror `SESSION_OPENED` (`S3`),
and the anchor acknowledges (`S0`).

**Credential mint.** Custody runs CV1..CV4, records `m0`, calls `BeginMint` (issuance `MINT`,
state `S2`), starts the provider call only inside its local deadline (section 8.3), delivers
the token to the gate and signs a `custody_report`. The writer mirrors `CRED_MINT_WINDOW`
(`S3`, then `S0` on acknowledgement) and then appends `CRED_MINT_OUTCOME` (`W`) citing the
signed report. **If no signed report exists, no outcome event is written and the mint is
unknown by absence.**

**Step.**

| # | Action | Failure means |
| --- | --- | --- |
| P1 | G3: a fresh signed observation of kind `g3` for this step (section 4.9) and the expected-state comparison (section 8.1) | stop, nothing written |
| P2 | build the `STEP_INTENT` event: identifiers and digests only | stop |
| P3 | local transaction `BEGIN IMMEDIATE`: verify full history and state `S0`; insert; `COMMIT` (state `S1`) | poison |
| P4 | fsync the database and its directory; read the event back and validate the chain | poison |
| P5 | `Advance`: the anchor validates the event, **consumes the G3 observation nonce**, recomputes `request_sha256` from the stored approved step and re-verifies the observation; it acknowledges (`S0`) and marks the intent `INTENT_ANCHORED` | anchor refusal: stop; transport failure: uncertain `S1`, stop |
| P6 | **G4 complete; this is not dispatch authority.** The writer sends the gate `{intent_id, epoch, values}` | stop; the intent stays `INTENT_ANCHORED` and can only be cancelled by recovery |
| P7 | the gate runs X1..X7 of section 8.3, including `BeginDispatch` (issuance `DISPATCH`, state `S2`) and, if the checks pass, **one** provider request | no window: the gate sends nothing |
| P8 | the writer mirrors `DISPATCH_WINDOW` (`S3`, `S0` on acknowledgement). **The mirror precedes every other writer event** | poison |
| P9 | the writer appends `DISPATCH_REPORT` citing the **gate-signed report**, if one exists | no report: no event |
| P10 | the audit principal returns a signed `readafter` observation for this step | outcome `UNKNOWN` |
| P11 | the writer appends `STEP_OUTCOME` with the same journal-first protocol; the anchor consumes the read-after nonce and applies the state effect | poison; on restart the step is unknown by absence |

**Credential revoke** is the same as mint with `BeginRevoke`, `CRED_REVOKE_WINDOW` and
`CRED_REVOKE_OUTCOME`. Minting and revoking are **two distinct effects**; neither is a side
effect of a step, and neither is retried.

### 9.6 Journal and anchor: the exact relation, legitimate pending states and rollback

Four quantities are kept **apart**: the **journal** `J` (count `n_j`, head `h_j`), the
**acknowledged prefix** `(n_a, h_a)` held by the anchor, the **issuance sequence**
`issued_seq`, and at most one **pending issuance** `P` that has not been mirrored.

| State | Condition | Meaning | Legitimate? |
| --- | --- | --- | --- |
| **S0** | `n_j = n_a`, `h_j = h_a`, no `P` | journal and anchor agree | yes |
| **S1** | `n_j = n_a + 1`, the last event is writer-originated and its `prev_sha256 = h_a`, no `P` | a **pending unacknowledged journal record**: the writer committed it, the anchor has not acknowledged it | yes, transient |
| **S2** | `n_j = n_a`, `h_j = h_a`, a `P` exists | a **pending anchor-originated record**: the anchor issued it, the journal has not mirrored it. `issued_seq` is ahead of the journal, **not `n_a`** | yes, transient. **This is not rollback** |
| **S3** | `n_j = n_a + 1`, the last event is the mirror of `P` and its `prev_sha256 = h_a` | the mirror is journaled, not acknowledged | yes, transient |

**Exact permitted transitions.** `S0` -> `S1` (the writer appends a `W` event); `S0` -> `S2`
(the anchor issues; allowed only when no `P` exists); `S1` -> `S0` (acknowledgement); `S2`
-> `S3` (the writer appends the mirror, which must be **the** event of `P`'s type with every
field equal to the issuance record); `S3` -> `S0` (acknowledgement, which clears `P`). In `S1`
and `S3` the only legal next action is the acknowledgement. In `S2` the only legal journal
action is the mirror, and the anchor refuses every other `Advance` and every `Begin*`
(`anchor_stale`). A restart finds one of these four states or an invalid one.

**Invalid states (all stop, none is repaired automatically):** `n_j < n_a` or the journal's
event at position `n_a` has a digest other than `h_a` (**journal rollback or tamper**,
`journal_rollback`, `journal_invalid`); `n_j > n_a + 1`; `n_j = n_a + 1` with a last event
that is neither a writer event chained on `h_a` (`S1`) nor the mirror of `P` (`S3`); a `P`
whose mirror is already acknowledged; `issued_seq` below the last observed value; a mirror
whose fields differ from the issuance record. Only the journal falling **behind** the
acknowledged prefix is rollback; the journal being **at** the prefix while an issuance is
pending (`S2`) is legitimate.

**Rules that follow.**

- **One effect in flight per repository** (section 5.4) and **one pending issuance** at a time.
- **Fencing at issuance time.** The epoch changes at `OpenSession` and at a freeze; a process
  holding an older epoch is refused by every `Begin*` and `Advance` (BD2), and the writer
  holds no token, so it cannot dispatch (P04).
- **Replay and duplicate refusal.** `approval_id`, `approval_sha256`, `credential_intent_id`,
  `intent_id`, `issue_seq`, `observation_id` and request nonces are unique over the whole
  retained history; the anchor indexes them; observations are consumed only at the anchor
  (section 4.9).
- **No queue, no thread pool, no background retry.**

### 9.7 Local durability is not exactly-once remote execution

A committed and anchored `STEP_INTENT` proves only that the attempt was **consumed**: the
writer may not attempt the same step again. A dispatch window proves only that the gate was
**permitted to send one request** inside a stated interval. Neither proves that the request
was sent, that it reached the provider, that the provider applied it once, that it applied it
at all, that the response was seen, or who caused an observed state. At-most-once local
permission combined with `UNKNOWN`-on-restart gives "never knowingly twice", not exactly
once. Duplicate provider effects are prevented only by the contract's refusal to send again,
not by provider idempotency (ASSUMPTION: the provider offers no idempotency key for these
settings, WT-26).

### 9.8 Journal and anchor failure matrix

| Condition | Detection | Handling |
| --- | --- | --- |
| journal behind the acknowledged prefix | `n_j < n_a`, or the digest at `n_a` differs from `h_a` | `journal_rollback` / `journal_invalid`: stop; never write; operator investigation; preserve files |
| journal one ahead (`S1`) | restart finds `n_j = n_a + 1` with an unacknowledged writer event | **legitimate transient state**; the session stops; `FREEZE_SESSION` or `NORMALIZE_JOURNAL` (section 10.5) resolves it |
| anchor issuance pending (`S2`) or mirror unacknowledged (`S3`) | the anchor reports `P` | **legitimate transient state**, not rollback; the same recovery resolves it; the anchor refuses all other actions meanwhile (`anchor_stale`) |
| both stale or restored together | **not detected** by K2 | L-03; K3 or K1 operator memory required before managed repositories |
| tampered or reordered history | chain, transition or embedded signature check at open | `journal_invalid`: stop; preserve; incident |
| truncated journal | count or head below the acknowledged prefix | `journal_rollback` |
| missing journal with an anchor present | open | stop; never create a replacement implicitly |
| double restore | repeated stale open | stops each time; no fresh permission is derived from restore |
| storage failure, full disk, fsync failure | commit or readback fails | poison; treat as uncertain commit |
| clock failure | section 4.7 | `clock_untrusted`: no window |
| compromised writer UID | the anchor validates transitions, chain, signatures and approved values, not truth | can append false but well-formed writer events; cannot rewrite anchored history, obtain a window for a cancelled intent or mint; its `CONFIRMED` is not accepted without a gate-signed `RESPONSE_2XX` report and a valid signed read-after (INV-J09) |
| compromised gate or custody | holds the token or the App key | residual authority of section 6.4; windows and journal still record it (L-01) |
| compromised anchor, root or hypervisor | none | out of scope; K3 and operator review limit impact (L-05) |

## 10. Crash windows, uncertain outcomes and recovery

### 10.1 Sequence for one step

```mermaid
sequenceDiagram
  participant Aud as Audit (read, signs)
  participant W as Writer (no credential)
  participant J as Journal (writer UID)
  participant An as Anchor (separate UID)
  participant G as Gate (holds token)
  participant GH as GitHub
  W->>Aud: request g3 observation (context and nonce)
  Aud-->>W: signed observation
  W->>J: commit STEP_INTENT, fsync, readback (S1)
  W->>An: Advance
  An-->>W: signed ack (S0, G4 only, no authority)
  W->>G: dispatch request (intent_id, epoch, values)
  G->>An: BeginDispatch (m0 taken before this call)
  An-->>G: signed window, persisted first (S2)
  G->>GH: exactly one request inside the window
  GH-->>G: response (never evidence)
  G-->>W: signed gate report
  W->>J: mirror DISPATCH_WINDOW (S3)
  W->>An: Advance
  An-->>W: ack (S0)
  W->>J: DISPATCH_REPORT then STEP_OUTCOME (each S1 then S0)
```

### 10.2 Crash and failure windows

"State" is the `J/A` state of section 9.6. "Remote effect possible?" is the conservative
statement; a "no" holds only as far as the isolation premise of section 6.7 (the writer has
no provider route and no token) and is marked (P09).

| ID | Window | State and durable facts on restart | Remote effect possible? | Handling |
| --- | --- | --- | --- | --- |
| CW0 | before `STEP_INTENT` is committed | `S0`; session `OPEN`; no step beyond `APPROVED` | no | `FREEZE_SESSION` (or, if the writer is alive, its own `SESSION_STOPPED`); the approval is spent |
| CW1 | `STEP_INTENT` journaled, anchor never acknowledged | `S1`; the anchor never held the intent | **no**: `BeginDispatch` needs `INTENT_ANCHORED` (P09) | `FREEZE_SESSION` normalizes it, recording the intent **as cancelled** |
| CW2 | intent acknowledged, then crash before the gate request | `S0`; step `INTENT_ANCHORED`, no window | no, no window was issued (P09) | `FREEZE_SESSION`, then `CANCEL_UNDISPATCHED_INTENT`; no hold is created |
| CW3 | **the writer pauses after the acknowledgement**; a freeze advances the epoch; the writer resumes | `S0` or later; session `STOPPED`, epoch advanced | **no**: the resumed writer asks the gate, `BeginDispatch` fails BD2 `fence_lost`, nothing is sent; the old acknowledgement is not authority and the writer holds no token | none beyond the recovery already performed |
| CW4 | the anchor issued the dispatch window, the writer died before mirroring | `S2`; step `WINDOW_OPEN` | **possible** (the gate may have sent) | `FREEZE_SESSION` mirrors the window, then the repository is `HELD` |
| CW5 | window mirrored, the gate crashed or stalled before sending | `S0`; step `WINDOW_OPEN`, **no report** | possible only through the residual of A-CLK3; a resumed gate refuses after `m0 + D` | unknown by absence; `HELD` |
| CW6 | during the request; response lost, timeout, 5xx | `S0`; `WINDOW_OPEN`, a `TIMEOUT` or `TRANSPORT_ERROR` report or none | possible, including a later application | unknown; `HELD`; no retry |
| CW7 | complete `RESPONSE_2XX`, read-after fails or is incomplete | `S0`; `REPORTED` | state unobserved | `STEP_OUTCOME(UNKNOWN)`; `HELD`; a later signed observation establishes **state only** |
| CW8 | complete response, read-after complete but different | `S0`; `REPORTED` | yes (something changed) | `STEP_OUTCOME(MISMATCH)`; stop; `HELD` |
| CW9 | `STEP_OUTCOME` journaled, not acknowledged | `S1` | recorded | `FREEZE_SESSION` ingests it **as evidence** only if the embedded gate report and read-after verify; no state upgrade otherwise |
| CW10 | mint window issued, no custody report | `S0` or `S2`; credential `MINT_WINDOW` | a token may exist | unknown by absence; `HELD`; **no re-mint** |
| CW11 | mint report obtained, the writer died before `CRED_MINT_OUTCOME` | `S0`; credential `MINT_WINDOW` | a token exists in the gate or nowhere | unknown by absence; `HELD` |
| CW12 | revoke window issued, no custody report | `S0`; credential `REVOKE_WINDOW` | the token may still be live | `HELD`; expiry is not revocation |
| CW13 | **a `Begin*` call whose reply is lost, or whose connection fails** | `S0` or **`S2`**: the anchor may have persisted the issuance before the reply was lost; **the absence of the reply is not the absence of the issuance** | possible only through that issuance | the caller **does not resend** (the anchor would refuse a second `Begin*` while an issuance is pending, `anchor_stale`); the operator reconciles from an independent read-only `Query` of the anchor state: a pending issuance is mirrored under a freeze, and if the `Query` itself is unavailable the case is **BLOCKED** (trace T11) |
| CW14 | anchor unreachable at an `Advance` | `S1` retained | per the event | the writer poisons; recovery resolves it |
| CW15 | clock failure or regression | n/a | n/a | BD3 refuses windows (`clock_untrusted`) |
| CW16 | restart before approval expiry | session `OPEN` at the anchor | n/a | the approval is spent; the only action is `FREEZE_SESSION` |
| CW17 | `SESSION_CLOSED` journaled, not acknowledged (the normal closure was in progress) | `S1`; session `OPEN` at the anchor | n/a | `FREEZE_SESSION` stops the session, records the pending closure **as cancelled** (a stopped session is never normalized into `CLOSED`), appends `SESSION_STOPPED(frozen_by_recovery)`; a later `CLOSE_SESSION` closes it with `terminal_ok` false (trace T10) |
| CW18 | recovery interrupted after the freeze was persisted (step R1) | session `STOPPED`, epoch advanced, the freeze obligation outstanding, state `S1`..`S3` unnormalized | as before | the anchor refuses everything else (`recovery_pending`); the **same** recovery record is presented again and resumes at R2 (trace T12) |
| CW19 | recovery interrupted after the normalization (step R2) | session `STOPPED`, state `S0`, the obligation `stopped` outstanding | as before | the same record resumes at R3 and appends `SESSION_STOPPED(frozen_by_recovery)` (trace T13) |
| CW20 | recovery interrupted **inside R2** after the mirror was journaled (`r2a`) | session `STOPPED`, state `S3`, obligation `{normalize, stopped}` | as before | resumption table row 1: acknowledge the mirror, then R3 (trace T20) |
| CW21 | recovery interrupted **inside R2** after the acknowledgement was persisted (`r2b`) | session `STOPPED`, state `S0`, obligation `{normalize, stopped}` | as before | resumption row 2: clear `normalize`, no other action (traces T21, T22) |
| CW22 | recovery interrupted **inside R3** after the exact event was journaled (`r3a`) | session `STOPPED`, state `S1`, obligation `{stopped}` | as before | verify and acknowledge the exact pending event, append nothing, clear the obligation (trace T18) |
| CW23 | recovery interrupted **inside R3** after the exact event was acknowledged (`r3b`) | session `STOPPED`, state `S0`, obligation `{stopped}` | as before | clear the obligation, append nothing: **no duplicate event** (trace T19) |

### 10.3 `UNKNOWN`, observations and the hold

**Two kinds of unknown (never mixed).** A **derived** unknown is the absence of a signed report
or outcome event for an issued window; nothing is written for it and the step stays in
flight. A **recorded** unknown is an explicit `STEP_OUTCOME(UNKNOWN)` event, written by the
writer when it *knows* that it does not know (for example the read-after was unavailable
after a complete response); the anchor stops the session at its acknowledgement. Either
**consumes the attempt**. Neither is ever resolved, and the absence of a remote effect is
**never** established, by any of: a new epoch, a released lock, a dead process, an expired
token, a revoked credential, a restart, a `404`, an empty list, a clean `GET`, a complete HTTP
response, a matching read-after or any elapsed time. A late or delayed application remains
possible, and a value can be applied and changed back.

Reconciliation is **read-only**, done by the audit principal with the operator, and records
**observations**, not outcomes. A recorded `observed_relation` is evidence and **does not
change any step or credential state**:

| Observation (signed, complete) | May be recorded as | What it establishes | What it does **not** establish |
| --- | --- | --- | --- |
| the control equals the approved `after` and nothing else changed | `AFTER_OBSERVED` | the current **state** | that our request caused it (an external actor may have), or that it was applied once |
| the control equals the approved `before` | `BEFORE_OBSERVED` (nonterminal evidence) | the current state at that time | that the effect did not happen, will not happen, or happened and was reverted |
| any other value, or a changed unrelated control | `OTHER_OBSERVED` | drift | anything about our request |
| incomplete, ambiguous or contradictory | `INCOMPLETE` | nothing | everything |

**The hold.** After a window was issued, a step that does not end `CONFIRMED`, or a mint or
revoke window with no confirming signed report, leaves the repository **`HELD`** (section
5.2). **No finite wait releases a hold, and no timer is part of this contract.** A new
same-target session, mint, intent or window is allowed **only** when: (1) the dispatch had no
window and `CANCEL_UNDISPATCHED_INTENT` was recorded (no hold is created); or (2) the step
ended `CONFIRMED` and the run continues **within the same session, in the `synthetic`
environment, under the injected assumptions of section 8.3** (in a live environment a
follow-on effect after `CONFIRMED` is BLOCKED by the gate G-OUT, because neither a `2xx` nor
a matching read-after, nor any later reread, excludes a delayed provider-side change after
the last read); or (3) the incident gate `ACCEPT_UNRESOLVED_AND_CLOSE` was taken. **The
incident gate is BLOCKED (B-12): its review procedure is not defined, so every interrupted run
leaves the repository blocked.**

Retained completed steps and all evidence are preserved; there is no rollback, adoption,
cleanup, deletion or repair, and no recovery action writes to the managed repository.

### 10.4 Credential mint and revoke uncertainty

Minting and revoking are **separate bounded effects**, each with its own anchor-issued window,
its own mirror event, its own custody-signed report and its own derived uncertain state.

- **Latest possible mint time.** The mint window is issued at `BeginMint`, and custody is
  required to start the provider call only before `m0 + D` (section 8.3). Whether that bounds
  the latest start of the mint depends on **A-CLK3, which is not established**, so **no
  latest-mint-time bound is claimed** for a live mint. In no case is a bound taken from the
  time an intent was first recorded or from a token lifetime.
- **Mint without a report** (custody crashed, timed out, or the report was lost): **a token
  may exist** that nobody holds. There is **no blind re-mint**, no retry and no provider write
  during recovery. The repository is `HELD`. No finite token-lifetime wait releases it,
  because the provider's maximum lifetime is not a proven bound here (WT-62).
- **Revoke without a report:** the credential stays `REVOKE_WINDOW`: the token may still be
  live. No new effects, the session stops, the repository is `HELD`, and expiry is **not**
  presumed revocation. The operator may revoke or rotate outside RM as a separate incident
  decision; that decision releases nothing inside RM.
- **A historical acknowledgement is not authorization.** Custody obtains its own current
  window at the moment of the mint (CV5); a paused custody that resumes obtains a window only
  at that later time, or is refused.
- **Reconciliation** of either is by independent read or by provider-reported expiry only,
  recorded as `OBSERVATION_RECORDED(subject_kind=credential)`; it resolves nothing.

### 10.5 Recovery authorization and the closed recovery actions (WD-15)

`AP-RM-RECOVERY/1` (section 4.6) is signed by a `recovery_authorizer` key **distinct** from the
`plan_approver` key and unusable by the model, the writer, the gate, custody, the audit
principal or the verifier. It is valid for exactly the journal head, acknowledged prefix,
epoch and anchor state it names. It cannot be accepted inside the session it recovers and
cannot authorize any new effect. The anchor executes **exactly one** action per record.

**Session states during recovery.** `POISONED` exists only inside the writer process; the
anchor sees the session as `OPEN` until a `SESSION_STOPPED` or a freeze. The **only** action
that applies to an `OPEN` session is `FREEZE_SESSION`; every other action requires the
anchor-held session to be `STOPPED`.

| Action | Session before | `J/A` before | Effect | Journal expression | Never |
| --- | --- | --- | --- | --- | --- |
| `FREEZE_SESSION` | `OPEN`, or `STOPPED` with **this freeze's obligation outstanding** | any of `S0`..`S3` | three **separately persisted** steps R1 to R3 (below); every precondition is checked **before** the first anchor-side change | the normalization (a mirror or an acknowledgement), then `SESSION_STOPPED(frozen_by_recovery)` with `recovery_sha256` and `new_epoch` | issue a window; accept any other event first; bypass the mirror; **refuse after it has changed anything** |
| `NORMALIZE_JOURNAL` | `STOPPED` | `S1`, `S2` or `S3` | normalization alone | the mirror, if any | grant authority; contact the provider |
| `RECORD_OBSERVATION` | `STOPPED` | `S0` | records a signed observation | `OBSERVATION_RECORDED` citing the recovery | change any step or credential state or lift a hold |
| `CANCEL_UNDISPATCHED_INTENT` | `STOPPED` | `S0` | requires step `INTENT_ANCHORED` and **no window ever issued**; issues kind `RECOVER`; the step becomes `CANCELLED`; **no hold is created by it** | `RECOVERY_RECORDED` (the mirror) | clear an intent that has a window |
| `CLOSE_SESSION` | `STOPPED` | `S0`, no pending issuance | session `CLOSED`, `terminal_ok` false; any hold remains | `SESSION_CLOSED` citing the recovery | release a hold |
| `ACCEPT_UNRESOLVED_AND_CLOSE` | `STOPPED` | `S0` | **BLOCKED (B-12)**: refused with `incident_gate_blocked`; would require non-null `risk_statement_sha256` and `incident_review_sha256` | `RECOVERY_RECORDED`, `SESSION_CLOSED` (when defined) | resolve an outcome or claim no effect |

**Normalization (the only way out of `S1`, `S2` and `S3`, performed by the anchor and the
recovery tool under the signed recovery, never silently):**

| Found | Normalization |
| --- | --- |
| `S2`: an anchor issuance `P` is unmirrored | the tool appends the **mirror** of `P` (with `recovery_sha256`), the anchor acknowledges: `S0`. The issuance's effect (a window, a session) **stands** |
| `S3`: the mirror is journaled, not acknowledged | the anchor verifies the mirror equals `P` and acknowledges: `S0` |
| `S1`: a writer event `E` is unacknowledged and `E` is **authority-bearing or session-state-changing** (`STEP_INTENT`, `SESSION_STOPPED`, `SESSION_CLOSED`) | the anchor records `E` **as cancelled**: a `STEP_INTENT` is consumed and never dispatchable (no window can have been issued for it because the anchor never held it); a `SESSION_STOPPED` or `SESSION_CLOSED` has **no state effect** (the freeze already stopped the session, and **a frozen session is never normalized into `CLOSED`**) |
| `S1`: `E` is an **evidence** event (an outcome, a report, an observation) | the anchor ingests it **as evidence** only if its chain link, its embedded signatures and its nonces verify; a journal-claimed `CONFIRMED` is accepted only with a valid gate-signed `RESPONSE_2XX` report and a valid signed read-after; no state is upgraded beyond what those prove |
| anything else (`n_j` outside `[n_a, n_a + 1]`, a hash mismatch, a mirror that does not equal `P`) | **BLOCKED**: `journal_invalid`; no recovery write, no effect |

**Durable recovery obligation, exact event identity and resumption (no atomicity across stores
is claimed).** The journal and the anchor are separate stores. The contract does **not** assume
that a journal append and the anchor's acknowledgement are atomic, and it treats **each of them,
and the instant between them, as an interruption point**. `FREEZE_SESSION` is three steps, each
persisted before the next, and the **anchor holds the outstanding obligation**:

| Step | Persisted by the anchor | Interruption points inside the step |
| --- | --- | --- |
| R1 | the session becomes `STOPPED`, the epoch advances, **the hold is evaluated**, and the obligation `{normalize, stopped}` is recorded under this recovery record | after R1 (trace T12) |
| R2 | the normalization of `S1`..`S3`; the obligation becomes `{stopped}` | **r2a**: the mirror is journaled, not acknowledged (state `S3`, trace T20); **r2b**: the acknowledgement was persisted, the obligation not yet updated (state `S0`, traces T21, T22); after R2 (trace T13) |
| R3 | **the exact frozen-stop event** is journaled and acknowledged; the obligation is cleared | **r3a**: the exact event is journaled, not acknowledged (state `S1`, trace T18); **r3b**: it is acknowledged, the obligation not yet cleared (state `S0`, trace T19) |

**While an obligation is outstanding** the anchor answers every other operation (any `Begin*`,
any `Advance`, any other recovery action) with `recovery_pending`, accepts **only the same
recovery record** presented again, and answers a recovery presented with a different
identifier with `recovery_unauthorized`. A completed freeze cannot be run again (no obligation
remains, so no duplicate event can be produced).

**Exact event identity.** The R3 event is identified by the triple *(type `SESSION_STOPPED`,
`stop_reason` `frozen_by_recovery`, `recovery_sha256` of this record)*, with its `new_epoch`
(section 9.4.2). A recovery record produces **at most one** event with that identity.

**Resumption decision.** The same record is presented again; the anchor decides **only** from
its held obligation and from the journal as found, and **every row is evaluated before any
change**:

| Obligation | What is found | Action |
| --- | --- | --- |
| `{normalize, stopped}` | no event with the exact identity; state `S1`, `S2` or `S3` | continue R2: `S2` append the mirror, then acknowledge; `S3` acknowledge; `S1` acknowledge as classified; then clear `normalize` |
| `{normalize, stopped}` | state `S0` with no pending issuance (the acknowledgement was persisted, the obligation not updated) | clear `normalize` and take **no** other action |
| `{normalize, stopped}` | an event with the exact identity already present | **BLOCKED** |
| `{stopped}` | state `S0` and **no** event with the exact identity | append the exact R3 event **once**, acknowledge it, clear the obligation |
| `{stopped}` | state `S1` and the pending event **is** the exact R3 event | verify it against the record and acknowledge it, clear the obligation; **append nothing** |
| `{stopped}` | state `S0` and the **last acknowledged** event is the exact R3 event | clear the obligation; **append nothing** (no duplicate) |
| `{stopped}` | anything else: two events with the exact identity, the exact event present but not the last acknowledged, state `S1` with a different event, state `S2` or `S3`, or a journal that cannot be classified | **BLOCKED** |

**BLOCKED means:** the session stays `STOPPED`, the hold is kept, the obligation stays
outstanding, nothing is appended and nothing is acknowledged, no provider effect of any kind
is possible, and the reason is `journal_invalid`. A persistence state that the table does not
name, or that cannot be established because the anchor or the journal is unreadable, is
BLOCKED in the same way; **no recovery path is claimed idempotent beyond this table**.

**Assumption A-ANCHOR.** For one step the anchor persists *the acknowledgement, its state
effect and the obligation update* as **one anchor-local record**. The journal and the anchor
are never assumed to be one transaction. If the anchor's own storage cannot give that
single-record guarantee, the freeze recovery is **gated** (BLOCKED), not described as safe to
resume.

**When the last durable event is `STEP_INTENT` without an outcome** the anchor state decides:

| Anchor state for the intent | Meaning | Recovery |
| --- | --- | --- |
| the anchor never held it (`S1`) | the gate could not have obtained a window | `FREEZE_SESSION`, which records it as cancelled |
| `INTENT_ANCHORED`, no window | no window was ever issued | `FREEZE_SESSION` then `CANCEL_UNDISPATCHED_INTENT`; no hold |
| a window was issued (any later state) | a request may have left the gate | unknown by absence: the hold of section 10.3 |
| the anchor is unreachable or stale | the state is not known | **BLOCKED**: no recovery write, no effect |

There is no `RETRY`, `RESEND`, `ROLLBACK`, `ADOPT`, `DELETE`, `REPAIR` or `MINT` action and
no action that writes to the managed repository. Credential revocation by the operator,
rotation, App uninstallation, code rollback or restore are separate incident decisions
outside this contract.

### 10.6 Recovery sequence

```mermaid
sequenceDiagram
  participant Op as Operator
  participant Aud as Audit (read)
  participant An as Anchor
  participant J as Journal
  Op->>An: Query (read-only): session, state S0..S3, windows, hold
  An-->>Op: anchor state
  Op->>J: open read-only, explicit identity and expected anchor
  J-->>Op: history, last event
  Op->>Aud: read-only observation of the pinned repository
  Aud-->>Op: signed observation (complete or not)
  Op->>Op: sign AP-RM-RECOVERY/1 (recovery_authorizer key)
  Op->>An: Recover (one closed action)
  An-->>J: normalization then the journal expression of the action
  Note over Op,J: no action writes to the repository, any new write needs a fresh plan and approval
```

## 11. Repository creation and bootstrap (U5)

### 11.1 Current state (EXISTING)

Automated `CREATE_REPOSITORY` and every dependent effect are **BLOCKED**. ADR 012 section 10
permits creation only on an affirmative authoritative observation that the name is absent
under the pinned owner; RM-03 found no existence endpoint and an ambiguous `404`; RM-05
encodes the gate as `creation_blocked_name_absence_unestablished` with no state that opens
it (F-05, F-14). The RM-05 creation plan therefore never yields a candidate or a binding.

### 11.2 Why approval cannot unblock creation, and what is not evidence of absence

An approval authenticates an operator decision about a plan. Absence is a fact about the
provider's namespace; a decision cannot establish it. **A creation attempt is not an
availability probe:** it is an effect that needs G1 to G4 and its outcome (including `422`)
is information about an effect already requested. None of the following proves absence,
ownership or availability: a `404`, a `403`, a `422`, an empty list, a caller-supplied flag,
an approval, a name match, a timestamp, a retained intent or the writer's own creation
response (INV-C01, INV-C02).

### 11.3 Alternatives (WD-11; none is adopted; any change to ADR 012 needs separate review)

ADR 012 section 2 makes **creation of new repositories a core MVP capability**. This
contract does not change that and does not claim to meet it: automated creation stays
**BLOCKED** and the authoritative-absence gate is preserved unchanged.

| ID | Contract | Weakens or replaces the ADR 012 gate? | Assessment |
| --- | --- | --- | --- |
| CR-A | Automated creation under the current gate | No | **BLOCKED**: no mechanism establishes authoritative absence (RM-03 section 5.2) |
| **CR-B** | **A proposed separate flow:** the operator creates the repository manually, then RM runs a distinct **existing-repository designation** with the full pin set and the existing-repository flow | No change to the absence gate. **It is not creation**: it does not provide the "create new repositories" capability and is **not** a completed creation MVP | Possible interim path for validating everything except creation. Using it to define or satisfy an RM-09 milestone changes the ADR 012 creation-capability contract and **needs separate architectural review and operator approval** (decision WD-11, blocker B-06). It is not automatic adoption |
| CR-C | Operator-supplied absence attestation recorded as a pin, then automated creation | Yes: replaces an authoritative observation with an assertion | Not recommended; an attestation is not authoritative absence and the effect still needs an owner-level credential |
| CR-D | An owner-scoped complete listing by an owner-level credential as authoritative absence evidence | Possibly: it would establish an observation mechanism the ADR requires but the sources do not | Candidate for proof in RM-09 (RM-03 T-05); not usable until independently reviewed and the ADR is amended |
| CR-E | Reserved namespace: an owner used only by RM with a private registry of names | Yes: exclusivity instead of observation | Hidden or renamed repositories and external creators break the premise; not recommended |

**Designation is not adoption.** It never marks anything RM-owned, never sets `origin`
(which stays `null`), and creates no right to modify any object that the plan does not name
with exact current content.

### 11.4 The CR-B flow in its executable order (PROPOSED)

The order of the previous revision was not executable: the existing-repository plan and its
approval were placed before the repository's identity and pins existed. The correct order is
below. Each row depends only on rows above it.

| # | Step | Actor | How | Evidence required | Status |
| --- | --- | --- | --- | --- | --- |
| M1 | **Manual creation** under the explicit owner | operator | outside RM, with the operator's own credential; no RM credential, no writer | none produced by RM | PROPOSED |
| M2 | **Preliminary identity discovery** (before any pins exist) | operator, audit tool | a **proposed**, operator-controlled use of the **existing GET vocabulary** only: the owner by login (`USER_BY_LOGIN`), the owner by numeric ID (`USER_BY_ID`) and the repository (`REPOSITORY`), compared field by field with the operator's intent. **It is not a currently callable independent or signed discovery API**: the complete existing-target identity gate of `inspect_repository` requires `ExistingPins` and a desired state that exist only after M3, so that gate runs at M6. A signed `kind=identity` observation (section 4.9) would wrap these reads and is PROPOSED | both owner reads and the repository read, complete and consistent; the repository ID comes from these reads, **never from any create response** | existing GETs only; the signed record is PROPOSED; no new read capability |
| M3 | **Complete existing pins** | operator | build `ExistingPins` (RM-02) from M2: owner, repository ID and name, visibility, default branch, admin scope **without** `create_repository`, `origin = null`, an `authorization_ref` | `pins_sha256` | supported by RM-02 |
| M4 | **Pristine-state evidence** | audit | reads of the table below; every item that RM-04 cannot read is recorded `UNOBSERVED` | signed observations per item | **partly BLOCKED** |
| M5 | **Authenticated designation** | operator | signed `AP-RM-DESIGNATION/1` (section 4.6) naming `pins_sha256`, the M2 observation and the M4 items | the signature | PROPOSED |
| M6 | **Existing-repository inspection** (the full identity gate) | audit | `inspect_repository` with the M3 pins and the desired state: it reads the owner by login, the owner by ID and the repository, compares them with the pins, inspects the controls and repeats the same three reads afterwards; the signed `kind=snapshot` observation of section 4.9 is the PROPOSED wrapper | provenance derived from the observer signature; control 18 `UNVERIFIED` | reads supported by RM-04 once M3 exists; signature PROPOSED |
| M7 | **Existing-repository plan** | RM-05 | `build_existing_plan` against the designated pins, desired state and snapshot. **An existing plan has no render binding** (F-18) | `Plan` digest | EXISTING |
| M8 | **Separate approval** | operator | `AP-RM-APPROVAL/1` with `designation_sha256` and `activation_sha256` (section 4.3) | signature, V1..V13 | PROPOSED |
| M9 | Writer effects | gate (all dispositions) | G2 to G5 | each effect as section 9 | **BLOCKED** until activation (section 6.4) |
| M10 | **Manual initial commit** | operator | a separate signed `AP-RM-COMMIT-DECISION/1` binding the reviewed render (section 11.5) | verification read contract is missing | **BLOCKED** (verification) |
| M11 | **Initial protection** of the default branch (no required-check pin) | operator (manual) | per [github-governance.md](github-governance.md); it precedes CI-1 | verified with RM-04 reads that exist (`BRANCH_PROTECTION`, `BRANCH_RULES`, `RULESET` by known ID) | PROPOSED |
| M12 | **CI-1**: real CI validation on the exact tip | operator, audit | section 11.6; **after** M11, **before** M13 | attestation and reads that RM-04 does not have | **BLOCKED** (reads, B-08) |
| M13 | **Required-check configuration** | operator (manual) | follows CI-1 only | the configuration exists | PROPOSED, blocked while M12 is blocked |
| M14 | **CI-2**: configured requiredness and effective governance | audit | after M13 | signed protection observations | PROPOSED, reads partly missing |
| M15 | Final compliance verification | audit | fresh complete pinned read of every control | `UNVERIFIED` control 18 blocks `COMPLIANT` (section 11.8) | blocked by WD-14 |
| M16 | Enrollment | operator | `verify_enrollment` full context; **enrollment is not admission** | the record | EXISTING record, PROPOSED process |

**Mapping to ADR 012 section 10 stages (not renumbering them):** M1 is a manual stand-in for
stage 3; M2 and M3 stand in for stage 4 and the existing-repository pin set; M6 to M9 carry
stage 5; M10 carries stage 6; M11 carries stage 7; M12 carries stage 8 and the CI facts; M13
carries stage 9; M14 verifies the result of stage 9; M15 is stage 10; M16 is stage 11. Stage 1
(local render) happens before M10. **Initial protection (M11) precedes CI-1 (M12); the
required-check configuration (M13) follows CI-1; CI-2 (M14) verifies it afterwards.**

**RM-04 read capability, stated without widening the allowlist.** The pristine-state
evidence the previous revision demanded exceeds what RM-04 can read (F-17):

| Pristine item | RM-04 read | Status |
| --- | --- | --- |
| owner identity; repository ID, name, visibility, default branch | `USER_BY_LOGIN`/`USER_BY_ID`, `REPOSITORY` | supported |
| collaborators | `COLLABORATORS` | supported; visibility unattested (RM-04 note) |
| deploy keys | `DEPLOY_KEYS` | supported |
| Actions permissions, workflow token permissions | `ACTIONS_PERMISSIONS`, `ACTIONS_WORKFLOW` | supported; configured, not effective policy |
| classic protection and effective rules of the default branch | `BRANCH_PROTECTION`, `BRANCH_RULES` | supported; absence not established |
| a ruleset with a **known** ID | `RULESET` | supported by ID only |
| **ruleset list or organization rulesets** | none | **not supported** |
| **branch enumeration** ("no other branches") | none | **not supported** |
| **commit history, empty-repository state, tree and file contents** | none (`CHECK_SUITES` and `CHECK_RUNS` need a known ref) | **not supported** |
| **workflow definitions, runs and logs** | none | **not supported** |
| **installed Apps** | none | **UNVERIFIED by design** |

Items marked "not supported" are recorded `UNOBSERVED` in the designation. **Stages that
depend on complete writer visibility stay BLOCKED until a separately authorized read
contract establishes the evidence**; this contract does not extend the GET allowlist, and a
read contract for those items is a future RM-04 successor requiring its own review (B-08).

### 11.5 Initial commit: a separate manual decision, exact render and verification

The reviewed render is an RM-05 artifact (`RenderedTree` and its `RenderBinding`) produced
offline. Because an existing-repository plan has no render binding (F-18), the render is
bound to the repository by a **separate** signed `AP-RM-COMMIT-DECISION/1` (section 4.6),
which names the repository, the `RenderBinding` digest, the object format and the expected
blob IDs computed locally from the render bytes. It authorizes **nothing** in RM: the
operator pushes the tree as **one** initial commit from an isolated workstation with the
operator's own credential, after verifying that the render digests equal the reviewed
manifest. No provider mechanism (`auto_init`, template generation, contents API, Git Data
API) is established to yield one reviewed commit on an empty repository (RM-03 T-07).

**Verification is BLOCKED.** Proving that the default branch holds exactly one commit whose
tree contains exactly the catalog paths with mode `100644` and the expected blob IDs needs
reads of commits, trees and contents, which RM-04 does not have (F-17). Until a read
contract exists the commit is an operator statement, not verified evidence, and any later
stage that depends on it (CI-1, M12 to M15) stays BLOCKED. Nothing is force-updated, reset or
repaired.

### 11.6 Real CI validation and governance verification: two separate gates

The RM-05 CI skeleton (`exit 1`) is a fail-closed placeholder and **cannot substitute for real
validation**. Check identity, check success, requiredness and effective governance remain
**four separate facts**, each with its own evidence (section 7.5). Two gates are defined; they
are **not circular**.

**CI-1: pre-configuration real CI validation (precedes required-check configuration).**
All of the following must hold for the **exact current default-branch tip revision `R`**
(a full commit SHA observed at attestation time; a successful run on an *ancestor* of the
tip, or on any other revision, is **insufficient**):

1. the workflow files at `R` differ from the RM-05 skeleton and their blob IDs equal those
   in the operator-reviewed change (`workflow_blobs`, `skeleton_differs`);
2. actual checkout evidence shows that the run checked out exactly `R`
   (`AP-CI-CHECKOUT-EVIDENCE/1`, `exact_head`; identity of the checkout only);
3. a check run with the pinned **name** and numeric **App ID** exists for `R` and its
   **conclusion is `success`** (a `MATCHED` identity alone is not success);
4. a signed `AP-RM-CI-ATTESTATION/1` records `R`, the blob IDs, the checkout evidence digest
   and the check, after operator review.

Any new commit to the default branch invalidates the attestation; a fresh one is required
for the new tip before the configuration or final compliance relies on it.

**CI-2: post-configuration requiredness and effective governance.** After the required-check
configuration exists, signed RM-04 observations (`BRANCH_PROTECTION`, `BRANCH_RULES`,
`RULESET` by known ID) show the pinned `(name, App ID)` pair in the **effective union**,
with bypass noted as not established where applicable, and `UNSUPPORTED` only on the
affirmative evidence of ADR 012 section 8. CI-2 never reuses or replaces CI-1.

**Ordering:** initial protection is in place (M11), real CI is committed and run, CI-1 is
attested (M12), required checks are configured (M13), CI-2 is verified (M14). The reads that CI-1 needs (contents, workflow runs, logs) are
not in RM-04, so an automated CI-1 is **BLOCKED** and the attestation is an operator
statement (B-08); human-only merge stays report-only (ADR 012 section 12).

### 11.7 Developer and worker access, and the stages that stay blocked

No development agent, worker, Publisher or per-worker App has write access, installation or
credential on the designated repository at any stage up to and including final compliance
verification, and access afterward needs its own explicit operator approval (ADR 012
section 10, EXISTING). Because `main` is unprotected between the initial commit and the
protection, only the operator and the administrative path may hold write access in that
window. Because branch lists, commit history and installed Apps are not observable (11.4),
RM **cannot certify** the window free of unintended writers.

| Stage or claim | Blocked until |
| --- | --- |
| initial commit verified | a read contract for commits and trees (B-08) |
| "no unintended writers during the unprotected window" | installed-App evidence (WD-14) and branch/commit reads |
| any developer, worker or App access | verified governance and a separate approval |
| automated CI-1 | read contract for contents, workflow runs and logs (B-08) |
| final compliance `COMPLIANT` | control 18 resolved (WD-14) |
| any claim that creation is automated or complete | ADR 012 absence gate resolved (B-06) |

### 11.8 Installed-App count is `UNVERIFIED` (WD-14)

`observe.installed_app_count` has no documented per-repository endpoint and is always
`UNVERIFIED` under the current inspector (F-08). A desired state that includes it can only
yield a gated, incomplete plan; one that omits it can be complete but then installed-App
writers are unobserved. **Bootstrap success must not be claimed by omitting a required
control.** The operator must choose before any live validation: (a) add an operator-attested
observation source to RM-02 through a separate reviewed change, (b) accept `UNVERIFIED` as a
permanent blocker for `COMPLIANT` and enrollment, or (c) a provider-side proof of an
authoritative endpoint (RM-03 T-03). No default is chosen here and no synthetic workaround
is offered.

### 11.9 Owner-level credentials, if creation is ever unblocked

If a later reviewed amendment unblocks automated creation, the owner-level credential (C3)
is used for the creation effect only, is a separate grant with its own approval kind and
its own reviewed journal event types (none exist in `AP-RM-JOURNAL/1`), is never persisted, never reused for any later step, never present on
any principal except a dedicated short-lived creation run, is disposed immediately, and is
scoped to the explicit owner (ID, login, type) with the owner read back independently. A
repository found after an uncertain outcome is **not** assumed to be RM's: provenance is
established against the recorded intent only by independent evidence, and unresolved
provenance stays `UNKNOWN` for the operator (ADR 012 section 10). No intent marker can be
embedded in the create request (RM-03 section 9), so uniqueness of "ours" stays open. None of
this is active.

### 11.10 Path toward the RM-09 functional MVP

1. RM-07 implements the verifier, journal, anchor, gate and custody **interfaces against
   fakes only**, with no operation activated.
2. The operator decides WD-11 (whether CR-B may define an interim RM-09 scope), WD-14 (the
   installed-App blocker) and B-02 (the signature profile). **CR-B does not satisfy the ADR
   012 creation capability**; if RM-09 is redefined around it, that is a milestone change
   needing separate architectural review and operator approval.
3. On a disposable owner the operator performs M1 to M5, the audit principal M6, RM M7 and
   the operator M8.
4. Every effect stays BLOCKED until the activation of section 6.4 exists and the provider
   proofs (WT-20 to WT-27) are independently reviewed; M10 to M15 stay BLOCKED where section
   11.4 lists missing reads.
5. The blockers of section 17.1 are explicit operator decisions, not defaults.

## 12. Manual versus automated boundary

| Operation | Class | Reason |
| --- | --- | --- |
| Create repository | **Manual** (CR-B, a separate flow); automated BLOCKED | no authoritative absence; CR-B is not creation |
| Designate existing repository | Manual signing (`AP-RM-DESIGNATION/1`) | full pin set; not adoption |
| Controls 1 to 8 narrowing | **BLOCKED** until `AP-RM-ACTIVATION/1` and the provider and confinement proofs; then candidate after G1 to G5 | hardening only, closed ops; provider permission is broader than the operation (6.4) |
| Controls 9 to 15 (protection) | Manual with audit verification; automation BLOCKED (WD-08) | whole-object replacement, lost updates, ownership, effective union |
| Control 16 (required checks) | Manual with audit verification; automation BLOCKED | identity vs success vs requiredness; CI-1 and CI-2 |
| Controls 17 to 19 | Observation only | never effects |
| Widening, weakening, replacing, deleting, transferring, renaming, visibility, disabling protection, access grants, merges | **Manual operator steps, never RM** | ADR 012 section 9 rule 4 |
| Initial commit | Manual push under a separate signed decision; verification BLOCKED | mechanism unproven, read contract missing |
| Real CI | Manual; CI-1 attestation is an operator statement until a read contract exists | skeleton cannot stand in |
| Credential mint and revoke | Automated, but only as separately anchored effects, only inside a run | section 5, 9.5, 10.4 |
| Enrollment | Separate operator decision | not admission |
| Admission, task authorization, publication, merge | Outside RM | other components, human-only merge |

## 13. Threat model and failure matrix

Evidence level for every row: **PROPOSED mitigation, NOT_RUN**. Invariants are defined in
section 15.1. Residual limits are in section 17.2.

| ID | Threat | Boundary | Mitigation (invariants) | Residual |
| --- | --- | --- | --- | --- |
| TM-01 | Prompt injection through plan, Issue, repository or API content fabricates an approval or command | untrusted data to RM | approval is a signature, closed schemas, no command or URL fields (A01, O02) | none beyond the closed schema |
| TM-02 | Approval forged or modified after signing | operator to verifier | domain-separated signature, canonical bytes, bounds (A01, A02, A13) | L-02 |
| TM-03 | Valid approval reused on another plan, repository, writer or run | approval | binding of plan, pins, values, audience, continuity; one-use index at the anchor (A06, A07, A09, A10, A11) | none |
| TM-04 | Expired, revoked or clock-rolled-back approval, including **after** G4 | approval | window, anchor-authoritative revocation digest, high-water clock, re-evaluated at dispatch time (A04, J13) | L-04 |
| TM-05 | Plan digest accepted without full-context rebuild | verifier | mandatory `verify_existing_plan` and record re-derivation (A05) | origin of the retained snapshot is established only by the observer signature (O09), so effect-time reread (O05) |
| TM-06 | Synthetic, operator-reported or caller-labelled provenance used for a real effect | plan, observation | provenance derived from an observer signature; `synthetic` environment segregated (A08, A11, O09) | L-09 |
| TM-07 | Self-signed, substituted or rolled-back trust root or revocation list | trust root | anchor-authoritative digest and generation equality; chained successors (A03, A14) | L-04, L-05 |
| TM-08 | Worker, Publisher or CP runtime reaches an RM credential, socket or store | principals | distinct UIDs, OS-enforced denial, no shared state (P01, P02, P07) | NOT_RUN until probes |
| TM-09 | Over-broad token or provider cannot narrow | credential | verifier-signed, catalog-derived permission set re-derived by custody; if narrowness cannot be shown the operation is manual or blocked (P06, P10) | L-01 |
| TM-10 | Credential leak through argv, env, FD, log, core, plan, journal or output | custody | token only in gate and custody memory; no secret in any record (P04, P05) | Python zeroization is best effort |
| TM-11 | Writer sends an operation outside the approved set | writer, gate | closed catalog, gate-built requests (O01, O02, O03) | gate or catalog defect |
| TM-12 | Unrelated drift between plan and effect | provider | G3 compares the whole signed observation with the expected state (O05) | L-07, L-08 |
| TM-13 | Race between the G3 read and the request | provider | short window, read-after, no resend (O05, O06) | L-07 |
| TM-14 | Whole-object replacement overwrites a concurrent change and the read-after looks clean (**lost update**) | provider | narrow or conditional update demonstrated, or exclusivity premise, else manual or blocked (O04, O10) | L-14 |
| TM-15 | Adoption or modification of a rule or ruleset the plan does not name | ownership | plan-named objects with exact current content only (O07) | none |
| TM-16 | Check identity mistaken for CI success or requiredness; skeleton or an ancestor's success accepted as CI | governance | four separate facts; CI-1 on the exact tip, CI-2 after configuration (O08, C10) | operator process; reads missing (B-08) |
| TM-17 | Duplicate effect through retry, restart or zombie writer | journal, anchor, gate | intent consumed at G4, window at G5, one in flight, UNKNOWN consumes the attempt (J01, J04, J05, J13) | provider has no idempotency (L-06) |
| TM-18 | Journal rollback, truncation or tamper | journal | chain, transition table, embedded signatures, independent anchor (J02, J07, J11) | L-03 |
| TM-19 | Anchor derived from the journal presented as independent | anchor | independent authority that validates events (J02) | L-03 |
| TM-20 | Uncertain outcome resolved by a clean GET, a 404, an expired lease, a new epoch or a lock release | recovery | observations are evidence only; no `RECONCILED_NO_EFFECT`; same-target block (J05, J06, J15) | operator judgment |
| TM-21 | Recovery self-approved by the model, writer or approver key | recovery | separate `recovery_authorizer` role, closed actions (J10) | L-02 |
| TM-22 | Creation under ambiguity, adoption of a foreign repository | creation | blocked gate, designation with pristine evidence, no adoption (C01..C04) | operator-created repository trust (L-02) |
| TM-23 | Unintended writer during the unprotected bootstrap window | bootstrap | no developer or worker access; stages depending on complete visibility stay blocked (C05, C09) | installed-App count unobservable (C06) |
| TM-24 | Compliance evidence or an enrollment mistaken for authorization or admission | control plane | enrollment is not admission; evidence is not authorization (C07) | none |
| TM-25 | Diagnostics leak a value, identity or secret | output | closed reason codes and schema locations only (X01) | none |
| TM-26 | **Old writer paused after G4 resumes after a recovery advanced the epoch and sends** | dispatch | the writer holds no token; the gate needs an anchor window obtained at dispatch time and refused by BD2 (J03, J13, P04, P09) | L-12 |
| TM-27 | Stalled gate sends after its window | dispatch | local deadline measured from before the anchor call, clock-agreement check, refusal report (J13); **live dispatch BLOCKED by G-LIFE** | L-12 |
| TM-28 | Expiry, revocation or clock regression between window issuance and dispatch | dispatch | the window never extends past approval expiry (BD4); an issued window is not recalled and no exposure bound is claimed (A04, J13, J21) | L-12 |
| TM-29 | Mint response lost: an unknown token exists | credential | window without a signed report: the repository is `HELD`, no re-mint (J16) | L-13 |
| TM-30 | Custody mints from a writer-supplied digest, a historical acknowledgement or a peer UID | credential | verifier signature, custody's own derivation of the permission set and pins, and a **current** `BeginMint` window consumed atomically at the anchor (P10) | none |
| TM-31 | Forged or caller-labelled audit evidence | observation | signed observations, trusted key role, binding and nonce (O09) | L-09 |
| TM-32 | Raw Ed25519 verified as SSHSIG or the reverse | signature | profile bound into the key ID and the record; purpose separation (A13) | B-02 |
| TM-33 | Operator tool displays values different from the signed bytes | signing tool | single in-memory record, derived display, WT-13 (A12) | L-02 |
| TM-34 | CR-B steps executed out of order (approval before identity or pins exist) | bootstrap | the order of section 11.4, designation required in the approval (C08) | none |
| TM-35 | A pending anchor issuance or an unacknowledged journal record is mistaken for rollback, or hides authority | journal, anchor | the four legitimate states `S0`..`S3`, mirror precedence, normalization under a signed freeze, an unacknowledged `STEP_INTENT` recorded only as cancelled (J07, J17, J18) | none |
| TM-37 | A finite wait or a complete HTTP response is taken as proof that no provider-side processing remains | recovery | no quiescence claim; the repository is `HELD` and only the BLOCKED incident gate releases it (J14, J15) | L-13 |
| TM-39 | A follow-on effect is taken after `CONFIRMED` although a delayed provider-side change may still land | recovery, live dispatch | live follow-on effects are BLOCKED by G-OUT; the synthetic sequence runs only under injected assumptions (J14, J21) | L-15 |
| TM-40 | An `UNKNOWN` outcome is followed by another effect before a cooperative writer stops the session | journal, anchor | the anchor stops the session atomically at the acknowledgement; a derived unknown keeps the step in flight (J19) | none |
| TM-41 | A recovery refuses after it has already changed the anchor, or is interrupted midway | recovery | preconditions are checked before the first change; three persisted steps with an anchor-held obligation; the same record resumes (J20) | no cross-store atomicity is claimed |
| TM-38 | One observation is replayed in a second event, or legitimately verified by several participants and wrongly rejected | observation | nonces are consumed only at the anchor when the citing event is accepted; other participants verify read-only (O09) | none |
| TM-36 | Provider permission is broader than the operation and the gate is compromised | credential | residual accepted explicitly; activation requires risk acceptance and proofs (6.4, A15) | L-01 |

Failure-matrix summary: every row that fails closed ends in a stop with a closed reason
code; no row ends in an automatic retry, rollback, adoption or repair.

## 14. Synthetic protocol examples

Every value below is **fabricated**. `<sha256:name>` stands for a 64-hex digest and
`<id32:name>` for 32 hex digits. These are specification examples for RM-07 fixtures. They
are not accepted records, not signed, and carry no claim that any implementation or live
system verifies them.

### 14.1 Hypothetical positive path (existing repository, all assumptions hold)

Scenario: a disposable repository `synthetic-owner/synthetic-repo` (owner ID `4000001`,
repository ID `9000001`). Its desired state covers 18 of the 19 controls and **omits
`observe.installed_app_count`** (WD-14): otherwise the snapshot would be incomplete and the
RM-05 plan would be gated (F-04). This example therefore makes **no claim of verified
bootstrap**. The complete snapshot shows `repo.allow_auto_merge = true`,
`repo.delete_branch_on_merge = true` and `actions.allowed_actions = all` while the desired
state says `false`, `false` and `local_only`; one further control is `MANUAL`. RM-05 yields a
plan in `CANDIDATES` with three candidate steps. The operator approves **two** of them and
excludes the third. Every precondition of sections 4 to 9 is **assumed** to hold, including
the activation of section 6.4, the provider proofs WT-20, WT-21, WT-24, WT-25, WT-27, a K2
anchor and the gate isolation of section 6.7. This demonstrates the protocol only.

```json
{
  "schema": "AP-RM-APPROVAL/1",
  "approval_id": "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
  "issued_at": "2030-01-02T10:00:00Z",
  "not_before": "2030-01-02T10:00:00Z",
  "expires_at": "2030-01-02T12:00:00Z",
  "audience": {"writer_principal": "synthetic-writer", "gate_principal": "synthetic-gate",
               "host_id": "synthetic-host", "environment": "synthetic"},
  "operator": {"key_id": "<sha256:operator-key>", "profile": "ed25519-raw/1",
               "trust_root_sha256": "<sha256:trust-root>", "trust_root_generation": 1,
               "role": "plan_approver"},
  "plan": {"schema": "AP-RM-PLAN/1", "kind": "existing", "plan_id": "synthetic-plan-1",
           "sha256": "<sha256:plan>", "state": "CANDIDATES", "state_reason": "evaluated"},
  "repository": {"owner_id": 4000001, "owner_login": "synthetic-owner", "owner_type": "Organization",
                 "repository_id": 9000001, "full_name": "synthetic-owner/synthetic-repo"},
  "context": {"profile_sha256": "<sha256:profile>", "manifest_sha256": "<sha256:manifest>",
              "pins_sha256": "<sha256:pins>", "desired_sha256": "<sha256:desired>",
              "snapshot_sha256": "<sha256:snapshot>",
              "snapshot_observation_sha256": "<sha256:signed-observation>",
              "snapshot_observed_at": "2030-01-02T09:55:00Z",
              "designation_sha256": "<sha256:designation>", "activation_sha256": "<sha256:activation>"},
  "scopes": ["audit_read", "baseline_settings"],
  "steps": [
    {"step_id": "S01", "kind": "SET_CONTROL", "control": "repo.allow_auto_merge",
     "scope": "baseline_settings", "op_id": "OP-REPO-SETTING-NARROW",
     "before": true, "after": false, "depends_on": [], "binding_points": []},
    {"step_id": "S02", "kind": "SET_CONTROL", "control": "repo.delete_branch_on_merge",
     "scope": "baseline_settings", "op_id": "OP-REPO-SETTING-NARROW",
     "before": true, "after": false, "depends_on": [], "binding_points": []}
  ],
  "excluded": [{"step_id": "S03", "control": "actions.allowed_actions", "reason": "activation_missing"}],
  "nonstep_summary": {"no_change": 12, "manual": 1, "blocked_scope": 0, "blocked_plan": 0, "observation_only": 2},
  "binding_acceptance": [],
  "policy": {"writer_contract": "AP-RM-WRITER/1", "op_catalog_sha256": "<sha256:catalog>",
             "planner_schema": "AP-RM-PLAN/1", "verify_rules": "AP-RM-VERIFY/1",
             "signing_view": "AP-RM-APPROVAL-VIEW/1"},
  "limits": {"max_steps": 2, "effects_in_flight": 1},
  "continuity": {"journal_event_count": 0, "journal_head_sha256": "<sha256:zero>",
                 "anchor_epoch": 0, "anchor_ledger_head_sha256": "<sha256:ledger-zero>",
                 "trust_root_generation": 1, "revocation_generation": 1,
                 "revocation_sha256": "<sha256:revocations>"},
  "revocation": {"handle": "a1b2c3d4e5f60718293a4b5c6d7e8f90"}
}
```

The record carries the **typed `before` and `after` values**, the excluded candidate and the
counts of the other dispositions, so the operator's display and the signature cover the same
information (T4, T6). `environment: synthetic` is accepted **only** by a build with no real
transport and no real credential (the RM-07 fake); a `disposable` or `managed` deployment
refuses it and any synthetic observer key (V10, V12).

### 14.2 Trace notation

The traces of section 14.3 are **not narrative**: each row is one protocol action and the
columns give the state vector **after** it. They obey the single transition table of
section 9.4.3, the relation of section 9.6 and the recovery actions of section 10.5, and
the validation of section 17.5 replays every row mechanically against an executable model of
those tables (a document model, not an implementation). A row whose stated vector differs
from the model, or whose action the model refuses without the row saying so, is a defect of
this document.

| Notation | Meaning |
| --- | --- |
| `W:TYPE(args)` | a writer event: `append` (journal first, state `S1`) then `ack` (back to `S0`); the state effect applies at the acknowledgement |
| `M:TYPE(args)` | an anchor issuance of the matching kind, then its mirror event, then `ack` (`S0` -> `S2` -> `S3` -> `S0`); the state effect applies at the issuance |
| `issue:KIND(args)` | only the anchor issuance (`OpenSession` is `issue:SESSION`); state `S2` |
| `append:TYPE(args)` | only the journal append; `S1` for a writer event, `S3` for a mirror |
| `crash` | the writer process or an executor dies; nothing else changes |
| `query:Anchor` | a read-only reconciliation of the anchor state; changes nothing |
| `recover:ACTION(args)` | one signed recovery action (section 10.5), including its normalization; `interrupt=1` or `interrupt=2` stops the recovery after step R1 or R2, and `interrupt=r2a`, `r2b`, `r3a` or `r3b` stops it **inside** R2 or R3 (section 10.5) |
| `refuse:OP(args)` | an operation that the anchor must refuse; the **Result** column gives the closed reason |

Columns: `n_j` journal length, `n_a` acknowledged prefix, `P` the pending issuance kind
(`-` for none), `session` the anchor-held session, `epoch`, `cred` the credential state,
`steps` the step states, `hold` the repository hold (`-` for none), `recovery` the
outstanding freeze obligation held by the anchor (`-` for none). Hold reasons are
`window_unconfirmed`, `step_unresolved`, `mint_unconfirmed`, `revoke_unconfirmed` and
`credential_unrevoked`, evaluated in that order whenever a session is `STOPPED` or `CLOSED`;
a hold, once set, is never cleared. `S01`, `S02` and `S03` are independent steps in the
model: the refusals in the traces come from the stopped session, not from a dependency check.

### 14.3 Concrete normal and crash traces

Each trace states its approved steps. `T1` is the only normal trace; `T2` to `T22` are the
crash, stop and recovery traces that sections 10.2, 18.1, 18.2 and 18.3 refer to. `T14` and `T10` are
the two reproductions reported by the third review; `T18` and `T19` are the two reported by the fourth.

#### Trace T1: Normal two-step execution, credential revocation and closure

Approved steps: S01, S02.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED,S02=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED,S02=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED,S02=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED,S02=APPROVED | - | - |
| 5 | `M:DISPATCH_WINDOW(S01)` | ok | 5 | 5 | - | OPEN | 1 | MINTED | S01=WINDOW_OPEN,S02=APPROVED | - | - |
| 6 | `W:DISPATCH_REPORT(S01,RESPONSE_2XX)` | ok | 6 | 6 | - | OPEN | 1 | MINTED | S01=REPORTED,S02=APPROVED | - | - |
| 7 | `W:STEP_OUTCOME(S01,CONFIRMED)` | ok | 7 | 7 | - | OPEN | 1 | MINTED | S01=CONFIRMED,S02=APPROVED | - | - |
| 8 | `W:STEP_INTENT(S02)` | ok | 8 | 8 | - | OPEN | 1 | MINTED | S01=CONFIRMED,S02=INTENT_ANCHORED | - | - |
| 9 | `M:DISPATCH_WINDOW(S02)` | ok | 9 | 9 | - | OPEN | 1 | MINTED | S01=CONFIRMED,S02=WINDOW_OPEN | - | - |
| 10 | `W:DISPATCH_REPORT(S02,RESPONSE_2XX)` | ok | 10 | 10 | - | OPEN | 1 | MINTED | S01=CONFIRMED,S02=REPORTED | - | - |
| 11 | `W:STEP_OUTCOME(S02,CONFIRMED)` | ok | 11 | 11 | - | OPEN | 1 | MINTED | S01=CONFIRMED,S02=CONFIRMED | - | - |
| 12 | `M:CRED_REVOKE_WINDOW` | ok | 12 | 12 | - | OPEN | 1 | REVOKE_WINDOW | S01=CONFIRMED,S02=CONFIRMED | - | - |
| 13 | `W:CRED_REVOKE_OUTCOME(REVOKED)` | ok | 13 | 13 | - | OPEN | 1 | REVOKED | S01=CONFIRMED,S02=CONFIRMED | - | - |
| 14 | `W:SESSION_CLOSED` | ok | 14 | 14 | - | CLOSED | 1 | REVOKED | S01=CONFIRMED,S02=CONFIRMED | - | - |

#### Trace T2: Journal ahead of the anchor (state S1): an unacknowledged STEP_INTENT

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `append:STEP_INTENT(S01)` | ok | 4 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 5 | `crash` | ok | 4 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 6 | `recover:FREEZE_SESSION` | ok | 5 | 5 | - | STOPPED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | - |
| 7 | `recover:CLOSE_SESSION` | ok | 6 | 6 | - | CLOSED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | - |

#### Trace T3: Anchor issuance awaiting its mirror (state S2): the session was issued, the writer died

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `issue:SESSION` | ok | 0 | 0 | SESSION | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `crash` | ok | 0 | 0 | SESSION | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 3 | `recover:FREEZE_SESSION` | ok | 2 | 2 | - | STOPPED | 2 | NONE | S01=APPROVED | - | - |
| 4 | `recover:CLOSE_SESSION` | ok | 3 | 3 | - | CLOSED | 2 | NONE | S01=APPROVED | - | - |

#### Trace T4: Dispatch window issued but the report is lost

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `issue:DISPATCH(S01)` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `crash` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 7 | `recover:FREEZE_SESSION` | ok | 6 | 6 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |
| 8 | `recover:ACCEPT_UNRESOLVED_AND_CLOSE` | refused: incident_gate_blocked | 6 | 6 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |
| 9 | `recover:RECORD_OBSERVATION(S01)` | ok | 7 | 7 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |
| 10 | `recover:CLOSE_SESSION` | ok | 8 | 8 | - | CLOSED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |
| 11 | `refuse:OpenSession` | refused: repository_held | 8 | 8 | - | CLOSED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |

#### Trace T5: Unanchored credential intent

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `refuse:BeginMint(unknown_intent)` | refused: credential_intent_unanchored | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 3 | `W:SESSION_STOPPED(credential_intent_unanchored)` | ok | 2 | 2 | - | STOPPED | 1 | NONE | S01=APPROVED | - | - |
| 4 | `recover:CLOSE_SESSION` | ok | 3 | 3 | - | CLOSED | 1 | NONE | S01=APPROVED | - | - |

#### Trace T6: Mint uncertainty: the mint window was issued, custody produced no report

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `issue:MINT` | ok | 1 | 1 | MINT | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `crash` | ok | 1 | 1 | MINT | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 4 | `recover:FREEZE_SESSION` | ok | 3 | 3 | - | STOPPED | 2 | MINT_WINDOW | S01=APPROVED | mint_unconfirmed | - |
| 5 | `recover:CLOSE_SESSION` | ok | 4 | 4 | - | CLOSED | 2 | MINT_WINDOW | S01=APPROVED | mint_unconfirmed | - |
| 6 | `refuse:OpenSession` | refused: repository_held | 4 | 4 | - | CLOSED | 2 | MINT_WINDOW | S01=APPROVED | mint_unconfirmed | - |

#### Trace T7: Revoke uncertainty: the revoke window was issued, custody produced no report

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `M:DISPATCH_WINDOW(S01)` | ok | 5 | 5 | - | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `W:DISPATCH_REPORT(S01,RESPONSE_2XX)` | ok | 6 | 6 | - | OPEN | 1 | MINTED | S01=REPORTED | - | - |
| 7 | `W:STEP_OUTCOME(S01,CONFIRMED)` | ok | 7 | 7 | - | OPEN | 1 | MINTED | S01=CONFIRMED | - | - |
| 8 | `issue:REVOKE` | ok | 7 | 7 | REVOKE | OPEN | 1 | REVOKE_WINDOW | S01=CONFIRMED | - | - |
| 9 | `crash` | ok | 7 | 7 | REVOKE | OPEN | 1 | REVOKE_WINDOW | S01=CONFIRMED | - | - |
| 10 | `recover:FREEZE_SESSION` | ok | 9 | 9 | - | STOPPED | 2 | REVOKE_WINDOW | S01=CONFIRMED | revoke_unconfirmed | - |
| 11 | `recover:CLOSE_SESSION` | ok | 10 | 10 | - | CLOSED | 2 | REVOKE_WINDOW | S01=CONFIRMED | revoke_unconfirmed | - |

#### Trace T8: Session stop and closure without any window or token

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `W:SESSION_STOPPED(verification_failed)` | ok | 2 | 2 | - | STOPPED | 1 | NONE | S01=APPROVED | - | - |
| 3 | `recover:CLOSE_SESSION` | ok | 3 | 3 | - | CLOSED | 1 | NONE | S01=APPROVED | - | - |

#### Trace T9: A writer paused after the acknowledgement (the review counterexample)

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `recover:FREEZE_SESSION` | ok | 5 | 5 | - | STOPPED | 2 | MINTED | S01=INTENT_ANCHORED | credential_unrevoked | - |
| 6 | `refuse:BeginDispatch(S01,epoch=1)` | refused: fence_lost | 5 | 5 | - | STOPPED | 2 | MINTED | S01=INTENT_ANCHORED | credential_unrevoked | - |
| 7 | `recover:CANCEL_UNDISPATCHED_INTENT(S01)` | ok | 6 | 6 | - | STOPPED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | - |
| 8 | `recover:CLOSE_SESSION` | ok | 7 | 7 | - | CLOSED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | - |

#### Trace T10: Pending session closure (state S1, an unacknowledged SESSION_CLOSED) under a freeze

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `M:DISPATCH_WINDOW(S01)` | ok | 5 | 5 | - | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `W:DISPATCH_REPORT(S01,RESPONSE_2XX)` | ok | 6 | 6 | - | OPEN | 1 | MINTED | S01=REPORTED | - | - |
| 7 | `W:STEP_OUTCOME(S01,CONFIRMED)` | ok | 7 | 7 | - | OPEN | 1 | MINTED | S01=CONFIRMED | - | - |
| 8 | `M:CRED_REVOKE_WINDOW` | ok | 8 | 8 | - | OPEN | 1 | REVOKE_WINDOW | S01=CONFIRMED | - | - |
| 9 | `W:CRED_REVOKE_OUTCOME(REVOKED)` | ok | 9 | 9 | - | OPEN | 1 | REVOKED | S01=CONFIRMED | - | - |
| 10 | `append:SESSION_CLOSED` | ok | 10 | 9 | - | OPEN | 1 | REVOKED | S01=CONFIRMED | - | - |
| 11 | `crash` | ok | 10 | 9 | - | OPEN | 1 | REVOKED | S01=CONFIRMED | - | - |
| 12 | `recover:FREEZE_SESSION` | ok | 11 | 11 | - | STOPPED | 2 | REVOKED | S01=CONFIRMED | - | - |
| 13 | `recover:CLOSE_SESSION` | ok | 12 | 12 | - | CLOSED | 2 | REVOKED | S01=CONFIRMED | - | - |

#### Trace T11: Lost anchor reply: the issuance is durable, the executor saw nothing, nothing is resent

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `issue:DISPATCH(S01)` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `crash` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 7 | `query:Anchor` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 8 | `refuse:BeginDispatch(S01)` | refused: anchor_stale | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 9 | `recover:FREEZE_SESSION` | ok | 6 | 6 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |
| 10 | `recover:CLOSE_SESSION` | ok | 7 | 7 | - | CLOSED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |

#### Trace T12: Recovery interrupted after the freeze was persisted (step R1)

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `append:STEP_INTENT(S01)` | ok | 4 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 5 | `crash` | ok | 4 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 6 | `recover:FREEZE_SESSION(interrupt=1)` | ok | 4 | 3 | - | STOPPED | 2 | MINTED | S01=APPROVED | credential_unrevoked | normalize,stopped |
| 7 | `recover:CLOSE_SESSION` | refused: recovery_pending | 4 | 3 | - | STOPPED | 2 | MINTED | S01=APPROVED | credential_unrevoked | normalize,stopped |
| 8 | `refuse:BeginMint` | refused: recovery_pending | 4 | 3 | - | STOPPED | 2 | MINTED | S01=APPROVED | credential_unrevoked | normalize,stopped |
| 9 | `recover:FREEZE_SESSION` | ok | 5 | 5 | - | STOPPED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | - |
| 10 | `recover:CLOSE_SESSION` | ok | 6 | 6 | - | CLOSED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | - |

#### Trace T13: Recovery interrupted after the normalization (step R2)

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `issue:DISPATCH(S01)` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `crash` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 7 | `recover:FREEZE_SESSION(interrupt=2)` | ok | 5 | 5 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | stopped |
| 8 | `recover:FREEZE_SESSION` | ok | 6 | 6 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |
| 9 | `recover:CLOSE_SESSION` | ok | 7 | 7 | - | CLOSED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |

#### Trace T14: An uncertain outcome stops the session at its acknowledgement (the review reproduction A)

Approved steps: S01, S02, S03.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED,S02=APPROVED,S03=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED,S02=APPROVED,S03=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED,S02=APPROVED,S03=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED,S02=APPROVED,S03=APPROVED | - | - |
| 5 | `M:DISPATCH_WINDOW(S01)` | ok | 5 | 5 | - | OPEN | 1 | MINTED | S01=WINDOW_OPEN,S02=APPROVED,S03=APPROVED | - | - |
| 6 | `W:STEP_OUTCOME(S01,UNKNOWN)` | ok | 6 | 6 | - | STOPPED | 1 | MINTED | S01=UNKNOWN,S02=APPROVED,S03=APPROVED | step_unresolved | - |
| 7 | `W:STEP_INTENT(S02)` | refused: session_not_open | 6 | 6 | - | STOPPED | 1 | MINTED | S01=UNKNOWN,S02=APPROVED,S03=APPROVED | step_unresolved | - |
| 8 | `M:DISPATCH_WINDOW(S02)` | refused: fence_lost | 6 | 6 | - | STOPPED | 1 | MINTED | S01=UNKNOWN,S02=APPROVED,S03=APPROVED | step_unresolved | - |
| 9 | `W:STEP_INTENT(S03)` | refused: session_not_open | 6 | 6 | - | STOPPED | 1 | MINTED | S01=UNKNOWN,S02=APPROVED,S03=APPROVED | step_unresolved | - |
| 10 | `refuse:BeginMint` | refused: fence_lost | 6 | 6 | - | STOPPED | 1 | MINTED | S01=UNKNOWN,S02=APPROVED,S03=APPROVED | step_unresolved | - |
| 11 | `refuse:BeginRevoke` | refused: fence_lost | 6 | 6 | - | STOPPED | 1 | MINTED | S01=UNKNOWN,S02=APPROVED,S03=APPROVED | step_unresolved | - |

#### Trace T15: A MISMATCH outcome journaled but not acknowledged is ingested under a freeze

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `M:DISPATCH_WINDOW(S01)` | ok | 5 | 5 | - | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `W:DISPATCH_REPORT(S01,RESPONSE_2XX)` | ok | 6 | 6 | - | OPEN | 1 | MINTED | S01=REPORTED | - | - |
| 7 | `append:STEP_OUTCOME(S01,MISMATCH)` | ok | 7 | 6 | - | OPEN | 1 | MINTED | S01=REPORTED | - | - |
| 8 | `crash` | ok | 7 | 6 | - | OPEN | 1 | MINTED | S01=REPORTED | - | - |
| 9 | `recover:FREEZE_SESSION` | ok | 8 | 8 | - | STOPPED | 2 | MINTED | S01=MISMATCH | window_unconfirmed | - |
| 10 | `recover:CLOSE_SESSION` | ok | 9 | 9 | - | CLOSED | 2 | MINTED | S01=MISMATCH | window_unconfirmed | - |

#### Trace T16: A refused mint stops the session and creates no hold

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(REFUSED_AT_CUSTODY)` | ok | 3 | 3 | - | STOPPED | 1 | REFUSED | S01=APPROVED | - | - |
| 4 | `refuse:BeginMint` | refused: fence_lost | 3 | 3 | - | STOPPED | 1 | REFUSED | S01=APPROVED | - | - |
| 5 | `recover:CLOSE_SESSION` | ok | 4 | 4 | - | CLOSED | 1 | REFUSED | S01=APPROVED | - | - |

#### Trace T17: A refused revoke stops the session and holds the repository

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `M:DISPATCH_WINDOW(S01)` | ok | 5 | 5 | - | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `W:DISPATCH_REPORT(S01,RESPONSE_2XX)` | ok | 6 | 6 | - | OPEN | 1 | MINTED | S01=REPORTED | - | - |
| 7 | `W:STEP_OUTCOME(S01,CONFIRMED)` | ok | 7 | 7 | - | OPEN | 1 | MINTED | S01=CONFIRMED | - | - |
| 8 | `M:CRED_REVOKE_WINDOW` | ok | 8 | 8 | - | OPEN | 1 | REVOKE_WINDOW | S01=CONFIRMED | - | - |
| 9 | `W:CRED_REVOKE_OUTCOME(REFUSED_AT_CUSTODY)` | ok | 9 | 9 | - | STOPPED | 1 | REVOKE_WINDOW | S01=CONFIRMED | revoke_unconfirmed | - |
| 10 | `refuse:BeginRevoke` | refused: fence_lost | 9 | 9 | - | STOPPED | 1 | REVOKE_WINDOW | S01=CONFIRMED | revoke_unconfirmed | - |
| 11 | `recover:CLOSE_SESSION` | ok | 10 | 10 | - | CLOSED | 1 | REVOKE_WINDOW | S01=CONFIRMED | revoke_unconfirmed | - |

#### Trace T18: Recovery interrupted INSIDE R3: the exact SESSION_STOPPED is journaled, not acknowledged (state S1)

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `recover:FREEZE_SESSION(interrupt=r3a)` | ok | 2 | 1 | - | STOPPED | 2 | NONE | S01=APPROVED | - | stopped |
| 3 | `recover:CLOSE_SESSION` | refused: recovery_pending | 2 | 1 | - | STOPPED | 2 | NONE | S01=APPROVED | - | stopped |
| 4 | `recover:FREEZE_SESSION` | ok | 2 | 2 | - | STOPPED | 2 | NONE | S01=APPROVED | - | - |
| 5 | `recover:CLOSE_SESSION` | ok | 3 | 3 | - | CLOSED | 2 | NONE | S01=APPROVED | - | - |

#### Trace T19: Recovery interrupted INSIDE R3: the exact SESSION_STOPPED is acknowledged, the obligation not cleared

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `recover:FREEZE_SESSION(interrupt=r3b)` | ok | 2 | 2 | - | STOPPED | 2 | NONE | S01=APPROVED | - | stopped |
| 3 | `recover:FREEZE_SESSION` | ok | 2 | 2 | - | STOPPED | 2 | NONE | S01=APPROVED | - | - |
| 4 | `recover:CLOSE_SESSION` | ok | 3 | 3 | - | CLOSED | 2 | NONE | S01=APPROVED | - | - |

#### Trace T20: Recovery interrupted INSIDE R2: the mirror is journaled, not acknowledged (state S3)

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `issue:DISPATCH(S01)` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `crash` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 7 | `recover:FREEZE_SESSION(interrupt=r2a)` | ok | 5 | 4 | DISPATCH | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | normalize,stopped |
| 8 | `recover:FREEZE_SESSION` | ok | 6 | 6 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |
| 9 | `recover:CLOSE_SESSION` | ok | 7 | 7 | - | CLOSED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |

#### Trace T21: Recovery interrupted INSIDE R2: the mirror is acknowledged, the obligation not updated

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `W:STEP_INTENT(S01)` | ok | 4 | 4 | - | OPEN | 1 | MINTED | S01=INTENT_ANCHORED | - | - |
| 5 | `issue:DISPATCH(S01)` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 6 | `crash` | ok | 4 | 4 | DISPATCH | OPEN | 1 | MINTED | S01=WINDOW_OPEN | - | - |
| 7 | `recover:FREEZE_SESSION(interrupt=r2b)` | ok | 5 | 5 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | normalize,stopped |
| 8 | `recover:FREEZE_SESSION` | ok | 6 | 6 | - | STOPPED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |
| 9 | `recover:CLOSE_SESSION` | ok | 7 | 7 | - | CLOSED | 2 | MINTED | S01=WINDOW_OPEN | window_unconfirmed | - |

#### Trace T22: Recovery interrupted INSIDE R2 after the unacknowledged intent was acknowledged as cancelled

Approved steps: S01.

| # | Action | Result | n_j | n_a | P | session | epoch | cred | steps | hold | recovery |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `M:SESSION_OPENED` | ok | 1 | 1 | - | OPEN | 1 | NONE | S01=APPROVED | - | - |
| 2 | `M:CRED_MINT_WINDOW` | ok | 2 | 2 | - | OPEN | 1 | MINT_WINDOW | S01=APPROVED | - | - |
| 3 | `W:CRED_MINT_OUTCOME(MINTED)` | ok | 3 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 4 | `append:STEP_INTENT(S01)` | ok | 4 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 5 | `crash` | ok | 4 | 3 | - | OPEN | 1 | MINTED | S01=APPROVED | - | - |
| 6 | `recover:FREEZE_SESSION(interrupt=r2b)` | ok | 4 | 4 | - | STOPPED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | normalize,stopped |
| 7 | `recover:FREEZE_SESSION` | ok | 5 | 5 | - | STOPPED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | - |
| 8 | `recover:CLOSE_SESSION` | ok | 6 | 6 | - | CLOSED | 2 | MINTED | S01=CANCELLED | credential_unrevoked | - |

### 14.4 Negative cases (each must refuse with the closed reason, fail closed, and send nothing)

| ID | Case | Mutation of the positive example | Expected reason | Invariants |
| --- | --- | --- | --- | --- |
| N01 | approval tampering | flip one byte of any bound field | `approval_signature_invalid` | A01, A02 |
| N02 | wrong domain | signature made for a recovery or other purpose | `approval_signature_invalid` | A02 |
| N03 | replay after success | submit the same envelope again | `approval_replayed` | A09, A10, J11 |
| N04 | replay after stop | resume the spent approval after a crash | `approval_replayed` | A10 |
| N05 | expired at session open | clock after `expires_at` | `approval_expired` | A04 |
| N06 | not yet valid | clock before `not_before` | `approval_not_yet_valid` | A04 |
| N07 | revoked | handle present in the signed revocation list | `approval_revoked` | A04 |
| N08 | stale or substituted revocation list | digest or generation differs from the anchor's | `revocation_stale` | A04, A14 |
| N09 | clock regression | wall time below the high-water mark | `clock_untrusted` | A04 |
| N10 | mismatched plan digest | plan bytes differ from `plan.sha256` | `digest_mismatch` | A05 |
| N11 | digest correct, context wrong | rebuild from authoritative inputs differs | `plan_mismatch` | A05 |
| N12 | mismatched pins | different repository ID or owner | `plan_context_mismatch` | A07 |
| N13 | extra step | approval names a step the plan lacks | `step_not_approved` | A06 |
| N14 | skipped dependency | approved step without its dependency | `dependency_unmet` | A06 |
| N15 | manual item named | step for a `MANUAL`, `BLOCKED_*` or observe control | `step_not_approved` / `operation_unsupported` | O01 |
| N16 | changed value | typed `after` differs from the plan's | `plan_context_mismatch` | A06 |
| N17 | mismatched binding acceptance | predicates digest differs from `ACCEPTANCE` | `plan_context_mismatch` | A06 |
| N18 | synthetic provenance on a real writer | `synthetic` observer key or label with `environment: managed` | `provenance_untrusted` | A08, A11 |
| N19 | wrong audience | other writer, gate or host label | `approval_audience_mismatch` | A11 |
| N20 | trust root substituted | root carried in the approval or older generation | `trust_root_mismatch` | A03, A14 |
| N21 | stale continuity | journal advanced since issuance | `continuity_mismatch` | A09 |
| N22 | journal rollback | local count below anchor | `journal_rollback` | J02, J07 |
| N23 | writer event not acknowledged (state `S1`) treated as normal | the writer appends another event | `anchor_stale` | J02, J17 |
| N24 | whole-state rollback | journal and anchor restored together | **undetected by K2** (documented limit L-03) | J02 |
| N25 | duplicate concurrent effect | second `STEP_INTENT` while one is in flight | `concurrent_effect` | J03, J04 |
| N26 | stale epoch at dispatch | `BeginDispatch` with an advanced epoch | `fence_lost` | J03, J13 |
| N27 | crash at CW4 to CW6 | restart finds a window without a recorded complete outcome | `outcome_unknown`; no retry | J05 |
| N28 | uncertain outcome then a clean GET | read shows the before value | `BEFORE_OBSERVED` only; stays `UNKNOWN`; same-target block stands | J05, J06, J15 |
| N29 | read-after differs | other control changed | `readback_mismatch` / `unrelated_drift` | O05, O06 |
| N30 | foreign ruleset | step would modify an object the plan does not name | `ownership_unproven` | O07 |
| N31 | protection gap | classic absence not established, ruleset unreadable | `evidence_incomplete` | O07 |
| N32 | writer-supplied confirmation | `CONFIRMED` without a valid signed observation or with an incomplete transport | `journal_invalid` | J09 |
| N33 | overbroad credential | permission set exceeds the catalog-derived set | `credential_scope_excess`; token discarded | P06, P10 |
| N34 | credential in a record | any token-shaped value in a plan, journal or output | refusal and redaction defect | P05, X01 |
| N35 | creation ambiguity | creation plan with any approval | `creation_blocked` | C01, C02 |
| N36 | name 404 as absence | `404` offered as authoritative absence | `creation_blocked` | C02 |
| N37 | recovery self-approval | recovery signed with the `plan_approver` key or by the writer | `recovery_unauthorized` | J10 |
| N38 | recovery with a retry action | `action: RETRY` | `approval_malformed` | J06, J10 |
| N39 | **pause after the acknowledgement** | the old writer resumes after the epoch advanced | `fence_lost`; `NOT_SENT` | J13, P04 |
| N40 | token expiry after G4 | provider-reported expiry earlier than `t1` | `credential_expired` | J13 |
| N41 | wall-clock rollback after G4 | anchor clock below the high-water mark | `clock_untrusted` | A04, J13 |
| N42 | revocation after G4 | the approval handle listed before `BeginDispatch` | `approval_revoked` | A04, J13 |
| N43 | gate stall beyond `D` | monotonic time since the window reply exceeds `D` | gate refuses; `NOT_SENT` | J13 |
| N44 | dispatch for a cancelled or windowed intent | a second window for the same intent | `concurrent_effect` | J04, J13 |
| N45 | new same-target session or window while the repository is held | `OpenSession` or `Begin*` after an unconfirmed window | `repository_held` | J14 |
| N46 | mint window issued, report lost | no custody report | repository `HELD` (`mint_unconfirmed`); no re-mint | J16 |
| N47 | revoke window issued, report lost | no custody report | repository `HELD` (`revoke_unconfirmed`); no new effects | J16 |
| N48 | custody mints on a bare digest | writer-supplied digest and session ID only | `credential_intent_invalid` | P10 |
| N49 | custody trusts the peer UID or a historical acknowledgement | valid UID or an old acknowledgement, no current `BeginMint` window | `credential_intent_unanchored` | P10 |
| N50 | forged audit evidence | caller-chosen digest or provenance label, no observer signature | `provenance_untrusted` | O09 |
| N51 | profile confusion | an SSHSIG blob presented as `ed25519-raw/1` or the reverse | `approval_signature_invalid` | A13 |
| N52 | unsigned values | approval carrying digests where typed values are required | `approval_malformed` | A12 |
| N53 | CR-B out of order | approval before designation and pins exist | `designation_missing` | C08 |
| N54 | ancestor-only CI success | success at an ancestor of the tip | CI-1 not satisfied; `binding_point_unbound` | C10, O08 |
| N55 | circular required check | configuration requested before CI-1 | `binding_point_unbound` | C10 |
| N56 | lost update | whole-object request without a demonstrated narrow update | `operation_unsupported` | O04, O10 |
| N57 | activation missing | write operation without `AP-RM-ACTIVATION/1` | `activation_missing` | A15 |
| N58 | normalization of an unacknowledged intent | `S1` with a `STEP_INTENT` | recorded **as cancelled**, never dispatchable | J18 |
| N59 | unmirrored anchor issuance | next writer event before the mirror (`S2`) | `anchor_stale` | J17 |
| N60 | reads that RM-04 cannot make | designation claims "no other branches" as observed | `UNOBSERVED` only; dependent stages `BLOCKED` | C09 |
| N61 | gate timer started on receipt | a signed window arrives after `m0 + D` | the gate refuses and signs `REFUSED_AT_GATE` | J13 |
| N62 | approval expires inside the window | `t0 + D + T_req` later than `expires_at` | `approval_expired` | A04, J13 |
| N63 | paused custody resumes with a historical acknowledgement | no current `BeginMint` window | `credential_intent_unanchored` | P10 |
| N64 | gate crash with no report | the journal gains a fabricated `NOT_SENT` or `TRANSPORT_ERROR` event | `journal_invalid` | J09, J15 |
| N65 | mirror differs from the issuance | any copied field differs | `journal_invalid` | J07, J17 |
| N66 | observation cited twice | the same `observation_id` or nonce in a second event | `observation_replayed` | O09 |
| N67 | observation for another context | different step, session, epoch, repository or expectation | `plan_context_mismatch` | O09 |
| N68 | audience not pinned | an audience that is not an entry of the trust root | `approval_audience_mismatch` | A11, A14 |
| N69 | policy not pinned | a `policy` differing from the trust root's pin | `plan_context_mismatch` | A14 |
| N70 | identity by login only | the owner-by-ID read is missing | `evidence_incomplete` | C04 |
| N71 | CI-1 before initial protection | M12 attempted before M11 | `binding_point_unbound` | C10 |
| N72 | incident gate | `ACCEPT_UNRESOLVED_AND_CLOSE` | `incident_gate_blocked` | J14 |
| N73 | an effect after an uncertain outcome | `STEP_INTENT` (independent or dependent step), `BeginMint` or `BeginRevoke` after `STEP_OUTCOME(UNKNOWN)` | `session_not_open` / `fence_lost` (the session was stopped at the acknowledgement) | J19 |
| N74 | a frozen session normalized into `CLOSED` | `FREEZE_SESSION` with an unacknowledged `SESSION_CLOSED` | the closure is recorded **as cancelled**, the session stays `STOPPED`, no refusal after a change | J20 |
| N75 | resend after a lost reply | a second `BeginDispatch` while the issuance is pending | `anchor_stale` | J17 |
| N76 | request context without `issued_at` | a context missing the typed issuance time | `evidence_incomplete` | O11 |
| N77 | substituted issuance time or requester | `issued_at` or `requester_role` differs from the signed digest | `plan_context_mismatch` | O11 |
| N78 | scope equal, coverage different | `controls` differs from the plan's control set while `scope` matches | `evidence_incomplete` | O11 |
| N79 | results digest differs | `results_sha256` differs from the digest of the retained `ControlResult` tuple | `evidence_incomplete` | O11 |
| N80 | STOP present in a snapshot | `inspection.stop_present` is true | `evidence_incomplete` | O11 |
| N81 | live environment while the live gates are open | an approval with `environment` `disposable` or `managed` | `live_gate_blocked` | J21 |
| N82 | recovery refuses after changing the anchor | any recovery precondition failing after R1 | not permitted: preconditions are checked **before** R1 (`journal_invalid` before any change) | J20 |
| N83 | anything else during an outstanding recovery | `Begin*`, `Advance` or another recovery while the freeze obligation is outstanding | `recovery_pending` | J20 |
| N84 | duplicate frozen-stop event on resume | the exact `SESSION_STOPPED` is already the last acknowledged event and the obligation is not cleared | the obligation is cleared and **nothing is appended** | J20 |
| N85 | conflicting identity at R3 | a pending event that is not the exact R3 event, another record's frozen stop, two exact-identity events, or `S2`/`S3` at R3 | `journal_invalid`, BLOCKED, no mutation | J20 |
| N86 | control coverage used as administrative scope | `scope` taken from `ActualState.scope` | `evidence_incomplete` (the `scope` row fails) | O11 |
| N87 | wrong requester role for a snapshot | `requester_role` `writer` | `plan_context_mismatch` | O11 |
| N88 | request issued after it was observed, or observed after the trusted time | `request_issued_at` later than `observed_at`, or `observed_at` later than the injected trusted time | `evidence_incomplete` | O11 |
| N89 | results-array digest offered as the report digest | `report_sha256` equal to `results_sha256` | `evidence_incomplete` (the `report_sha256` row fails) | O11 |

## 15. RM-07 handoff: invariants, requirements and future test matrix

### 15.1 Security invariants

Invariants are referenced elsewhere as `INV-` followed by the identifier (for example
`INV-A09`).

| ID | Invariant |
| --- | --- |
| A01 | An approval is a signature by a key pinned in the root-managed trust root that the anchor holds authoritatively; no string, reference, comment, Issue, model output, boolean, host, UID, hash or self-signed receipt is an approval |
| A02 | The signing input is domain separated by purpose; a signature for another purpose never verifies as an approval and vice versa |
| A03 | The trust root is read only from the root-managed path, never from the approval, plan or target repository, and must equal the anchor's authoritative root |
| A04 | Window, revocation and clock are checked at session open **and by the anchor at every `Begin*`**; a window never extends past approval expiry; a window already issued is not recalled; clock failure stops; expiry is an upper bound, not freshness |
| A05 | Full-context plan rebuild (`verify_existing_plan`) is mandatory; parse success or digest equality alone is insufficient |
| A06 | The approved step set, typed values and exclusions are exact and dependency-closed; nothing is added, skipped, widened or changed after approval |
| A07 | Repository identity is bound by numeric ID and exact name from the plan's pins; substitution refuses |
| A08 | A real effect requires a complete snapshot whose provenance is **derived** from a valid observer signature |
| A09 | An approval is bound to the journal and anchor state it was issued against and is one-use, indexed by `approval_id` and `approval_sha256` at the anchor |
| A10 | An approval is bound to one session and is spent when the session stops; it is never resumed |
| A11 | Audience and environment are bound; a `synthetic` environment never reaches a real credential or transport |
| A12 | The signing tool derives the record from the verified plan and displays the typed values, exclusions and counts that the signature covers; the verifier re-derives the record |
| A13 | Raw Ed25519 and SSHSIG are distinct profiles bound into the key ID and the record; neither verifies as the other; the profile choice is gated (B-02) |
| A14 | Trust-root and revocation records are chained, generation-checked and compared by digest equality against the anchor; rollback and substitution refuse |
| A15 | No write operation is eligible without a signed `AP-RM-ACTIVATION/1` risk acceptance and the independent proofs it references; **the activation is necessary and never sufficient**, and does not supply the missing G-LIFE and G-OUT proofs |
| P01 | RM principals are distinct from every existing principal; no credential, key, journal or socket is shared |
| P02 | No RM credential, handle, IPC or write capability is reachable from a worker, Publisher, Orchestrator, Scheduler, Worker Manager, admission, custody or signer path |
| P03 | The verifier has no network and no credential |
| P04 | The writer holds **no credential**: no token, no App key, no signing key. The token exists only in custody and the gate |
| P05 | No credential or secret appears in argv, environment, inherited FDs, logs, plans, approvals, journal, anchor, fixtures or outputs |
| P06 | The credential is narrowed to one repository and the catalog-derived permission set; if narrowness cannot be shown, the operation is manual or blocked and a broader token is never used |
| P07 | A claim of OS isolation requires real negative probes across the actual boundary |
| P08 | Installed code is immutable and imports no untrusted path |
| P09 | Only the gate has network egress to the provider write endpoints; the writer, verifier and audit principals have none, and this is enforced by the OS |
| P10 | Custody mints only against a verifier-signed intent whose permission set it re-derives from its own catalog, whose repository, App and installation equal its own pins, **and** a current mint window that it obtains from the anchor itself; the intent is consumed atomically at `BeginMint`; SO_PEERCRED is routing only; there is no general mint endpoint |
| O01 | Only approved `CANDIDATE_CHANGE` hardening steps produce effects; never `MANUAL`, `BLOCKED_*`, `OBSERVATION_ONLY`, `PENDING_CREATION`, unsupported or observe controls |
| O02 | The operation catalog is closed; the gate builds every request from a catalog entry and the **verifier-signed** approved step values; the anchor recomputes the digest from the same stored values; no generic client |
| O03 | No destructive, widening, replacing, adopting, transferring, renaming, visibility, protection-disabling, access-granting or merge operation exists |
| O04 | One operation changes one control through a demonstrated narrow or conditional update; unrelated fields are not re-submitted from a stale read |
| O05 | Before every effect a fresh, complete, signed observation is compared with the expected state; unrelated drift stops |
| O06 | A write response is never evidence; the audit principal's signed read-after is |
| O07 | Only objects the plan names with exact current content are modified; unknown settings are preserved |
| O08 | Check identity, check success, requiredness and effective governance are separate facts; the skeleton is not CI |
| O09 | Audit evidence is a signed observation of a typed variant that binds the full observed identity, scope, completeness, STOP metadata, request context, expected state, session, epoch, step and time; a nonce is **consumed once, at the anchor**, when the citing event is accepted; other participants verify read-only; no caller-chosen digest, label or channel alone establishes authenticity |
| O10 | A read-after cannot prove the absence of a lost update; an operation without a demonstrated narrow update or an independently enforceable exclusivity premise stays manual or blocked |
| O11 | An observation binds the typed request issuance time and requester role, its control coverage (separate from administrative scope), the canonical `results_sha256` of the retained `ControlResult` tuple and the `InspectionBinding` metadata, and is compared with the plan only through existing fields |
| J01 | A `STEP_INTENT` is committed, fsynced, read back and acknowledged; this consumes the attempt and authorizes **nothing** to be sent |
| J02 | The anchor is independent of the writer UID and validates transitions and signatures; a journal-derived hash is not an anchor |
| J03 | A fencing epoch is checked by the anchor at every issuance (BD2) as well as at append |
| J04 | At most one effect is in flight per approval and per repository, held by the anchor |
| J05 | A window without a signed report is unknown by absence and consumes the attempt; a new epoch, a released lock, a dead process, an expired or revoked token, a restart, a 404, an absent GET, a before-value read, a complete HTTP response or any elapsed time never establishes the absence of a remote effect |
| J06 | No automatic rollback, adoption, repair, resend, re-mint or destructive recovery; no recovery action writes to the managed repository |
| J07 | The event and transition tables are closed and validated on append and on open |
| J08 | Uncertain local or anchor state poisons the session |
| J09 | `CONFIRMED` requires a gate-signed `RESPONSE_2XX` report and a valid signed read-after observation; it states state at the observation time, not attribution and not that nothing remains outstanding; a missing report is never fabricated into an event |
| J10 | Recovery needs a separate key role and closed actions and is never self-approved or accepted inside the recovered session |
| J11 | Full history is retained; replay cannot be hidden by credential or namespace rotation |
| J12 | Reports never describe local durability as exactly-once remote execution |
| J13 | Dispatch, mint and revoke authority is a bounded window issued by the anchor **at the effect time** and enforced by the executor's own pre-request monotonic deadline measured from before the anchor call; without a separate gate, a separate anchor, the OS egress boundary and the clock assumptions A-CLK1..A-CLK2, it is not established and every write stays BLOCKED |
| J14 | After a window was issued, a step that does not end `CONFIRMED`, or a mint or revoke window without a confirming signed report, leaves the repository `HELD`; no finite wait or timer releases a hold; only the BLOCKED incident gate does |
| J15 | An observed `after` value establishes state, not attribution; an observed `before` value is nonterminal evidence and never `RECONCILED_NO_EFFECT` |
| J16 | Credential mint and revoke are separate bounded effects with their own current windows, mirror events and derived unknown state; no blind re-mint or retry; a historical acknowledgement is never authorization |
| J17 | The journal and the anchor are always in one of the four states `S0`..`S3` of section 9.6; a pending anchor issuance or an unacknowledged writer record is legitimate and is not rollback; the mirror precedes every other writer event |
| J18 | Normalization under a signed freeze records an unacknowledged `STEP_INTENT` only as cancelled and an evidence event only as evidence; it never upgrades a state and never bypasses the mirror |
| J19 | The anchor stops the session **atomically at the acknowledgement** of a `STEP_OUTCOME` of `UNKNOWN` or `MISMATCH`, a refused mint or a refused revoke; a derived unknown keeps its step in flight; no effect (step, mint, revoke, window) is admitted afterwards, and no admission gap depends on a cooperative writer |
| J20 | Every recovery precondition is checked before the first anchor-side change; `FREEZE_SESSION` is three separately persisted steps with an anchor-held obligation; **the frozen-stop event has an exact identity `(SESSION_STOPPED, frozen_by_recovery, recovery_sha256)`, a record produces at most one, and a resume appends only when it is absent, acknowledges the exact pending event, or clears the obligation without appending; any conflicting identity, duplicate or unclassifiable persistence state is BLOCKED with no mutation**; a pending state-changing session event is recorded as cancelled and a frozen session is never normalized into `CLOSED`; no atomicity across the journal and the anchor is claimed |
| J21 | Live dispatch, mint, revoke and follow-on same-target effects are BLOCKED until the enforceable lifetime (G-LIFE) and the outstanding-effect or exclusivity requirement (G-OUT) are independently established or separately decided; no exposure bound is claimed under the unproven A-CLK3; the synthetic sequence runs only under injected assumptions |
| C01 | Creation stays blocked; no approval unblocks it |
| C02 | A creation attempt is never an availability probe; no 404, 403, 422, empty list, flag, approval, name match or timestamp proves absence or ownership |
| C03 | Designation needs the full pin set, signed identity and pristine-state observations (with `UNOBSERVED` where RM-04 cannot read) and a signature; it is not adoption |
| C04 | The repository ID is bound by an independent signed read; no later effect on a name match alone |
| C05 | No developer, worker, Publisher or per-worker App access before verified governance and a separate approval |
| C06 | An omitted or `UNVERIFIED` required control never yields `COMPLIANT` or bootstrap success |
| C07 | Enrollment is not admission and evidence is not authorization |
| C08 | The CR-B order of section 11.4 holds: identity (owner by login and by ID, and the repository), complete pins, designation, inspection, plan, approval; CR-B is not creation |
| C09 | A read that RM-04 cannot make is `UNOBSERVED`, never assumed; stages that depend on it stay blocked; the allowlist is not widened here |
| C10 | Initial protection precedes CI-1 (exact tip, workflow and checkout identity, success); required-check configuration follows CI-1; CI-2 (configured requiredness and effective governance) follows the configuration; an ancestor's success is insufficient |
| X01 | Diagnostics carry closed reason codes and schema locations only |

### 15.2 RM-07 implementation requirements

| # | Requirement |
| --- | --- |
| R-01 | RM-07 implements against **fakes only**: a fake transport, fake signed observations, a fake clock, a fake anchor, a fake custody, a fake gate and temporary storage; no real credential, network, host path or GitHub access |
| R-02 | Pure parts (record parsing, verification V1..V13, step derivation, catalog, state tables) perform no I/O, read no clock and generate no identifier; time, randomness and storage are injected |
| R-03 | The verifier module imports no network, subprocess (unless B-02 selects an external verifier), credential or journal code (enforced by an AST test) |
| R-04 | The writer constructor holds no credential and refuses a transport; the gate constructor refuses a request not derived from the catalog; both refuse `environment: synthetic` configuration with a real transport |
| R-05 | The operation catalog is a closed enumeration whose digest equals the approval's; a test enumerates all 19 controls and the 7 dispositions and asserts the mapping of 7.2 and 7.3 **against the RM-05 `_mutation` source** |
| R-06 | The journal reuses AP-AJ **patterns** in a new module and namespace; its schema and transition table are exactly those of 9.4 |
| R-07 | The anchor interface is exercised with a faithful fake and a **lying** fake (stale acknowledgements, reordered windows, replayed epochs) so that tests prove the gate never sends on a stale or missing window |
| R-08 | Every crash window CW0..CW19 has a fault-injection test that stops the process model at that point and asserts the restart state, the stop and that nothing is re-sent; CW3 includes a writer that pauses after the acknowledgement |
| R-09 | Mutation testing of the verifier and of the G3, G4 and G5 gates with strict killed-versus-setup-error accounting |
| R-10 | Redaction tests: no value, secret-shaped string, path or header in any `repr`, error, event or output; closed reason codes only |
| R-11 | Synthetic golden fixtures only; no real owner, repository, host, user or numeric identifier in tests, fixtures or documentation; a scan outside the repository confirms it |
| R-12 | No CLI, service, package payload, dependency, CI change or live access (those are RM-08 and RM-09) |
| R-13 | No operation is registered as enabled; activation is a signed record verified by V13 |
| R-14 | The verifier is implemented for exactly one signature profile; the other profile's records are refused |

### 15.3 Future test matrix mapped to invariants

Level `fake` runs in RM-07; level `disposable` needs RM-09 authorization and a disposable
owner; level `probe` needs the isolation evidence of section 6.8.

| Test | What it proves | Invariants | Level |
| --- | --- | --- | --- |
| WT-01 | malformed, oversized, unknown or duplicate fields refuse; typed values required | A01, A12 | fake |
| WT-02 | signature failure on any mutated bound field; wrong key role | A01, A02 | fake |
| WT-03 | trust root only from the root path; older generation, wrong predecessor or self-signed root refuses | A03, A14 | fake |
| WT-04 | audience, environment and host binding | A11 | fake |
| WT-05 | window, clock regression and high-water time | A04 | fake |
| WT-06 | revocation, stale revocation digest and generation | A04, A14 | fake |
| WT-07 | replay across sessions, restarts and credential rotation (both `approval_id` and `approval_sha256`) | A09, A10, J11 | fake |
| WT-08 | plan digest vs full-context rebuild (digest correct, context wrong) | A05 | fake |
| WT-09 | step-set exactness, dependency closure, manual or unsupported items, exclusions | A06, O01 | fake |
| WT-10 | repository and owner substitution | A07 | fake |
| WT-11 | provenance derivation and completeness refusal | A08, O09 | fake |
| WT-12 | continuity mismatch after any intervening event | A09 | fake |
| WT-13 | the signing tool derives the record from the verified plan; the display contains every authority-affecting field; displayed and signed bytes come from one record | A12 | fake |
| WT-20 | repository settings partial update leaves unspecified fields unchanged | O04, O10 | disposable |
| WT-21 | installation token narrowing to one repository and a permission subset | P06 | disposable |
| WT-22 | Actions permissions update preserves unspecified fields; narrow shape | O04, O10 | disposable |
| WT-23 | workflow-permissions sibling-field behavior | O04, O10 | disposable |
| WT-24 | minimal effective permission per operation, and what that permission also permits | P06, A15 | disposable |
| WT-25 | read-after consistency and completeness delay | O05, O06 | disposable |
| WT-26 | provider idempotency and meaning of non-2xx responses | J05, J12 | disposable |
| WT-27 | absence of compare-and-set; race window measurement | O05, O10 | disposable |
| WT-30 | classic whole-object replacement semantics | O04, O07 | disposable |
| WT-31 | classic sub-resource narrow updates, if any | O04 | disposable |
| WT-32 | ruleset create, update, ID retention and plan-named ownership | O07 | disposable |
| WT-33 | effective union incl. organization rulesets and bypass observability | O07, O08 | disposable |
| WT-34 | atomicity of a single protection update | O04, O10 | disposable |
| WT-40 | local durability on the real storage stack, kill at each CW | J01, J08 | probe |
| WT-41 | the anchor refuses a stale epoch, a second in-flight intent and a bad transition at append and at every `Begin*` | J02, J03, J04 | fake + probe |
| WT-42 | rollback detection (journal-only, anchor-only) and the undetected whole-state case | J02 | fake + probe |
| WT-43 | a window without a report is unknown by absence at CW4..CW9, with no resend and no fabricated event | J05 | fake |
| WT-44 | recovery closed actions, role separation, not inside the session | J06, J10 | fake |
| WT-45 | `CONFIRMED` needs a gate-signed `RESPONSE_2XX` report and a valid signed read-after | J09 | fake |
| WT-46 | poison on uncertain local or anchor state | J08 | fake |
| WT-47 | concurrent writers on one repository | J03, J04 | fake |
| WT-48 | history capacity and namespace rotation accounting | J11 | fake |
| WT-49 | report text never claims exactly-once or attribution | J12, J15 | fake |
| WT-50 | worker, Publisher and CP runtime cannot reach any RM asset | P01, P02, P07 | probe |
| WT-51 | verifier has no network or credential | P03 | fake (AST) + probe |
| WT-52 | no credential in argv, env, FDs, logs, records or outputs; the writer holds none | P04, P05, X01 | fake + probe |
| WT-53 | creation plan refuses under any approval; 404 is not absence | C01, C02 | fake |
| WT-54 | designation requires pins, signed identity and observations, `UNOBSERVED` handling | C03, C04, C09 | fake |
| WT-55 | no developer or worker access before verified governance | C05 | disposable |
| WT-56 | an omitted or UNVERIFIED control never yields COMPLIANT | C06 | fake |
| WT-57 | enrollment never admits; evidence never authorizes | C07 | fake |
| WT-58 | **a writer that pauses after the acknowledgement cannot dispatch** after the epoch advanced (trace T9) | J03, J13, P04 | fake |
| WT-59 | expiry, revocation and clock regression between window issuance and dispatch: the window never outlives approval expiry and the next `Begin*` refuses | A04, J13 | fake |
| WT-60 | **a window acknowledgement delivered after `m0 + D` is refused by the executor**; the gate also refuses after a clock disagreement, after token expiry before `t1` and for a request or value not matching the verifier-signed step and the anchored digest | J13, O02 | fake |
| WT-61 | a hold is created by an unconfirmed window and is **not** cleared by a new epoch, a released lock, a dead process, an expired or revoked token, any elapsed time or a complete response; the incident gate stays blocked | J05, J14 | fake |
| WT-62 | provider token lifetime, recorded only as evidence; it is **not** used to release a hold | J16 | disposable |
| WT-63 | a before-value read never resolves an uncertain effect; an after-value read is state, not attribution | J05, J15 | fake |
| WT-64 | mint and revoke are separate windows and effects; unknown outcomes hold the repository; no re-mint | J16 | fake |
| WT-65 | custody refuses a bare digest and session ID, a peer-UID-only caller and a historical acknowledgement, re-derives the permission set and consumes the intent atomically | P10 | fake |
| WT-66 | the four states `S0`..`S3`, mirror precedence, normalization under a freeze, and refusal of invalid states | J17, J18 | fake |
| WT-67 | observation signature, key role, full identity, request context binding, and consumption of a nonce exactly once at the anchor while other participants verify read-only | O09 | fake |
| WT-68 | signature profile separation and purpose separation | A02, A13 | fake |
| WT-69 | CR-B order, designation required, `UNOBSERVED` items keep stages blocked | C08, C09 | fake |
| WT-70 | CI-1 on the exact tip (ancestor and stale revisions refuse), CI-2 after configuration, no circularity | C10, O08 | fake |
| WT-71 | lost update with a fake provider that only supports whole-object replacement: the operation is refused | O04, O10 | fake |
| WT-72 | activation required; missing or expired activation blocks every write | A15 | fake |
| WT-73 | a gate stall between the last check and the send, driven by a fake clock, is reported as the documented residual and never as success | J13 | fake |
| WT-74 | the signed records of section 4.6 and 9.4 support every verification step: each required field is available when its record is created and the digest scopes are acyclic | A14, J07, J17 | fake |
| WT-75 | the model traces of section 14.3 replay against the transition table | J07, J17, J18 | fake |
| WT-76 | `UNKNOWN` and `MISMATCH` (and a refused mint or revoke) stop the session at the acknowledgement; an independent next step, a dependent next step, a mint and a revoke are all refused (traces T14, T16, T17; the exact review reproduction) | J19 | fake |
| WT-77 | an unacknowledged `SESSION_CLOSED` under a freeze is cancelled, the session stays `STOPPED`, nothing is refused after a change (trace T10; the exact review reproduction) | J20 | fake |
| WT-78 | a lost `Begin*` reply leaves a durable issuance that is reconciled by a read-only `Query`, never resent (trace T11) | J17, J20 | fake |
| WT-79 | a recovery interrupted at R1 or R2 refuses everything else and resumes from the same record (traces T12, T13); a journal that is none of `S0`..`S3` blocks **before** R1 | J20 | fake |
| WT-80 | the V10 comparisons of 4.9.1 through the existing APIs: identity, `actual_sha256`, `results_sha256`, exact `controls`, `InspectionBinding` including `stop_present`, scope separate from coverage | O11, A08 | fake |
| WT-81 | the request context's `issued_at` and `requester_role`: missing, substituted, in the future and replayed contexts are refused | O09, O11 | fake |
| WT-82 | the verified-facts, gate-report and custody-report payloads of 4.10: each binding (context, window, identity, result, time) is verified and a mismatch refuses | O09, J09 | fake |
| WT-83 | `disposable` and `managed` approvals are refused with `live_gate_blocked` while G-LIFE and G-OUT are open | J21 | fake |
| WT-84 | interruptions **inside R3** (`r3a`: the exact event journaled, not acknowledged; `r3b`: acknowledged, obligation not cleared): the resume acknowledges or clears without appending a duplicate (traces T18, T19; the exact review reproductions A and B) | J20 | fake |
| WT-85 | interruptions **inside R2** (`r2a`, `r2b`) resume correctly, including the acknowledgement of an unacknowledged intent as cancelled (traces T20, T21, T22) | J20 | fake |
| WT-86 | forged persistence states block the resume with `journal_invalid` and **no mutation**: a conflicting pending event, another record's frozen stop, a duplicate exact identity, an exact event that is not the last acknowledged, a pending issuance at R3, the exact event present while R2 is outstanding | J20 | fake |
| WT-87 | the partial V10 reference checker: the genuine `ExistingPins.admin_scope` and exact `ActualState.scope` coverage pass; wrong requester role, issuance later than observation, observation later than the injected trusted time, context substitution and the optional report binding (results-array digest offered as the report digest, missing, unexpected) fail exactly their rows | O09, O11 | fake |

### 15.4 Independent security reviewer checklist

- The diff is exactly one modified Markdown file (the RM-06 contract) plus optional narrow
  links; no code, test, schema, dependency, package manifest, CI, `AGENTS.md`, ADR or other
  active contract changed.
- Labels are honest: nothing is claimed implemented, authenticated, deployed, live-tested or
  provider-verified; ASSUMPTION, DECISION, BLOCKED and NOT_RUN are visible.
- Section 7.2 matches the accepted RM-05 source for all 19 controls (directions, reasons,
  scopes, stages, prerequisites); the cross-check of section 17.5 is reproducible.
- The approval is a signature over exact bytes **including typed values**, with domain and
  profile separation; no string, digest, comment, boolean, reference, host or self-signed
  trust root can approve (4.1, A01..A04, A12..A14); the verifier selection is gated (B-02).
- Full-context plan rebuild is mandatory (A05, 4.5); the signing tool derives and displays
  what it signs (4.4).
- Plan approval, credential acquisition, effect authorization, intent consumption and
  **dispatch authorization** are separate grants (5.1); a paused writer holds no dispatch
  authority (8.3, CW3); local authorization is not remote arrival.
- The journal's closed schemas, nullability, transition table, normal trace and crash traces
  are mutually consistent (9.4, 14.2, 14.3); credential mint and revoke are separate bounded
  effects (9.5, 10.4); catch-up cannot upgrade a state (10.5).
- Administrative writer, audit, verifier, credential custody, gate and anchor are distinct
  principals; the writer holds no credential and has no route to the provider (6.1, P04, P09).
- Provider permission breadth is separated from application confinement; no operation is
  eligible without activation and proofs (6.4, A15); whole-object replacement is not accepted
  on the strength of a read-after (7.7, O10).
- Creation stays blocked; CR-B is not creation; the order is executable; unsupported reads
  are `UNOBSERVED` and the allowlist is not widened; CI-1 and CI-2 are separate and
  non-circular (11).
- Links resolve; terminology matches ADR 012, RM-02 to RM-05, AP-AJ/1, AP-TB/1, CP-01,
  CP-02; all examples are fabricated.
- The implementing agent is not the reviewer; this document performs no self-review.

## 16. Consistency with existing contracts

| Contract | Treatment |
| --- | --- |
| ADR 012 | No normative amendment. Sections 6, 9, 10, 15 and 18 are applied. **Creation stays a core MVP capability that this document does not meet**: the absence gate is preserved and CR-B is a proposed *separate* flow whose use as an RM-09 scope needs separate review |
| AP-PKG/2, ADR 007 | Untouched; no manifest, command or module change; RM-08 owns it |
| AP-TP/1 | Untouched; no receipt extension; RM state is separate |
| AP-TB/1 | Freshness is transition-local; no TTL; evidence levels used; RM is an additional administrative domain |
| AP-AJ/1 | Patterns reused, schema not reused; the anchor producer stays NOT_IMPLEMENTED until RM-07/host work |
| CP-01, CP-02 | Principal, IPC, ledger, UNKNOWN, fencing and recovery rules mirrored; no identity, key or journal shared |
| AP-SM/2 | Human-only merge unchanged; RM reports merge restrictions only |
| RM-02, RM-04, RM-05 | APIs and semantics preserved and **cross-checked against source (section 17.5)**; no change to schemas or source; the RM-04 GET allowlist is not widened |
| Gate #73, exit 13, `LIVE_NO_GO` | Unchanged |

## 17. Remaining decisions, blockers and limits

### 17.1 Blockers and required decisions

| ID | Item | Needed before |
| --- | --- | --- |
| B-01 | Operator acceptance of each `WD-nn` choice (or an alternative) | RM-07 scope freeze |
| B-02 | Signature profile (`ed25519-raw/1` or `sshsig/1`), verifier implementation, operator signing tool and hardware key custody for the chosen profile | RM-07 verifier, RM-08 |
| B-03 | Independent anchor (K2/K3) design, the dispatch-window ledger and the crash-safe advance protocol (AP-AJ continuity producer is NOT_IMPLEMENTED) | any live apply |
| B-04 | Provider proofs WT-20 to WT-27 and WT-30 to WT-34 on a disposable owner | activation of any write |
| B-05 | Installed-App count (WD-14) | any claim of verified bootstrap or enrollment |
| B-06 | Creation contract: automated creation stays BLOCKED; CR-B is not creation and defining an RM-09 milestone around it needs separate architectural review and operator approval | any RM-09 scope definition using CR-B |
| B-07 | CP-01 amendment for RM principals (including the gate and the anchor) and the ADR 007 manifest amendment | RM-08 |
| B-08 | A separately authorized RM-04 successor read contract for branches, commits, trees, contents, ruleset lists, workflow definitions, runs and logs (the GET allowlist is not widened here) | verification of the initial commit, automated CI-1, pristine-state evidence |
| B-09 | Real isolation evidence (6.8), including the gate egress boundary and the writer's lack of a provider route | any live use |
| B-10 | Administrative App registration and custody are manual operator steps | C2 |
| B-11 | Independent security review of this document | RM-07 start |
| B-12 | The incident-review procedure behind `ACCEPT_UNRESOLVED_AND_CLOSE` (WD-18); until defined, **every hold stays and the incident gate is BLOCKED** | any new same-target session, mint, intent or window after a hold |
| B-13 | Provisioning of generation 1 of the trust root and of the anchor ledger (root of trust) | any live use |
| B-14 | A reviewed record type for created-object ownership, if ever needed | automation of rulesets or protection |
| B-15 | Evidence of the provider's maximum token lifetime (WT-62) and of its behavior for a late request; **recorded as evidence only, never used to release a hold** | any statement about token or request persistence |
| B-16 | **G-LIFE**: an enforceable lifetime for windows and credentials that survives an executor stall between X5 and the kernel send (A-CLK3); no mechanism is designed here | any live dispatch, mint or revoke |
| B-17 | **G-OUT**: independent establishment that no provider-side processing of an earlier request remains outstanding, or an exclusivity guarantee, or a separately reviewed architectural decision on the residual risk | any live follow-on same-target effect |

### 17.2 Residual limits

| ID | Limit |
| --- | --- |
| L-01 | The provider cannot enforce the closed allowlist; the permission class is broader than the operation; a compromised gate holds everything the token allows, and a compromised custody under C2 exposes the App key |
| L-02 | A key authenticates possession, not human intent; a compromised operator workstation or key can sign anything; the operator is trusted to create the repository in CR-B |
| L-03 | With K2 alone, restoring the whole VM (journal and anchor) is undetectable; K3 or K1 operator memory is required for managed repositories |
| L-04 | A rollback of the trust-root file and its local records is undetectable unless the anchor's authoritative digest survives it |
| L-05 | Root, hypervisor or anchor compromise is outside this contract |
| L-06 | The provider offers no known idempotency; "never knowingly twice" is the guarantee, not exactly-once |
| L-07 | The race between G3 and dispatch cannot be closed; an external identical change is indistinguishable from ours; an observed state is never attribution |
| L-08 | Drift outside the plan's observed control set and identity pins is undetected |
| L-09 | The audit and writer principals share a host; collusion or compromise of the audit principal forges observations that every consumer accepts |
| L-10 | All provider semantics are ASSUMPTION until the WT proofs exist |
| L-11 | Lexical lint of rendered templates is not proof of the absence of secrets or private identities |
| L-12 | Window enforcement rests on the executor's local pre-request deadline, the clock assumptions A-CLK1 to A-CLK3 and the transport assumption A-NET; **A-CLK3 is not established and no exposure bound is claimed**; no finite `D`, `T_req` or wait is a proof: a stall of the executor between its last check and the send, provider-side processing after the executor gave up, and clock disagreement between separate hosts remain possible, and an issued window cannot be recalled |
| L-13 | A repository stays held after any unconfirmed window or unconfirmed mint or revoke until a review procedure that does not yet exist (B-12); no wait, timer or complete HTTP response releases it, so every interrupted run blocks the repository |
| L-14 | A demonstrated narrow update still leaves a same-field race with an external actor |
| L-15 | A matching read-after and any later reread cannot exclude a delayed provider-side change that lands after the last read |

### 17.3 NOT_RUN

No approval was created or verified; no key, signature or trust root exists; no journal,
anchor, gate, custody, socket, service or UID exists; no credential was inspected or used; no
GitHub read or write occurred; no isolation probe was run; no provider behavior was tested;
no CLI, package or CI change was made. Combined main and integration validation is NOT_RUN.
Nothing in this document is evidence of runtime behavior.

### 17.4 Closed writer reason codes (PROPOSED)

These are in addition to the RM-05 reason codes, which are preserved
([planning section 10](repository-manager-planning.md)). They are bounded labels; none
echoes a value.

`approval_malformed`, `approval_signature_invalid`, `trust_root_mismatch`,
`approval_audience_mismatch`, `approval_not_yet_valid`, `approval_expired`,
`clock_untrusted`, `approval_revoked`, `revocation_stale`, `approval_replayed`,
`plan_mismatch`, `digest_mismatch`, `plan_context_mismatch`, `step_not_approved`,
`scope_missing`, `operation_unsupported`, `dependency_unmet`, `evidence_incomplete`,
`provenance_untrusted`, `continuity_mismatch`, `designation_missing`, `activation_missing`,
`anchor_stale`, `unrelated_drift`, `pin_mismatch`, `readback_mismatch`, `outcome_unknown`,
`ownership_unproven`, `credential_peer_mismatch`, `credential_intent_invalid`,
`credential_intent_unanchored`, `credential_scope_excess`, `credential_expired`, `session_not_open`, `recovery_pending`, `live_gate_blocked`, `credential_intent_consumed`, `credential_window_elapsed`, `dispatch_window_elapsed`, `observation_replayed`, `repository_held`, `incident_gate_blocked`,
`journal_rollback`, `journal_invalid`, `fence_lost`, `concurrent_effect`,
`creation_blocked`, `recovery_unauthorized`,
`binding_point_unbound`, and the event-only labels `intent_committed` and
`outcome_confirmed`. **Hold reasons** (a closed set, section 5.2 and 14.2): `window_unconfirmed`,
`step_unresolved`, `mint_unconfirmed`, `revoke_unconfirmed` and `credential_unrevoked`.

### 17.5 Documentation validation performed for this revision

This is **document validation, not a runtime test**, and it proves nothing about an
implementation. The review archive contains the scripts and logs: (a) a script that imports
the accepted RM-05 module and re-derives, for every control and direction, the classification,
reason, scope and stage and compares them to the rows of section 7.2 (F01); (b) a **PARTIAL**
reference checker that imports the accepted RM-05 and RM-02 modules, checks that **every
`Class.field` reference of section 4.9.1 exists**, and runs the V10 comparison table
(identity, administrative scope from `ExistingPins.admin_scope`, control coverage from
`ActualState.scope`, results digest, optional report digest, inspection metadata, request
context, requester role and time against an **injected** trusted time) on a real plan;
signatures, key roles, nonce consumption and the anchor clock are abstracted; (c) checks of local
links, table column counts, balanced code fences, defined and referenced identifiers,
parseable JSON blocks and synthetic-only content; (d) an **executable model of sections 5, 9
and 10** and a script that **parses the event, origin, digest-scope and recovery tables and
every trace table of section 14.3 from this document and replays each row against the
model**, checking the stated state vector, the refusals and their reasons; (e) **differential reproductions** of every failure reported against the previous revisions (an effect admitted after an `UNKNOWN` outcome; a refusal after a recovery had already mutated the anchor; a resume refused or duplicated when the recovery is interrupted **inside** R3; the three defects of the previous review-only V10 checker), run against the previous and the current model or checker with setup errors reported separately, plus **fail-closed resumption tests** that forge conflicting persistence states and require refusal without mutation; (f) `git diff
--check`; and (g) the repository's baseline suite, run only to show the document did not break
it. **Passing the link and table checks is not evidence of protocol correctness**; the replay
checks the protocol *as written in this document* against a model that encodes the same
tables, and it is only as strong as that model.

## 18. Disposition of the independent review findings (RP-01)

| Finding | The contradiction | How this revision removes it, or keeps the operation blocked |
| --- | --- | --- |
| F01 | Control 5 reversed RM-05 (`delete_branch_on_merge`) | Section 7.2 now states `true -> false` as the candidate and `false -> true` as MANUAL `branch_deletion_behavior`; all 19 rows (shapes, reasons, scopes and stages, including `required_checks` for control 16) are re-derived from `_mutation`, `SCOPE_OF` and `STAGE_OF` by the validation of 17.5; no RM-05 source or policy changed |
| F02 | The anchor fenced journal advancement, not the GitHub request; a writer paused after G4 could send after a new epoch | Sections 5.1, 8.3, 9.5, 10.2: the token is held only by a separate gate; G4 authorizes nothing to be sent; the **anchor issues a bounded dispatch window at dispatch time** (BD1..BD10, re-evaluating expiry, revocation, clock and epoch); a same-target quiescence interval and incident gate follow any opened window; CW3, TM-26..28, N39..N45, J03, J13, J14, J15 and WT-58..WT-61, WT-63, WT-73 cover it. Where the gate, anchor or egress boundary cannot be established, writes stay BLOCKED. `RECONCILED_NO_EFFECT` is removed; a before-read is nonterminal evidence; an after-read is state, not attribution; no exactly-once claim |
| F03 | Journal schemas could not implement the protocol | Section 9.4 defines discriminated events with required and nullable fields, typed bindings for approval ID and digest, credential intent, scope and lease, binding point and evidence, recovery digest and a conservative window; section 5 separates approval, session, credential, step and dispatch states and a valid terminal predicate; 14.2 and 14.3 give consistent normal and crash traces; 10.5 defines recovery for a final `STEP_INTENT` and a safe catch-up that records authority-bearing events as cancelled; mint and revoke are separate bounded effects (9.5, 10.4) |
| F04 | Digests only; unspecified signature protocol; custody trusted a digest and session ID; evidence labels | Section 4.3 carries typed values and exclusions; 4.4 defines two distinct profiles and the signing-tool contract and **gates** the verifier choice (B-02); 4.6 defines closed trust-root, revocation, designation, recovery and related records; 6.3 requires a verifier signature **and** an anchor acknowledgement for a mint (CV1..CV10, SO_PEERCRED is routing only); 4.9 binds evidence to an observer signature |
| F05 | The bootstrap order was not executable; reads were missing; CI gates were circular or ancestor-based | Section 11.4 gives the executable CR-B order, states that CR-B is not creation, and lists the RM-04 reads that do not exist (`UNOBSERVED`, dependent stages BLOCKED, no allowlist widening); 11.5 binds the render to a separate manual commit decision; 11.6 separates CI-1 (exact tip, workflow identity, checkout evidence, name, App ID, success) from CI-2; the absence gate and installed-App `UNVERIFIED` are unchanged |
| F06 | Per-repository narrowing was presented as operation confinement; a read-after was treated as proof of no lost update | Section 6.4 separates provider permission from application confinement, states the residual, requires `AP-RM-ACTIVATION/1` and independent proofs, and marks every write BLOCKED by default; 7.1 and 7.7 reject the read-preserve-write pattern and require a demonstrated narrow or conditional update or an enforceable exclusivity premise, else manual or blocked; WT-20..WT-27, WT-71, WT-72 and L-01, L-14 updated |

### 18.1 RP-02 residual findings (second independent review)

**Historical record.** The rows below record how the RP-02 revision resolved the findings of
the second review. Where a row conflicts with the current normative sections (8.3, 10.5,
11.4) or with sections 18.2 and 18.3, **those sections are normative and the conflicting
statement is superseded**; each such statement is marked below.

| Finding | Residual defect | Resolution in this revision |
| --- | --- | --- |
| F02 | the gate's timer started on receipt of the window; approval expiry and revocation after issuance were not covered; a finite `D`, `T_req`, `N` and a complete response were treated as quiescence; custody relied on a historical acknowledgement and a token lifetime measured from an anchored intent | 8.3: the executor's deadline is measured from `m0`, taken **before** the anchor call, and a delayed reply only shortens the window; the window never outlives approval expiry (BD4) and an issued window is not recalled (~~exposure bounded and accepted in the activation~~ **superseded by 18.2: no exposure bound is claimed under the unproven A-CLK3, and live use is BLOCKED by G-LIFE and G-OUT**); **no quiescence and no `N` or `Q` exist**: an unconfirmed window leaves the repository `HELD` and only the BLOCKED incident gate releases it (B-12); the same mechanism governs mint and revoke (5.1, 6.3 CV5..CV7, 10.4): custody obtains its own current window at the moment of the mint and the intent is consumed atomically at the anchor; assumptions A-CLK1..A-CLK3 and A-NET are explicit and dispatch is BLOCKED when they are not established |
| F03 | the invariant `anchor_count <= journal_count <= anchor_count + 1` contradicted a legitimate anchor-ahead state; `DISPATCH_RECORDED` mixed an anchor issuance with a gate report that did not yet exist; fabricated `NOT_SENT`; circular acknowledgement digests; recovery preconditions excluded `OPEN`, `POISONED` and pending states; no coherent traces | 9.6: four distinct quantities (acknowledged prefix, issuance sequence, pending issuance, unacknowledged journal record) and exactly four legitimate states `S0`..`S3` with their transitions; a pending issuance is **not** rollback; 9.4: separate mirror events (`DISPATCH_WINDOW` and the others) and writer events (`DISPATCH_REPORT`, `STEP_OUTCOME`), **no fabricated report or `NOT_SENT` event**, every field available from an earlier artifact, and a digest-scope table that is acyclic (events never contain acknowledgement digests); 10.5: the only action for an `OPEN` session is `FREEZE_SESSION`, ~~which atomically stops, advances the epoch and normalizes `S1`..`S3`~~ **superseded by 10.5 and 18.2/18.3: it is three separately persisted steps R1 to R3 with an anchor-held obligation and an exact-identity resumption; no atomicity across the stores is claimed**; one transition table (9.4.3); nine concrete traces (14.3) replayed against an executable model |
| F04 | the observation record could not support the verifications that cite it; V10 referenced an undefined digest set; one nonce could not be consumed by several participants; the trust root had no audience or policy pins; custody could not verify the permission derivation | 4.9: typed observation variants binding the full identity, scope, completeness, STOP metadata, request context, expected state, session, epoch, step and time; V10 states exactly which fields are compared with the plan and the retrieved `ActualState`; nonces are consumed **once, at the anchor**, when the citing event is accepted, and every other participant verifies read-only; 4.6: `audiences` and `policy` pins in the signed trust root; 6.3: the credential intent carries the derived permission set, op classes, catalog and activation digests and approval expiry, custody re-derives the set from its own catalog, and the current authorization is the anchor's `BeginMint` window (no general mint endpoint); B-02 stays blocked |
| F05 | M2 said login or ID; M11 and M12 contradicted 11.6 | 11.4: ~~M2 is the implemented RM-04 identity gate~~ **superseded by 18.2: M2 is proposed preliminary identity discovery over the existing GETs and the full existing-target gate runs at M6**; the signed identity record is explicitly PROPOSED; M11 initial protection precedes M12 CI-1, M13 required-check configuration follows CI-1 and M14 CI-2 verifies it; CR-B remains a proposal and not creation; the allowlist is not widened |

### 18.2 RP-03 residual findings (third independent review)

| Finding | Residual defect | Resolution in this revision |
| --- | --- | --- |
| F03-A | the transition rules admitted another effect after `UNKNOWN`; the hold was evaluated only when the session was already stopped | 5.2, 9.4.3: the anchor stops the session **atomically at the acknowledgement** of `UNKNOWN`, `MISMATCH`, a refused mint or a refused revoke, and evaluates the hold in the same acknowledgement; after that the admission rule refuses every writer event (`session_not_open`) and every issuance (`fence_lost`, `repository_held`); a derived unknown keeps the step in flight and refuses all further effects; trace T14 and the exact review reproduction run in the model, independent and dependent steps, mint and revoke included |
| F03-B | a pending `SESSION_CLOSED` under a freeze was normalized into `CLOSED`, then an impossible `SESSION_STOPPED` was required and the recovery was refused after it had mutated the anchor | 10.5: every precondition is checked before the first change; a pending state-changing session event (`STEP_INTENT`, `SESSION_STOPPED`, `SESSION_CLOSED`) is recorded **as cancelled** and a frozen session is never normalized into `CLOSED`; `FREEZE_SESSION` is three separately persisted steps with an anchor-held obligation that the same record resumes; **no atomicity across the stores is claimed**; traces T10, T12, T13 and the exact review reproduction |
| F03-C | CW13 said that an unreachable `Begin*` means no issuance | 10.2 CW13: a lost reply may leave a durable `S2` issuance, the absence of the reply is not the absence of the issuance, nothing is resent, the operator reconciles from a read-only `Query` and the case is BLOCKED if the `Query` is unavailable (trace T11); 5.2 and 10.3 distinguish a **derived** unknown (missing evidence) from a **recorded** `STEP_OUTCOME(UNKNOWN)` |
| F02 | the exposure bound under the unproven A-CLK3 was claimed; follow-on effects after `CONFIRMED` were allowed although a `2xx` and a read-after exclude nothing; a signed activation was treated as sufficient | 8.3 and 10.3: **no exposure bound is claimed**; the follow-on effect after `CONFIRMED` is a **synthetic** sequence under injected assumptions only; live dispatch, mint, revoke and follow-on effects are BLOCKED by G-LIFE and G-OUT (B-16, B-17), V12 and BD9 refuse live environments with `live_gate_blocked`, and the activation is necessary and never sufficient; no new lifetime mechanism is designed; B-12 stays blocked |
| F04 | V10 compared fields that `SnapshotBinding` does not have; the request context had no typed issuance time; no closed payloads for the verifier facts and the gate and custody reports | 4.9.1: every comparison names an existing field or function (`InspectionBinding.stop_present`, `SnapshotBinding.actual_sha256`, the canonical `results_sha256` equal to the `ComplianceReport.result_digests` construction), control coverage is compared **separately** from administrative scope; 4.9: the context carries a required typed `issued_at` and `requester_role`; 4.10: minimal closed `AP-RM-VERIFIED-FACTS/1`, `AP-RM-GATE-REPORT/1` and `AP-RM-CUSTODY-REPORT/1` with context, window, identity, result and time bindings; no cryptography or profile is selected (B-02) |
| F05 | M2 before M3 cannot call the complete existing-target identity gate | 11.4: M2 is proposed, operator-controlled preliminary identity discovery over the existing GET vocabulary, not a callable independent or signed discovery API; the full gate runs at M6; no new read capability |

### 18.3 RP-04 residual findings (fourth independent review)

| Finding | Residual defect | Resolution in this revision |
| --- | --- | --- |
| F03 (R3) | the freeze recovery could not be resumed **inside** its final step: with the exact `SESSION_STOPPED` journaled but not acknowledged the resume was refused (`anchor_stale`), and with it acknowledged but the obligation not cleared the resume appended a duplicate | 10.5: the frozen-stop event has an **exact identity** `(SESSION_STOPPED, frozen_by_recovery, recovery_sha256)` and a record produces at most one; the resume is a table decided from the anchor-held obligation and the journal as found: append only if the exact event is absent, verify and acknowledge the exact pending event in `S1`, clear the obligation without appending if the exact event is already the last acknowledged event, and **BLOCK** on any conflicting identity, duplicate, `S2`/`S3` at R3 or unclassifiable journal (no mutation, hold kept, no provider effect); R2 is explicitly resumable at its internal boundaries (`r2a`, `r2b`); the anchor-local single-record assumption A-ANCHOR is stated and, if it cannot hold, the path is gated; no atomicity between the journal append and the acknowledgement is assumed; traces T18 to T22 and the blocking tests cover the boundaries |
| F04 (V10 checker) | the review-only checker took the administrative scope from `ActualState.scope` (control coverage), disabled its time predicate and checked the requester role only for presence | 4.9.1: `scope` is compared with `ExistingPins.admin_scope` (tokens) and `controls` with `ActualState.scope`, `Plan.dispositions` and the `ControlResult` tuple, independently; the canonical `results_sha256` and the digest of the independently rebuilt `ComplianceReport` are separate rows, the latter compared with `SnapshotBinding.report_sha256` and present **iff** that field is not null; the request context digest, the allowed requester role and `request_issued_at <= observed_at <= injected trusted time` are explicit rows; the reference checker is labeled **PARTIAL** (signatures, key roles, nonce consumption and the anchor clock are abstracted) and its regression cases include the genuine administrative scope, wrong role, late issuance, future observation, context substitution and the optional report binding |
| 18.1 | superseded statements about bounded exposure, atomic normalization and M2 | marked as historical and superseded in 18.1 with pointers to 8.3, 10.5, 11.4 and 18.2; F02 and F05 are not reopened |
