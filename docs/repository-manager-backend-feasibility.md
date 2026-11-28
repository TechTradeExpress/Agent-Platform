# Repository Manager backend feasibility: bounded native REST versus OpenTofu (RM-03)

Status: **DOCUMENTARY FEASIBILITY, DOCS_ONLY.** Evidence ceiling: documentation and
version-pinned source inspection. **NO_LIVE, NOT_RUN** for every backend, provider and
GitHub operation (section 2.4). This document recommends; it adopts no backend,
changes no ADR 012 decision, adds no dependency and changes no RM-02 schema.

Task: Issue #203 (Mode D, integration branch `feature/repository-manager`, base
`1dd5125b95ef9ed59880a3cf63288515692157dd`). It evaluates ADR 012 / AP-RM/0.1
[section 13](repository-manager-architecture.md) and unresolved decision **U4** against
the merged RM-02 closed model ([repository-manager-configuration.md](repository-manager-configuration.md)).
Source access date for every external reference: **2026-11-27** (UTC), except the rendered
documentation page G4 and the three endpoint-support datasets added in revision RP-01
(section 2.2), which were accessed on **2026-11-28** (UTC).

Revision RP-01 (independent review of the first version) corrects four documentary points:
pagination semantics (5.5, 14.2, 14.4), the check-run credential documentation
discrepancy (5.4.1), rate-limit classification (5.5, 14.2, 14.4) and the evidence ceiling
claimed for native REST (6, 9.1, 11, 15). The recommendation is unchanged.

## 1. Executive recommendation

1. **Recommendation: keep bounded native GitHub REST (in-tree, standard library) as the
   Repository Manager MVP backend.** Do not select OpenTofu with the GitHub provider for
   the MVP. This follows the ADR 012 default for an inconclusive spike, but the evidence
   here is more specific than "inconclusive": on the five section 13 criteria, the
   documented and source-inspected behavior of the provider at v6.13.0 fails or only
   conditionally meets four of them and adds no clear coverage on the fifth (section 6).
   Native REST is recommended as the **architecturally feasible** option, not as an option
   that already satisfies the criteria: its allowlist, journal, credential custody and
   completeness rules are *proposed* and unimplemented, and several preconditions are
   unproven (section 6).
2. **No follow-up OpenTofu investigation is requested now.** If the operator later wants
   one, it needs separate approval and must start from the unknowns in section 13
   (T-20..T-24); selecting OpenTofu would still require its own ADR, dependency review and
   operator approval (ADR 012 section 13).
3. **The most important findings** (each with its evidence class, see 2.1):
   - The provider's destructive paths are real and reachable: `github_repository`
     destroy calls `DELETE` on the repository unless `archive_on_destroy` is set
     (`github/resource_github_repository.go:1027-1051`); destroying the Actions
     repository permissions resource *loosens* the setting to `allowed_actions=all`,
     `enabled=true` (`github/resource_github_actions_repository_permissions.go:230-250`);
     destroying branch protection issues a GraphQL `deleteBranchProtectionRule`
     mutation (`github/resource_github_branch_protection.go:446-461`). Rejection of such
     plans is plan *validation* in RM code; it is not provider enforcement. [S]
   - Identity handling is weaker than ADR 012 section 8 requires: the provider resource ID
     is the repository name (`d.SetId(repo.GetName())`), owner type is decided by an
     organization lookup in which **HTTP 404 means "not an organization"** and the
     creation then goes to the authenticated user's account
     (`github/provider.go:618-630`, `github/resource_github_repository.go:757-766`), and a
     repository read that returns 404 is **removed from state as "no longer exists"**
     (`github/resource_github_repository.go:812-817`). That is the exact "ambiguous
     absence treated as safe" pattern the ADR forbids. [S]
   - Native REST has its own documented limits that RM-04 must model instead of
     papering over: merge-related repository settings are documented as visible only with
     `contents:read` **and** `contents:write`; there is no documented endpoint that lists
     the Apps installed on one repository; there is no documented get-repository-by-ID
     or get-organization-by-ID endpoint; and 404 is documented as ambiguous. [D]
   - **Both backends leave the same controls unobservable or unverified** (installed-App
     count, by-ID identity, name availability); OpenTofu does not close those gaps.
4. **Creation gate.** Under current ADR 012 (section 10, "Name availability check"), only an
   affirmative, authoritative observation that a name is absent under the pinned owner permits
   creation. The fetched sources establish **no such observation** (5.2). Therefore **automated
   repository creation remains BLOCKED** unless authoritative name absence can be established
   under ADR 012. The creation attempt itself is not an authorized availability probe, and any
   alternative creation contract needs separate architectural review and operator approval
   (section 9.1).
5. **Evidence limitations.** Everything below is documented (D) or source-inspected (S)
   at immutable revisions; nothing was executed (section 2.4). A documented endpoint or a
   provider attribute is not proof that a target repository, plan, credential or version
   behaves that way; every such item is listed with an unknown-resolving test in section 13.

## 2. Evidence model, sources and limits

### 2.1 Evidence labels

| Label | Meaning |
| --- | --- |
| **D** | DOCUMENTED: stated in official GitHub REST API description, GitHub documentation or OpenTofu documentation at the pinned revision. A documented claim, not a verified behavior. |
| **S** | SOURCE-INSPECTED: read in the provider or OpenTofu source/docs files at the pinned immutable revision, by reading text only (no build, no execution). |
| **R** | REPOSITORY: stated by a document in this repository at the base revision. |
| **A** | ASSUMPTION: believed but not established by a fetched source. |
| **U** | UNVERIFIED / UNKNOWN: the sources do not establish it, or conflict. |
| **N** | NOT_RUN: would need an experiment, a tool run or live access that this task does not authorize. |

### 2.2 Source register

All sources were read through unauthenticated HTTPS GET requests to public hosts with
bounded timeouts and no credentials. Raw copies are identified by SHA-256 in Appendix A.

| ID | Source | Exact revision | Notes |
| --- | --- | --- | --- |
| G1 | GitHub REST API OpenAPI description, API version **2022-11-28** ([github/rest-api-description](https://github.com/github/rest-api-description/blob/d560905bbf50d79e40d6a006ce2e5834cfd86a31/descriptions/api.github.com/api.github.com.2022-11-28.json)) | commit `d560905bbf50d79e40d6a006ce2e5834cfd86a31` (main, 2026-11-26) | Version 2022-11-28 is the baseline used throughout. |
| G1b | Same repository, API version **2026-03-10** ([file](https://github.com/github/rest-api-description/blob/d560905bbf50d79e40d6a006ce2e5834cfd86a31/descriptions/api.github.com/api.github.com.2026-03-10.json)) | same commit | Compared for the mapped operations only (section 4.3). |
| G2 | GitHub docs permission and endpoint-support data under `src/github-apps/data/fpt-2022-11-28/`: `fine-grained-pat-permissions.json`, `server-to-server-permissions.json` (permission per operation), and, added in RP-01, `fine-grained-pat.json`, `user-to-server-rest.json`, `server-to-server-rest.json` (which operations each token type can call) ([github/docs](https://github.com/github/docs/tree/6dd875c27b0a1262bb71679e979059c80ff8de72/src/github-apps/data/fpt-2022-11-28)) | commit `6dd875c27b0a1262bb71679e979059c80ff8de72` (main, 2026-11-27) | A `*` below marks the data's `additional-permissions: true` flag; the additional permissions are not enumerated in these files (U). The check-run listing is absent from `fine-grained-pat.json` and `fine-grained-pat-permissions.json` and present in the user-to-server and server-to-server data (section 5.4.1). |
| G3 | GitHub docs markdown under `content/rest/using-the-rest-api/` (`troubleshooting-the-rest-api.md`, `rate-limits-for-the-rest-api.md`, `using-pagination-in-the-rest-api.md`) and `content/rest/authentication/authenticating-to-the-rest-api.md` ([github/docs](https://github.com/github/docs/tree/6dd875c27b0a1262bb71679e979059c80ff8de72/content/rest)) | same commit as G2 | Error semantics, pagination, rate limits. |
| G4 | Rendered GitHub documentation page [List check runs for a Git reference](https://docs.github.com/en/rest/checks/runs?apiVersion=2022-11-28#list-check-runs-for-a-git-reference) (`https://docs.github.com/en/rest/checks/runs?apiVersion=2022-11-28`) | **mutable live page**, accessed 2026-11-28 (UTC), HTTP 200, 539,344 bytes, SHA-256 in Appendix A; the page's request examples render `X-GitHub-Api-Version: 2026-03-10` | Used only for the check-run listing statements (5.4.1). Not an immutable revision: a later or different rendering may differ, and that difference is part of the recorded discrepancy. |
| P | GitHub provider for Terraform/OpenTofu, release **v6.13.0** (published 2026-07-08; [integrations/terraform-provider-github](https://github.com/integrations/terraform-provider-github/tree/20728bb30c112287ac3e8243cdb0307a45c6a0a0)) | tag `v6.13.0` = commit `20728bb30c112287ac3e8243cdb0307a45c6a0a0` | Docs under `docs/`, source under `github/`, `go.mod`, `.goreleaser.yml`. File:line citations refer to this commit. |
| T | OpenTofu **v1.13.10** (published 2026-11-23; [opentofu/opentofu](https://github.com/opentofu/opentofu/tree/4dcfb2efaaf7d3e95a92d1c10b7fd000e82bc51f)) | tag `v1.13.10` (annotated tag object `9f830d602171f884dcba482b6d1a70f3524c4018`) = commit `4dcfb2efaaf7d3e95a92d1c10b7fd000e82bc51f` | Docs under `website/docs/`, `go.mod`. |
| RA | `docs/repository-manager-architecture.md` (ADR 012 / AP-RM/0.1), blob `df7571f5f0f9e74eeb8230fe5569a027113d157a` | repository base `1dd5125b95ef9ed59880a3cf63288515692157dd` | Sections 5-13, 15, 17-19. |
| RC | [repository-manager-configuration.md](repository-manager-configuration.md), [debian-role-package-architecture.md](debian-role-package-architecture.md), [github-governance.md](github-governance.md), [target-project-policy.md](target-project-policy.md), [solo-maintainer-policy.md](solo-maintainer-policy.md), `AGENTS.md` | same base | RM-02 vocabulary, AP-PKG/2, observed governance limits. |

A provider or OpenTofu *registry* listing, a provider binary, an OpenTofu executable, the
provider's acceptance tests and live API responses were **not** accessed.

### 2.3 How to read claims

A claim is attributed with its label and source ID, for example "[D G1]" or "[S P
`github/provider.go:618`]". A statement without a label is this document's reasoning
from labeled facts and is reasoning, not evidence. "Covered" in a matrix means the
documentation names the field or attribute, never that the behavior was observed.

### 2.4 NOT_RUN (explicit)

| Item | Status |
| --- | --- |
| OpenTofu or Terraform executable acquisition, installation or execution; `init`, `plan`, `apply`, `import`, `state` operations; provider plugin execution; provider binary download | **NOT_RUN** |
| Any live GitHub API probe, repository creation, setting change or credential use against any target; the preflight reads of the canonical development repository for Mode D (public metadata, ruleset 28191784, workflow runs) were identity and baseline checks only and feed no matrix entry | **NOT_RUN** for targets |
| Experimental verification of any documented behavior in this document | **NOT_RUN** |
| Dependency review of OpenTofu or the provider, license review, SBOM/vulnerability analysis, build-from-source | **NOT_RUN** |
| Package, CI, source, runtime, schema, test or permission change | none made |

The rendered documentation page G4 was read as public documentation; it is not a probe of any
target and no API call was made to it.

Source gaps: the fetched permission data does not enumerate what the `*` flag
adds (U); OpenAPI response descriptions for many 4xx codes are empty, so the
semantics of a given status for a given cause (for example which 422 reasons exist for a
name collision) are not established (U); the provider's acceptance tests and release
artifacts were not inspected.

## 3. RM-02 vocabulary used

The matrix covers the **actual merged vocabulary**: the `Control` enumeration in
`src/agent_platform/repository_manager.py` (19 members, listed in
[repository-manager-configuration.md](repository-manager-configuration.md)). Result vocabulary:
`COMPLIANT`, `NONCOMPLIANT`, `UNSUPPORTED`, `UNVERIFIED`, `CONTRADICTORY`; unavailable
reasons `http_403_ambiguous`, `http_404_ambiguous`, `permission_missing`, `rate_limited`,
`transport_error`, `server_error`, `incomplete_pagination`, `incomplete_observation`,
`not_observed`, `conflicting_observations`. The model has no field for a backend, endpoint or
provider route and none is added here. Observation controls carry **expected counts only**;
identity allow-lists are deferred to RM-04 and are not designed here.

## 4. Coverage matrix for the 19 RM-02 controls

Legend for the coverage column: **FULL-D** (a documented read exposes the value
unconditionally), **COND-D** (documented read with a documented permission, plan or
visibility condition), **PARTIAL** (part of the semantic is exposed), **GAP-D** (no
documented read at the pinned revision), **NO-ATTR** (no provider attribute). Reads are
`GET` at API version 2022-11-28 [G1]. "fgpat" is a fine-grained personal access token,
"app" a GitHub App installation token [G2]. Future writes are listed only as proposals.

### 4.1 Repository and Actions controls

| # | RM-02 control | Native REST read [D G1, G2] | Conditions and gaps | Provider v6.13.0 (docs and source) | Coverage |
| --- | --- | --- | --- | --- | --- |
| 1 | `repo.allow_merge_commit` | `GET /repos/{owner}/{repo}` field `allow_merge_commit` (fgpat/app `metadata:read`) | The operation text says merge-related settings require `contents:read` **and** `contents:write` [D]; the fields are not in the schema's `required` list [D], so a missing field is not `false`. A pure read-only audit credential may not see them (U, test T-01). | resource `github_repository.allow_merge_commit`; data source `github_repository.allow_merge_commit` [S P docs] | COND-D |
| 2 | `repo.allow_squash_merge` | same endpoint, `allow_squash_merge` | same | `github_repository.allow_squash_merge`; data source attribute present | COND-D |
| 3 | `repo.allow_rebase_merge` | same endpoint, `allow_rebase_merge` | same | `github_repository.allow_rebase_merge`; data source attribute present | COND-D |
| 4 | `repo.allow_auto_merge` | same endpoint, `allow_auto_merge` | same | `github_repository.allow_auto_merge`; data source attribute present | COND-D |
| 5 | `repo.delete_branch_on_merge` | same endpoint, `delete_branch_on_merge` | same | resource attribute `delete_branch_on_merge`; **the data source documentation lists no such attribute** [S P `docs/data-sources/repository.md`] | COND-D (REST); resource-only (provider) |
| 6 | `actions.allowed_actions` | `GET /repos/{owner}/{repo}/actions/permissions` (`allowed_actions`, `enabled`, `selected_actions_url`, `sha_pinning_required`; `administration:read`) | `GET .../actions/permissions/selected-actions` only when the policy is `selected` [D]; organization policy can constrain the repository (`GET /orgs/{org}/actions/permissions`, `organization_administration:read`, org owner) and the effective value is not stated by the repository endpoint (U). Selected-action details are deferred in RM-02. | `github_actions_repository_permissions.allowed_actions` (`all`, `local_only`, `selected`), `enabled`, `allowed_actions_config`, `sha_pinning_required` [S P] | FULL-D for the enum; org interaction U |
| 7 | `actions.default_token_permissions` | `GET /repos/{owner}/{repo}/actions/permissions/workflow` (`default_workflow_permissions`; `administration:read`) | `PUT` documents a `409` response with no stated cause [D]; org-level policy interaction U. | `github_workflow_repository_permissions.default_workflow_permissions` (resource present in source and docs; `github/resource_github_workflow_repository_permissions.go`, `docs/resources/workflow_repository_permissions.md`) [S P] | FULL-D |
| 8 | `actions.can_approve_pull_requests` | same endpoint, `can_approve_pull_request_reviews` | same | same resource, `can_approve_pull_request_reviews` | FULL-D |

### 4.2 Branch protection and observation controls

RM-02 states the branch controls in mechanism-neutral terms. GitHub has two distinct
mechanisms, classic branch protection and rulesets. **They are not equivalent and no
equivalence is assumed**: a repository can have both, and the effective restriction is the
combination of both (section 4.4). The table lists each mechanism separately.

| # | RM-02 control | Classic branch protection read [D G1, G2] | Rulesets read [D G1, G2] | Provider v6.13.0 | Notes |
| --- | --- | --- | --- | --- | --- |
| 9 | `branch_protection.require_pull_request` | `GET /repos/{owner}/{repo}/branches/{branch}/protection`: presence of `required_pull_request_reviews` (`administration:read`) | rule `pull_request` in `GET /repos/{owner}/{repo}/rulesets/{id}` or effective `GET /repos/{owner}/{repo}/rules/branches/{branch}` (`metadata:read`) | v4 `github_branch_protection` and v3 `github_branch_protection_v3`: block `required_pull_request_reviews`; `github_repository_ruleset`: `rules.pull_request` [S P docs] | Absence of the object is only "absent" if the read itself was complete (404 is ambiguous). |
| 10 | `branch_protection.required_approvals` | `required_pull_request_reviews.required_approving_review_count` | rule `pull_request.required_approving_review_count` | v4/v3 `required_approving_review_count`; ruleset `rules.pull_request.required_approving_review_count` | Zero is a valid desired value (AP-SM/2). |
| 11 | `branch_protection.require_conversation_resolution` | `required_conversation_resolution.enabled` | rule `pull_request.required_review_thread_resolution` | v4/v3 `require_conversation_resolution`; ruleset `required_review_thread_resolution` | Different field names for the same intent; equivalence not asserted. |
| 12 | `branch_protection.require_up_to_date_branch` | `required_status_checks.strict` | rule `required_status_checks.strict_required_status_checks_policy` | v4/v3 `required_status_checks.strict`; ruleset `strict_required_status_checks_policy` | |
| 13 | `branch_protection.require_linear_history` | `required_linear_history.enabled` | rule `required_linear_history` ("Prevent merge commits from being pushed to matching refs") | v4 `required_linear_history`; ruleset `required_linear_history`; **v3: no such argument** [S P docs] | |
| 14 | `branch_protection.allow_force_pushes` | `allow_force_pushes.enabled` | rule `non_fast_forward` ("Prevent users with push access from force pushing to refs") | v4 `allows_force_pushes`; ruleset `non_fast_forward`; **v3: no such argument** | Ruleset bypass actors can still push; bypass is not an RM-02 control and is not covered (U). |
| 15 | `branch_protection.allow_deletions` | `allow_deletions.enabled` | rule `deletion` ("Only allow users with bypass permissions to delete matching refs") | v4 `allows_deletions`; ruleset `deletion`; **v3: no such argument** | The ruleset rule's text allows deletion by bypass actors: the rule is not the same statement as `allow_deletions=false`. |
| 16 | `branch_protection.required_checks` (name + numeric App ID) | `required_status_checks.checks[]` with `context` and `app_id`, where **`app_id` is `integer, nullable`** [D]; legacy `contexts` has no App | rule `required_status_checks.required_status_checks[]` with `context` and `integration_id`, where **`integration_id` is optional** [D] | v4 `required_status_checks.contexts` only: **no App identity**; v3 `checks` as strings `"context:app_id"` (and deprecated `contexts`); ruleset `required_check { context, integration_id }` with `integration_id` Optional [S P docs] | RM-02 requires a numeric App ID per check. A null or absent App ID means "any App" in the sources and must be `NONCOMPLIANT` or `UNVERIFIED`, never a match. |
| 17 | `observe.collaborator_count` | `GET /repos/{owner}/{repo}/collaborators` (paginated; `affiliation`; table lists `metadata:read`) | n/a | data source `github_collaborators` (`affiliation`, `permission`; count is the list length) [S P docs] | The operation text requires the caller to hold write, maintain or admin privileges, and states that the list mixes direct, team, default-permission and owner grants without distinguishing them [D]; "count" needs an affiliation definition in RM-04 (U). |
| 18 | `observe.installed_app_count` | **No documented per-repository endpoint.** `GET /orgs/{org}/installations` lists all Apps in an organization (org owner; `organization_administration:read`; each entry has `repository_selection` of `all` or `selected` and `app_id`, with no repository list); `GET /repos/{owner}/{repo}/installation` is "for the authenticated app" and needs a JWT [D] | n/a | data source `github_organization_app_installations` (`app_id`, `repository_selection`, ...): same gap [S P docs] | **GAP-D for repositories** and for user-owned repositories (no endpoint of any kind). Treat as `UNVERIFIED` until evidence exists (test T-03). Neither backend closes it. |
| 19 | `observe.deploy_key_count` | `GET /repos/{owner}/{repo}/keys` (paginated; `administration:read`) | n/a | data source `github_repository_deploy_keys` (`keys`) [S P docs] | Count requires complete pagination (section 5.5). |

Controls with no matching row above: none. All 19 controls of the merged vocabulary
appear in tables 4.1 and 4.2 (rows 1-19).

### 4.3 API version

Of the 54 candidate operations evaluated for this document, 53 exist in the 2022-11-28
description (the 54th, a get-repository-by-ID, does not exist) and all 53 also exist in
2026-03-10; 50 are identical in both descriptions; `POST /orgs/{org}/repos` and `POST /user/repos`
add a `451` response in 2026-03-10 and `GET /repos/{owner}/{repo}/contents/{path}` has a
changed description [D G1, G1b]. RM-04 must pin one API version explicitly rather than rely
on a default; this document uses 2022-11-28.

### 4.4 Classic protection versus rulesets: observations that need both

- The effective restriction on a branch is not available from one classic read: `GET
  .../rules/branches/{branch}` returns "all active rules that apply ... regardless of the
  level" (repository or organization) and does not return rules in `evaluate` or `disabled`
  enforcement; the branch need not exist [D G1]. Classic protection is read separately.
- Plan and visibility: classic protection is documented as available for public
  repositories on every plan and for private repositories only on paid plans [D G1]. The
  historical governance observation that protection and ruleset reads returned `403` for a
  private repository ([github-governance.md](github-governance.md)) shows the ambiguous
  case RM-04 must classify as `UNVERIFIED` and not `UNSUPPORTED` [R].
- GraphQL: the provider's classic branch protection resource uses GraphQL
  (`github/resource_github_branch_protection.go`, `githubv4`) [S P]. The repository's existing
  Publisher contract permits no new host, generic endpoint or GraphQL mutation
  ([target-project-policy.md](target-project-policy.md)) [R]; that rule governs the Publisher,
  but the same discipline applies to RM and the v4 resource would be outside it.

## 5. Identity, creation and bootstrap lifecycle coverage

### 5.1 Owner and repository identity pins

| Pin / need | Native REST [D G1, G3] | Provider [S P] | Assessment |
| --- | --- | --- | --- |
| Owner numeric ID, login, type (`User` or `Organization`) | `GET /users/{username}` (`id`, `login`, `type`); `GET /orgs/{org}`; `GET /user/{account_id}` ("Get a user using their ID"). No `fgpat`/app permission is listed for these. | Data sources `github_user`, `github_organization` (`id`) | Owner by numeric ID is documented for accounts through `/user/{account_id}`; **an organization-by-ID endpoint is not documented** (`/organizations` only lists) [D]. |
| Provider hint of owner type | n/a | `Organizations.Get(owner)` at configuration: any error other than 404 aborts, **404 means "not an organization"** and sets `IsOrganization=false` (`github/provider.go:618-630`); the user ID is never captured, only the organization ID (`:625-628`). | Owner type/ID pin is not verified by the provider; 404 is silently reinterpreted. |
| Repository numeric ID, `full_name`, `visibility`, `default_branch` | `GET /repos/{owner}/{repo}` returns `id`, `full_name`, `owner{id,login,type}`, `visibility`, `default_branch` (`full_name`, `id`, `default_branch` are required in the schema); response codes `200`, `301`, `403`, `404` | resource/data source expose `repo_id`, `full_name`, `visibility`, `default_branch`; **the resource ID is the repository name** (`github/resource_github_repository.go:698`, `:766`) | By-ID lookup of a repository is **not documented**: the OpenAPI description has no `GET /repositories/{id}` (only `GET /repositories`) [D]. A renamed/transferred repository is signalled by `301`, which RM must not follow. |
| Name match, redirect, rename, transfer has no authority | `301` documented; `POST /repos/{owner}/{repo}/transfer` exists [D] | rename is an **in-place update** (the `name` argument is not `ForceNew`; only `fork`, `source_repo`, `source_owner` are, `github/resource_github_repository.go:499-501`) | A plan action list of "update" can hide a rename (section 8). |

### 5.2 Authoritative absence and name availability

- REST has **no name-availability or existence-check endpoint** [D G1]. `GET
  /repos/{owner}/{repo}` returns `404` both for absent repositories and for private ones the
  caller cannot see: "{github} uses a `404 Not Found` response instead of a `403 Forbidden`
  response to avoid confirming the existence of private repositories" [D G3
  `troubleshooting-the-rest-api.md:35-37`]; a wrong method or a trailing slash also returns
  `404` (`:72`, `:76`), and missing authorization or SAML can give `404` or `403`
  (`authenticating-to-the-rest-api.md:37`, `:55`).
- Therefore **a `404` is `http_404_ambiguous` and is never evidence of absence**, and a
  name-availability pre-check is not available from these sources. A creation request would
  document a `422` response, but the cause text is not established in the OpenAPI
  description (U), and that response is an outcome of an effect that was already requested:
  it is **not an authorized availability probe** and must not be used to discover whether a
  name is free (section 9.1). ADR 012 treats the creation effect failing on a collision only
  as the backstop for a race ("the check is advisory"), not as the check.
  Owner-level listings (`GET /orgs/{org}/repos`, `GET /users/{username}/repos`,
  `GET /user/repos`) show only what the caller can see and cannot prove absence of a hidden
  repository (A, test T-05).
- OpenTofu/provider: the repository Read **treats 404 as "no longer exists" and removes the
  resource from state** (`github/resource_github_repository.go:812-817`) [S]. A plan after
  such a read proposes creation. This directly contradicts ADR 012 sections 8 and 10 and the
  task requirement "never classify ambiguous absence as safe to create".

### 5.3 Creation under an explicit owner

| Aspect | Native REST [D G1, G2] | Provider [S P] |
| --- | --- | --- |
| Organization owner | `POST /orgs/{org}/repos` (permissions: fgpat/app `administration:write*` and `repository_creation:write*`; the caller "must be a member of the organization"; documented responses `201`, `403`, `422`; request fields include `name`, `private`/`visibility`, `auto_init`, merge settings, `custom_properties`, `team_id`) | `Repositories.Create(ctx, owner, req)` only when `IsOrganization` (`github/resource_github_repository.go:757-758`) |
| User owner | `POST /user/repos` creates a repository "for the authenticated user"; **there is no owner parameter**, so the owner pin must equal the authenticated account (checkable through `GET /user`, which is not available to App installation tokens: `enabledForGitHubApps: false`) | `Repositories.Create(ctx, "", req)` (`:760-761`): creates in the **authenticated user's** account regardless of the provider `owner` string |
| Owner pin vs result | The 201 response carries `owner`; the pin must be compared after creation (independent read) | No pin comparison; ID is the name |
| Default branch at creation | not a documented request field of the create operations (the `default_branch` is read, and changes use `PATCH`/branch rename) [D] | creation with `default_branch` other than `main` is rejected (`:657-659`) |
| Whether an App installation token can create user-owned repositories | listed as enabled for Apps, no condition documented | not addressed |

The user-owner case for Apps is **U** (test T-11). Repository creation needs a broader
owner-level permission than any per-repository permission ([repository-manager-architecture.md](repository-manager-architecture.md)
section 6.4); the asterisked "additional permissions" are not enumerated in the fetched
data (U).

### 5.4 Independent post-creation binding, bootstrap and initial commit

| Lifecycle stage ([repository-manager-architecture.md](repository-manager-architecture.md) section 10) | Native REST | Provider | Notes |
| --- | --- | --- | --- |
| 3 create | `POST /orgs/{org}/repos` or `POST /user/repos` | `github_repository` create | See 5.3 and section 9. |
| 4 verify and bind ID | independent `GET /repos/{owner}/{repo}` by the audit identity, compare owner ID/type/name/visibility/default branch with the pre-creation pins, record the ID | `Read` refreshes with the same credential as create; no separate audit identity; ID = name | RM-02's two-phase pins and `verify_binding` have no provider counterpart. |
| 5 baseline config | `PATCH /repos/{owner}/{repo}`, `PUT .../actions/permissions`, `PUT .../actions/permissions/workflow` (`administration:write`) | `github_repository`, `github_actions_repository_permissions`, `github_workflow_repository_permissions` | Write proposals only. |
| 6 initial commit | Documented building blocks only: `auto_init` on create ("Pass `true` to create an initial commit with empty README"), template generation `POST /repos/{template_owner}/{template_repo}/generate` ("Creates a new repository using a repository template"; permissions `administration:write*`, `contents:read*`, `repository_creation:write*`), `PUT /repos/{owner}/{repo}/contents/{path}` ("Creates a new file or replaces an existing file"; `409` documented; `contents:write*`, `workflows:write*` for workflow files), Git Data API (`POST .../git/blobs|trees|commits|refs`, `409` documented). **No fetched source establishes that any of these delivers the exact reviewed rendered tree as a single initial commit on an empty repository**: the content and commit shape produced by `generate`, the behavior of the Git Data API on an empty repository, and whether several contents-API calls can be made to yield one reviewed commit are all not described (U, test T-07). | `auto_init`, `template` block, `github_repository_file` (contents API) | Mechanism, authority and the automated/manual split remain **U5**. This document does not select a mechanism. |
| 7 initial protection / 9 required checks | `PUT .../branches/{branch}/protection` or `POST .../rulesets` (`administration:write`) | `github_branch_protection` (GraphQL), `github_branch_protection_v3`, `github_repository_ruleset` | Classic versus ruleset choice is a policy decision (4.4). |
| 8 check App identity | `GET /repos/{owner}/{repo}/commits/{ref}/check-runs` returns `app` (nullable integration object); `GET /apps/{app_slug}` gives the App ID; `GET /repos/{owner}/{repo}/actions/runs/{run_id}` (`actions:read`). **Which credential classes may call the listing is documented inconsistently across the sources; suitability is UNVERIFIED (5.4.1).** | no data source or resource for check runs exists in the provider's file tree at this revision (filename search of the git tree); `github_app` (by slug) exists | Verifying `(name, App ID)` needs a credential class that is not yet established (5.4.1) and the completeness rules in 5.4.1. |
| 10 final compliance | composition of the reads in 4.1/4.2 and 5.1 with explicit completeness | refresh in `plan` (reads beyond the allowlist, 6.1) | |

### 5.4.1 Check-run listing: credential documentation discrepancy and observation completeness

The operation is `GET /repos/{owner}/{repo}/commits/{ref}/check-runs` (operation `checks/list-for-ref`) [D G1].

**Documented request and response shape.** Query parameters `check_name`, `status`, `filter`
(`latest` by default, or `all`; "filters check runs by their `completed_at` timestamp. `latest`
returns the most recent check runs"), `per_page` (maximum 100, default 30), `page` and `app_id`;
the 200 response requires `total_count` and `check_runs` [D G1, G4]. The description states: pushes
to a branch in a forked repository "are not detected"; and "If there are more than 1000 check
suites on a single git reference, this endpoint will limit check runs to the 1000 most recent
check suites. To iterate over all possible check runs, use the List check suites for a Git
reference endpoint and provide the `check_suite_id` parameter to the List check runs in a check
suite endpoint" [D G1, G4]. Both companion operations
(`GET /repos/{owner}/{repo}/commits/{ref}/check-suites`, `GET /repos/{owner}/{repo}/check-suites/{check_suite_id}/check-runs`)
exist in the pinned OpenAPI description with `total_count` required and paginated results [D G1].

**Credential documentation: recorded source discrepancy.**

| Source | What it says about the credential for this operation | Class |
| --- | --- | --- |
| G2 `fine-grained-pat-permissions.json` and `fine-grained-pat.json` (pinned commit) | the operation does **not** appear | D |
| G2 `server-to-server-permissions.json` | `checks:read` | D |
| G2 `server-to-server-rest.json` and `user-to-server-rest.json` | the operation appears (GitHub App installation tokens and GitHub App user tokens) | D |
| G4 rendered page as retrieved by this task (2026-11-28) | "This endpoint works with the following fine-grained token types: GitHub App user access tokens, GitHub App installation access tokens", permission "Checks" repository permissions (read); "can be used without authentication or the aforementioned permissions if only public resources are requested" | D (mutable page) |
| Independent review of the first version of this document | reports the same endpoint documentation also listing **fine-grained personal access tokens** with Checks: Read | reported by the reviewer; **not reproduced** by this task's retrieval of G4 (U) |

**Reconciliation outcome.** The discrepancy is **unresolved**. Every source, including the
reviewer's report, documents GitHub App installation tokens and App user tokens with Checks: Read;
they disagree only on fine-grained personal access tokens. This document draws no conclusion from either
direction: omission from one permission dataset is not proof that access is unsupported, and a
listing in documentation is not proof that a call works or that a credential class is suitable
for RM. The rendered page is mutable and its difference from the pinned datasets may reflect
rendering, version or time. **Actual credential suitability is UNVERIFIED**; this document
selects and authorizes no credential type and excludes none; unauthenticated access is
documented for public resources only and does not apply to private ones. The credential decision
belongs to U3/RM-06 and needs separate approval (test T-09, which is documentary only until a
live validation is approved).

**When a check-run observation may be treated as complete** (all must hold, otherwise it is
incomplete and never supports a match):

1. The request names the filters explicitly (`check_name`, `app_id` as intended, and an explicit
   `filter` value), because the default `latest` can by design hide older runs.
2. Every page is consumed to the final page under the pagination rules of 5.5.
3. The number of `check_runs` collected equals `total_count`, where the relation between
   `total_count`, `filter` and the 1000-suite limit is not documented (U, test T-09).
4. The number of check suites for the reference, read from `check-suites` (`total_count`
   required [D G1]), does not exceed the documented 1000; if it does, the listing may be
   truncated and per-suite listing through `check_suite_id` is required.
5. The observed `(context, app.id)` pair is non-null; a run whose `app` is null is
   `incomplete_observation`, not a match.
6. Forked-repository pushes, which are documented as not detected, are treated as
   out-of-scope evidence; an empty result does not show that a check cannot be produced.

### 5.5 Pagination, rate limits and error classification (REST)

**Pagination semantics** [D G3 `using-pagination-in-the-rest-api.md`].

- "If the endpoint does not support pagination, or if all results fit on a single page, the
  `link` header will be omitted" (`:28`). In paginated responses only a subset of relations may be
  present: no previous-page link on the first page, no last-page link if it cannot be calculated
  (`:53`). **An absent `Link` header is therefore not, by itself, incomplete pagination.**
- For most endpoints the maximum `per_page` is 100 and a larger value "is automatically reduced
  ... without any indication" (`:67-69`).

RM-04 must keep these five situations distinct:

| Situation | Evidence | Treatment |
| --- | --- | --- |
| Valid single-page result, including an empty list | HTTP 200, no `Link` header, body parses as the documented shape; where the schema requires `total_count`, the item count equals it | complete |
| Valid final page | `Link` with `prev`/`first` (and possibly `last`) but **no `rel="next"`**, with all earlier pages consumed in order | complete after the last page |
| Broken, inconsistent or truncated | unparseable `Link`; a followed `next` fails or repeats or skips a page; items do not equal a required `total_count`; body is invalid or cut off; a page request in the chain errors | `incomplete_pagination` |
| Unexpected or untrusted continuation | a continuation URL whose scheme, host, port, path template or query keys differ from the allowlisted request, or that redirects elsewhere | not followed; the observation is `incomplete_pagination`; the URL is not echoed |
| Missing evidence of observation completeness | no contradiction, but the response lacks what completeness needs (a required count absent, or completeness semantics undocumented such as the 1000-suite limit) | `incomplete_observation` (not `incomplete_pagination`) |

Not inferred: fewer items than `per_page` does **not** by itself prove truncation (a final page is
naturally shorter, and a reduced `per_page` yields shorter pages); and pagination **never**
establishes a missing permission: a short or empty list may reflect the caller's visibility, but a
permission cause is classified only from documented status codes and bodies, not from list
length.

**Rate limits** [D G3 `rate-limits-for-the-rest-api.md`].

- The `x-ratelimit-limit`, `-remaining`, `-used`, `-reset` and `-resource` headers "are sent with
  each response" (`:89-97`); their **presence says nothing** about a limit having been hit, and
  values "can vary from one response to the next" (`:102`). `GET /rate_limit` does not count
  against the primary limit but can count against the secondary one (`:99`); the secondary limit
  cannot be queried (`:106`).
- Exceeding the **primary** limit gives `403` or `429` with `x-ratelimit-remaining: 0`; do not retry
  before `x-ratelimit-reset` (`:110`).
- Exceeding a **secondary** limit gives `403` or `429` "and an error message that indicates that
  you exceeded a secondary rate limit". If `retry-after` is present, wait that many seconds; else
  if `x-ratelimit-remaining` is `0`, wait until `x-ratelimit-reset`; otherwise wait at least one
  minute, then back off exponentially and "throw an error after a specific number of retries"
  (`:112`). Continuing while limited "may result in the banning" of the integration (`:114`).
- A `403` can therefore also be a permission failure, a plan or visibility restriction, an SSO
  authorization requirement or a rate limit; none of these is told apart by the presence of the
  ordinary headers (section 14.2).

The OpenAPI description lists `500` and `404` for the ruleset reads and `404` only for the
protection reads [D G1].

## 6. The five ADR 012 section 13 criteria

Verdict scale for the provider: **MET**, **CONDITIONAL**, **NOT MET**, **NO ADDED VALUE**,
**UNPROVEN**. For native REST nothing is implemented, so the scale distinguishes
**FEASIBLE BY DESIGN** (an architecture that could satisfy the criterion, as a proposal) from
satisfaction: **no criterion is claimed as implemented, enforced or verified for native REST**.

### 6.1 Criterion 1: every OpenTofu-planned operation maps to the RM allowlist, destroy/replace blocked deterministically

Verdict: **NOT MET / UNPROVEN** for OpenTofu; **FEASIBLE BY DESIGN** for native REST: a
closed allowlist without `DELETE` or transfer is a *proposed* property, neither implemented
nor enforced nor tested.

- **Plan content.** OpenTofu documents the machine-readable plan: each resource change has
  `actions` of `no-op`, `create`, `read`, `update`, `["delete","create"]`,
  `["create","delete"]`, `delete` or `forget`, plus `action_reason`, and the two replace
  forms are written so that scanning for `delete` detects all deletions [D T
  `website/docs/internals/json-format.mdx:643-653`]. A policy that rejects any change whose
  `actions` contains `delete` or `forget` is therefore expressible as *plan validation*.
- **Plan is not enforcement.** Validation happens in RM code before apply. The provider
  executes whatever the saved plan says; a saved plan is applied "without prompting"
  [D T `website/docs/cli/commands/apply.mdx` saved-plan section]. OpenTofu does not state
  that the provider cannot perform a call outside the plan, and nothing inspected limits
  the provider's HTTP surface to an allowlist (U). A bounded native REST client *can*
  enforce the method and path allowlist at its single request function and have no `DELETE`
  code path (proposed design, not implemented here).
- **Destruction is reachable and not always visible as deletion.** [S P]
  - `github_repository` destroy: `DELETE` repository unless `archive_on_destroy` is set
    (`github/resource_github_repository.go:1027-1051`; the attribute is optional and has
    no default, `:321-325`).
  - `github_actions_repository_permissions` destroy writes `allowed_actions=all`,
    `enabled=true` (`github/resource_github_actions_repository_permissions.go:230-250`):
    a **destroy action is a loosening write**.
  - `github_workflow_repository_permissions` destroy writes `read` and `false`
    (`github/resource_github_workflow_repository_permissions.go:100-117`).
  - `github_branch_protection` destroy is a GraphQL `deleteBranchProtectionRule` mutation;
    `github_repository_ruleset` destroy calls `DeleteRuleset`
    (`github/resource_github_repository_ruleset.go:836-849`).
  - Rename is an **update**, not a replace: `name` is not `ForceNew`; only `fork`,
    `source_repo`, `source_owner` force replacement
    (`github/resource_github_repository.go:499-501`). A deterministic rejection must
    therefore inspect attribute-level `before`/`after`, not only `actions`.
- **`prevent_destroy` is not an allowlist.** It rejects plans that would destroy the object
  "as long as the argument remains present in the configuration"; it "cannot prevent the
  remote object from being destroyed when the resource block is removed from
  configuration" [D T `website/docs/language/resources/behavior.mdx:148-163`]. `destroy =
  false` changes destroys to `forget` [D T `:165-176`].
- **Import, drift, unknown values.** `import` blocks bring existing objects under
  management [D T `website/docs/language/import/index.mdx:12-16`]; the saved plan may contain
  unknown values (`after_unknown` in the plan JSON, not inspected in detail; A). Provider side
  effects at refresh are covered in 6.2 and 6.5.
- **Conclusion.** A deterministic *pre-apply* rejection of destroy/replace/forget is
  buildable in RM code, but it is a second control layered on a large write surface that
  RM would have to trust the provider to honor. A native REST design *could* avoid the surface by
omitting those operations from a closed allowlist; that is a proposal to be implemented and
tested in RM-04 and later, not a present property.

### 6.2 Criterion 2: read-only planning credential; state free of secrets and outside the config repositories

Verdict: **NOT MET as stated / UNPROVEN** for OpenTofu; **FEASIBLE BY DESIGN but UNPROVEN**
for native REST: it has no OpenTofu-style state file, but that does not establish that RM's
own plans, journals and diagnostics are secret-free, that a read-only credential can read the
controls, or that credential custody is solved (U3, U6 remain open).

- **Plan refresh reads more than RM allows.** The repository resource Read performs
  `Repositories.Get` and, depending on the repository, `GetPagesInfo`
  (`github/resource_github_repository.go:866`) and `GetVulnerabilityAlerts` (`:906`); the
  latter is made when the repository reports `security_and_analysis`, and a failure aborts
  the read (`:905-909`) [S P]. These are reads outside the RM allowlist, with permissions
  beyond metadata (U), so a narrow read-only credential may make a provider plan fail. With
  `-refresh=false` OpenTofu "ignores external changes", producing an "incomplete or incorrect
  plan" [D T `website/docs/cli/commands/plan.mdx:112-113`].
- **Merge-related settings need write-level contents permission to be visible** [D G1]. A
  genuinely read-only audit credential may be unable to read controls 1-5 at all, for either
  backend (U, T-01).
- **Native REST has the same credential-suitability question, unanswered.** Merge settings are
  documented as visible only with `contents:read` and `contents:write`; the collaborator
  listing is documented as requiring write, maintain or admin privileges of the caller;
  whether a credential that RM would accept as read-only can observe them is unproven (T-01,
  T-02). RM's own plan records, journal and diagnostic output are new artifacts whose
  secret-freedom is a design obligation, not an established fact; closed schemas validate
  structure and do not prove separation of public and private data (U2, U9).
- **Ambient credential discovery.** The provider reads `GITHUB_TOKEN` and `GITHUB_OWNER`
  defaults (`github/provider.go:48`, `:61`) and, if no token is configured, **executes the
  `gh` CLI to obtain one** (`github/provider.go:436-439`, `:648-664`) [S P]. That contradicts
  ADR 012 section 5 ("explicit operator-supplied path ... no auto-discovery") unless the
  environment is controlled by RM.
- **State and plan exposure.** "OpenTofu state can contain sensitive data ... The state
  contains resource IDs and all resource attributes" and local state is "plain-text JSON"
  [D T `website/docs/language/state/sensitive-data.mdx:7-12`]; a saved plan "may be saved in
  cleartext ... unless plan encryption is enabled" [D T `plan.mdx:380-386`];
  `show -json` output is covered by the same warning and `-show-sensitive` exists [D T
  `show.mdx:17-19`, `:48`]. State/plan encryption exists but "does not protect against replay
  attack" and "cannot protect the sensitive values in the state file from the person running
  the `tofu` command" [D T `website/docs/language/state/encryption.mdx:55-57`].
- **`sensitive` flags.** No claim is made that marking values sensitive removes them from
  state; the cited documentation says the opposite for state contents.
- **State location.** Where state would live (outside the public and private configuration
  repositories) is a custody decision, not a property of the tool (U2/U3 remain open).

### 6.3 Criterion 3: pinned, verifiable acquisition without a third package or install-time download

Verdict: **CONDITIONAL at best / UNPROVEN** for OpenTofu; **FEASIBLE BY DESIGN** for native
REST (standard library, in-tree; the manifest and packaging work is RM-08 and unverified).

- **Mechanisms exist.** The dependency lock file records checksums and verifies installed
  packages against them, "trust on first use" [D T `website/docs/language/files/dependency-lock.mdx:91-108`];
  `tofu init -lockfile=readonly` verifies checksums without changing the lock file and `-plugin-dir`
  installs only from a local directory like a `filesystem_mirror` [D T `init.mdx:188-202`];
  the CLI configuration supports `filesystem_mirror` and `direct`
  [D T `website/docs/cli/config/config-file.mdx:225-231`]. Provider releases are checksummed
  and signed by GPG and cosign in the release configuration [S P `.goreleaser.yml`: `checksum`,
  `signs`]. OpenTofu can enforce GPG validation through an environment variable [D T
  `dependency-lock.mdx:121`].
- **Problems for AP-PKG/2.** The Debian architecture fixes exactly two role packages with
  closed manifests and rejects install-time downloads; maintainer scripts perform no network
  fetches ([debian-role-package-architecture.md](debian-role-package-architecture.md): lines 38-48
  "exactly two role packages", "install-time npm/pip/curl downloads" rejected, and 248-253
  "nor any other maintainer script performs network fetches") [R]. OpenTofu's default
  `init` "will automatically find, download, and install" providers from a registry
  [D T `init.mdx:160-168`]. Using it would require an offline mirror prepared by an
  operator process, a provider binary and an `tofu` executable in the Control payload (or an
  operator-side acquisition workflow like the Codex one), an ADR 007 manifest amendment, and
  a hash-pinned lock file. None of that is designed here and none was executed (N).
- **Transitive surface (S).** Provider `go.mod`: Go `1.26`, 67 requirements (18 direct, 49
  indirect); OpenTofu `go.mod`: Go `1.27.4`, 259 requirements (105 direct, 154 indirect). The
  provider is MIT-licensed (its `LICENSE` file begins "MIT License"); the OpenTofu license and
  every transitive license were not reviewed (N).
- **Upgrades.** A provider version change may change attributes, defaults and state schema;
  the provider source contains migration files for several resources (for example
  `resource_github_repository_migration.go` in the file tree). Upgrade and state-migration
  behavior was not tested (N).

### 6.4 Criterion 4: clear coverage over native REST for needed controls, or only complexity

Verdict: **NO ADDED VALUE**.

- For the 19 controls, native REST reads and the proposed writes cover everything the
  provider covers, with the **same documented gaps** (control 18, by-ID identity, name
  availability, merge settings visibility).
- The provider's attribute coverage is *narrower* on exactly the pinned requirements: no
  App identity in `github_branch_protection` (v4), no linear-history/force-push/deletion
  arguments in `github_branch_protection_v3`, optional `integration_id` in rulesets, no
  `delete_branch_on_merge` in the repository data source, no ownership or ID pin
  (sections 4.2, 5.1).
- Breadth beyond the 19 controls (pages, vulnerability alerts, topics, environments) is not
  needed by RM-02 and is a scope-creep risk ([repository-manager-architecture.md](repository-manager-architecture.md)
  section 13: "may exceed the approved scope").

### 6.5 Criterion 5: fail-closed ownership and drift (explicit import of named objects only)

Verdict: **CONDITIONAL / NOT MET by default behavior** for OpenTofu; native REST is
**FEASIBLE BY DESIGN only if RM builds a journal and ownership record, whose design is
unresolved (U6)**.

- Import adopts a named object [D T `import/index.mdx:12-16`], which supports "explicit
  import of named objects only" as a *workflow rule*, enforceable by RM, but import itself
  neither pins the owner/ID nor classifies ambiguity.
- The provider's behavior conflicts with fail-closed ownership: resource ID is the name; a
  `404` removes the resource from state (5.2); owner type falls back from a `404`
  organization lookup to the authenticated user (5.1, 5.3); the importer sets `auto_init=false`
  only (`github/resource_github_repository.go:1054-1059`) [S].
- State loss or a stale state file changes what the next plan proposes; OpenTofu
  documents locking and encryption but also that encryption does not defend against replay
  [D T `encryption.mdx:57`, `language/state/locking.mdx`]. RM would need its own journal and
  ownership record in either case (U6), which removes the main benefit of built-in state.

### 6.6 Summary table

| Criterion | Native REST (bounded) | OpenTofu + provider v6.13.0 |
| --- | --- | --- |
| 1 allowlist, destroy/replace rejection | FEASIBLE BY DESIGN: a closed method/path allowlist with no `DELETE` or transfer is a proposed property (not implemented, enforced or tested) | NOT MET as enforcement; plan validation possible but incomplete (rename = update; destroy of settings = loosening write) |
| 2 read-only credential, state/plan/log exposure | FEASIBLE BY DESIGN, UNPROVEN: no state file, but read-only credential suitability is unproven (merge settings, collaborators), RM plan/journal/diagnostic secret-freedom is not established, custody and journal are open (U3, U6) | NOT MET/UNPROVEN (refresh reads beyond allowlist; state and plan contain attributes; ambient `gh` credential discovery) |
| 3 pinned, verifiable acquisition, AP-PKG/2 | FEASIBLE BY DESIGN (standard library, in-tree; manifest amendment and packaging are RM-08, unverified) | CONDITIONAL (lock file, mirror, signatures exist; packaging, binaries and offline mirror undesigned) |
| 4 coverage over native REST | baseline (documented coverage, with the gaps in 4.2 and 5; nothing implemented) | NO ADDED VALUE (same gaps, narrower on App identity and identity pins) |
| 5 fail-closed ownership and drift | FEASIBLE BY DESIGN only with an RM journal and ownership record (U6 unresolved) | CONDITIONAL/NOT MET by default (404 removes state, name-only ID, user fallback) |

## 7. Credential, state, plan and log exposure

Statements about the native REST column describe a **proposed shape**, not an implemented or
verified one.

| Surface | Native REST (proposed shape) | OpenTofu + provider |
| --- | --- | --- |
| Credential holder | one in-process request function; token delivered by the operator channel (U3); never in plan, config or log | provider configuration `token` (Optional; `GITHUB_TOKEN` default), `app_auth` (the PEM field is `Sensitive`, `github/provider.go:88`), ambient `gh` CLI fallback (`:436-439`, `:648-664`) [S P] |
| Credential in logs | redaction is RM code and testable offline | provider logs through `tflog` at debug level with owner and base URL (`github/provider.go:384`, `:437`); whether any request header or token is logged is not established (U, test T-22) |
| State | no OpenTofu-style state file; RM's own journal (U6) is a new artifact whose content and secret-freedom are not established | resource IDs and all attributes, plain-text JSON for local state (S, D T) |
| Plan artifacts | RM's own immutable plan record (section 9 of ADR 012) | saved plan "may be saved in cleartext", full configuration and values included [D T `plan.mdx:380-386`] |
| Encryption | RM-owned | state/plan encryption exists; no replay protection (D T) |
| Public/private configuration separation | RM-02 closed schemas validate structure only; they do not prove that public and private data are separated (U2, U9) | HCL/variables/state would need a new private store design (U2) |

## 8. Operation allowlisting, destroy/replace rejection and ownership boundaries

**Native REST (proposed design; not implemented, enforced or tested).** Closed set of `(method, path template, API version header)` tuples,
`GET` only in RM-04; future writes limited to the plan's named operations; no `DELETE`,
`transfer`, visibility change, collaborator or key mutation, no redirect following, no
generic request function. Ownership is by plan entry and the repository ID binding
(RM-02 `verify_binding`, `verify_origin`). Testable offline with fixtures (A).

**OpenTofu + provider.** An RM policy would have to: (1) generate the configuration
itself (never accept target-repository HCL); (2) run `plan -out` and inspect the JSON plan;
(3) reject any `delete`, `forget`, replace, `import`, `moved`, provider-source or version
change not in the approved set; (4) inspect attribute-level `before`/`after` for renames,
visibility, default branch, `archived`, `archive_on_destroy`, owner; (5) refuse unknown
values for controlled attributes; (6) bind the applied plan to the approved digest; and
(7) assume the provider performs only the planned calls. Items 1-6 are RM code; item 7 is
not provable from the inspected sources (U). Provider side effects at plan time are the reads
in 6.2.

| Resource (provider v6.13.0) | Destroy effect (source) | Allowlist consequence |
| --- | --- | --- |
| `github_repository` | `DELETE` repository, or archive if `archive_on_destroy` (`:1027-1051`) | must never appear with a `delete` action; `archive_on_destroy` cannot be left unset by mistake |
| `github_actions_repository_permissions` | writes `all`/`enabled=true` (`:230-250`) | a destroy is a policy loosening |
| `github_workflow_repository_permissions` | writes `read`/`false` (`:100-117`) | destroy resets values |
| `github_branch_protection` (GraphQL) | `deleteBranchProtectionRule` (`:446-461`) | GraphQL surface |
| `github_repository_ruleset` | `DeleteRuleset` (`:836-849`) | removes a ruleset |

## 9. Name availability, collisions and uncertain outcomes

Common rule: ambiguous absence is never safe to create; no automatic adoption; an uncertain
outcome is `UNKNOWN`, reconciled by bounded read-only inspection, never replayed (ADR 012
section 9).

| Case | Native REST | OpenTofu + provider |
| --- | --- | --- |
| Name already exists (owned by RM or not) | Not discoverable beforehand (5.2). A `422` to an authorized creation request would be incident evidence about an effect already requested (cause text U): RM stops, records the outcome as uncertain, adopts nothing and requires operator reconciliation. It is never a pre-check. | provider creates or, after a `404` read, plans creation again; state may hold the name only |
| Creation succeeded but response lost (timeout, 5xx) | persist intent first; reconcile by `GET /repos/{owner}/{repo}` and compare owner ID/type, name, visibility, default branch and `created_at` with the intent window; the repository may be indistinguishable from a pre-existing one (no idempotency key or intent field exists in the create request, so uniqueness of "ours" is U; embedding an intent marker is an RM-06/U6 design question) | `d.SetId(name)` after create; later failures in the same create call (topics, pages) return errors after the ID is set (`github/resource_github_repository.go:698`, `:757-777`), leaving partial state (SDK tainting behavior not verified here, A) |
| Ambiguous `404` during reconcile | `http_404_ambiguous`: stop; never "absent, so create again" | read removes from state; next plan proposes create |
| Owner type unknown | pre-creation pin of owner ID/type must be read and compared first; a `404` org lookup is `UNVERIFIED` | `404` org lookup -> user path (`github/provider.go:618-630`) |
| Rename/transfer between plan and apply | revalidate pins before each effect; `301` is a stop | rename is an in-place update; a name-based ID follows the new name |

### 9.1 Creation gate (ADR 012 section 10, stage 3)

ADR 012 permits creation only on "an affirmative, authoritative observation that the name is
absent under the pinned owner"; a `404`, `403`, redirect, rate limit, incomplete read or any
ambiguous result is `UNVERIFIED` and blocks, and the creation effect failing on a collision is
only the backstop for a race ("the check is advisory") [R `repository-manager-architecture.md`,
lines 415-429].

- The sources inspected establish no such observation (5.2): no existence endpoint, ambiguous
  `404`, owner listings that show only what the caller can see.
- **Consequence: automated repository creation remains BLOCKED** unless and until authoritative
  name absence can be established under current ADR 012. This document does not establish it and
  does not soften the rule.
- **The creation attempt is not an authorized availability probe.** A creation request is an
  effect, requires an approved plan, and its outcome cannot be used to find out whether a name is
  free.
- Any alternative creation contract (for example an operator-supplied absence attestation
  recorded as a pin, or manual creation by the operator followed by designation of the existing
  repository under the full pin set) is an architectural change to ADR 012 that needs separate
  architectural review and operator approval. None is proposed or assumed here, and U5 stays
  open.

## 10. AP-PKG/2 compatibility and dependency acquisition risks

- **Native REST:** standard-library code in the Control package only (`agent-platform-control repo`, RM-08); an ADR 007 manifest amendment is still required before it has any Debian
  presence ([repository-manager-architecture.md](repository-manager-architecture.md) section 11 [R]).
  Risks that remain: TLS/redirect handling, retry policy and response parsing are RM code to
  review and test (A).
- **OpenTofu:** every item in 6.3, plus: an executable and a provider plugin binary in the
  Control payload would extend the closed manifest with third-party binaries and hashes;
  acquisition must not occur at install time and must not use a third package; lock-file hashes
  and an offline filesystem mirror are the documented route, whose preparation needs
  an OpenTofu run (`providers mirror`, `init`), which is NOT_RUN here; the Go toolchain version
  gap (provider 1.26, OpenTofu 1.27.4) matters only if built from source (A).
- **Neither** option changes AP-PKG/2, AP-TP/1, AP-TB/1, the two-package decision or the
  Worker package.

## 11. Manual, blocked, unsupported and unverified operations

| Operation or observation | Class | Reason |
| --- | --- | --- |
| Installed-App count per repository (control 18) | **UNVERIFIED** (candidate manual operator observation) | no documented repository-scoped endpoint; org listing lacks repository lists; user-owned: none [D] |
| Merge-related settings with a read-only credential | **UNVERIFIED** until T-01 | documented `contents:read` and `contents:write` need [D] |
| Collaborator count semantic | **UNVERIFIED** until affiliation defined and T-02 | mixed grant sources; privilege requirement [D] |
| Name availability / authoritative absence | **UNVERIFIED** by design | no endpoint; `404` ambiguous [D] |
| Repository or organization lookup by numeric ID | **GAP**: not documented (repository), only user/account by ID | OpenAPI at pinned revision [D] |
| Automated repository creation | **BLOCKED** | authoritative name absence cannot be established under current ADR 012 (5.2, 9.1); the creation attempt is not an availability probe; an alternative contract needs separate review and operator approval |
| Protection / ruleset reads on plan-restricted private repositories | **UNVERIFIED** (`UNSUPPORTED` only with the ADR section 8 independent evidence) | observed `403` historically [R] |
| Credential class for the check-run listing | **UNVERIFIED** | source discrepancy: App token types are documented consistently, fine-grained personal access tokens are documented inconsistently across the sources (5.4.1); no credential class is selected or excluded |
| User-owned repository creation by an App installation token | **UNVERIFIED** | not established (T-11) |
| Initial commit mechanism (exact reviewed render, one commit, empty repository) | **UNVERIFIED**, mechanism and authority U5 | none of `auto_init`, template generation, the contents API or the Git Data API is established to deliver it (5.4) |
| Ruleset bypass actors, classic enforce-admins and restrictions | **NOT IN RM-02** | no control; not covered |
| Deletion, transfer, visibility change, ownership change, disabling protection | **MANUAL** operator steps, never RM | ADR 012 section 9 rule 4 |
| Human-only merge enforcement | **NOT ENFORCEABLE** by RM; report only | ADR 012 section 12 |
| Enrollment and admission | **SEPARATE operator/Control Plane decisions** | enrollment is not admission (RM-02) |

## 12. Comparison of the remaining evaluation dimensions

| Dimension | Native REST (bounded) | OpenTofu + provider |
| --- | --- | --- |
| Failure and reconciliation | RM journal and read-only reconciliation (U6); partial failure reported exactly | state-based; partial apply leaves provider state; reconciliation by refresh, which reads more than RM allows |
| Privilege separation | audit identity (read allowlist) and writer identity (plan operations) are two RM code paths with separate credentials | one provider configuration holds one credential for refresh and apply; separate plan/apply identities are an operator discipline (A) |
| Intent before effect | RM writes the intent record, then performs one named call | intent is not a provider concept; RM would wrap it |
| Binding points (ID, check App identity) | explicit stages, independent reads | not modeled; ID is the name |
| Auditability | small reviewable request surface, deterministic offline tests | large third-party surface (67 + 259 Go modules, S); plan JSON is auditable but incomplete as enforcement |
| Operator burden | RM builds and maintains the typed model for 19 controls | learn HCL, state, lock files, mirror, plan encryption |

## 13. Future synthetic or disposable test scenarios

None is executed here (N). Each requires its own approval, explicit owner pins and a
disposable target (RM-09 style); success and STOP criteria are written so that an
experiment cannot widen scope. "STOP" means abort, keep evidence, report, do not retry.

| ID | Unknown | Scenario (synthetic, disposable, read-only unless stated) | Success | STOP |
| --- | --- | --- | --- | --- |
| T-01 | Merge settings visible to a read-only credential? | `GET /repos/{owner}/{repo}` with (a) metadata-only fine-grained token or App, (b) token with `contents:read` only, (c) contents read+write, compare presence of controls 1-5 | the credential class that returns all five fields is identified and is read-only for RM | any response includes a credential, a write succeeds, or the owner differs from the pin |
| T-02 | Collaborator count semantics | list collaborators with each `affiliation` on a fabricated repository with known direct and team access | a documented affiliation that matches the intended count and a pagination-complete count | permission error that cannot be mapped to an RM-02 reason |
| T-03 | Installed-App observation | on a fabricated organization with known installations, compare `GET /orgs/{org}/installations` with the known repository selections | a documented, complete way to determine per-repository installations, or confirmed absence (then UNSUPPORTED evidence per ADR 8 or a manual step) | any call that would modify an installation |
| T-04 | Repository identity after rename/transfer | rename a disposable repository and read old and new name | `301` or `404` behavior recorded; ID stays the same | the old name resolves to a different repository |
| T-05 | Name collision and absence | attempt creation of an existing name under a disposable owner; list owner repos with an owner-level and a restricted token | `422` cause text recorded; absence cannot be inferred from a restricted listing | creation of a second repository or any adoption |
| T-06 | Organization lookup `404` vs `403`/SAML | read an organization with tokens that lack access or SAML authorization | each cause mapped to a distinct classification input | the lookup returns the wrong owner type |
| T-07 | Initial commit on an empty repository | on a disposable owner, examine what `auto_init`, template generation, the contents API and the Git Data API produce on an empty repository (resulting commits and tree) | a mechanism, if any, that yields one commit whose tree equals the reviewed render, with the result verified by independent reads | protection or collaborator state differs from the plan; no mechanism reproduces the render (then U5 stays open and the step is manual) |
| T-08 | Classic plus ruleset effective set | reads of both on repositories with each combination | a defined union rule for controls 9-16 with no false equivalence | any value mapped from a mechanism it does not express |
| T-09 | Check App identity and credential class | for each credential class that is separately approved for the test (the source discrepancy in 5.4.1 means none is presumed), read check runs on a disposable repository with explicit `check_name`, `app_id` and `filter`; also list check suites | the documented credential classes that work are recorded; observed `(context, app_id)` equals the expected pair; the completeness conditions of 5.4.1 hold (pagination, `total_count`, suite count under the limit) | a credential class that was not separately approved is used; any write; or completeness cannot be shown |
| T-10 | Plan/visibility effect (403 classification) | read protection and rulesets on public and private disposable repositories on the actual plan | independent evidence sufficient for UNSUPPORTED, or UNVERIFIED | evidence conflicts |
| T-11 | User-owned creation by an App | create under a disposable user-owned account | documented outcome, owner pin equal to authenticated principal | creation under another owner |
| T-12 | Pagination, `per_page` and rate-limit headers | list with `per_page` above 100 and across pages on a disposable repository; record headers | a valid single page, a valid final page and a reduced `per_page` are all recognized without false `incomplete_pagination`; headers recorded and not misread as limits | uncontrolled retry or secondary limiting |
| T-13 | Pagination fixtures | replay recorded or synthetic responses for the P-cases in 14.4 through the future classifier | every case yields its stated classification; no permission cause is inferred from list length | any continuation URL followed outside the allowlist |
| T-14 | Rate-limit classification fixtures | replay recorded or synthetic responses for the R-cases in 14.4 | every case yields its stated classification and bounded wait/stop; ordinary headers alone never yield `rate_limited` | a retry before the documented wait, an unbounded retry loop, or a classification from headers alone |
| T-20 | (OpenTofu, only if separately approved) Plan JSON allowlist | offline plan of fabricated configurations against a recorded mock | every destroy/replace/rename/forget in fabricated plans rejected deterministically | any network call, executable acquisition not separately approved |
| T-21 | (OpenTofu) Provider HTTP surface | observe calls during an offline mock plan | the call set is a subset of the RM allowlist | unexpected host or method |
| T-22 | (OpenTofu) Log/state/plan exposure | run with synthetic token and inspect state, plan, logs | no synthetic secret present or encryption proven | a secret appears in any artifact |
| T-23 | (OpenTofu) Pinned acquisition without network | prepare a mirror and run `init -plugin-dir`/readonly lock offline | installation succeeds offline with verified hashes | any network access |
| T-24 | (OpenTofu) Ownership and state loss | simulate state loss and ambiguous `404` on a disposable target | plan never proposes create for an existing or ambiguous repository | create proposed |

## 14. RM-04 handoff (no implementation)

### 14.1 Candidate read allowlist (all `GET`, API version header pinned to 2022-11-28)

| # | Method and path template | Purpose | Credential class | Source requirement |
| --- | --- | --- | --- | --- |
| 1 | `/users/{username}`, `/orgs/{org}`, `/user/{account_id}` | owner ID/type pin | none or read | `Link`/ETag ignored; no redirect follow |
| 2 | `/repos/{owner}/{repo}` | identity, visibility, default branch, merge settings | audit | record permission class (see T-01); optional fields absent = `incomplete_observation` |
| 3 | `/repos/{owner}/{repo}/actions/permissions`, `.../actions/permissions/selected-actions` (only if `selected`), `.../actions/permissions/workflow` | controls 6-8 | audit (`administration:read`) | |
| 4 | `/repos/{owner}/{repo}/branches/{branch}` | default branch name, `protected` | audit | |
| 5 | `/repos/{owner}/{repo}/branches/{branch}/protection` (and, if needed, its status-check and review sub-resources) | classic controls 9-16 | audit (`administration:read`) | `404`/`403` stay ambiguous |
| 6 | `/repos/{owner}/{repo}/rulesets`, `/rulesets/{id}`, `/rules/branches/{branch}` | ruleset controls 9-16 | audit (`metadata:read`) | union rule from T-08 |
| 7 | `/repos/{owner}/{repo}/collaborators`, `/keys` | controls 17, 19 | audit | complete pagination; affiliation fixed |
| 8 | `/orgs/{org}/installations` | control 18 (partial, organization only) | org owner | explicit "does not answer per repository" |
| 9 | `/repos/{owner}/{repo}/commits/{ref}/check-runs` (with explicit `check_name`, `app_id`, `filter`, `per_page`), `/repos/{owner}/{repo}/commits/{ref}/check-suites`, `/repos/{owner}/{repo}/check-suites/{check_suite_id}/check-runs`, `/apps/{app_slug}` | check App identity | **credential class UNVERIFIED** (5.4.1); none selected | completeness conditions of 5.4.1; `app.id` non-null |
| 10 | `/rate_limit` | pacing | any | not counted as a probe of the target |

No write, `DELETE`, transfer, GraphQL or listing-to-infer-absence call is in the candidate set.

### 14.2 Failure classification mapping (input to RM-02 results)

Evidence per row is the documented behavior [D G3] or, where marked (A), an assumption RM-04
must confirm. A classification is made from the response status, body and the headers named
in the row; **the ordinary `x-ratelimit-*` headers, which appear on every response, never
establish `rate_limited` on their own.**

| Observation | RM-02 outcome |
| --- | --- |
| `404` on any read | `UNVERIFIED`, reason `http_404_ambiguous` |
| `403` or `429` with `x-ratelimit-remaining: 0` in that response (**primary limit exhausted**) | `UNVERIFIED`, reason `rate_limited`; no retry before `x-ratelimit-reset` |
| `403` or `429` whose body affirmatively states a **secondary** rate limit | `UNVERIFIED`, reason `rate_limited`; wait per `retry-after`, else until `x-ratelimit-reset` if remaining is `0`, else at least 60 s, then bounded exponential backoff |
| `403` or `429` with a `retry-after` header | `UNVERIFIED`, reason `rate_limited`; wait at least that many seconds (the header is documented in the secondary-limit passage) |
| `429` with none of the above (A: documented as a rate-limit status, HTTP "Too Many Requests") | `UNVERIFIED`, reason `rate_limited`, bounded wait of at least 60 s; flagged as lower-evidence in diagnostics |
| `403` with ordinary rate-limit headers only (remaining above zero, no secondary-limit message, no `retry-after`) | `UNVERIFIED`, reason `http_403_ambiguous`; **not** `rate_limited`; no retry |
| `403` whose body states a missing permission or inaccessible resource (documented text), or an SSO authorization requirement (`X-GitHub-SSO` header, documented for `403`) | `UNVERIFIED`, reason `permission_missing`; never from headers or pagination alone |
| `403` with the documented plan or visibility text (for example the "Upgrade to GitHub Pro or make this repository public" wording recorded in [github-governance.md](github-governance.md)) | `UNVERIFIED`, reason `http_403_ambiguous`; `UNSUPPORTED` only with the independent evidence of ADR 012 section 8 |
| `5xx` | `server_error`; transport failure `transport_error` |
| Pagination: valid single page (including empty) or valid final page | complete; no pagination reason |
| Pagination: broken, inconsistent or truncated chain; unexpected or untrusted continuation URL | `incomplete_pagination` |
| Missing evidence of completeness (required count absent, undocumented completeness semantics, 1000-suite limit reached) | `incomplete_observation` |
| Documented-optional field absent | `incomplete_observation` (never `false`) |
| Control not read | `not_observed` |
| Two reads disagree | `conflicting_observations` -> `CONTRADICTORY` |
| Documented limitation with independent corroboration (ADR section 8) | `UNSUPPORTED` through an `unsupported` observation only |

**Bounded stop and retry behavior (design input, not implemented).** Honor `retry-after` and
`x-ratelimit-reset` before any retry; at most a small fixed number of retries per call and a
fixed total wait budget per observation (values are RM-04 decisions, A); exponential backoff
without jitter dependence on exact `remaining` counts; no retry on `404`, ambiguous `403` or
`permission_missing`; no write is retried at all; when the budget is exhausted the observation is
`UNVERIFIED` with reason `rate_limited` and the run stops rather than continuing to request, since
continuing while limited may result in banning [D G3 `:114`]. `GET /rate_limit` is not used as a
probing loop because it can count against the secondary limit [D G3 `:99`].

### 14.3 Evidence requirements per observation

API version, request method and path template, response status, a time, completeness of
pagination, the credential class (not the credential), the exact repository identity
read (ID and full name), and the fabricated-fixture provenance label until a live
validation is separately approved. This only restates RM-02's snapshot requirements; no
schema change is proposed.

### 14.4 Future synthetic cases for the RM-04 fixtures (not run)

These are fabricated response fixtures for a future classifier; no live call is implied.

**Pagination (P).**

| ID | Fixture | Expected |
| --- | --- | --- |
| P-01 | 200, no `Link`, empty list (and `total_count: 0` where required) | complete (valid empty single page) |
| P-02 | 200, no `Link`, 3 items, `per_page` 100 | complete |
| P-03 | page 1 with `rel="next"`, page 2 with `rel="prev"`/`rel="first"` and no `next`, counts equal `total_count` | complete (valid final page) |
| P-04 | request `per_page=200`, response reduced to 100 items with a valid `next` chain | complete after all pages; not an error |
| P-05 | final page shorter than `per_page`, no `next`, total consistent | complete (short page is not truncation) |
| P-06 | `Link` header unparseable | `incomplete_pagination` |
| P-07 | `next` URL to another host, repository, endpoint or with added query keys | not followed; `incomplete_pagination` |
| P-08 | `next` repeats the previous URL (loop) or skips a page | `incomplete_pagination` |
| P-09 | items collected differ from a required `total_count` | `incomplete_pagination` |
| P-10 | empty list while the caller lacks visibility (fixture: documented 200 empty) | complete as observed; **no** `permission_missing` inferred |
| P-11 | `total_count` field absent where the schema requires it | `incomplete_observation` |

**Rate limits and 403 (R).**

| ID | Fixture | Expected |
| --- | --- | --- |
| R-01 | 200 with ordinary `x-ratelimit-*` headers, remaining above zero | no rate-limit classification |
| R-02 | 403, ordinary headers, remaining above zero, body without limit text | `http_403_ambiguous`, no retry |
| R-03 | 403 or 429, `x-ratelimit-remaining: 0`, `x-ratelimit-reset` in the future | `rate_limited` (primary); no retry before reset |
| R-04 | 403, body states a secondary rate limit, `retry-after: 30` | `rate_limited`; wait 30 s then one bounded retry |
| R-05 | 403, secondary-limit body, no `retry-after`, remaining `0` | `rate_limited`; wait until reset |
| R-06 | 403, secondary-limit body, no `retry-after`, remaining above zero | `rate_limited`; wait at least 60 s, bounded exponential backoff |
| R-07 | retries exhausted | `rate_limited`, observation `UNVERIFIED`, run stops |
| R-08 | 403 with a permission-denied body (fabricated text) and ordinary headers | `permission_missing` only because the body states it |
| R-09 | 403 with an SSO header | `permission_missing`; authorization URL not followed |
| R-10 | 403 with the plan-upgrade wording | `http_403_ambiguous` |
| R-11 | `x-ratelimit-remaining` increases between consecutive responses | no classification from the headers; documented regional variance |
| R-12 | bare 429 with no other evidence | `rate_limited`, lower-evidence flag (A) |

**Check runs (C).**

| ID | Fixture | Expected |
| --- | --- | --- |
| C-01 | explicit `check_name` and `app_id`, one page, `total_count` equals count, `app.id` equal | match |
| C-02 | default `filter=latest` omitting an older run that `filter=all` would show | the call must have named `filter`; otherwise `incomplete_observation` |
| C-03 | check-suite `total_count` above 1000 | `incomplete_observation` until per-suite listing is consumed |
| C-04 | `app` is null on the run | `incomplete_observation` |
| C-05 | `check_runs` count differs from `total_count` | `incomplete_pagination` |
| C-06 | empty result for a ref whose push came from a fork | not evidence of absence |
| C-07 | credential-class variants (each only if separately approved) | recorded; none presumed suitable |

## 15. Decision, residual risks and what this document does not decide

**Decision proposed for operator review:** bounded native REST is the MVP backend for
RM-04 through RM-08. Reasons: section 6.6; the provider's source-inspected behavior
conflicts with fail-closed identity and allowlisting; no coverage gain; no packaging path
that satisfies AP-PKG/2 without new design.

**Evidence ceiling of the recommendation.** The recommendation rests on architectural
feasibility and on source-inspected provider behavior. No native REST component, allowlist,
journal, credential channel or classifier exists or was tested; read-only credential
suitability is unproven; and **automated repository creation remains BLOCKED** unless
authoritative name absence can be established under ADR 012 (9.1), with any alternative
contract subject to separate architectural review and operator approval. The creation
attempt is not an authorized availability probe, and U5 (including the initial-commit
mechanism) stays open.

**Residual risks (native REST):** merge-setting visibility needs a stronger credential than a
pure read-only one (T-01); installed-App and by-ID gaps remain; `404`/`403` ambiguity
requires disciplined classification; RM must implement the journal and pagination
correctness itself; the API version must be pinned and re-reviewed on change.

**Not decided here:** U1 (command names), U1a, U2 (private store), U3 (credential delivery),
U5 (creation credential and bootstrap), U6 (journal), U7 (provider plan constraints), U8
(evidence envelope), U9 (leakage detection), U10; the classic-versus-ruleset policy; RM-02
schemas (unchanged); package integration (RM-08). U4 is *answered as a recommendation only*:
the ADR text is unchanged, and selecting OpenTofu would still need an ADR, dependency review
and operator approval.

## 16. Consistency with ADR 012 and repository policy

| Existing decision | This document |
| --- | --- |
| ADR 012 section 13 (default native REST if inconclusive; OpenTofu needs ADR, review, approval) | Preserved; recommendation consistent; nothing adopted |
| ADR 012 sections 5, 8, 9, 10 (explicit pins, ID binding, no auto-adoption, ambiguity is `UNVERIFIED`) | Used as the evaluation standard; provider behaviors that conflict are listed |
| AP-PKG/2 (two packages, no install-time downloads) | Preserved; OpenTofu route needs undesigned packaging |
| AP-TP/1, AP-TB/1, Gate #73, `SUBSCRIPTION_ISOLATION_BLOCKED`, exit 13, `LIVE_NO_GO`, human-only merge | Unchanged |
| RM-02 schemas and evidence ceiling (`VERIFIED_OFFLINE`) | Unchanged; this document is documentary only |
| Public source holds no real downstream identifiers | Examples here are generic; the only repository identity named is the canonical development repository's provenance (task context) |

## Appendix A: checksums of the fetched source copies cited here

SHA-256 of the exact bytes fetched on 2026-11-27 (UTC) from the immutable revisions in 2.2.
The complete manifest of all fetched files is in the review archive.

| File | SHA-256 |
| --- | --- |
| G1 `descriptions/api.github.com/api.github.com.2022-11-28.json` | `468c2b2d45c057ebb5c8b2f4102d488f6c349cc38ec69fef98eccc25e695b45c` |
| G1b `descriptions/api.github.com/api.github.com.2026-03-10.json` | `ecb5c55d5f7376302c6f4d708158f7ec06b77f0cf849876eb6f694e6d9285bb5` |
| G2 `src/github-apps/data/fpt-2022-11-28/fine-grained-pat-permissions.json` | `7b509021b9980800c0cbccb91d82b2c382cbc9af4f435d89358e73f8f11b535a` |
| G2 `src/github-apps/data/fpt-2022-11-28/server-to-server-permissions.json` | `9c0a740693ab1307149a01e8050e40c26ed4ed8b61fee0c7fa9de2df4758af17` |
| G3 `content/rest/using-the-rest-api/troubleshooting-the-rest-api.md` | `85a66b7042f699f898f33f24431ead2f8144add04103e07bd155884399671209` |
| G3 `content/rest/using-the-rest-api/rate-limits-for-the-rest-api.md` | `3815984e337dad4da3ceb1a60da044da5c05db5df969719c40e10dd9a0d490ac` |
| G3 `content/rest/using-the-rest-api/using-pagination-in-the-rest-api.md` | `418bdf281d74a89c7dabedc4af53a6f7b286f2416e7670d9cc71453db08d8640` |
| G2 `src/github-apps/data/fpt-2022-11-28/fine-grained-pat.json` | `d0b4ce6cfc33d8fcbdbaefe81422867fc99e3e04875f08c13e873d30880b7f38` |
| G2 `src/github-apps/data/fpt-2022-11-28/user-to-server-rest.json` | `6c9a1bf579159a133128a4ad044ef0e5257db989fe9688b3b453423672eaab6b` |
| G2 `src/github-apps/data/fpt-2022-11-28/server-to-server-rest.json` | `c9dc7d67e9dd67130bc603f49b4f95bbb0392dacb7642d423541b03d9bfdb744` |
| G4 `https://docs.github.com/en/rest/checks/runs?apiVersion=2022-11-28` (rendered page, accessed 2026-11-28; mutable) | `80c2590b8251bd0fac2435bf6fb87b7892938ca3e71f4a5935f7961f8b756766` |
| G3 `content/rest/authentication/authenticating-to-the-rest-api.md` | `f6a1bea345ed6cf322a8a2c9fa02ba7f3c95de55a52e72b76740d456b563fe13` |
| P `github/provider.go` (v6.13.0) | `b48990098de453cc48a1e23c66d426e4d07a5aab743cdb9a4a46c95b9bf94623` |
| P `github/resource_github_repository.go` (v6.13.0) | `533f0ad3563e218507b3a05f978742de3ef3379a7e6b3c8d43c6e485ca5fb308` |
| P `github/resource_github_actions_repository_permissions.go` (v6.13.0) | `26b0a5dd892e99fb3cd4a2d6791acab8d6bdd771d49ab583b41b5878394ec42f` |
| P `github/resource_github_workflow_repository_permissions.go` (v6.13.0) | `83b1787763fee8f45eec3a54a41d85711af7e208610e675c04c243bb2203d1fe` |
| P `github/resource_github_branch_protection.go` (v6.13.0) | `ed692c80035d48edcea1f0205dc920faaefbd2accf4c6b141636ac0414cd1053` |
| P `github/resource_github_repository_ruleset.go` (v6.13.0) | `ddeb8da404e3728a2978790f8d83785154737e67685604293929c5ff885770c3` |
| P `go.mod` (v6.13.0) | `273e8b3bf46a9aea1cb8f6567fbda8a12df4054b596e962550919cc49f1a8784` |
| P `LICENSE` (v6.13.0) | `3243761cbac07e6d169a5a2f4e7c25cc544da85248e735df74c3672e055cc87b` |
| P `.goreleaser.yml` (v6.13.0) | `112df4cc47486156825ea92a1173e402f9c10cbaab91be42915e29792db41961` |
| P `docs/index.md` (v6.13.0) | `e823d9f41e01d26d7886474c6c9c85e6847aae16fd8429c11f740478470791c1` |
| P `docs/resources/repository.md` (v6.13.0) | `3daecba963cf04fd3e21636cb8aa5f8a8b4ebe50589fdaf9a7fc9a22c42b9701` |
| P `docs/resources/branch_protection.md` (v6.13.0) | `2eb612187ce186c57f28f91ce2e093c2ed110776fac05948301594e0d23dea85` |
| P `docs/resources/branch_protection_v3.md` (v6.13.0) | `c7144ec5f207cbebed8837702487ccb5234fc4de2beef1cf7269d104041d5044` |
| P `docs/resources/repository_ruleset.md` (v6.13.0) | `6b615b6905cadcdbc98d9a6b12fe42daa0ba20779190edf993857011d014ab53` |
| P `docs/resources/actions_repository_permissions.md` (v6.13.0) | `16fcdb756da9733ada0be41b7a5340d96a850d7af7a6d305f08e008949bea24a` |
| P `docs/resources/workflow_repository_permissions.md` (v6.13.0) | `a1c2dc293f3ce524e78e858cc7fcac253dca6a742ea6468d721465d46bdf7e71` |
| P `docs/data-sources/repository.md` (v6.13.0) | `fb0810e8564d2b710fc4dde99220cd241a566a6271eaa839bc2647e0902201da` |
| P `docs/data-sources/collaborators.md` (v6.13.0) | `9f3e7435a4079211376810a52cab3419944f4d1a7eabe3d9bca752212ef99849` |
| P `docs/data-sources/repository_deploy_keys.md` (v6.13.0) | `b3f775fc2cb5959402513e393812e75649363719d2fa604726dfff5e86497d24` |
| P `docs/data-sources/organization_app_installations.md` (v6.13.0) | `267de9b02ad02fa08b908c2d2607db3ea7270434ad334d35165e76ee900880e3` |
| T `website/docs/internals/json-format.mdx` (v1.13.10) | `28656423a0c6c25afd31a4b1d8fdb9ebbe383dc06ca65069a8d00880b5c1c4e5` |
| T `website/docs/language/resources/behavior.mdx` (v1.13.10) | `77180e2a508f50bd587c93fcaaae68981b3c8509a8b7d7594cef16f35475c44e` |
| T `website/docs/language/import/index.mdx` (v1.13.10) | `f35b843e8cb456cb9296520886d3a81efeb53e4c60627c06939a3b4e3a58909f` |
| T `website/docs/language/state/sensitive-data.mdx` (v1.13.10) | `fd5c0c702eb29e51ad50c6bf5bac4f2b82fe8c530689b55193f3c0770b893118` |
| T `website/docs/language/state/encryption.mdx` (v1.13.10) | `adc342d4fa3fadfc5b2e33376760f3dbe4208e96ac433c3fa207bb1f46fc456c` |
| T `website/docs/language/state/locking.mdx` (v1.13.10) | `107dac1a173d56e8c30dd5f0da0c3dc08be219e7d508c50bad3bcd506486ab2f` |
| T `website/docs/language/files/dependency-lock.mdx` (v1.13.10) | `cbffa229f8c97cef734afb571246b00545753fd993068e9bbc90f01666254de7` |
| T `website/docs/cli/commands/plan.mdx` (v1.13.10) | `5dad63751a9a387a76dcde984127ef6ebc6a066a4153c772948804a3ed70568c` |
| T `website/docs/cli/commands/apply.mdx` (v1.13.10) | `3254e221be0770ebfd60865a0188a18aea59ecb51e53b44a2e6c8532819c181d` |
| T `website/docs/cli/commands/init.mdx` (v1.13.10) | `5c99b8bbccf148bc82060881374a74ee07a7073a2f8c476345f243d0d10600d1` |
| T `website/docs/cli/commands/show.mdx` (v1.13.10) | `abadfcdddbd5a839a63096b690e29c77baa56d8e0d0847dbb24dc0d45e4d6ceb` |
| T `website/docs/cli/config/config-file.mdx` (v1.13.10) | `848ffc975bc2ef04e30f7283726d19865d30650ef0b1d2b6a9623700bea9939f` |
| T `go.mod` (v1.13.10) | `13621d5678c783f891ac12c74de8d118e934ce845a7bb2ef5ce81f8ebcbd86ac` |

## Appendix B: reviewer checklist

- The change set against the base is exactly one new Markdown file (and no ADR 012, RM-02, source, test, CI,
  package, dependency or permission change).
- All 19 RM-02 controls appear in tables 4.1 and 4.2 and match the merged `Control` names.
- Every external claim carries a label and an immutable revision; nothing is presented as
  experimentally verified; all backend and live operations are listed as NOT_RUN.
- No backend is adopted; ADR 012 is unchanged; unrelated unresolved decisions are preserved.
- No criterion is claimed as implemented, enforced or verified for native REST; the creation
  gate (9.1) is stated; the check-run credential discrepancy (5.4.1) is recorded as
  unresolved; pagination and rate-limit semantics follow the pinned documentation (5.5, 14.2).
- Rulesets and classic protection are never treated as equivalent; ambiguous `403`/`404` is
  never "absent" or "unsupported"; destroy/replace/rename handling distinguishes plan
  validation from provider enforcement.
