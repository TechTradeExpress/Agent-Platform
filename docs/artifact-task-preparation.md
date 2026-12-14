# ART-09 supervised task preparation

ART-09 covers the local-only developer handoff while the worker Publisher
follows its separate review and deployment process. The operator owns task
assignment, approval and the later interactive export. The producer owns the
worktree, staging directory and declaration. The administrator owns the active
worker policy. An Issue or a producer declaration supplies no enrollment
authority.

## Review and prepare

Use the reviewed checkout and Python 3.12+ as the intended unprivileged
producer. The source command runs locally on the intended worker. A future
workstation-to-worker integration needs separate review. Supply an independently
reviewed, private configuration at `$XDG_CONFIG_HOME/agent-pull/prepare-task.json`
(default `~/.config/agent-pull/prepare-task.json`). Use the configured alias from
the designated workstation's host inventory and independently verify the
hostname and checkout. The directory must be 0700 and the file 0600.

For a configured worker, set `checkout` to `<workspace>/projects/<project>`,
`staging_parent` to `<workspace>/staging/<project>`, and `worktree_parent` to
`<workspace>/worktrees/<project>`. Prepare and readiness check these exact
paths against the fixed root-owned host configuration. The private preparation
file does not override the worker layout or enroll tasks. Verify the data
mount before preparing a task. The example below remains valid for a legacy
worker with no workspace config. [Worker filesystem contract](supervised-worker-filesystem.md)

```json
{
  "version": 1,
  "workers": [{
    "alias": "lab",
    "hostname": "lab.example",
    "project": "demo",
    "repository": "Example/Demo",
    "checkout": "/home/agentdev/projects/demo",
    "staging_parent": "/home/agentdev/projects/demo-artifacts",
    "worktree_parent": "/home/agentdev/projects/demo-worktrees"
  }]
}
```

The three roots are separate pre-existing directories owned by the producer,
under the existing artifact source root. Paths use canonical absolute spelling.
Use a trusted local Git repository and Git configuration. The command checks
the exact canonical HTTPS origin, baseline commit and tree using local objects.
No fetch occurs. Independently account for the remote feature branch using
the existing supervised worktree process. Keep the checkout and all task
directories stable while preparing or verifying.

Obtain the exact active worker policy snapshot through an independently
verified administrative channel. Provision it as the private 0600 file
`artifact-export.json` in the same private configuration directory. The
coordinator requires the ART-06 managed marker, empty pending state and
absence of `export-plan.json` in the evidence directory. A default plan takes
precedence over discovery even when it is empty or contains only unrelated
tasks. Any existing leaf, including a malformed file or dangling link, blocks
preview, preparation and readiness. Preserve it for separate operator review.

If the coordinator uses local evidence copies, independently verify these
same prerequisites on the **actual designated workstation**, including that
`export-plan.json` is absent, and keep the workstation and local evidence
quiescent through verification and preparation. Check the actual workstation
again at administrator activation and before relying on task readiness. A local
copy cannot establish current workstation state. Keep configuration writers
and export callers stopped throughout the operation. Never initialize or clear
state to pass the check.

```sh
(
  umask 077
  python3 -m agent_platform.artifact_prepare prepare-task lab demo issue-42 "$commit" "$tree"
)
(
  umask 077
  python3 -m agent_platform.artifact_prepare prepare-task lab demo issue-42 "$commit" "$tree" \
    --approve-sha256 "$reviewed_plan_sha256" --quiescent
)
```

Preview prints a versioned plan and its SHA256 over UTF-8 compact JSON with
sorted keys. The plan binds the configured host, repository, task, producer
UID, exact commit and tree, checkout and parent directory identities, derived
branch and paths, and exact old and new policy digests. The branch is
`feature/<task>-<project>` and the task is the single child name in each
configured parent. The operator reviews those values, approves that exact
digest and attests to quiescence. Producer preparation creates the staging
directory and Git worktree. The reviewed launcher uses a subshell with
`umask 077`. The Git worktree creation subprocess also uses `077`, so a
permissive inherited mask cannot make the worktree or its `.git` file
group-writable. The caller’s mask is preserved. The coordinator verifies
any exact, clean registered worktree without adopting a branch or moving a
checkout. An enrolled task with
missing local preparation blocks. An existing partial or conflicting task
blocks, as does pre-existing staged data for an unenrolled task. The coordinator
checks default-plan absence under the managed-state guard at entry, before
creating task objects and before returning success. If a plan appears during
preparation, stop and preserve it and any created task objects for inspection.
Preserve interrupted state, including any branch or registration Git created.
There is no automatic repair, rollback or deletion.

## Administrator activation and readiness

Use a separate administrator decision after verifying the producer result
against the approved plan. The source-only activation function accepts an
administrator-owned directory descriptor opened via the ART-04 trusted root
walk. The fixed leaf is `artifact-export.json`. An administrator must verify
the actual host, repository, worktree registration and base, producer UID and
scope, and confirm the exact plan digest independently. The activation
attestation also covers the actual designated workstation's reconciled state,
absence of a default export plan and continued quiescence. Stop discovery and
export writers and hold exclusive administration through durable verification.
Keep the reviewed producer objects stable. The directory lock only serializes cooperating callers.
The administrator does not run Git on a producer checkout as root.

The activation contract checks the approved old policy digest, derives the
candidate with the existing ART-04 parser and exact task-row constraints,
checks the new digest and verifies the prepared directory ownership.
A new row is serialized in `host`, `project`, `task`, `staging_root` order
after exact-schema validation. A sorted JSON round trip of the approved
plan therefore yields the same candidate bytes. Existing row order and
field order are preserved, and an exact existing enrollment returns the
original policy bytes. It
preserves the original policy bytes in a private, exclusive evidence file
and stages the candidate on the same filesystem. It preserves policy mode
and group, fsyncs, rechecks the old bytes and identity, replaces atomically,
fsyncs the parent and rereads the installed file. An already exact mapping
can be verified without a rewrite. A conflicting mapping, stale digest,
unsafe link or metadata, pending state, or uncertain operation blocks.
Preserve all evidence, including any candidate and the active bytes. Keep
writers stopped until an administrator independently reconciles what
happened. A leftover evidence file blocks replay of the same approval.
The digest binds reviewed bytes and scope. Privilege and administrative
approval must come from the trusted operator workflow.

After verification, provision a fresh verified active snapshot and check
readiness before assigning the producer or running scoped discovery.

```sh
python3 -m agent_platform.artifact_prepare task-ready lab demo issue-42 "$commit" "$tree"
```

A ready result requires the exact active snapshot mapping, clean matching
prepared objects, empty managed state and an absent default export plan.
It applies at assignment time.
A missing mapping is blocked even if discovery would return an empty batch.
The snapshot's live provenance and freshness remain the operator's
responsibility.

## Producer handoff

The assignment records the worker alias and hostname, repository, task,
exact baseline, branch, worktree and staging path from the verified plan.
Give the producer the authorized staging path and exact report basename.
Complete the archive and basename-bound SHA256 sidecar before preview.
Use the deployed producer entrypoint as the producer.

```sh
"$HOME/.local/bin/agent-artifact" declare "$ROOT" "$ARCHIVE_NAME"
"$HOME/.local/bin/agent-artifact" declare "$ROOT" "$ARCHIVE_NAME" --write
```

If a declaration exists, verify every original source pair and preview with
the complete previous basename set plus the new basename. Check that the
previous entries match in name, byte size and digest. Repeat the complete
set with `--write --replace-sha256 "$previous_sha256"`. Stop on drift or a
capacity error. Report the archive basename, absolute path, byte size and
SHA256, along with the declaration path, digest and command result through
the independent handoff channel. The workstation operator can then use the
existing scoped `agent-pull --all --export` with its exact batch and terminal
approval. Existing discovery, receipts, reconciliation and retrieval apply.

A worker policy permits at most 128 task rows and 128 KiB. A task declaration
permits at most 16 artifacts and 32 KiB of manifest bytes, with a 1 GiB
individual payload limit and 2 GiB aggregate payload budget. Existing
downstream batch limits still apply. Capacity exhaustion requires separate
review. Retire policy rows or change existing artifacts only under their
separately approved procedures.

## Deployment prerequisites

AP-ART-DIST/1 and both AP-PKG/2 role inventories keep their existing entry
points. ART-09 has no installed launcher, workstation-to-worker activation
transport or administrator integration. The source command and tests verify
the local contract with synthetic policy, state and Git fixtures. A live
rollout requires separate operator approval, a trusted method to obtain
policy and managed-state evidence, and an administrator-run integration
review for activation. If distribution becomes necessary, review a
versioned extension for this source coordinator in the operator inventory
and any fixed, bounded interfaces separately. No new producer permissions
or general privileged remote executor are needed for the source contract.

## WSL operator integration boundary

Use the existing fixed host/project and repository mapping for an
operator-controlled handoff. WSL can review the preview plan and its
digests, carry the reviewed plan for separate administrator approval,
and receive the fresh readiness result and producer declaration. These
are separate, human-approved steps using the local producer and existing
trusted administrator primitives.

A combined WSL launcher would need a reviewed way to verify the actual
workstation’s quiescent discovery state and receive the active policy
snapshot, plus a fixed administrator entry point using reviewed code under
administrator custody. The administrator must use the exact reviewed
runtime and must never import producer-writable modules. The current
coordinator sees only local evidence
copies. The existing export transport does not provide preparation or
activation authority, and activation currently accepts an administrator
directory descriptor with explicit human attestation. Keep those
boundaries until a separately reviewed integration can bind the live
workstation state, exact runtime and repository pins, and distinct
producer and administrator approvals. Use fresh snapshots and recheck
digests before preparation, activation and readiness. Preserve partial
state and the exact prior policy for inspection.
