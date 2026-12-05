# ART-08 Control Plane artifact handoff observation

**SOURCE_ONLY / VERIFIED_OFFLINE.** A synthetic Control Plane caller can use
`control_plane_artifact_handoff.observe` alongside the existing local Control
Plane reference models. Task status continues to observe checkpoints through its
own contract. This library accepts immutable data and returns a deterministic
record of closed status codes. The record omits raw evidence, names, locations,
digests, host aliases and diagnostics from underlying parsers.

## Inputs and interpretation

The caller independently supplies the expected host, project, task, artifact
basename, size, SHA256 and a selected observation window (a 64-character
lowercase hex identifier), plus `staging_root_sha256`, the SHA256 of the exact
ASCII staging-root string from the expected task enrollment. Each evidence
input repeats that scope. Every discovery row, export request entry and managed
operation entry must match the enrollment pin, including rows for other artifacts
of the same task. Export receipts must match their pinned request entries.
Declaration and discovery belong to the same snapshot for consistency checks.
A discovery query must target the exact artifact and carry its original nonce. Discovery
and export each require the caller's independently retained SHA256 of the exact
request bytes. Export receipts cover the complete original per-host batch,
including the selected artifact. This projection supports original batches for
one task only. A per-host batch spanning multiple tasks is unsupported. Retain
that original batch and receipt together. Slicing either evidence record loses
the original exact-batch identity. Managed evidence covers a single task.
A synthetic caller representing a global interlock must
supply the task-scoped projection explicitly and retain its original context.
The adapter accepts no active state path or transport configuration. Embedded
wire paths are checked by the existing parsers as inert strings.

| Evidence | Meaning |
| --- | --- |
| Declaration | Unobserved, verified empty manifest, selected artifact not listed, or selected artifact declared. Verification here covers the manifest structure and selected metadata. |
| Discovery | Unobserved, missing response, reported discovery error, verified empty result, pending, or verified existing. A verified empty result describes only the exact query. |
| Export receipt | Unobserved, missing receipt, or the exact ART-04 outcome for the selected artifact. The batch status records whether all entries supplied successful outcomes. |
| Managed operation | Unobserved, verified empty scoped record, or unresolved entries. Successful receipts leave unresolved state unresolved. |
| Local retrieval | Unobserved or supplied payload and basename-bound sidecar independently checked against the expected size and digest. The synthetic payload is limited to 1 MiB. |

Omission means unobserved, including when a caller lacks evidence about whether
a source exists. Empty claims require a valid explicit record. Malformed,
oversized, inconsistent, incomplete and out-of-scope evidence suppresses the
component results and yields a fixed rejection code. Known discovery errors,
missing replies to supplied requests and failed or unknown receipt outcomes
yield an inconclusive observation. An unresolved managed operation takes
precedence over that disposition. A verified existing pair only describes the
observed destination. It leaves receipt outcomes unobserved unless independently
supplied. An offline observation describes evidence and confers no retry,
publication, task completion or admission decision.

Receipts and retrieval can describe historical facts associated with the
selected window. A pending discovery followed by a successful receipt is
consistent with that history when the task enrollment matches. Use a distinct
window and pin for reenrollment. Keep older windows separate. The window label
detects mismatched evidence labels. The discovery nonce correlates the original
query. ART-04 has no per-attempt nonce, so a replay for an identical batch can
pass structural comparison. A caller could also relabel old or forged evidence.
Digests correlate bytes and cannot establish authorship, authentication, wall
clock freshness, execution order or uninterrupted state. A future adapter needs
separately reviewed authenticated sources, trusted request-attempt and snapshot
continuity, and live deployment gates before connecting to operational state.
Any transfer of managed export ownership needs separate review and approval.

## Operator handoff

The producer completes the archive and basename-bound SHA256 sidecar in the
enrolled staging directory. Preview the intended complete declaration with the
installed producer. For an existing declaration, verify every old source pair
against its recorded metadata and keep every old entry in the preview. Compare
the preview with the previous declaration and intended addition. Write the same
complete set with `--write --replace-sha256` and the exact previous digest.
For first creation use `--write`. Stop on conflicts, unsafe files, digest
mismatch or drift. Provide the commit and tree, archive basename and absolute
path, byte size and independently verified digest, declaration path and digest,
and producer command results through the operator's handoff channel.

From the sole designated managed workstation, the operator verifies handoff
evidence and checks the existing managed state. Preview with the documented
`--pending` form, then use one interactive
`agent-pull HOST --project PROJECT --issue NUMBER --all --export` invocation
and confirm its exact batch on the controlling terminal. Keep the original
receipts and verify the retrieved local pair independently. Unresolved work
follows the existing workstation recovery procedure. These source tests
provide no PILOT-04 or PILOT-05 acceptance.

See [local operator commands](artifact-operator-cli.md),
[managed discovery and export](artifact-pending-queue.md), and
[local Control Plane reference mechanics](control-plane-local-runner.md).
