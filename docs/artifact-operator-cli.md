# Local artifact operator commands

Use Python 3.12+ with the reviewed source available. In the examples below
`art` is a shell abbreviation for the module entrypoint. Commands return JSON
and exit zero on success, one on blocked operations or unresolved state, and
two for argument errors. No command connects to workers. The existing pull
CLI retains responsibility for SSH, export and terminal approval.

```sh
art() { python3 -m agent_platform.artifact_operator "$@"; }
```

For source-only task preparation and enrollment readiness, see
[ART-09 supervised task preparation](artifact-task-preparation.md).

## Administrator

Obtain an independently verified private snapshot of the active policy in an
administrator-owned regular single-link file (0600). Keep the candidate output
directory private (0700). Verify the intended mapping independently of any
producer declaration.

```sh
art policy-show snapshots/current.json
art policy-add snapshots/current.json lab-east demo issue-42 \
  /home/agentdev/projects/demo/issue-42 "$current_sha256" candidates/next.json
```

Supply the exact digest from the approved snapshot. The command displays
the scope change and both digests. Removal uses `policy-remove` with the
same exact fields and leaves all source and destination files in place.

Activation requires separate root-side authorization. Quiesce all discovery
and export writers and reconcile outstanding work before revoking access.
Check the task root is accessible and owned by the intended agent, walk its
ancestors without following links and verify the full single-host policy.
Under exclusive administration, reread the active policy through trusted
root-owned, non-group/world-writable ancestors and compare its SHA256 with
the approved old digest. Stage the reviewed candidate on the same filesystem
in a new root-owned regular file with safe permissions (0640 or 0644 and
agent-readable), fsync, verify its exact reviewed digest and policy, then
atomically rename over the active file and fsync the parent. Reread and
verify the installed bytes and ownership before releasing quiescence. Stop
on any discrepancy. Candidate generation grants no remote activation rights.

## Producer

Complete the payload and its ordinary basename-bound SHA256 sidecar first.
The opened task directory must belong to the producer and deny group and other
write access for both preview and write. Specify every intended basename for this individually authorized task root.

```sh
art declare /home/agentdev/projects/demo/issue-42 review.md
art declare /home/agentdev/projects/demo/issue-42 review.md --write
```

The preview includes the previous declaration digest and the proposed full
set in sorted order. To replace it, repeat the complete intended set with
`--write --replace-sha256 OLD_DIGEST`; omitting all names explicitly proposes
an empty set. All cooperating producers serialize on the staging directory
inode. Keep source pairs and the directory stable during this operation.
A crash can leave a private temporary file or a transient extra link during
first creation. Stop and inspect before proceeding. A declaration records
untrusted metadata. Authorization still comes from administrator policy and
the operator's approval of the exact export batch.

## Workstation

Use one designated workstation, account and stable private configuration.
Stop all writers and reconcile all earlier attempts before first initialization.
Use the existing agent-pull configuration directory (0700). A genuinely new
installation has neither managed record.

```sh
art init --stopped-and-reconciled
art doctor
agent-pull lab-east --project demo --issue 42 --pending
agent-pull lab-east --project demo --issue 42 --all --export
art doctor
```

Initialization exclusively creates and syncs the marker before the empty
state. Partial setup blocks export. Preserve partial records for the
separately approved recovery procedure. Never reinitialize to escape missing
history. Stop legacy clients from exporting once managed. Losing or rolling
back all trusted configuration can hide prior attempts. One local interlock
cannot coordinate multiple workstations. Broad pre-existing sudo remains
PRIVILEGE_ISOLATION_BLOCKED.

## Recovered successful receipts

Doctor reports exact unresolved entries and the SHA256 of the original
state bytes. Stop writers, independently verify quiescence, every source,
destination and archived payload/sidecar pair, and establish provenance of
the original complete successful ART-04 receipts. Preserve these receipts
in private 0600 files, one unmodified response per host in sorted alias order.

```sh
art resolve "$state_sha256" evidence/lab-east.json --verified-quiescent-pairs
```

Inspect the displayed entries, original state digest and evidence digest.
Type the requested batch-bound confirmation on the controlling terminal.
The command locks and rechecks the state inode, records and syncs private
create-only evidence containing the prior bytes, original receipts and
disposition, then clears and syncs state. Keep resolution records under
trusted operator custody. A SHA256 identifies bytes. Independent verification
is necessary to establish who supplied them. After interruption retain all
state and evidence and investigate; an existing disposition blocks replay
of the same record. Missing receipts, NOT_SENT, UNKNOWN, partial success,
conflicts, missing state or marker, and in-flight work require separately
approved manual recovery. A successful read-only pull cannot resolve them.
