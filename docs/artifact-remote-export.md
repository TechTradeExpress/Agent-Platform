# ART-04 operator-planned remote export

**SOURCE_ONLY / VERIFIED_OFFLINE.** Distribution, worker configuration and
live acceptance require separate authorization. No queue, host scan, service,
Control Plane integration or unattended execution is involved. Use
`agent-pull --version` to identify `0.1+art04`. The standalone binaries
and ART-03 pull lack this feature. Check `type -a agent-pull agent-export`
and select the reviewer-pinned install by absolute path during migration.
The Worker and Control Debian role packages retain their source-only
artifact-tool boundary.

## Operator workflow

One workstation may use legacy roots and configured roots on different SSH
aliases. On a configured worker use the exact
`<workspace>/staging/<project>/<task>` in both the plan and the worker's
independently approved policy. A workstation checks the path shape without
reading the worker's workspace configuration. The worker checks its own
root-owned configuration and exact enrollment before serving requests.
[Worker filesystem contract](supervised-worker-filesystem.md)

Write a private operator-owned `0600` file at
`${XDG_CONFIG_HOME:-~/.config}/agent-pull/export-plan.json`, or select one
with `--export-plan path`. This v1 legacy-layout example describes an empty payload with
its real test SHA256. Replace it with the independently reviewed archive or
report size and digest for the exact case.

```json
{
  "version": 1,
  "entries": [
    {
      "host": "lab-east",
      "project": "sample-project",
      "task": "issue-42",
      "staging_root": "/home/agentdev/projects/sample-project/staging/issue-42",
      "name": "review.md",
      "size": 0,
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    }
  ]
}
```

Each host must be in the existing host allowlist. Use a canonical absolute
task-specific staging path below the projects directory. The source and
its basename-bound sidecar must be direct children of that path. A project
uses lowercase, the task uses `issue-N` or `task-ID`, and the artifact
uses a safe `.md` or `.tar.gz` basename. Approve the exact bytes, size,
and task independently. The sidecar and SHA256 establish byte consistency
without proving who authored the artifact.

```sh
agent-pull --all --export
agent-pull lab-east --project sample-project --issue 42 --all --export
agent-pull lab-east --project sample-project --task task-example --file review.md --all --export
```

Only `--all` can opt in. The complete plan is validated before sending
any export request. Selection then honors host, project, issue/task and
file filters. Missing, unsafe or invalid plan fails before SSH. A valid empty
plan or a valid plan with no matching entries sends no export requests and
continues ordinary read-only retrieval. Directly published reports remain
retrievable on all selected hosts.

The workstation sends one bounded request per matching host. The v1
request uses the same `entries` envelope with only that host's selected
entries. The worker validates the entire batch against its independent
task/root policy before any publication. It reuses the ART-03 publisher
with an approved digest and size check on the opened source descriptor.
It verifies the bytes on copy and on destination readback or exact replay.
The response uses v1 `results`, each with the full request entry and one
`status`. Result `FAILED` means an explicit denied batch or a source
mismatch detected before publication I/O. Other uncertain per-entry errors
report `UNKNOWN`. Success is `PUBLISHED` or `ALREADY_PUBLISHED`.
There is no batch rollback. Publication retains the source and never
overwrites a destination.

Limits are 128 entries per plan, 16 per host batch, 2 GiB declared payload
per host batch, 1 GiB per artifact, and 128 KiB for each JSON input/output.
The worker has a 120-second wall deadline, and the export SSH deadline
is capped at 135 seconds within the existing 30-minute invocation limit.
The existing 8 GiB new-download limit still applies. Timers bound process
and transfer handling. A wedged filesystem can delay OS cleanup. All ART-03
read-only discovery and download limits remain in place.

The client rejects any malformed, incomplete, duplicate or mismatching
receipt and treats that host's export as UNKNOWN. A lost response or local
SSH timeout may have occurred after a write. The client never retries a
write. It reports nonzero on export failure, unknown status, missing output,
or failed retrieval, and continues bounded read-only retrieval independently
for reachable hosts. A receipt is separate from verified retrieval. Any
retrieved planned entry must also match the plan's size and digest, including
an existing local replay. A valid retrieved pair does not retroactively prove
a lost export receipt. Already published and unrelated reports remain eligible
under the normal filters.

For reconciliation, retain the plan, receipt status and read-only inventory
and compare the exact destination and its sidecar against the approved bytes.
A complete verified match can be retrieved read-only. A half-pair, conflict
or unexplained difference requires individual operator review. Do not delete,
replace or repair it through the tool. Only after independently confirming
the exact outcome and freshness may the operator explicitly request another
attempt. There is no automatic retry, durable queue, rollback or acknowledgement.

## Separately approved installation contract

The read-only SSH path continues to operate as `devops`. The explicit export
path uses the same host-key verification and batch, no-PTY, no-agent and
no-forwarding SSH controls. It runs this one literal remote command, using
stdin for structured input and stdout for one bounded response:

```sh
/usr/bin/sudo -n -u agentdev -- /usr/local/libexec/agent-platform-artifact-export
```

The request contributes no command, shell token, sudo argument, or host
configuration. Sudo failure has no fallback. Validate the **effective** sudo
policy, not just one matching rule. For a separately reviewed installation,
the exact command-only sudoers form is:

```sudoers
devops ALL=(agentdev) NOPASSWD: NOSETENV: /usr/local/libexec/agent-platform-artifact-export ""
```

The trailing `""` requires no wrapper arguments. Use the site's trusted
environment reset policy. The authorizing administrator must verify there is
no competing broad sudo, environment override, wrapper edit, config edit,
runtime edit, writable ancestor, or privilege route that invalidates the
claimed boundary. Existing devops privileges alone are not evidence. Both
SSH and sudo are operator-managed, and this change grants neither new shell
access nor any automatic installation authority.

Under separate approval, the administrator pins the exact reviewed source
and SHA256 of all installed files and verifies the system Python identity.
The source wrapper `tools/agent-platform-artifact-export` goes at the exact
location above with root owner, no links and mode `0755`. The isolated
runtime directory is
`/usr/local/lib/agent-platform-artifact-runtime/agent_platform` and contains
exactly the reviewed `__init__.py`, `artifact_export.py`,
`artifact_files.py`, and `artifact_remote.py` files, owned by root with
mode `0644`. All ancestors must be root-owned and unwritable to other
users or groups. Do not install from a mutable user checkout, use symlinks,
or generate contents in the runtime directory. The wrapper refuses an
unexpected inventory. It uses fixed system Python with isolated/no-site
flags, suppresses bytecode writes, and changes its working directory to
`/`. No PATH or PYTHONPATH lookup selects the runtime. The worker refuses
root, mismatched real/effective identity and missing `agent-reports` access.

Install a singly linked, root-owned and operator-controlled
`/etc/agent-platform/artifact-export.json` below trusted ancestors with
mode `0644` or `0640` and read access for the service identity. Example for
the one assigned SSH alias:

```json
{
  "version": 1,
  "tasks": [
    {
      "host": "lab-east",
      "project": "sample-project",
      "task": "issue-42",
      "staging_root": "/home/agentdev/projects/sample-project/staging/issue-42"
    }
  ]
}
```

An operator approves each non-overlapping task root individually. The
worker accepts only exact scope/root matches with an immutable policy.
Preserve the existing `agentdev:agent-reports` outbox directory mode
`2750` and published file mode `0640`, with read-only access for pull.
The checks do not protect against a hostile process already sharing the
`agentdev` UID or a privileged host administrator.

## Later acceptance on real hosts

Separately authorize one synthetic task on worker01 and an authenticated
WSL/Linux operator workstation first. Verify pinned file bytes, ownership,
group membership, installation and ancestor modes, trusted host keys, exact
sudoers rule with no additional command, and absence of other privilege
routes. Verify the wrapper refuses arguments, incorrect run-as identity and
untrusted requests, and that an incorrectly pinned host key fails before
worker execution. Check that ordinary list and pull cause no remote export.

In the approved fixture, exercise exact publish, replay, mismatch, no-overwrite,
partial receipts, and loss/timeout reconciliation with synthetic content.
Confirm the source remains, the outbox permissions match, and the retrieved
file independently matches the original plan. Retain only redacted evidence.
Proceed to a separately approved worker02 and multi-host check only after
independent review of the first result. These live SSH/sudo and on-host
permission checks are **NOT_RUN** by the source tests. Fake SSH and temporary
filesystem fixtures establish only the offline protocol and source checks.

With ART-05, an absent default plan selects interactive discovery. Explicit
plans retain the ART-04 workflow. See the
[pending discovery and reconciliation procedure](artifact-pending-queue.md).
