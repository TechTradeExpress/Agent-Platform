# ART-05 pending artifacts

An operator on a workstation can discover staged artifacts, review the proposed
batch and authorize its export in one invocation. The discovery worker reads
only task roots in its independently installed ART-04 policy. Declarations
supply candidate bytes. Only the operator can approve the batch, and the ART-04
worker checks authorization and those bytes again before publishing.

## Staging a declaration

Configured workers use the exact `<workspace>/staging/<project>/<task>` path.
Legacy workers keep their existing staging paths. Discovery uses only roots
authorized by both the worker layout and the worker's task policy.
[Worker filesystem contract](supervised-worker-filesystem.md)

In the exact task directory already enrolled by an administrator, place each
source beside its ordinary ART-03 basename-bound checksum sidecar. Prepare
one UTF-8 JSON file named `pending-artifacts.json`. This example declares an
empty report. In practice compute the size and lowercase SHA256 of the complete
staged file.

```json
{"version":1,"artifacts":[{"name":"review.md","size":0,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}]}
```

Use an agent-owned task directory and one coordinated declaration writer.
Finish and fsync both regular single-link files first. Write the complete
declaration to a new private regular temporary file in that same directory
using exclusive creation, fsync it, close it, rename it atomically to the
fixed basename and fsync the parent. A subsequent intentional update replaces
the whole declaration. Discovery and export retain all three files. A missing
manifest under an accessible authorized root or an empty artifacts array
advertises zero candidates. Errors opening the root itself, unsafe objects,
invalid JSON, duplicate fields or identities and incomplete pairs fail the scan.

## Discovery protocol and bounds

Each selected alias receives one fixed discovery command and one v1 JSON
envelope with a single `query` row. The row contains `host`, `project`,
`task`, `name` and a fresh 32-character lowercase hexadecimal `nonce`.
Empty filters mean all authorized matches. The worker derives host, project,
task and root from its local policy. On success the v1 `discovery` array
contains one record with the echoed query, sorted `items`, integer `count`
and `sha256` over the compact ASCII v1 `items` envelope. Each item contains
the seven ART-04 entry fields and a status of `PENDING` or
`VERIFIED_EXISTING`. On failure the record contains the echoed query and an
allowlisted `error`. An incomplete, invalid or failed exchange on any selected
host blocks the batch. SSH host verification supplies peer identity. A peer
can withhold declarations or fabricate metadata, so operators must compare
the displayed identities and digests with their independent evidence.

| Scope | Limit |
|---|---|
| Invocation | 32 hosts, 30 minutes including approval |
| Worker query or response | 128 KiB, worker alarm 120 seconds, SSH cap 135 seconds |
| Policy | 128 individually authorized, non-overlapping task roots per host |
| Manifest scan | One fixed basename per matching task, 32 KiB each, 128 KiB total per host |
| Declared entries before filename filter | 16 per host, 1 GiB per artifact, 2 GiB per host |
| Matched payload hashing | Up to 2 GiB of source and 2 GiB of destination per host |
| Workstation batch | 128 entries, 8 GiB across discovered matches |
| Retrieval | ART-03's separate transfer, inventory and deadline limits |

The worker returns validated metadata only. There is no directory enumeration
of staging contents, outbox creation, acknowledgment or repair. Root policy
validation precedes scanning. The worker checks the source pair even for an
already published destination.

## Operator workflow

Use the reviewed `agent-pull 0.1+art05`, the normal trusted host aliases and
one stable private operator configuration directory. Preview from a workstation
or start the interactive workflow directly.

```sh
agent-pull --pending
agent-pull lab-east --project sample-project --issue 42 --pending
agent-pull --all --export
```

Host, project, issue/task and filename filters constrain discovery. Review the
exact host, project, task, root, artifact name, size and SHA256 against an
independent handoff from the intended producer. Check the canonical batch on
the foreground controlling terminal. Type `APPROVE ` followed by the full
displayed lowercase SHA256 and Enter. The hash covers the compact ASCII ART-04
entries envelope, sorted by host/project/task/name, without its display
newline. The same immutable entries are sent to the existing ART-04 exporter.
Confirmation records human intent. Authorship depends on the independent
handoff. Decline, EOF, piped input, timeout or incomplete discovery blocks
all export requests. Read-only retrieval can still collect verified pairs
from reachable hosts and reports a nonzero exit for a failed export run.

An explicit `--export-plan PATH` or a valid existing operator-owned default
`export-plan.json` selects the ART-04 manual workflow. Only an absent default
selects discovery for `--all --export`. An invalid default fails closed.
`--pending` always previews discovery and sends no export. Ordinary pull,
list and latest read published artifacts as before.

## Unresolved exports and first-time setup

Designate one workstation, account and fixed configuration location for writes.
Stop all export processes before provisioning. Reconcile all earlier export
attempts, including manual ART-04 attempts on other clients. In the owned
mode-0700 `${XDG_CONFIG_HOME:-~/.config}/agent-pull` directory, create and sync
the private mode-0600 `pending-mode.json` first, then create and sync
`pending-state.json` with the same mode. The marker is a separate persistent
record that this configuration uses managed export. Keep it through recovery.

Use the following create-only procedure for a **new** managed configuration,
from inside the verified private directory. It refuses to start if either name
already exists. A crash can leave an incomplete configuration that blocks export.

```sh
python3 - <<'PY_SETUP'
import os
from pathlib import Path

records = (
    ("pending-mode.json", b'{"version":1,"mode":"managed"}'),
    ("pending-state.json", b'{"version":1,"entries":[]}'),
)
for name, _ in records:
    if os.path.lexists(Path(name)):
        raise SystemExit("Existing managed configuration requires operator review")
directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
try:
    for name, data in records:
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.fsync(directory)
finally:
    os.close(directory)
PY_SETUP
```

With either file present, the workstation requires both files to be safe and
valid for every export path, including explicit and default manual plans.
It locks the state inode, syncs the full intended set before the first export,
and clears it only after every entry has a successful ART-04 receipt. It keeps
the entire batch after partial failure, uncertainty or interruption. Verified
existing destination pairs appear separately in preview and stay pinned for
retrieval. A half-pair or conflict blocks the batch. A verified pair alone
cannot resolve a lost receipt. Ordinary read-only retrieval remains available.

Only a genuine legacy manual-only configuration can export without either
managed file. Discovery requires both. An incomplete first-time setup can be
completed offline only after independently establishing that initialization
was interrupted before any export and that no prior state was lost. For
migration from the earlier state-only candidate, stop writers, verify and
preserve the existing state, and create the marker without replacing state.
A nonempty state still requires reconciliation.

If state or marker is missing, malformed or unsafe, stop all writers and
preserve the remaining files, backups and receipts. Inspect the affected
workers' exact task authorization, source, sidecar and destination through
separately approved read-only procedures. Reconcile in-flight requests,
half-pairs and conflicts before restoring state. Restore known valid records
from trusted evidence, or return to an empty state only after independently
resolving and recording every affected disposition. Sync restored records
under exclusive operator control. Never initialize fresh state to bypass lost
history or switch clients or configuration paths to retry.

Trusted storage, a stable configuration path and one designated write
authority are required. If the entire configuration or both files disappear,
the program cannot distinguish that loss from a genuine legacy setup. The
operator must treat such loss as blocking and recover from trusted records.
The interlock does not protect against coordinated rollback, alternate clients
or writes by another workstation.

## Worker migration and verification

The separate fixed read-only command is
`/usr/local/libexec/agent-platform-artifact-discover`. Its SSH invocation uses
the existing host verification, fixed `devops` login and no forwarding. Under
separate deployment approval, pin the reviewed wrapper and system interpreter,
and use the same reviewed wrapper source as an independent root-owned file at
the discovery path. The exact no-arguments sudoers rule is:

```sudoers
devops ALL=(agentdev) NOPASSWD: NOSETENV: /usr/local/libexec/agent-platform-artifact-discover ""
```

The discovery runtime is rooted at
`/usr/local/lib/agent-platform-artifact-discovery-runtime/agent_platform`.
Its exact reviewed inventory is `__init__.py`, `artifact_files.py`,
`artifact_export.py`, `artifact_remote.py`, and `artifact_pending.py`. Verify
pinned hashes and root ownership, mode 0755 on the wrapper and 0644 on the
modules, safe ancestors, no links or additional modules, reviewed sudo policy,
and the existing single-host root-controlled task policy. The export installation
uses its original separate inventory. The workstation state module belongs only
on the workstation. Stage distribution and host permission changes separately.

**SOURCE_ONLY.** Fake SSH, synthetic task roots and temporary files cover the
protocol. Future host acceptance requires separately authorized checks of host
keys, installed hashes, the effective sudo policy, TTY behavior, a synthetic
publish/replay and an interrupted receipt with operator reconciliation. Broad
pre-existing sudo remains **PRIVILEGE_ISOLATION_BLOCKED**. AP-PKG/2 roles,
GitHub publisher custody, Gate #73 and runtime admission are outside this path.
