# Offline artifact tool distribution

AP-ART-DIST/1 distributes the existing ART-03 through ART-06 tools separately
from AP-PKG/2. Each role has a fixed inventory defined in
`tools/artifact_distribution.py`. The two Debian role packages keep their
existing contents. This workflow requires Python 3.12+ and local Git objects
for building. Verification requires only Python. It does not enroll tasks,
change policy or managed state, or authorize release or activation.

| Bundle role | Entry points | Runtime destination |
| --- | --- | --- |
| workstation | `agent-pull`, `agent-artifact` | Dedicated operator-owned version directory |
| producer | `agent-artifact declare`, `agent-export` | Dedicated producer-owned version directory |
| worker-export | `/usr/local/libexec/agent-platform-artifact-export` | `/usr/local/lib/agent-platform-artifact-runtime/agent_platform` |
| worker-discovery | `/usr/local/libexec/agent-platform-artifact-discover` | `/usr/local/lib/agent-platform-artifact-discovery-runtime/agent_platform` |

The producer's `agent-artifact` launcher exposes declaration only.
Its `agent-export` launcher supports local export as agentdev using the
worker's trusted workspace layout. Install the producer role as a separately
admitted, verified client bundle on the worker. Use
`"$producer_dir/agent-export" --version` after verification, then select that
absolute launcher path for approved local exports. The producer bundle includes the
shared dependencies imported by the ART-06 operator module. Neither worker
bundle contains workstation modules. The worker wrappers come from the same
source blob and occupy independent paths and runtime trees.

## Build and verify

Use the distribution script from the reviewed checkout at the exact pinned
commit. Set `commit` and `tree` to the full reviewed Git IDs and `role` to
one of the table entries. Use a dedicated private distribution workspace.

```sh
python3 -ISB tools/artifact_distribution.py build "$role" "$commit" "$tree" "$bundle"
python3 -ISB tools/artifact_distribution.py verify "$role" "$commit" "$tree" "$bundle" "$sha256"
```

The builder reads allowlisted regular blobs from the pinned tree, never source
files from the mutable checkout. It rehashes the raw commit, every tree on
each allowlisted path, and each required blob including the builder. The commit
must directly name the pinned root tree. Build with a trusted Git executable
and a quiescent local SHA-1 object store. The builder checks object sizes before
reading, limits each object to 1 MiB, disables replacement objects and Git
transports, and times out each Git call. The script generates the client launchers.
The bundle is an uncompressed USTAR stream of at most 1 MiB, sorted by path,
with zero time and numeric UID/GID, empty owner names and no directory
entries. The manifest records format version, role, commit, tree, and every
payload path, size, mode and SHA256. Launchers and wrappers use 0755 and
modules use 0644. The verifier checks the independently supplied SHA256 and
identity, parses only regular allowlisted entries and checks the complete
canonical byte stream, including the manifest and padding. No policy, host
configuration, credentials or task files belong in the distribution.

Obtain the expected digest through a separate trusted review channel. The
reviewer can reproduce the bundle from the exact source and independently
compare the bytes. A digest reported by the supplied bundle or forwarded with
it through the same untrusted channel supplies no provenance. Keep the
reviewed role, format version, commit, tree and independently established
digest together. A previously approved digest has no standing approval for a
new activation.

## Prepare and inspect

Create a private 0700 directory for distribution candidates under
trusted ancestors. Every ancestor must be owned by root or the preparing
user and must deny group and other write access. Sticky shared directories
such as `/tmp` are rejected before creating the candidate. Worker installation
verification independently requires root ownership of all installed ancestors.
Use a fresh, absolute child path for each candidate,
outside managed task roots and active installation paths. The bundle file
must be owned by the caller and must be a regular, singly linked, safely
permissioned file.

```sh
python3 -ISB tools/artifact_distribution.py prepare "$role" "$commit" "$tree" "$bundle" "$sha256" "$candidate"
```

Preparation runs as an ordinary user and creates only the new candidate.
It refuses any existing destination. An interruption may leave an incomplete
directory. Preserve it for inspection and use a new candidate path after
review. A successful preparation is a candidate for review. Keep the original
bundle and pins available for the final check. Treat candidate and install
directories as quiescent during preparation, verification and activation.
Same-account writers and administrators can change files they own.

For a client, verify the prepared directory directly. For a worker, verify
with the filesystem root (or an administrator-owned synthetic root), after
checking the interpreter and all existing destination ancestors. A user-owned
worker candidate cannot satisfy root ownership verification.

```sh
python3 -ISB tools/artifact_distribution.py verify-installed "$role" "$commit" "$tree" "$bundle" "$sha256" "$install_root"
```

This checks exact role inventory, path ancestry, ownership, modes, link
count and bytes. For workers it checks the exact wrapper and runtime trees
within the supplied filesystem root. Shared directories such as
`/usr/local/libexec` may contain other tools. For clients the directory
contains only the role inventory. The client launchers use the fixed
`/usr/bin/python3` interpreter in isolated/no-site mode, loading modules from
their own version directory. Independently record and verify the resolved
system interpreter, its ownership and SHA256 before use. Verify the system
Python supports 3.12+ on each target. Keep the workstation and producer paths
separate and invoke the chosen version by absolute path.

## Fresh installation and upgrade

For a fresh client installation, check that the intended version directory
is absent, then prepare and verify it as the intended local user. Select it
by absolute path after verification. Review existing command resolution with
`type -a agent-pull agent-artifact`. Remove a legacy launcher's eligibility to
export through existing operator controls before use on a managed workstation.

For an upgrade, stop all callers and reconcile any unresolved managed
operations using the ART-06 workflow. Verify the old installation against its
own independently pinned bundle before selecting a newly approved candidate.
An unrecognized, partial or modified installation, conflicting launchers,
missing old pins, or a stale approval requires review before proceeding.
Recheck old and candidate identities immediately before selecting the new
version. Keep the old verified directory intact. Preserve existing config,
marker and state. A legacy installation without distribution pins needs
separate review against its original approved file hashes and layout.

For workers, an administrator must independently review the bundle, the old
installed hashes and the interpreter. Before a fresh install, require both
target paths to be absent. Before upgrade, verify old bytes and ownership,
save the old verified wrapper and complete runtime under exclusive root
custody, and quiesce export and discovery callers across the change. Stage
each role's wrapper and runtime as independent root-owned regular files and
directories on the target filesystem below trusted ancestors. Use 0755 for
wrappers and 0644 for modules, and preserve the existing directory and
policy permissions. Verify the staged inventory and digest before any rename.
Record the old and new exact pins, paths and disposition. Under exclusive
administrator control, move the staged components into the exact role paths
and keep callers stopped until both runtime and wrapper verify together.
The two paths cannot be switched in one atomic rename. If interrupted or if
any check fails, keep callers stopped, preserve all versions and record the
observed paths and hashes for separately approved manual recovery. A stale
candidate or an unverified prior install blocks activation. Do not mix role
files or repair, roll back or downgrade automatically. Restoring tool bytes
does not restore prior export history or resolve an interrupted operation.

Keep the existing effective no-argument sudo policy and trusted environment
reset. These lines document the existing rule shape for separate
administrator verification.

```sudoers
devops ALL=(agentdev) NOPASSWD: NOSETENV: /usr/local/libexec/agent-platform-artifact-export ""
devops ALL=(agentdev) NOPASSWD: NOSETENV: /usr/local/libexec/agent-platform-artifact-discover ""
```

Verify every ancestor of privileged code and interpreter is administrator
controlled, with no group/other write, environment override or competing
broad grant. Follow the [export](artifact-remote-export.md) and
[discovery](artifact-pending-queue.md) contracts for host verification and
activation. Broad existing sudo retains **PRIVILEGE_ISOLATION_BLOCKED**.
There is no automatic SSH deployment.

## Operator handoff

This example uses a separately enrolled synthetic task on a legacy layout.
The producer writes the declaration
after completing the payload and its ordinary basename-bound SHA256 sidecar.
Use the approved version directories and the already configured workstation.
On a configured worker, declare from its admitted task staging directory.
[Configured local export and read-only pull](artifact-tools.md#configured-worker-example)

```sh
"$producer_dir/agent-artifact" declare /home/agentdev/projects/demo/issue-42 review.md --write
"$workstation_dir/agent-artifact" doctor
"$workstation_dir/agent-pull" lab-east --project demo --issue 42 --pending
```

After reviewing the pending output, the operator may separately approve the
exact batch through the existing managed flow.

```sh
"$workstation_dir/agent-pull" lab-east --project demo --issue 42 --all --export
```

Follow [ART-06 reconciliation](artifact-operator-cli.md)
for partial or unresolved receipts. A successful pending pull does not
resolve managed state. Offline tests cover distribution bytes and local
filesystem behavior. Host activation, effective privilege validation and the
declare/export/reconcile pilot require separate approval and evidence.
