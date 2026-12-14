# Persistent filesystem for supervised workers

The DEV-04 layout is a source contract for a separately admitted worker
deployment. For a fresh Debian 13 worker01, the administrator supplies a
separate ext4 filesystem mounted at /srv by UUID. The operating system stays
on its own disk. The worker packages and artifact tools mount and provision
nothing.

## Verify the data mount

Before creating directories, installing workspace configuration, restoring
data, admitting a development session, or starting artifact operations after a
reboot or recovery, verify the expected data filesystem. Check the exact mount
point and its backing device, filesystem type, and UUID against the operator's
deployment record.

~~~sh
findmnt --mountpoint /srv --noheadings --output TARGET,SOURCE,FSTYPE,UUID
findmnt --mountpoint / --noheadings --output TARGET,SOURCE,FSTYPE,UUID
~~~

Require an exact /srv mount entry, the independently recorded data UUID, ext4,
and a different filesystem from /. Inspect any subordinate mounts and verify
that the workspace and outbox resolve to the intended filesystem. A directory
named /srv or an ancestor mount match is insufficient. If the expected mount
is absent, read-only, or different, stop. Keep the unmounted /srv directory
empty of workspace and outbox data so an absent disk cannot expose a second
working copy on the OS filesystem. Repeat the check immediately before
provisioning or restoring. Mount verification is an operator admission step.

## Provision a fresh layout

After verifying the mount, create the approved directories and check numeric
ownership and modes. Preserve the existing agentdev identity and
agent-reports group membership required for export.

| Path | Owner and group | Mode |
| --- | --- | --- |
| /srv and /srv/agent-reports | root:root | 0755 |
| /srv/agent-platform | root:root | 0755 |
| /srv/agent-platform/projects | agentdev:agentdev | 0700 |
| /srv/agent-platform/worktrees | agentdev:agentdev | 0700 |
| /srv/agent-platform/staging | agentdev:agentdev | 0700 |
| /srv/agent-platform/cache | agentdev:agentdev | 0700 |
| /srv/agent-reports/outbox | agentdev:agent-reports | 2750 |

Place a single-link regular file at /etc/agent-platform-worker/paths.toml,
owned by root:root with mode 0644. Keep every ancestor root-controlled
and free of symlinks. The workspace root itself must be a root:root 0755
directory on the data filesystem. Install this file separately from package
installation.

~~~toml
version = 1

[workspace]
root = "/srv/agent-platform"
~~~

The root must be a canonical absolute descendant of /srv outside the
agent-reports tree, with trusted ancestors. The outbox is fixed and is not
a configuration field. Unknown keys, unsupported versions, unsafe path
components, symlinks and unsafe file permissions fail closed. An absent
configuration selects the existing /home/agentdev/projects contract. Leave
the file absent on legacy worker02.

Under the configured root, use projects/<project> for the primary checkout,
worktrees/<project>/<task> for linked worktrees, staging/<project>/<task> for
artifact pairs and declarations, and cache for rebuildable files. Create the
per-project staging and worktree parents as agentdev. Keep homes, Codex state,
keys, /etc and privileged runtime and Publisher state outside these paths.
Separate operator admission is required for host installation and use of
the artifact tools. The verified producer bundle supplies the local
agent-export launcher. [Offline artifact distribution](artifact-distribution.md)

## Mixed workers

Use a distinct SSH alias and independently approved scope for each worker.
A workstation plan or discovery receipt can contain legacy and configured
roots from different hosts. Workstation checks consider path syntax and
scope, while each worker validates its own root-owned workspace configuration
and exact enrolled host, project, task and staging root. Keep the matching
root in each host's worker policy. Do not copy a worker01 root into worker02's
policy or add a new enrollment as part of switching filesystems.
[Remote export](artifact-remote-export.md) and [task preparation](artifact-task-preparation.md)

## Backup, migration and recovery

Stop producers and artifact operations, verify the data mount, and reconcile
pending exports before taking a consistent backup. Back up primary repositories
including Git metadata, linked worktrees, staged pairs and declarations, and
published artifact pairs. Preserve owners, groups, modes, hard-link metadata
where appropriate, and the original paths. Store a separate operator-owned
record of the disk UUID and the approved root configuration and enrollment
policy. Exclude rebuildable cache. Keep credentials and privileged state in
their existing separate backup procedures. Preserve historical worker data
and the Issue #249 worktree and commit in a separate backup.

On a clean worker, verify the expected mount and restore the data to the
recorded paths before admitting use. Verify Git repository and worktree
relationships, artifact digests, permissions and exact enrollment. If the
mount identity, path or restored artifact differs from the backup, preserve
both copies and resolve the discrepancy before enabling operations.

For migration, use fresh checkouts and worktrees at the new paths after
recording the exact commits and any work that still needs to be preserved.
Git linked-worktree metadata is path-dependent. Moving the old directories or
copying them into the new layout can break their relationship to the common
Git directory. Any repair of existing worktree metadata requires separate
operator review. Retain the old layout and data until the new setup is
verified. Keep worker02's legacy workflow available throughout.
