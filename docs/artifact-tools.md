# Operator artifact tools (ART-03)

`agent-export` publishes an explicitly selected staged artifact on the worker.
`agent-pull` retrieves published artifacts over read-only SSH from an operator
workstation. The tools require Python 3.12 or newer and use the standard library.
They have no dependency on Control Plane, Agent Platform runtime or GitHub
Publisher. They are source-only entrypoints and are absent from both Debian role
packages. The verified producer bundle supplies a fresh
`agent-export` installation. Operator distribution requires separate approval.
[Offline artifact distribution](artifact-distribution.md)

## Publication and retrieval

The artifact protocol uses
`/srv/agent-reports/outbox/<project>/{issue-N,task-ID}/`. The project name is
lowercase. An artifact is a regular `.md` or `.tar.gz` file accompanied by a
same-directory `<filename>.sha256` containing one SHA256 for its exact basename.
Neither command extracts archives. Outbox directories must be
`agentdev:agent-reports` with mode `2750`; published files use mode `0640`.
Each artifact is limited to 1 GiB.

Direct publication is available when the approved execution environment
can write under the canonical outbox and verify owner, group, permissions and
checksum. Report `PUBLISHED` after verification. If direct publication is
blocked, stage in the admitted task staging directory and report
`STAGED_PENDING_EXPORT`, the absolute artifact and individual checksum paths,
size, verified SHA256, intended destination and exact export command. The
operator runs export outside the coding sandbox as `agentdev` without sudo
after approving the exact task and source. A verified identical replay
reports `ALREADY_PUBLISHED`. A conflict or half-pair requires operator review.
The source is retained. On a configured worker the task staging root is
derived from the project and task. An explicit `--source-root` must match it.
Verify the data mount before starting.
[Worker filesystem contract](supervised-worker-filesystem.md)

## Configured worker example

After the worker is admitted, verify its `/srv` data mount and select the
verified producer and workstation versions by absolute path. In the example,
`producer_dir` and `workstation_dir` denote those version directories on
their respective machines. Use a staged `review.tar.gz` and its same-directory
`review.tar.gz.sha256` for the approved Issue #42 handoff.

On the configured worker, the operator runs as `agentdev` outside the coding
sandbox after approving this exact artifact.

~~~sh
stage=/srv/agent-platform/staging/agent-platform/issue-42
(cd "$stage" && sha256sum --strict --check review.tar.gz.sha256) &&
"$producer_dir/agent-export" --project agent-platform --issue 42 \
  --source-root "$stage" "$stage/review.tar.gz"
~~~

Verify the published pair under
`/srv/agent-reports/outbox/agent-platform/issue-42`. On the workstation, use
the operator-approved `worker01` SSH alias and independently verified host
key. This pull uses the existing read-only `devops` transport.

~~~sh
"$workstation_dir/agent-pull" worker01 --project agent-platform --issue 42 \
  --file review.tar.gz --latest
~~~

The default local archive receives the verified pair under
`~/agent-reports/agent-platform/issue-42/worker01/`.

## Legacy worker examples

For example, with `lab-east` and `lab-west` as operator-configured SSH aliases,
the operator first publishes the approved file on the selected worker:

```sh
agent-export --project sample-project --issue 42 \
  --source-root /home/agentdev/projects/sample-project/staging/issue-42 \
  /home/agentdev/projects/sample-project/staging/issue-42/review.tar.gz
```

Without workspace configuration, local export keeps the historical
`/home/agentdev/projects/` default. Use `--source-root` with an operator-approved
task staging directory under the projects root to narrow the source boundary. Stage only approved artifact pairs there. The
directory and file checks do not distinguish insiders sharing the same UID.

On the workstation, put one alias per line in
`${XDG_CONFIG_HOME:-~/.config}/agent-pull/hosts.conf`. Blank lines and `#`
comments are supported. An explicit `--hosts-file` must exist. The standalone
fallback aliases are retained for compatibility. Use your own explicit
aliases for new setups. SSH still connects as `devops`. It requires a verified
host key and the operator's normal SSH configuration. Use an operator-trusted
PATH and SSH configuration when invoking the tools.

```sh
agent-pull --hosts
agent-pull lab-east lab-west --project sample-project --issue 42 --list
agent-pull lab-east lab-west --project sample-project --issue 42 --latest
agent-pull all --project sample-project --issue 42 --file review.tar.gz --all
```

The default is the newest matching artifact across the selected hosts.
`--all` returns all matches and a nonzero status if any host or transfer failed.
`--list` reports partial results with a nonzero status when a host failed.
`--task task-ID` is available for non-Issue artifacts. The default local archive
is `~/agent-reports/<project>/<task>/<host>/`; `--archive-dir` selects another
private archive root. Same-named artifacts from different hosts stay separate.
`--max-bytes` can lower the transfer limit. Discovery skips incomplete pairs,
which may appear between the exporter's two promotions. An exact-file latest
request with no complete matches fails. A published pair with wrong bytes
fails verification before local promotion.

## Migration and audit

Verify the installed command with `type -a agent-export agent-pull` and each
command's `--version`. Use the absolute path to the operator-approved Python
environment's entrypoint during migration. The integrated versions carry the `+art03` suffix. The standalone
versions have no suffix. Agent Platform project and Debian package versions
retain their existing policy. Remove standalone PATH shadowing
only after identifying the intended executable. The repository does not
install or remove workstation binaries on the operator's behalf.

ART-03 adopted the protocol after auditing the standalone sources. Pull now
validates a bounded inventory before acting on it, uses fixed quoted read-only
SSH commands and applies byte caps and wall-clock deadlines. The defaults cap
hosts at 32, inventory per host at 1 MiB and 1,024 results, directory scan at
16,384 entries, inventory at 60 seconds and each transfer at 300 seconds.
The command reserves up to 8 GiB for new payload transfers and applies
a 30-minute invocation deadline to SSH operations. Each new attempt reserves
its advertised size, even if it fails. Verified local pairs use no payload
budget. Replay still fetches the remote sidecar and checks local bytes under
the per-artifact limit. A pair that conflicts or cannot be verified causes
a nonzero result even when the payload budget is exhausted. The
remote peer can withhold or falsify inventory. Host-key verification and the
sidecar do not independently authenticate who produced an artifact or make it
confidential from the host. No tar contents are trusted.

Local filesystem operations use descriptor-relative access, reject symlinks
and hardlinked or non-regular artifact files, and serialize cooperating writers
with owner-checked nonblocking locks. Existing archive directories must be
owned by the operator with exact mode `0700`. Existing pulled files must have
mode `0600`. Validate the local path components and keep the archive under a
trusted operator directory. Contention fails without waiting indefinitely.
New bytes are checked before promotion and a verified pair is reread. Promotion
does not replace either name. Each file promotion is atomic on supported local
filesystems. A crash or race between promotions can leave a half-pair or hidden
temporary leaf. The tools fail on a conflicting final pair and leave uncertain
final entries for inspection. They clean temporary leaves on handled transfer
failure. Descriptor walking and permissions do not isolate a hostile same-UID
writer or a privileged host process.

## Remote export (ART-04)

Remote export is a separate operator opt-in. See the
[ART-04 plan and deployment runbook](artifact-remote-export.md).
Ordinary pull and list retain their read-only behavior.

ART-05 adds read-only pending discovery and interactive batch approval.
See the [pending artifact workflow](artifact-pending-queue.md).
