# Debian development candidates

DEV-01 provides separate Worker and Control packages for Debian 13 (trixie)
amd64. Control keeps its existing install and command contract. Worker adds
explicit provisioning for supervised source development with Codex, native
Git and native GitHub CLI.

Development artifacts and pre-releases are **CANDIDATE / NOT_RELEASED**.
Final production admission remains blocked under Issue #168, and public
product execution remains **LIVE_NO_GO**, **SUBSCRIPTION_ISOLATION_BLOCKED**
and exit 13. Development builds are eligible for promotion and host installation
only after the maintainer approves the revised development distribution and
host admission policy. The existing PKG-20 admission covers only the reviewed
revision 9 Worker candidate on worker01.

## Install from a versioned pre-release

Obtain the exact tag, full source SHA, tree SHA and SHA256SUMS digest from the
approved maintainer handoff. In an empty directory on Debian 13 amd64, set
the following variables to the approved values. Set `role` to `worker` or
`control`. Download both packages to verify the complete candidate manifest,
then install the role for this host.

```bash
tag='debian-dev-0.1.0-10-dev<serial>-git<full-source-sha>'
version_file="${tag#debian-dev-}"
source_sha='<approved full source SHA>'
tree_sha='<approved full tree SHA>'
manifest_sha='<approved SHA256SUMS SHA256>'
role=worker
base="https://github.com/TechTradeExpress/Agent-Platform/releases/download/$tag"

for name in SHA256SUMS agent-platform-{control,worker}.provenance.json \
  "agent-platform-control_${version_file}_amd64.deb" \
  "agent-platform-worker_${version_file}_amd64.deb"; do
  curl --proto '=https' --proto-redir '=https' --fail --location --remote-name "$base/$name" || exit 1
done
printf '%s  SHA256SUMS\n' "$manifest_sha" | sha256sum --strict --check || exit 1
sha256sum --strict --check SHA256SUMS || exit 1
python3 - "$source_sha" "$tree_sha" <<'PY' || exit 1
import json
import sys
from pathlib import Path

for role in ("control", "worker"):
    data = json.loads(Path(f"agent-platform-{role}.provenance.json").read_text())
    if (data["source_commit"], data["source_tree"]) != tuple(sys.argv[1:]):
        raise SystemExit("source provenance mismatch")
    if data["build_kind"] != "candidate" or data["ci_only"] or data["release_authorized"]:
        raise SystemExit("ineligible provenance")
PY
```

After successful verification and explicit host admission, the operator runs
`sudo apt install "./agent-platform-${role}_${version_file}_amd64.deb"`.
Admit each transaction using the exact artifact digest, host, predecessor and
maintenance window. Preserve local conffile edits when dpkg asks. Installing
either role leaves credential issuance disabled on a fresh host and performs
no GitHub calls. Debian dependency resolution can contact the configured APT
repositories. Control installation is complete after the package transaction.

## Provision Worker authentication

The operator selects the exact host profile and verifies the corresponding App
and installation, approved repository membership and current GitHub branch/ruleset
protections. Both workers target repository ID `1436076348`. worker01 uses
App `5748674` and installation `181691110`. worker02 uses App `5748675` and
installation `181691061`. Provide the existing private key under
`/etc/ap-standard-publisher/private/<worker>.pem`, owned by the local
`ap-publisher` account and group, mode `0400`. Keep that directory and the
existing Publisher state under trusted custody. Provisioning never generates,
copies, reads, or authenticates with the PEM. Use separate host admission for
worker02. The supervised launcher uses the trusted `/usr/local/bin/codex`. A copy at
`/home/agentdev/.local/bin/codex` does not satisfy this check. On a separately
admitted host, use the existing pinned upstream installer with the approved
release-lock version and the actual operator PATH. For the current lock:

```bash
sudo agent-platform-worker codex install --version 0.166.0 --approve \
  --operator-path "$PATH"
```

If a user-managed copy shadows the trusted path, reconcile PATH in the
operator-approved session and rerun the installer with that session's actual
PATH. Keep the existing user installation and shell configuration under
operator control. The installer also supports a verified offline archive.
See [upstream Worker provisioning](codex-upstream-provisioner.md).

```bash
sudo agent-platform-worker dev-auth check --worker worker01
sudo agent-platform-worker dev-auth provision --worker worker01 --approve
sudo agent-platform-worker dev-auth check --worker worker01
```

`dev-auth check` reports credential configuration, trusted Codex availability,
and local supervised development readiness separately. `credentials=ENABLED`
with `codex=codex_missing` or `codex=unsafe_codex` reports
`supervised_development=BLOCKED`. Local readiness does not establish a live
GitHub credential or authorize a task.

Run `agent-platform-worker dev-auth codex` as agentdev at the verified coding
worktree. It selects the root-managed Codex executable and sets credentials
for native HTTPS Git against the exact repository and a native `gh` Draft
creation command. Use the canonical HTTPS origin. Git's credential helper
receives repository paths. A normal authorized delivery uses
`git push origin HEAD:refs/heads/<feature-branch>` followed by
`gh pr create --draft --head <feature-branch> --base main --title <title> --body <body>`.
The packaged gh entry supports explicit title, body or body file, branch
arguments, and the fixed repository. Both native clients use an on-demand
installation token with one-hour maximum GitHub lifetime. The environment
does not log in to gh or cache tokens. Keep Git and GitHub CLI tracing disabled
when handling write credentials.

The fixed, no-argument sudo grant runs credential issuance under local
`ap-publisher` custody. Issuance validates the worker, token permissions,
expiry and exact repository before returning the token to the coding process.
It does not perform Git/PR writes. Host-wide sudo rules and logging plugins are
part of admission. Verify the intended include is effective and absence of
broader custody grants or token-recording plugins. Hostname and privileged
package paths must be under operator control.

This is a supervised-source exception to the general exclusion of GitHub write
tokens from coding environments. Agentdev can renew tokens while admitted and
can exercise their repository-wide Contents write and Pull requests write
permissions, including writes to unprotected refs and PR metadata. GitHub App
installation tokens with Contents write can also call release APIs, including
creating releases and changing mutable releases or their assets, subject to
endpoint requirements and GitHub enforcement. The Git/gh wrappers constrain their
own invocations. The protected promotion environment gates its workflow job.
Neither changes the permissions of an issued installation token. A token used
outside the authorized workflow can present an unapproved release or alter an
unprotected release. Server protection of main, the repository manager branch,
other protected refs and human-only merges must be independently verified.
Runtime and Publisher custody paths cannot use this exception. See
[GitHub release API permissions](https://docs.github.com/en/rest/releases/releases).

Use `sudo agent-platform-worker dev-auth disable --approve` to remove the
managed issuance grant. Already issued tokens can remain effective until
expiry. For immediate revocation, use the separately authorized GitHub
operator procedure. Re-enable with the original provision command. Use
`sudo agent-platform-worker dev-auth recover --approve` after an interrupted
managed provisioning attempt, then repeat check and provision. Recovery removes
only a recognized grant or staging file. Unknown paths or drift require
operator reconciliation before retry. Normal upgrades and reinstall preserve an
admitted grant. Removal, purge and downgrade below DEV-01 remove it. Private
keys, Publisher configuration and journals stay under operator custody.

## Build and promote

The existing build recipe's revision 10 profile uses
`0.1.0-10~dev<N>+git<SHA>`, where `N` is the exact source's first-parent commit
count. For linear advancement of main, each successive commit increases N.
The numeric component precedes the source pin and sorts above all revision 9
builds. Exact revision 10 and subsequent numeric revisions sort higher. Only
successful main push runs expose installable candidates. A protected main that
rewrites history requires maintainer version-policy review before promotion.

The Debian workflow builds twice and tests the distribution bytes in a
disconnected Debian lifecycle container. Its candidate artifact contains two
archives, two provenance records and SHA256SUMS. Existing synthetic and
lifecycle evidence remains separate.

After independent source review, human merge, and development distribution
policy approval, the maintainer verifies successful main push runs from both
`debian-package.yml` and canonical `ci.yml` for the exact same source SHA.
The Debian artifact can wait for canonical CI. Promotion fails until the
maintainer can supply both successful run IDs.

Configure the `debian-development-promotion` Actions environment to allow
deployments only from protected `main`, and list the authenticated maintainer
as the required reviewer. For a solo maintainer, leave **Prevent self-review**
off so the maintainer can approve the deployment they dispatched. This approval
authorizes the maintainer's release promotion after independent source review.
Worker identities are authorized by policy for the assigned feature-branch
push and Draft PR. That policy leaves the token's technical Contents write
permission in place. See
[GitHub protected environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments).

From protected main, the authenticated maintainer dispatches **Promote Debian
development candidate** with the two verified run IDs, source commit, source
tree, and SHA256SUMS digest, then explicitly approves the protected deployment.
The workflow checks both run identities and outcomes, verifies the closed
artifact inventory and digests, and creates a uniquely versioned pre-release
from the original candidate bytes. A failure after the workflow creates the pinned tag can
leave that tag without a pre-release. The maintainer reconciles it separately
before retrying. Development promotion cannot overwrite an existing version.

## Release integrity

For installation, obtain the approved SHA256SUMS digest, source commit and
tree from the maintainer's authenticated handoff independently of the release
page and downloaded assets. Compare the downloaded manifest to that digest
and check each asset against the manifest before installing. A manifest and
packages controlled by the same release writer can agree with each other while
differing from the reviewed build.

Only the operator can review or change GitHub tag rulesets or release
immutability. Assess tag creation, update and deletion rules for
`debian-dev-*` and verify that Worker Apps have no bypass. Also verify that the
approved promotion identity can create the intended tags under those rules.
Tag rules protect matching refs. They do not independently protect release
metadata or mutable assets. See
[GitHub tag rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets).

If enabling immutable releases, the operator should verify that the promotion
path attaches all assets before publication. Immutability locks the tag and
assets after publication. It leaves release creation and certain metadata
changes possible, so independent verification of the approved digest still
applies. See
[GitHub immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases).
