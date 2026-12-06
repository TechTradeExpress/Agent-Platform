# Standard Publisher for the supervised MVP

Standard Publisher gives the operator a one-shot path from an independently
reviewed worker01 feature commit to one App-authored Draft PR. It uses the
existing AP-WP/1 exporter, exact-object validation, GitHub App client, scoped
installation token, non-force branch creation, Draft verification and local
journal format. A reviewed root-owned job is the operator approval. The
private key is confined to the separate publisher account by OS permissions.
Startup is a local dry run. The Standard command is source-only and has no
service, timer or integration with run/resume. Debian release and installed
role inventories retain their existing contract.

| Prerequisite | Standard Publisher decision |
| --- | --- |
| [#73](https://github.com/TechTradeExpress/Agent-Platform/issues/73) | Before live use, the operator approves the exact target and verifies effective main rules, App denial and human-only merge. The runtime verifies remote repository, current main and the protected flag. The operator verifies effective bypass policy using authenticated settings. |
| [#108](https://github.com/TechTradeExpress/Agent-Platform/issues/108) | Reuse the one-shot App transaction. Its outstanding independently verified worker01 and worker02 pilots remain tracked. This command supports the worker01 create case. |
| [#169](https://github.com/TechTradeExpress/Agent-Platform/issues/169) | The next live milestone is a fresh, separately approved worker01 Draft. Preserve earlier attempts and reconcile relevant remote state before choosing the pilot Issue and branch. |
| [#183](https://github.com/TechTradeExpress/Agent-Platform/issues/183) | Suspend the hardened recovery rehearsal and preserve its evidence, frozen v4 case, credential paths, journals, units and NO-GO gates. Standard has its own paths. |
| [#168](https://github.com/TechTradeExpress/Agent-Platform/issues/168) | Final Debian release remains BLOCKED. Source review and a Draft pilot confer no release authority. |

Native and legacy execution remain SUBSCRIPTION_ISOLATION_BLOCKED with public
exit 13. Autonomous publication remains LIVE_NO_GO. Operator approval,
independent review and human-only merge remain separate.

## Worker01 smoke test after separate live approval

1. Confirm the exact approved target and effective settings in a trusted
   administrator session. This entry point pins the existing worker01 App and
   `TechTradeExpress/Agent-Platform`. If an approved test repository is preferred,
   use an independently reviewed target binding before any execution. Verify the
   App installation selects this repository only, has the existing three grants,
   cannot bypass main rules or merge, and retains no unrelated access. Confirm
   the target Issue is open and the selected feature ref and any historical PR
   for that ref are absent. Review the exact base SHA, feature ref, commit, tree
   and artifact SHA256. Use a fresh unsigned single-parent UTC worker01 commit
   with the approved current main as its parent and unchanged workflow files.

2. As the coding user, export the inert candidate and give only the artifact and
   its recorded pins to the operator.

   ```sh
   /usr/libexec/ap-worker-publisher-export --repository "$worktree" \
     --head "$reviewed_head" --output "$candidate"
   sha256sum -- "$candidate"
   ```

3. Under separate host approval, the administrator stages the reviewed
   `agent_platform` modules `__init__`, `standard_publisher`, `worker_publisher`,
   `worker_publish_artifact`, `worker_publish_io` and `worker_publish_signer` in
   `/usr/local/lib/agent-platform-standard/agent_platform`. Use a root-owned
   nonwritable-to-others tree and the trusted system Python and cryptography.
   Verify the existing `ap-publisher` account has its own nonroot UID/GID and
   that `agentdev` cannot assume it or access its private files. Stage
   `/etc/ap-standard-publisher/{job,candidate}.json` as root-owned, singly
   linked files, readable by `ap-publisher` and writable only by root. The
   administrator provisions the approved worker01 App key at
   `/etc/ap-standard-publisher/private/worker01.pem` with that publisher as
   owner, mode 0400 and a publisher-owned 0700 private directory. Keep the
   frozen v4 inputs and existing signer and publisher journals intact. For a
   first Standard operation only, provision
   `/var/lib/ap-standard-publisher/journal` as an empty publisher-owned 0600
   file in the publisher-owned 0700 directory. Preserve that journal thereafter.

4. Prepare the root-owned job using these exact fields. Replace placeholders
   with independently observed metadata or exact review values. Set
   `main_app_update_denied` only after authenticated review of the effective
   main protection and App bypass settings for this exact target. Use a fresh
   random 32-character lowercase hexadecimal job ID, an expiry in Unix seconds
   within five minutes and the current Standard journal digest. Resolve and
   verify a public IPv4 for `api.github.com`. The transport pins that address
   for the operation and checks the GitHub TLS hostname.

   ```json
   {
     "contract": "standard-worker01",
     "repository": "TechTradeExpress/Agent-Platform",
     "repo_node": "REVIEWED_REPOSITORY_NODE_ID",
     "owner_id": 0,
     "app_owner_id": 0,
     "bot_id": 0,
     "issue": 0,
     "issue_id": 0,
     "ref": "refs/heads/feature/issue-N-worker01-draft-pilot",
     "base": "REVIEWED_MAIN_SHA",
     "head": "REVIEWED_FEATURE_SHA",
     "tree": "REVIEWED_TREE_SHA",
     "artifact_sha256": "REVIEWED_ARTIFACT_SHA256",
     "github_ipv4": "VERIFIED_PUBLIC_IPV4",
     "id": "FRESH_JOB_ID",
     "expires": 0,
     "journal_sha256": "CURRENT_STANDARD_JOURNAL_SHA256",
     "main_app_update_denied": false
   }
   ```

5. From a trusted administrator session, run the preview under the existing
   publisher identity. Compare its repository, Issue, base, feature ref,
   commit, tree and artifact digest with the approval. After separately
   authorizing the write, invoke the same command once with `--execute`.
   Use the platform's existing administrator account-switch mechanism,
   without granting access to the coding user. One example from an already
   authorized root shell uses `runuser`.

   ```sh
   standard() {
     /usr/sbin/runuser -u ap-publisher -- /usr/bin/env -i \
       /usr/bin/python3 -I -B -c \
       'import sys; sys.path.insert(0, "/usr/local/lib/agent-platform-standard"); from agent_platform.standard_publisher import main; raise SystemExit(main())' "$@"
   }
   standard
   standard --execute
   ```

6. In the maintainer's GitHub session, independently confirm the exact remote
   feature SHA, Draft status, same-repo `main` base, Issue linkage and
   `tte-agent-worker01[bot]` author and App attribution. Git commit authorship
   is separate. Leave the PR Draft for independent review. If the command
   reports `UNKNOWN_NEEDS_HUMAN`, loses a response, or disagrees with remote
   observations, stop and inspect the remote ref, PR and journal before any
   further action. Preserve the journal and job. The runner never retries an
   ambiguous write. Only the human maintainer merges.

Offline tests exercise the fixed transport interface with fixtures. Host
isolation, effective App policy and a real Draft require the operator pilot.

## STD-01 first-object stop

STD-01 recorded a confirmed installation-token mint, an UNKNOWN first blob
operation, and confirmed token revocation. The operator independently found
the expected blob bytes. The feature ref and Draft PR were absent. This pins
the stop to the first object's upload or verification sequence. The retained
evidence does not distinguish an interrupted POST response, a response status
or shape error, or a failed readback. A later successful blob GET cannot
retrospectively confirm that sequence.

For a fresh, separately approved attempt, Standard checks an exact object
before creating it. A 404 permits one POST with the existing journal guards.
A matching object is reused after verification. A malformed response, wrong
SHA, mismatched contents, or uncertain POST/readback stops the attempt. The
STD-04 rule below narrowly admits an exact accepted tree creation followed
by a valid direct 404 to the candidate graph verification barrier.
A Standard 201 for a Git object or pull request may carry a single Location
header for that exact resource on the fixed GitHub API origin. The header is
metadata only. Standard checks the POST result and reads objects back on their
pinned routes, and rejects redirects, Link and Location on unrelated endpoints.
Failures report the fixed stage and reason, with the operation, object kind,
OID, HTTP status and fixed response check when available. Response checks
distinguish headers, Location, framing, size, JSON and object schema. A revocation failure is reported separately
when it follows another failure.

### Record the observed pre-ref disposition

Keep the Standard writer stopped. Retain the exact old job, candidate and
journal bytes under operator custody, and independently pin the job and journal
SHA256 values. Confirm the last attempt has exactly six events in order. The
claim is followed by mint UNKNOWN and CONFIRMED, one blob object UNKNOWN,
and revoke UNKNOWN and CONFIRMED. The failed job must pin the exact bytes
before its claim. That prefix may be empty or contain fully closed Standard
transactions. For the second abort after a seven-event reconciliation,
review the complete thirteen-event journal, including the final revoke
confirmation. Stop for uncertainty about token state, prior transactions,
concurrent writers or any ref or Draft effect.

Use trusted read-only GitHub observations for the exact repository and pinned
feature ref. Capture the ref GET with status 404 and the all-state PR query
filtered to that exact head with status 200 and an empty unpaginated list.
Capture status 200 and the response object for the exact blob GET. Retain the
source, observation time, and exact routes under independent operator custody.
Supply a bounded JSON record containing `repo_id`, `ref_route`, `ref_status`,
`pulls_route`, `pulls_status`, `pulls`, `object_route`, `object_status`, and
`object`. The routes are the repository API paths, including the exact query
string produced by the Standard head filter.

With the writer still stopped, keep the exact failed inputs at the Standard
`job.json` and `candidate.json` paths. Stage the reviewed observation as
`/etc/ap-standard-publisher/pre-ref-observation.json`. Use the same root
ownership and publisher read-only access required for the Standard job.
Record the three independently verified SHA256 pins for the failed job,
complete current journal and contemporaneous observation. The failed job
already pins the candidate SHA256. Its execution approval may have expired,
and reconciliation requires a separately approved receipt expiring within
five minutes. In the trusted administrator
session, create the short-lived approval with those pins:

```sh
jq -n --arg job "$failed_job_sha256" --arg journal "$failed_journal_sha256" \
  --arg observation "$observation_sha256" --argjson expires "$(( $(date +%s) + 240 ))" \
  '{job_sha256:$job,journal_sha256:$journal,observation_sha256:$observation,expires:$expires}' \
  > "$review_dir/pre-ref-approval.json"
install -o root -g "$(id -gn ap-publisher)" -m 0640 \
  "$review_dir/pre-ref-approval.json" /etc/ap-standard-publisher/pre-ref-approval.json
standard --reconcile-pre-ref
```

Use the reviewed Standard entry point and the `standard` shell function from
the worker01 procedure above. Reconciliation checks the retained job,
candidate, locked journal, exact prior prefix and observation offline. It appends one
`ABORTED_RECONCILED` event after the original UNKNOWN operation and confirmed
revocation, then reports `next_journal_sha256`. Keep the stdout, original
digest, proof and approval with the operator evidence. Check the returned
digest independently against the journal after the command exits. If the
command reports an uncertain append, or any ref, PR, token, or object evidence
is ambiguous, stop and retain the bytes for review.

For a new attempt on Issue #232, prepare and independently review a new
candidate on current `main`. Repeat the worker01 approval procedure with a
fresh job ID, expiry and the verified `next_journal_sha256`. Recheck remote
state, repository protection and App scope at that time. The reconciled job
ID is permanently spent. A fresh job may reuse the independently absent
ref and an exact verified blob. A completed transaction still reserves its
issue and ref. A new uncertain job blocks the journal again, and the same
procedure applies only if that final attempt meets the exact pre-ref criteria.
The hardened journal does not admit Standard abort history.

Run the transport and Standard recovery fixtures offline from the checkout.

```sh
uv run --offline --locked pytest -q tests/test_worker_publish_https.py \
  tests/test_worker_publisher.py tests/test_worker_publish_pre_spend.py \
  tests/test_worker_publish_reconciliation.py tests/test_worker_publish_recovery_paths.py
```

The HTTP fixture parses a synthetic 201 carrying a Location header. It
reproduces a defect in the earlier transport. The original R3 POST headers
were unavailable, so the historical cause remains unconfirmed.

## STD-04 candidate graph verification before publication

Phase C.1 changes verification timing in the operator-run Standard
transaction. The separately approved job still pins the repository, exact
AP-WP/1 artifact, commit, root tree, and base. The runner validates that
artifact and calculates the recursive inventory before claiming the job or
minting a token. The existing base proof and workflow checks still apply.

For each candidate object outside the base proof, the runner attempts direct
verification. An initial 404 can admit the ordinary one-shot creation
operation and does not establish that the object is absent. Standard can
defer verification only for a locally validated candidate tree whose
dependencies have been satisfied, whose durable object intent preceded the
POST, and whose validated HTTP 201 returned the expected SHA. The subsequent
direct read must return a valid HTTP 404 with GitHub's `Not Found` message.
The accepted tree can satisfy a dependency for a parent tree in this same
transaction. Transport, framing, authorization, other status, SHA, and
content failures stop the transaction. Blobs and commits continue to require
exact verification, subject to the existing independently established base
proof for candidate blobs and trees. An uncertain POST is never retried.

After independently reading and verifying the exact candidate commit, the
runner issues one GET to
`/repos/TechTradeExpress/Agent-Platform/git/trees/<candidate-commit>?recursive=1`.
The read stays on the existing verified GitHub origin and pinned IPv4 peer,
using the scoped installation token, five-second exchange deadline, existing
two-MiB recursive response limit, and existing 4,096-entry bound. Candidates
that cannot fit those bounds stop before publication. No alternative
transport or tree-addressed fallback participates in the barrier.

The response must identify the requested commit and explicitly have
`truncated: false`. Every flattened entry must match exactly one local
path, mode, type, and object SHA, including tree entries and each occurrence
of a repeated subtree. The runner rebuilds Git tree bytes bottom-up,
including the root, and verifies each tree's SHA and bytes against the
candidate. The independently verified commit must name that same root.
The response's top-level SHA confirms the requested commit only. The
barrier applies to every new Standard publication, including attempts with
zero deferred trees. It must be durably recorded before ref intent.

### Standard Journal compatibility and failure states

All new records use the existing canonical JSON, previous-record hash chain,
append and fsync, locked store, job ID, and operator-pinned journal digest.

| Record | Exact meaning |
| --- | --- |
| Versioned `CLAIM` | Before mint intent, binds `job`, `ref`, `issue`, `head`, root `tree`, and `candidate_sha256` to integer `graph_version: 1`. The claim selects the graph verification contract. |
| Object `UNKNOWN` | Existing durable intent, immediately before the single object POST. Its digest is SHA256 of the canonical JSON string containing the expected OID. |
| Object `CONFIRMED` | Existing exact direct verification after creation. Its digest is SHA256 of the binary Git OID. |
| `DEFERRED_TREE` | Immediately follows and binds to the matching object `UNKNOWN`. Fields include `job`, `head`, root `tree`, `candidate_sha256`, `oid`, the zero-based object mutation `ordinal`, `post_status: 201` and `readback_status: 404`. This is acceptance evidence only and does not satisfy the pre-ref verification barrier. |
| `GRAPH_VERIFIED` | Follows all object effects and exact commit verification, immediately before ref intent. It binds `job`, `head`, root `tree`, and `candidate_sha256`. `deferred_sha256` hashes the canonical JSON array of deferred OIDs in effect order. `inventory_sha256` hashes the canonical JSON array of exact recursive entries sorted by full path. The barrier resolves all deferred trees together. |
| `COMPLETE` | The existing terminal fields plus `graph_sha256`, which hashes the canonical barrier record. Ref, Draft, and revocation intent and confirmation remain mandatory. |

Replay selects the completion rules from the initial claim. Version 1
requires a single matching barrier in the pre-ref position and its exact
digest at completion, including when the deferred OID array is empty.
Each deferred record and the barrier must match the candidate binding in
the claim. Deferred OIDs must match unique object intents at their recorded
ordinals. If the commit was created, its verified effect must be the last
object effect. Unsupported versions, malformed claims, and legacy
completions under a versioned claim are rejected.

The externally pinned journal digest remains the integrity trust anchor.
Replay validates structural consistency and relies on the runner's recorded
observations. The records do not contain the remote response bytes or full
candidate graph for independent re-verification. Replay offers no
cryptographic protection against arbitrary replacement of both the complete
history and its trusted digest.

| History or failure | Admission and evidence |
| --- | --- |
| Valid historical `COMPLETE` with ordinary object pairs | Accepted with its original unversioned claim. Its spent job, Issue, and ref constraints still apply. |
| Valid historical `PRE_REF_BLOB_PRESENT_REVOKED` | Accepted under the existing exact suffix and proof rules. A versioned claim uses those same rules with its candidate binding checked. The job ID remains spent. |
| Historical R4 tree suffix | Remains blocked. A new deferred record cannot be inferred from its historical object intent or inserted into that history. |
| Confirmed tree creation awaiting graph verification | Append and retain the deferred acceptance only. A stop here leaves the journal incomplete and ineligible for automatic admission or blob reconciliation. |
| Commit or graph verification fails | Stop before any ref or Draft intent. Preserve the existing records and attempt the existing journaled revocation when the token is available. |
| Interrupted or inability to durably append | Stop the mutation path. A poisoned journal can prevent durable revocation intent. Preserve cleanup uncertainty and use the separately authorized operator process. |
| Failure after the verified barrier | Use the existing uncertain-ref or uncertain-Draft handling if the corresponding intent was written. A barrier alone does not close an attempt. |
| Missing, misplaced, duplicated, mismatched, or prematurely confirmed deferred records | Reject admission, including when a graph-bound completion is missing its exact barrier. |

The hardened Publisher, autonomous runtime, release gates, and main merge
freeze retain their existing approval requirements. Phase C.1 does not
authorize a live publication or a new recovery disposition.

### Laboratory basis

Phase B reproduced the production R4 symptom in the isolated
`TechTradeExpress/agent-platform-publisher-lab` repository. Three tree creation
methods returned exact-SHA HTTP 201 followed by persistent tree-addressed
HTTP 404. Blob creation and exact readback succeeded. In Phase B.2 a commit
referenced the previously created Trial B tree, and exact commit readback
succeeded while direct tree readback continued to return 404.

| Item | Accepted identity or outcome |
| --- | --- |
| Trial B tree | `52ee95a63b545b4de67a44015d81d13fd5ff7e90` |
| Phase B.2 commit | `cacf9177d5867dfa508412c2c1a39004a4efed5f` |
| Phase B.2 report SHA256 | `e08b09ba34d9a5456b59ab82fb4deda1e5ef9f4a22eb5542848b155582ee2055` |
| Phase B.2 outcome | `COMMIT_VERIFIED_TREE_PERSISTENT_404` |
| Independent connector and WSL outcome | `STD04_COMMIT_ADDRESSED_TREE=PASS` |

Commit-addressed nonrecursive and recursive reads returned HTTP 200 with
128 and 130 exact entries, respectively. Recursive readback reported
`truncated: false`. Independent reconstruction matched the expected Git
tree SHA. The response SHA identified the commit. The laboratory created
no ref or PR, confirmed token revocation, and observed unchanged laboratory
and production main. Phase B.3 is deferred. The internal GitHub cause and a
general object persistence or visibility guarantee remain unestablished.
