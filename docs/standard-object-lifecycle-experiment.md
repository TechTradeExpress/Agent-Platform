# STD-04 GitHub object lifecycle experiment

Phase B prepares the standalone runner in `tools/std04_lifecycle.py`. Each
live execution requires fresh independent operator verification and separate
approval. The initial approval should cover object-only trials. Phase C,
Issue #232, and the main merge freeze are outside this experiment.

## 1. Verify the laboratory from WSL

Use a dedicated WSL Linux user and its Linux filesystem. Use Python 3.11 or
later, Git, a synchronized clock, and trusted system CA roots. Keep shell
tracing and TLS key logging off. Review the exact runner revision and run
the focused offline checks before provisioning credentials.

Independently verify these pins using the GitHub UI and read-only GitHub
API observations. Do this before every proposed live execution.

| Setting | Required value |
| --- | --- |
| Repository | `TechTradeExpress/agent-platform-publisher-lab` |
| Repository ID and node | `1485697669`, `R_kgDOWI3yhQ` |
| Owner ID | `276109898` |
| Visibility | Public, with `private: false` |
| Default branch | `main` |
| Current main and root tree | `d6baf54b949214b6da059ec95b5ed81f5297926a`, `e81cf98fc58b4585ac6984536a7f374975d7fb44` |
| App, App ID, installation ID | `tte-agent-publisher-lab`, `6084079`, `189665450` |
| Installation scope | Selected repositories, with the laboratory as the sole repository |
| Permissions | Contents write, pull requests write, metadata read |

Confirm the seed contains only synthetic data. Export its exact nonrecursive
root entries and one regular, synthetic blob directly under the root. Use
the following seed document shape. Paste only the laboratory seed data.

```json
{
  "commit": "d6baf54b949214b6da059ec95b5ed81f5297926a",
  "tree": "e81cf98fc58b4585ac6984536a7f374975d7fb44",
  "entries": [{"path": "example.txt", "mode": "100644", "type": "blob", "sha": "<actual Git SHA>"}],
  "blob": "<base64 of actual synthetic seed blob>"
}
```

Include every direct entry and only the four displayed fields per entry.
Use wire mode `040000` for directories. The runner independently recomputes
the root and verifies the blob bytes against a reachable root entry. Seed
identities are hard pins. A changed seed requires review of the plan and
runner.

## 2. Verify administrative controls independently

Confirm Actions is disabled and the effective protection for `main`
enforces administrators. Confirm the effective push restriction lists only
`su-17`, with no teams or Apps, and that force pushes and branch deletion
are disabled. Review classic protection and applicable rulesets or bypasses
together. Confirm the writer App cannot update main. Repository branch
`protected: true` alone does not establish that. Use the independent
administrator view to verify installation scope, effective permissions and
observer token scope. The writer needs no Administration permission.

Retain a local, sanitized administrative evidence snapshot. Have the
operator verify it and create `operator-evidence.json` with integer
`checked_at` (current Unix UTC seconds), the SHA256 of the retained snapshot
as `admin_snapshot_sha256`, integer `observer_id` for the independent
observer account, and the following pins and assertions.

```json
{
  "checked_at": 0,
  "admin_snapshot_sha256": "<64 lowercase hex characters>",
  "observer_id": 0,
  "repository": {
    "id": 1485697669,
    "node_id": "R_kgDOWI3yhQ",
    "full_name": "TechTradeExpress/agent-platform-publisher-lab",
    "private": false,
    "visibility": "public",
    "default_branch": "main"
  },
  "owner": 276109898,
  "app": 6084079,
  "app_slug": "tte-agent-publisher-lab",
  "installation": 189665450,
  "permissions": {"contents": "write", "pull_requests": "write", "metadata": "read"},
  "seed_commit": "d6baf54b949214b6da059ec95b5ed81f5297926a",
  "seed_tree": "e81cf98fc58b4585ac6984536a7f374975d7fb44",
  "controls": {
    "actions_enabled": false,
    "main_protected": true,
    "enforce_admins": true,
    "main_update_users": ["su-17"],
    "main_update_teams": [],
    "main_update_apps": [],
    "force_push": false,
    "branch_deletion": false,
    "classic_protection_effective": true,
    "installation_only_lab": true,
    "observer_read_only_lab": true,
    "seed_synthetic": true
  }
}
```

The runner validates the attestation format, freshness and approval binding.
The operator is the authority for the attested controls and snapshot
provenance. Recheck if the administrative state or scope changes. Keep
the snapshot and attestation private.

## 3. Provision dedicated authentication after approval to proceed

The operator provisions the private key for the pinned laboratory App in
the separately controlled credential environment. Use that key to sign a
fresh short-lived App JWT for this App only. The runner accepts the JWT
and never reads the signing key. Keep the signing key outside the runner
directory, project, evidence and public repository. Set up a separate
identity and fine-grained personal access token for the observer,
restricted to this laboratory with read-only Contents, Pull requests and
Metadata access. Confirm the token's account ID and scope through the
operator's independent evidence. The runner checks `GET /user` and uses
the observer only for reads.

Create `$HOME/.std04-lab` with mode `0700` under the WSL user's real home
path. Provision the JWT as `writer.jwt` and observer token as
`observer.token`, each mode `0600`. Use regular files owned by that
user, with no links and no other credentials in the directory. Provide
explicit absolute paths at execution. Keep token strings out of shell
arguments, shell history, terminal output and evidence. Use no production
credential paths, SSH-agent credentials, GitHub CLI auth state or
environment tokens. The runner does one scoped installation-token mint,
verifies the returned permissions and token repository inventory, and
holds the token in memory for the session.

## 4. Review the offline plan and authorize one run

Run the built-in synthetic fixture without network or credentials.

```sh
python3 tools/std04_lifecycle.py dry-run
```

For the proposed live plan, use the actual pinned laboratory seed and a
new label of 8–24 lowercase letters and digits. Record the full plan
locally and independently confirm its Git OIDs (for example with
`git hash-object -t <kind> --stdin` on canonical object bytes). Review
the request routes, canonical JSON payload hashes, repository/identity
pins, and both transport modes. Choose a current public GitHub API IPv4
peer for the fixed-peer arm, with normal system trust for `api.github.com`
in both arms. The ordinary TLS arm uses the same API and writer identity
for reads, resolving `api.github.com` normally. It may resolve to the same
peer, so the two arms do not guarantee distinct routing.

```sh
python3 tools/std04_lifecycle.py dry-run --seed seed.json --label std04sample > plan.json
```

Create `approval.json` only after review and explicit operator approval.
Set `plan_sha256` to the digest from the dry-run wrapper. For
`evidence_sha256`, hash the parsed operator evidence encoded as UTF-8
with Python `json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)`
and no trailing newline. Set `expires` to a future Unix timestamp no
more than 600 seconds from start and no later than 900 seconds after
`checked_at`. Operator evidence must be at most 900 seconds old at
start. The peer and optional effects are approved explicitly in the
same document.

```json
{
  "version": 1,
  "authorize": "one live STD-04 laboratory run",
  "plan_sha256": "<digest from dry-run>",
  "evidence_sha256": "<canonical JSON digest>",
  "expires": 0,
  "peer": "<approved public api.github.com IPv4 peer>",
  "ref": false,
  "draft": false
}
```

Keep both gates false for the first run. A later individually approved
ref operation may set `ref` true. A Draft operation requires both gates
and a verified ref in the same run. Retain the approval and approval
provenance locally. Treat the approval file as the operator's executable
authorization and protect it from modification by others.

## 5. Execute once and interpret observations

Run in the WSL foreground with a new evidence directory on the Linux
filesystem. Use the reviewed label and plan. The runner burns the label
locally before the first exchange. Keep its spend marker regardless of
the result. The laboratory's initial ref and exact-head all-state pull
inventory must be clear.

```sh
python3 tools/std04_lifecycle.py live --seed seed.json --label std04sample \
  --operator-evidence operator-evidence.json --approval approval.json \
  --writer-jwt "$HOME/.std04-lab/writer.jwt" \
  --observer-token "$HOME/.std04-lab/observer.token" \
  --evidence-dir "$HOME/std04-evidence-std04sample"
```

The runner first verifies the App, installation, observer identity,
repository, protected seed main, seed tree and seed blob. It checks all
planned object OIDs before writes. The per-object probe repeats across the
fixed-peer writer, fixed-peer observer and ordinary TLS writer. Each
object POST requires 201 and the locally computed SHA. Immediate GETs
start with the fixed-peer writer and are followed by the other channels.
Each 200 must pass exact content verification. Readbacks following a
404 are scheduled approximately 2, 10 and 30 seconds from the first GET
on that channel. Exchange latency can delay subsequent observations.
A channel that returns exact content stops polling. The write chain
stays stopped even when all delayed reads eventually succeed. Compare
per-channel events to distinguish mixed visibility, then check the
reachable controls again on the same channels.

| Trial | Payload |
| --- | --- |
| A | New blob, nested tree, root tree and an unsigned commit over the root with the seed as its parent |
| B | Direct complete tree using only independently verified seed objects, with 125 repeated seed blob references and two seed subtree references under unique synthetic names, plus the seed entries |
| C | A separate SHA with the same added-entry count and path lengths, using an explicit overlay on the separately verified seed tree |

Compare actual request sizes and payload hashes. B and C preserve the
same seed contents and differ in new path names and serialization.
An A visibility failure allows B and C only after seed control rechecks.
A preexisting planned OID, mismatched SHA or content, lost control,
unexpected status, malformed response or exhausted budget stops all
writes. A 404 records the result for that route, identity, transport and
time. It does not establish noncreation. A correlation across these
trials cannot establish historical R4 causation by itself.

An optional approved ref is create-only at the verified trial commit.
The runner rechecks the exact branch and the relevant objects with the
observer before any separately approved Draft. It verifies the Draft
actor, state, head and base, and exact-head all-state inventory after
creation. It does not update main, merge, or delete remote effects.

## 6. Account for requests and preserve evidence

Every attempted GET consumes one of 120 reads, including App and
installation metadata, observer identity, seed and token scope preflight,
inventory, probes, delayed checks, optional verification and final state.
The object-only plan uses 24 preflight GETs, at most 36 per-object probe
and immediate GETs, up to 27 delayed GETs and 18 seed-control rechecks
across three stopped chains, and three final GETs. Those maxima total 108
reads with no optional effects. The optional gates require all trials
to have immediate visibility, so the delayed and control-recheck GETs
do not combine with the optional operation budget. Optional work adds
at most eight GETs while final verification reads main once.

The fixed plan has three trials and at most six object POSTs, below the
hard cap of twelve. Authentication allows one separate token mint POST.
Optional approval allows at most one create-only ref POST and one Draft
POST. Cleanup allows a single writer token DELETE. Every attempted exchange
consumes budget even if the request times out. The five-second exchange
cap includes connection, TLS, framing and parsing. The session uses a
ten-minute monotonic deadline. Normal work stops at 590 seconds to leave
up to five seconds for revocation and five seconds for local evidence
preservation. Final safe observation also uses the normal-work deadline.
A spent exchange is never retried. There is no HTTP fallback, redirect,
pagination, proxy use or observer write.

The runner creates a private report directory and exclusive mode
`0600` files. `progress.jsonl` is an append-only journal that synchronizes
each record to disk. A request intent precedes each exchange, including
mint, object creation, optional mutations and revocation. An outcome
records the status, verification result or sanitized failure and budget.
Match intents and outcomes by index. An intent without an outcome means
the exchange may have been attempted. Preserve it for operator review.

`report.json` collects the request outcomes, trial results, original
failure and any separate cleanup failure. `summary.txt` summarizes the
same result. Exception evidence uses fixed reason codes. SIGINT, SIGTERM
and SIGHUP stop normal work at a safe checkpoint, allowing an in-flight
bounded exchange to finish and a recovered, distinct writer token to be
revoked once. If a journal write fails, the runner stops normal exchanges
and still attempts allowed revocation within the original limits.

SIGKILL and power loss can prevent revocation and final output. Filesystem
or storage failure can delay or prevent durable writes. When a final
report is missing or incomplete, retain all complete journal records,
including unmatched intents, and independently verify cleanup and remote
state. Hash the journal, report and summary for local review. Never upload
diagnostic evidence or credential material to the public repository.

## 7. Confirm revocation and final state, then approve cleanup separately

Only a verified HTTP 204 confirms revocation. The runner accepts legacy
and stateless installation tokens as opaque Bearer values within the same
header safety and size bounds. It neither decodes claims nor sends the
retired format override header. See the [GitHub rollout notice](https://github.blog/changelog/2026-10-02-stateless-github-app-installation-tokens-rolled-out/).

A mint response that repeats the App JWT or observer token never supplies
a writer credential. `mint_token_unrecoverable` means the successful
mint response yielded no safe, distinct writer token.
`mint_scope_mismatch` means a distinct token was recovered but the
returned permissions failed validation. The latter still triggers a
single revocation attempt. A failed or ambiguous revoke, or an ambiguous
mint with no safe recoverable token, requires operator intervention.
Preserve the original failure and correlation data. Independently
investigate outstanding access through the laboratory
App's administrative controls and verify the resulting authorization state.
Do not rerun or treat expiry as confirmed revocation. Remove the local
JWT and retire the observer credential through the operator's credential
workflow. On a stopped session independently verify main and the exact
experimental ref and all-state PR state, including uncertainty around
any optional attempted mutation. Verify main remains at the pinned seed.
Object-only outcomes may leave unreachable synthetic objects behind.

Any further remote cleanup requires separate approval under the same
repository and App pins. Independently verify the exact disposable ref
and PR before closing or deleting either, and read back the final state.
The experiment has no object deletion operation and no cleanup path to
production. If the results are inconclusive, retain the evidence and use
the [decision matrix](standard-object-recovery-proposal.md).

## 8. Phase B.2 on WSL

Phase B.2 uses `tools/std04_reachability.py` and the existing laboratory only.
The reviewed RP-02 run reported an exact Trial B tree creation followed by
persistent 404 in every channel. Phase B.2 tests whether GitHub accepts that
existing tree in one synthetic commit and whether its visibility changes
before any ref exists. Separate operator approval is required for live
execution. The sole dependency readback exception is the pinned Trial B tree.

Use the same WSL isolation, independent administration checks, verified seed
export, and dedicated credential handling from sections 1–3. Recheck effective
protection and installation scope immediately before a proposed run. The seed
commit and tree are pinned above. The seed tree contains one regular file,
`README.md`, with mode `100644` and blob
`24205e14d9a7ba84944b4e923cb1c2aae077925c`. Supply the actual verified blob
bytes in `seed.json`. The accepted Trial B graph must reproduce all 128 entries,
tree `52ee95a63b545b4de67a44015d81d13fd5ff7e90`, and its original request
payload digest.

Bring the original independently reviewed RP-02 **report.json** into the
operator-controlled WSL filesystem. Keep it byte-for-byte, including its
terminal newline. Its SHA256 must be
`2694d1eeeb3b975398493949f9853c7962dd41deff3cf6e24d6ab7c5c3eb9337`.
The corresponding reviewed archive SHA256 is
`8d0d2bf97b67ef109d5431e71303ccf80b54c87655472d1dd7473b9fab5a9885`.
Retain the original `$HOME/.std04-lab/spent-std048021db2643e9` marker from
RP-02 in the original protected credential directory. The runner checks the
report bytes, exact creation event and prior outcome, and the marker's
ownership, mode, and format. The marker is the local one-shot record. Preserve
its custody alongside the report and approval evidence. A missing original
input blocks live execution.

Choose a new unique label and check the local spent registry. The following
offline command checks the verified seed and writes a deterministic plan.
Omit `--seed` only for an offline preview from pinned object identities.

```sh
python3 tools/std04_reachability.py dry-run --label "$experiment_label" \
  --seed seed.json > phase-b2-plan.json
```

Record the plan digest, exact tree entries, expected commit SHA, sole parent,
canonical JSON payload digest, credentials scope, and approved peer. For
approval, use the format and freshness rules in section 4 with both effect
flags false. Add `"experiment": "STD-04 Phase B.2"` and bind the Phase B.2 plan
digest. Review the current administrative snapshot and retain its provenance.
The following command is for the WSL operator after separate live approval.

```sh
python3 tools/std04_reachability.py live --label "$experiment_label" \
  --seed seed.json --historical-report reviewed-rp02/report.json \
  --approval phase-b2-approval.json --operator-evidence operator-evidence.json \
  --evidence-dir phase-b2-evidence \
  --writer-jwt "$HOME/.std04-lab/writer.jwt" \
  --observer-token "$HOME/.std04-lab/observer.token"
```

The runner burns the label before exchanges. It uses writer fixed TLS,
observer fixed TLS, and writer ordinary TLS for object observations. The
baseline comprises an immediate round and a second round at least two seconds
after the first round ends. After all channels return 404, it reads both seed
controls in each channel. It probes the expected commit in each channel and
requires absence before the single POST. It requires HTTP 201 and the expected
SHA, followed by exact commit readback in all three channels. After that
verification, tree observations occur immediately and at 2- and 10-second
offsets from the end of the first observation round. Slow exchanges may push
a later round past its scheduled offset. Read the timestamps per channel.

Budgets are one mint, one commit POST, 48 reads, one revocation attempt, five
seconds per exchange, and 300 seconds overall. The runner reserves three reads
and 20 seconds for revocation and the final observer checks of protected main
and the experiment label's ref and all-state PR inventory. Treat the incremental
journal as evidence even if final output writing fails. Preserve the journal,
report, summary, plan, approval, and operator evidence. If cleanup is uncertain,
investigate token expiry and revoke access through the approved operator
procedure. Preserve the prior experiment outcome and any mutation uncertainty.
A later ref-based experiment requires separate review and explicit authorization.

| Outcome | Supported interpretation and remaining uncertainty |
| --- | --- |
| `BASELINE_CHANGED_TREE_READABLE` | At least one baseline read returned the exact historical tree. Visibility changed before any new commit attempt. The cause and visibility in other contexts may remain unknown. |
| `COMMIT_CREATE_REJECTED` | The single POST returned an explicit client rejection. The rejection does not establish whether the tree was stored. Inspect the response evidence and controls before proposing further work. |
| `COMMIT_CREATE_UNKNOWN` | The POST was attempted, but the result could not be established. The expected commit may exist. Preserve the label and evidence for independent read-only inquiry. |
| `COMMIT_READBACK_UNVERIFIED` | The POST returned 201 with the expected SHA, but exact commit readback across the approved channels failed. The response alone does not establish verified creation. |
| `COMMIT_VERIFIED_TREE_READABLE` | The exact commit was read back and at least one later read returned the exact tree. The timing supports an association. Causation and ref-level reachability remain unestablished. |
| `COMMIT_VERIFIED_TREE_PERSISTENT_404` | The exact commit was read back and all later tree observations returned 404 within the window. An unreferenced commit did not make the tree readable during observation. Ref-level reachability and longer-term visibility remain open. |
| `CONTENT_MISMATCH` | A returned target or commit identity or content failed exact verification. Inspect the channel and stage before drawing a visibility conclusion. |
| `CONTROL_FAILURE` | A prerequisite, collision probe, read budget, or observation failed. Inspect the stage and POST evidence to determine whether a commit was attempted or verified. |
| `CLEANUP_UNCERTAIN` | Revocation, final observation, or evidence persistence could not be verified. Retain the underlying outcome and complete independent cleanup checks. |
