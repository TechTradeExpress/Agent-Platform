# STD-04 proposed Standard pre-ref recovery contract

Phase C requires separate approval after experimental evidence and review.
This proposal preserves strict content verification and has no live effect.

## Eligibility and evidence

- Limit the initial design to Standard create jobs with exactly one
  unresolved object effect before any ref or Draft effect. Require the exact
  six-record suffix in order: CLAIM, mint UNKNOWN and CONFIRMED, object
  UNKNOWN, revoke UNKNOWN and CONFIRMED. Require no object CONFIRMED in
  that suffix. Validate every prior terminal transaction and reject any
  prior unclosed job, duplicate job ID, same-ref or same-issue completed
  transaction, wrong claim, invalid canonical line or broken hash chain.
  Prior supported aborts can remain in the pinned prefix. Other suffix
  forms require separately reviewed design.
- Bind job SHA256, candidate SHA256, complete journal SHA256, exact
  pre-claim prefix SHA256 and chain tip, repository/installation, issue,
  ref, base, head, tree, failure kind/OID and independent observation
  digest to a short-lived root-approved reconciliation receipt. Require
  the failed job's journal pin to match the prefix bytes and its candidate
  pin to match the validated artifact. Expiry of the failed job can be
  tolerated only for correlation. Require fresh approval, proposed maximum
  300 seconds, and revalidate it and exact locked bytes before append.
- Revalidate the canonical candidate graph. A tree must belong to that
  graph as the root or a reachable subtree. A commit must be the exact
  candidate head with the pinned tree and parent. Match the journalled
  object digest to the candidate OID and the observed route to its kind.
  Require independent, scoped, fresh observations of the repository and
  known reachable controls, exact feature ref absence, and an empty
  complete all-state PR list for its exact head. Require confirmed
  revocation in the hash chain. Treat untrusted headers, inaccessible
  resources, pagination and inconsistent snapshots as unresolved.
- For a scoped GET 200, require exact hash and content before permitting
  a proposal to close the attempt as observed-present. Check all direct
  tree entries for exact path, mode, kind and child SHA without truncation.
  For commit, verify tree, sole parent, identities, dates, message and
  unsigned shape, comparing canonical evidence when needed. Fetch or
  verify dependencies separately if required for a proposed fresh job.
  POST status or matching response SHA alone is insufficient.
- For observed 404 or otherwise unknown content, retain the attempt in
  blocked state. Record `NOT_VISIBLE_AT_OBSERVATION` or `UNKNOWN` only in
  external evidence. The first implementation should append no terminal
  event for these cases. Any later proposal to close an unknown-object
  attempt requires a separately approved disposition and experimental
  evidence supporting a safe fresh-job strategy.

## Append-only behavior if approved

For present-and-exact evidence, propose one Standard-only
`ABORTED_RECONCILED` disposition with a versioned tree/commit reason and
full pins. Hold the existing exclusive lock, verify no changed bytes, and
append exactly one canonical hash-chain event. Preserve every prior byte.
Re-read and independently verify the new digest and exact prior prefix.
Report uncertain writes for operator review. Never invent COMPLETE,
replay an uncertain append, or resume a spent job. Record each reconciled
job ID permanently. A later attempt requires a fresh job, current
verified base, pinned new journal digest, fresh expiry, fresh reviewed
candidate and remote absence checks. Reuse an object only after exact
verification in the new attempt. Preserve all existing hardened and
Standard restrictions.

Negative cases include altered or misbound prefix, ambiguous suffix,
extra object/ref/draft effect, wrong job or candidate hash, OID absent
from the graph, type or route confusion, truncated tree, differing
entries or commit fields, missing revoke confirmation, incomplete PR
scope, stale approval, replay, post-lock byte drift and exceeded
existing resource limits. Test both the historical blob format and
repeated validated closures before implementation is accepted.

## Decision matrix

| Experimental result | Decision for later review |
| --- | --- |
| Immediate exact GET, across identities and representative shapes | Keep strict readback. Add correlation evidence for future failures. Investigation of historical R4 remains open. |
| Immediate 404, then exact GET without another write, repeatable within approved bounds | Consider an explicitly approved, read-only verification window for demonstrated cases. Maintain time/GET bounds and fail closed at exhaustion. Consider present-and-exact offline closure only after independent evidence. |
| Identity, repo or route determines result | Correct the diagnosed scope or route under review. Preserve invariant checks. Treat historical R4 independently until correlated. |
| Payload, dependency or representation difference determines result | Review a targeted serializer or verifier fix only after reproducing the exact expected canonical OID and readback. Never accept a mismatched or truncated object. |
| Reachable controls succeed and unreferenced objects stay invisible | Request GitHub-side evidence. Keep unknown attempts blocked. Require separate review for any alternative staging design and verify objects before any publication ref. |
| Persistent 404, contradictory responses, missing controls, unreliable framing or inconclusive result | Keep the unknown state and gate. Preserve request IDs and evidence and escalate the uncertainty. No terminal append or retry on this basis. |
| Ref, Draft or uncertain revocation appears | Stop and obtain separate incident review. This pre-ref contract does not cover the case. |

Issue #232 remains open. MAIN MERGE FREEZE, hardened restrictions,
subscription isolation exit 13, LIVE_NO_GO and release BLOCKED remain in
effect.
