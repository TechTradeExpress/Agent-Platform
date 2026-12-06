# STD-04 proposed disposable GitHub experiment

Phase B requires a separate operator approval. This runbook describes an
experiment for an isolated repository with synthetic content.

## Approval and controls

Pin the disposable owner/name, numeric and node IDs, approved visibility,
seeded protected main SHA and tree, disposable feature ref and any disposable
issue, writer App and installation identifiers, and independent reader
identity. Use a separate test App installed on this repository alone, with
metadata and contents permissions and pull-request write only if the
optional Draft step is approved. Use an independent repository-scoped
read-only observer. Store secrets outside the evidence and repository.
Exclude production credentials, objects, job files and journals. Disable
workflows and unrelated integrations in the disposable target as part of
its separately approved setup.

Prepare the graph locally with Git plumbing and a reproducible manifest
of kind, canonical bytes, OID, ordered dependencies and API payload hashes.
Use fixed UTC dates and synthetic identities. Seed a known reachable graph
on disposable main, and prepare a distinct unique test graph with a new
blob, a nested tree referring to that blob, a root containing the nested
tree and an unchanged seed entry, and an unsigned commit over the root
with the seed commit as its only parent. Independently confirm the
manifest. Settle the API version, allowed host, peer-selection policy,
timeouts and response bounds before approval. Snapshot initial ref and
all-state PR inventory.

## Trials

1. Confirm both readers see the same repository and exact seed commit,
   tree and blob. Record token scope and expiry as metadata. Check all
   test OIDs by their exact kind routes before sending a write. If a
   test OID already exists, record it as a control and prepare a fresh
   manifest before a separate attempt.
2. With the disposable writer, send one POST per object in dependency
   order, then immediately GET its exact OID using the same identity.
   Check 201, exact SHA, optional Location and independent readback
   content. Compare with the read-only identity before advancing.
   Use nonrecursive tree routes and exact ordered entries. On failure,
   stop writes for that chain. Do not send a containing tree, commit,
   ref or PR using an unverified dependency.
3. For an exact-created object whose immediate GET returned 404, use
   at most three additional GETs per identity at approximately 2, 10
   and 30 seconds from the first GET. Stop on exact visibility,
   conflicting content, loss of a known-good read control, auth or
   rate-limit signals, malformed responses, or scope drift. Maintain
   the stopped write state even after a later exact GET. Compare against
   reachable seed controls of each kind with both identities where needed.
4. Two separately pinned variants may follow with fresh OIDs and the
   same controls. Compare a larger direct tree approximating the R4
   shape and an equivalent construction using a verified base tree and
   explicit overlay in a separate seeded trial. Pin the expected
   output for each variant and control differences in entry count, size
   and identity. An alternate diagnostic client may make bounded reads
   only and must independently pin the same API origin and repository.
5. On one fully verified chain, and only if separately approved, create
   one fresh disposable feature ref at the verified commit using
   create-only semantics. Verify exact ref, commit, nested tree and root
   again, comparing observations before and after reachability. If the
   Draft step is approved, verify all-state head PR absence, create one
   disposable Draft, then check exact head/base, draft state, actor and
   filtered all-state inventory. Never merge. A failed or uncertain
   mutation ends the write portion. Only bounded read-only correlation
   and approved token revocation may follow.

Approve at most three trials, one POST per object per trial (maximum
12 object POSTs), one optional ref and one optional Draft POST total,
and at most 120 reads across all trials. Cap each exchange at five
seconds and the session at ten minutes. Count preflight, verification
and cleanup reads against the same budget. Any ambiguity or exhausted
budget stops the run. Revoke the writer token once and record the
result even after failure. If revocation cannot be confirmed, retain
evidence and escalate to the operator. Cleanup of any disposable
PR/ref, App installation and repository requires an approved cleanup
step under the pinned disposable identity, with separate readback.
No cleanup may target production.

## Evidence per exchange

Record trial ID, UTC timestamp and monotonic elapsed time, verified repo
and actor, method and exact API route, API version, object OID, intended
canonical content and serialized request SHA256, peer and TLS verification
outcome, status, relevant header names and safely retained metadata
including GitHub request ID, Date, Location, Link presence, transfer and
length fields, cache/date/age signals if present, rate-limit indicators and
a bounded response-body hash and sanitized summary. Include the exact
synthetic response fields used for content verification when safe. Record
read controls, potentially different observation privileges and all
stop/cleanup decisions. Exclude Authorization, cookies, credentials,
private keys, live token bodies and raw auth traces. Do not follow
redirects or Location. A failed provenance or redaction check blocks
release of the evidence.
