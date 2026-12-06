# STD-04 Phase A diagnosis

[Issue #241](https://github.com/TechTradeExpress/Agent-Platform/issues/241) records
the operator observations and original job, candidate and journal SHA256 pins.
This report uses those statements and inert Git objects. Phase A leaves the
failure unresolved and the main merge freeze active.

## R4 evidence

| Evidence | Status |
| --- | --- |
| Frozen baseline | Commit `7eaed6542b72c9268d92e4e701cc871077f6404c`, tree `a8f5e761d2ce22a9e53e1d9e0dcc8deae235b500` |
| R4 candidate | Commit `8829ac073a3f0c5ec266a1c15d0979de3e110a02`, root tree `5182467000bcf11433278da32de5a5dc6a967bef` |
| Failure | Tree `729ebd084c1ec892f9a568038de12b6a9c4dda52`, `object_readback`, `unexpected_status`, HTTP 404 |
| Operator observations | Subsequent tree, root tree and commit GETs returned 404. The document blob was already present. The exact feature ref was absent, the all-state PR query was empty, and main was unchanged. |
| Journal description | The 14-event prefix remained intact. The six appended events were claim, mint UNKNOWN and CONFIRMED, object UNKNOWN, revoke UNKNOWN and CONFIRMED. |
| Missing historical evidence | The POST and GET wire responses, request IDs, exact observation times and transport-side correlation were unavailable for Phase A. |

The failing OID is the R4 `docs` subtree. Rehashing the local canonical
tree reproduced the OID. Its 6,775-byte payload contains 125 regular blob
entries and two subtree entries, including the reviewed document blob
`e8bc61c15d515f136227b30feb357c53b2c8e28f` among the blobs. Serializing
the local subtree through the baseline code yielded a 14,788-byte JSON
body with SHA256 `659c9fed8109dcdaf8ffb5929f40889310c84ebf4e616b0fe6a92cb4dbccf49b`.
That is a reconstructed payload pin. Wire bytes were unavailable.

## Baseline code path

- AP-WP/1 validates canonical Git hashes, tree structure, candidate
  membership, full reachability, exact head tree and single base parent.
  Traversal orders children before containing trees, with the head commit
  last. The workflow check inventories the current base and records its
  known objects. Standard can skip those OIDs and can separately reuse a
  candidate object after an exact GET. The failing object cannot have been
  skipped on the observed control-flow path.
- `HTTPS.exchange` opens a new connection per call to the pinned public IPv4
  with fixed GitHub API SNI and system-CA verification in Standard mode. It
  requests REST version `2026-03-10`. It bounds request/response sizes and
  per-call time (five seconds), rejects Link and redirects, and validates
  optional creation Location as inert exact-origin metadata. Client also
  enforces the job and transaction deadlines and exact routes and payloads.
- On a probe 404, Standard journals object UNKNOWN and sends one POST to
  `/git/blobs`, `/git/trees` or `/git/commits` under the fixed repository.
  Blobs carry base64. Trees contain the full direct entry list, without
  `base_tree` or inline content, and wire directory mode is `040000`.
  Commits carry tree, one parent, explicit UTC identities and message.
- `Client.upload` requires POST 201 and a matching response SHA before
  issuing a strict GET at the exact same-kind OID route. The readback
  diagnostic therefore implies both checks passed. It gives no evidence
  about optional POST fields such as the returned tree entries, truncation,
  URL or Location. A matching POST SHA alone cannot establish readback.
- The GET must return 200. Blob readback compares decoded bytes. Tree
  readback compares the ordered direct path/mode/type/SHA entries and
  rejects a true truncation flag. Commit readback compares tree, parents,
  author and committer fields and message with trailing newlines normalized.
  A 404 stops before content checking. Object CONFIRMED follows successful
  verification. This failure prevented containing-object processing, ref
  CAS and Draft creation. Later root tree and commit 404s therefore provide
  no additional evidence about the attempted subtree write.
- Revocation runs once in cleanup if a token is retained, including after
  expiry. A revoke failure is secondary to an earlier object failure. With
  journal changes, the CLI reports `UNKNOWN_NEEDS_HUMAN`. Current Standard
  reconciliation accepts only the pinned six-event, blob-present case
  preceded by fully validated closed transactions. It rejects tree cases.

## What GitHub documents

- GitHub documents 201 for creation and separate retrieval routes for
  blobs, trees and commit objects. Tree creation without `base_tree` uses
  supplied entries, and `base_tree` overlays entries when supplied. Tree
  retrieval supports nonrecursive reads and documents recursive truncation
  limits. Commit retrieval here is the Git database route
  `/git/commits/{sha}`. The cited endpoints supply no immediate
  read-after-write or unreferenced-object retention guarantee.
  [Blobs](https://docs.github.com/en/rest/git/blobs?apiVersion=2026-03-10),
  [trees](https://docs.github.com/en/rest/git/trees?apiVersion=2026-03-10),
  [commits](https://docs.github.com/en/rest/git/commits?apiVersion=2026-03-10).
- GitHub documents 404 for inaccessible private resources in addition
  to missing resources. Check repository identity and authorization controls
  even when the object route is correct. A 404 establishes an observation
  for that request identity, route and time.
  [REST API troubleshooting](https://docs.github.com/en/rest/using-the-rest-api/troubleshooting-the-rest-api#404-not-found-for-an-existing-resource).
- Moving a ref makes a commit reachable from that ref. GitHub documents
  exact ref retrieval and Draft creation separately from Git object creation.
  The pulls list supports all-state filtering by owner and head branch.
  [References](https://docs.github.com/en/rest/git/refs?apiVersion=2026-03-10),
  [pull requests](https://docs.github.com/en/rest/pulls/pulls?apiVersion=2026-03-10).

## Hypotheses and discriminating evidence

| Hypothesis | Evidence that would distinguish it |
| --- | --- |
| Read visibility differs by time or serving path | Same-identity, same-route 404 then exact 200 without an intervening write. Correlate timestamps, request IDs, peer and server response metadata. A later 404 alone cannot distinguish delay, routing or lack of persistence. |
| Reachability affects visibility or retention | Compare initially unreferenced objects with independently seeded, verified reachable controls of the same kind and shape. A transition after referencing an already verified object is informative. Comparing different OIDs cannot isolate reachability by itself. |
| Identity, scope or repository mismatch | Compare repository numeric/node identity, installation scope, known reachable read controls and a separate authorized reader on the same target. Record the original inputs and API version without secrets. |
| Request shape or dependency handling | Compare complete direct-tree bodies with an approved one-entry nested tree, then a different but equivalent request form in a separate seeded trial. Pin every child and the expected canonical parent OID. Capture POST body hash and returned SHA, entries, truncation, URL and Location. A different SHA would contradict the R4 accepted-POST path. |
| Connection, framing, intermediary or logging mismatch | Replay captured sanitized raw HTTP offline when available. Compare same request via the fixed-peer client and a separately approved ordinary TLS diagnostic client in the disposable repository. Request IDs and safe headers allow GitHub Support correlation. |
| Server acknowledgment followed by missing storage or endpoint visibility | Repeated bounded 404s after exact 201 with authorized controls still leave the explanation open. Correlated GitHub-side evidence would be required to attribute persistence or storage behavior. |

The offline fixture feeds raw HTTP through the stdlib parser and actual
client facade. It draws the same distinction for tree and commit, with
probe 404, exact POST 201, strict GET 404 and one revoke. It checks the
six records on confirmed revoke and preserves the object diagnostic on
revoke failure. The existing blob fixture covers exact successful readback.
These cases reproduce local behavior from synthetic inputs. Historical
request and server behavior remain unconfirmed.

Run the synthetic parser fixture offline:

```sh
uv run --offline --locked pytest -q tests/test_worker_publish_https.py \
  -k 'readback_404 or standard_blob'
```

See the [disposable experiment](standard-object-lifecycle-experiment.md) and
[proposed recovery contract and decision matrix](standard-object-recovery-proposal.md).
