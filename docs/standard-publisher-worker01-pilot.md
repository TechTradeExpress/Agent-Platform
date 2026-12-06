# Worker01 Standard Publisher pilot

Issue #232 prepares the first supervised Standard Publisher Draft pull request
on worker01. Follow the [Standard Publisher runbook](standard-publisher.md) for
the operator procedure.

1. Verify Issue #232 is open and record the current `origin/main` commit. In a
   separate worktree on `feature/issue-232-standard-publisher-pilot-r3`, prepare
   one unsigned, single-parent documentation commit with UTC author and
   committer dates. Record the parent, commit, tree, complete diff, and checks
   for independent review.
2. Use the installed `/usr/libexec/ap-worker-publisher-export` to export the
   exact commit as an AP-WP/1 candidate. Give the candidate and its SHA256
   to the operator with the reviewed Git identities.
3. After independent review, the operator verifies the effective `main`
   protection, the worker01 App identity and permissions, and the absence of
   conflicting remote refs or pull requests. The operator stages the
   candidate, approves the exact Standard Publisher job, and runs it once.
   If the outcome is uncertain, reconcile the remote ref, pull request, and
   journal before any further attempt.
4. Verify a Draft pull request against `main` with the expected branch and
   reviewed commit, native linkage to Issue #232, and verified App attribution
   to `tte-agent-worker01[bot]`. Leave it Draft for independent review. Only
   the human maintainer merges.

The live pilot is pending until the Draft is independently verified. Frozen
hardened inputs and journals remain under their existing controls. Autonomous
publication remains `LIVE_NO_GO`, and final package release remains `BLOCKED`.
