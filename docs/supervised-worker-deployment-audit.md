# Supervised Worker deployment audit

**Verdict: source integration is sufficient to plan a disposable rehearsal. The
rebuilt Workers are not admitted for live Mode A or managed artifact export.**
The existing artifact chain already implements one-workstation-command
discovery, approval, export and retrieval. The work remaining is to provision
identities and storage, bind installed tools and enrollments to operator
approval, and prove both harnesses deliver under their real sandbox. The
historical Worker package and Codex session failed before completing the #249
push and Draft PR. Claude has no current DEV-AUTH launch path.

Audit subject: [Issue #254](https://github.com/TechTradeExpress/Agent-Platform/issues/254),
main `58e1cca7c9cd98303629ce9b3eba60d148aa9371`, tree
`8fcccb2cf5921fe1a294514a9cbabcc471db1f5e`. This is a
**SOURCE_ONLY / DOCUMENTATION_ONLY** assessment. Source links are pinned to
that main commit. **PACKAGED** describes the verified recipe or inspected
package, **OBSERVED** describes bounded current host metadata, **HISTORICAL**
describes dated evidence from another configuration, **PROPOSED** describes
future work, **UNKNOWN** means insufficient evidence, and **NOT_RUN** means
the check was not performed. Package CI, synthetic fixtures, host metadata
and an admitted live path are distinct evidence.

## Current and target architecture

| Layer | Current | Approved target |
| --- | --- | --- |
| Worker baseline | Worker01 is the historical audit host. Worker02 is withdrawn. | Both rebuilt from secret-free Proxmox template VMID 9100, `agent-platform-worker`. Debian 13 amd64, CPU type `host`, 4 vCPU, 4096 MiB RAM, 32 GiB OS disk and an independent 100 GiB persistent disk per clone. |
| Persistent data | DEV-04 readers support a root-owned v1 config and legacy layout. Operators create and verify layout and mounts. | ext4 at `/srv` verified by UUID and backing device. `/srv/agent-platform/{projects,worktrees,staging,cache}`, fixed `/srv/agent-reports/outbox`, `/etc/agent-platform-worker/paths.toml`. |
| Installation | Two Debian roles. The Worker carries P1 and DEV-AUTH code. Separate AP-ART-DIST/1 bundles carry artifact tools. | Inert role package transaction, explicit repeatable supervised provisioning, then independent per-worker admission. Artifact tooling remains a separate verified distribution. |
| Harness and GitHub | Codex DEV-AUTH in source and the revision-10 package line. Claude managed installer is source-only. Historical Mode A delivery is unfinished. | One operator-selected official harness per session, independently maintainable releases, separate provider authentication and identical task-scoped workflow with the existing credential-only authority. |
| Reports | ART-03–09 components exist. Historical pilot evidence, version drift and unresolved activation or reconciliation boundaries coexist. | Pre-enrolled task, producer declaration, one explicit workstation `agent-pull` invocation with exact approval and verified retrieval. Ordinary pull stays read-only. |
| Product | Native and legacy execution remain quarantined. Standard and hardened Publisher and RM retain independent constraints. | Preserve `SUBSCRIPTION_ISOLATION_BLOCKED` and exit 13, `LIVE_NO_GO`, #73/#108/#169/#179/#183/#168 and independent review and human-only merge. No runtime, Publisher or RM authorization follows from a supervised admission. |

## Capability and evidence matrix

| Capability | Verified source or package behavior | Evidence and remaining gap |
| --- | --- | --- |
| Package transaction | Worker P1 copies the provisioner, doctor, optional Codex installer and lock/evidence. Revision 10 additionally copies DEV-AUTH, its two fixed issuers and gh wrapper. The Worker contains inert Publisher payload and policy/unit files. Control is a separate role. Neither role distributes vendor binaries or ART launchers. [Role dispatch and exclusions][package], [Worker inventory and manifest][package-inventory] | PACKAGED. Locally built and verified both exact-base dev106 candidate archives and all four role bundles. The public exact-base [CI](https://github.com/TechTradeExpress/Agent-Platform/actions/runs/49380191462) and [Debian lifecycle](https://github.com/TechTradeExpress/Agent-Platform/actions/runs/49380191444) succeeded, including disposable P1 and DEV-AUTH candidate tests. No local package transaction or release promotion. |
| Inventory on historical worker01 | Read-only `dpkg-query` reported installed Worker `0.1.0-10~dev104+git6cacede847e095d2b092abfb4c0ada9c78714e21` and no installed Control. Its file list includes the Worker dispatcher, DEV-AUTH, Codex provisioner, lock and doctor. | OBSERVED package database and session command resolution only. Public [dev105 prerelease](https://github.com/TechTradeExpress/Agent-Platform/releases/tag/debian-dev-0.1.0-10-dev105-git381a6e393684e2cb3f4b85f2911439cde6714c46) cites source `381a6e393684e2cb3f4b85f2911439cde6714c46` and Worker SHA256 `ef4fd90db373937749dfb3333007a5a52ab2cff2277179dfe4115f32e0168f0d`. Public availability gives no host admission or installation proof. |
| Installer and local accounts | `worker_cli.main` dispatches explicit Publisher provisioning under fixed Python. `provision.identities` and `provision.provision` handle only `ap-publisher` and `ap-publisher-signer`, with NSS/local checks, quiescence, owner checks, intent and receipt. Fresh initial state requires explicit journal initialization. [Dispatcher][dispatcher] [Provisioner][provision] | PACKAGED Publisher provisioning. No supervised bootstrap for `agentdev`, its private group, `agent-reports` or task filesystem. DEV-AUTH already expects `agentdev` and `ap-publisher` to exist. Artifact local/export/discovery checks expect `agentdev` and usable `agent-reports` membership. |
| Storage | `artifact_workspace.load` reads fixed bounded TOML under descriptor-based no-follow root ancestry. Absent config preserves legacy. Invalid present config closes the path. Configured task staging is deterministic, and worker policy checks that root independently. [Workspace][workspace] [Worker policy][remote] | SOURCE_ONLY via ART bundles. Parser and export checks are not a device/UUID admission check. Fresh mount, ownership, preservation and restore remain operator evidence. |
| DEV-AUTH | `manage` checks host/account/dependency/custody metadata and effective exact grant, with no token mint in root preflight. `mint` uses the fixed worker profile and repo ID, checks returned permissions, expiry and repository, and attempts revocation on scope validation failure. `credential` matches approved HTTPS host/repo and `gh_args` restricts the gh adapter to the one Draft create form. [Preflight][dev-auth-check] [Mint and adapters][dev-auth-mint] | PACKAGED on revision 10. Synthetic Git helper exchange, gh argv and mint scope fixtures. [DEV-01](https://github.com/TechTradeExpress/Agent-Platform/issues/247) reports point-in-time token and helper evidence. Actual successful end-to-end Mode A is UNKNOWN. |
| Harness install and dispatch | Worker has `codex install/rollback/recover` and read-only doctor dispatch. The dev106 source has `dev-auth codex` and `codex-check`. No packaged Claude installation dispatch or `dev-auth claude`. [Dispatcher][dispatcher] [Launch][dev-auth-launch] | PACKAGED Codex provisioner versus SOURCE_ONLY Claude provisioning. This session resolves Codex to `/home/agentdev/.local/bin/codex` and no `claude` on PATH. This measures neither executed version nor operator session/App Server command environment. |
| Package retention and removal | `dev_auth_preinst` rejects foreign/orphan objects and validates retained managed state. `dev_auth_prerm` retires the grant for removal, deconfigure or older downgrade, and preserves admitted state on compatible upgrade. Package lifecycle leaves externally managed data and keys outside its cleanup. [Pre-unpack guard][preinst] [Retire hook][prerm] [Lifecycle fixture][lifecycle] | PACKAGED. CI tests disposable installs, disabled initial grant, synthetic scoped transport, compatible reinstall, downgrade, remove/purge and retained state. It constructs predecessor accounts/fixtures. It does not prove a clean supervised-only deployment. |
| Artifact distribution and drift | `inventory` and `launcher` define workstation, producer, worker-export and worker-discovery. Current producer includes local `agent-export`. Builds verify Git object identity, inventory and canonical deterministic bytes. Worker wrappers verify exact root-owned import trees. [Distribution][distribution] [Wrapper][wrapper] | SOURCE_ONLY distribution verified against the base. OBSERVED current PATH resolves `/usr/local/bin/agent-export`, a standalone regular file with SHA256 `5b0c8a3700c0e20ccb0b6b85f38328c2da5b5d237a54a0b7a6f4c323719e19bf` and statically parsed options `--issue`, `--project`, `--task` and `--version`. It lacks `--source-root`, which current source implements. The file was not executed. No `agent-pull` in this session PATH, which says nothing about WSL. |
| Artifact production and enrollment | `declare` validates and writes the complete digest-bound manifest. ART-06 policy commands produce private candidates. ART-09 `coordinate` binds real Git repo, task, base and parent directory identities to an approved preview and prepares staging/worktree as producer. `activate` is an administrator integration primitive, not an installed CLI or remote endpoint. [Declare and policy][artifact-operator] [Prepare and activate][prepare] | SOURCE_ONLY. The [fixture][prepare-tests] runs real local Git and simulates policy and state. No live trusted workstation snapshot, approved activation path or deployed routine enrollment was established here. |
| Artifact transfer and recovery | `agent-pull --all --export` chooses explicit/default manual plan if present, otherwise discovers and approves a frozen batch, records intent, exports and reads back. `guard` blocks unresolved writes. ART-06 can confirm a narrowly supported recovered-success case. ART-08 observes pinned evidence offline. [Pull][pull] [State][state] [Resolution][resolve] [Observation][observe] | SOURCE_ONLY at the current base. [Fake-SSH and TTY regressions][pull-tests] cover the approval and failure paths. HISTORICAL [ART-05 pilot](https://github.com/TechTradeExpress/Agent-Platform/pull/221#issuecomment-7293622810) and [ART-07 real-task export and retrieval](https://github.com/TechTradeExpress/Agent-Platform/issues/230#issuecomment-7435100708) show behavior on specific earlier installations. They do not prove present wrapper provenance, effective privileges, or closed reconciliation. |

Read-only host evidence is limited to package metadata, command resolution and
the legacy exporter's file identity. Actual host ownership, installed tool
provenance beyond those observations, host and workstation policy, current
sudo, credentials, daemon state, real sandbox paths and VM capacity are
**UNKNOWN or NOT_RUN**. Identity data in a sandbox projection is insufficient
to attest host ownership.

## Prioritized findings

| Finding | Priority | Decision or blocker |
| --- | --- | --- |
| AUD-01 Fresh install | Blocking | An inert package and DEV-04 readers are insufficient to provision a fresh local developer identity and mounted workspace. Add an explicit installer path with whole-plan preflight, idempotency and recovery. |
| AUD-02 Supervised custody | Blocking | DEV-AUTH needs its locked custodian and exact key and trusts the packaged signer library. The Publisher provisioner would create two principals and historical state. Reuse the minimum vetted identity checks and existing issuer, with supervised-only custody admission. |
| AUD-03 Installed provenance | Blocking | Historical installed dev104, promoted dev105, audited dev106 and standalone artifact commands are separate identities. Establish an install manifest and resolve target entrypoint collisions first. |
| AUD-04 Harness maintenance | Blocking for parity | Existing Codex and Claude verifiers have distinct packaging, release-lock and acquisition contracts. Provide a common operator procedure with independently reviewed release evidence. |
| AUD-05 Claude DEV-AUTH | Blocking for Claude Mode A | A Claude doctor result, adapter fixture or official interactive binary cannot supply packaged credential environment setup. Add only the Claude launcher binding and supporting readiness checks. |
| AUD-06 Sandbox and #249 | Blocking for Mode A | Ordinary command-tool evidence, approved subprocess context and successful Git/gh writes are distinct. Resolve the specific failure without weakening sandbox or approval gates. |
| AUD-07 Artifact activation | Blocking for routine handoff | Existing pull implements the desired invocation. Acquire verified roles, bind exact peer identity and task roots, and independently admit managed state and narrow wrappers. |
| AUD-08 Enrollment and reconciliation | Blocking for routine use | Tie enrollment to the already approved task assignment and artifact profile, using existing preview/digest/activation separation. Keep unresolved state blocked and require independent reconciliation. |
| AUD-09 Template sanitation | Blocking for rebuild | Separate template, per-clone identity/custody and storage restoration. Verify 4 GiB capacity in a disposable rehearsal before considering it operational headroom. |

## Installer and provisioning changes

**PROPOSED**: extend the existing Worker operator provisioning surface with an
explicit supervised profile. Its final interface name is undecided. Current
`provision --approve --initialize-journals` is the P1 Publisher path and is not
the supervised bootstrap for a clean worker. Keep the two Debian roles and
existing package ownership and lifecycle rules. A fresh package transaction
must remain inert. The signed-off operator profile provisions only supervised
prerequisites and leaves DEV-AUTH admission a later explicit operation.

- Validate Debian/platform, independent expected clone identity, expected
  mount UUID/device, mountpoint, available storage, root-controlled layout,
  installed payload and trusted system tools before the first write. A
  missing/wrong/read-only mount or unsafe ancestor blocks provisioning.
  Verify /srv is distinct from the root filesystem and expected data paths
  do not sit on unexpected subordinate mounts. An unmounted /srv must not hide
  replacement working data on the OS disk.
- Create `agentdev` and its private primary group and `agent-reports` when
  missing, and establish the reviewed membership for artifact operation.
  Reuse compatible local accounts only after checking name, numeric IDs,
  collisions, UID/GID uniqueness, home/shell suitability, lock/login policy,
  primary and supplementary groups, workspace ownership, competing privilege
  paths and unexpected processes. Preserve compatible data and IDs, refuse
  partial/foreign identities and ownership drift, and avoid recursive adoption.
  The operator/cloud-init manages `devops` separately. No direct agentdev SSH,
  general sudo, automatic provider login or agent-added privilege.
- Create verified root-owned workspace/config and trusted reports parent,
  agentdev private data directories, and the setgid report outbox with exact
  owners and modes from the [filesystem contract][filesystem]. No implicit
  disk formatting, mount, reparenting, task enrollment or recursive repair.
- Reuse the existing `ap-publisher` custodian identity contract and packaged
  signer dependency for DEV-AUTH. For an empty supervised clone, provision
  only the locked principal and reviewed custody location that DEV-AUTH needs.
  The operator separately installs the correct worker key and confirms
  protections and effective exact grant. No need for `ap-publisher-signer`,
  Publisher journals or service activation to mint the supervised token.
  A conflict with earlier Publisher ownership, new custody path requirements,
  or unexpectedly active Publisher state calls for operator review. No key
  creation, migration, import or rotation by the supervised installer.
- Reuse bounded locking, closed inventories, same-identity recheck, durable
  intent/receipt and explicit recovery patterns from the existing provisioner.
  Identical repeat is a no-op. Verify failure/interruption before retry.
  Unpack, upgrade, retention and rollback preserve existing identities and
  data. Disable/remove/purge/downgrade must retire any incompatible active
  grant without deleting preserved data or weakening Publisher contracts.
  Package rollback, harness rollback and artifact bundle rollback are
  separately admitted transactions with their own exact pins. Never interpret
  rollback as authorization to clear pending export state.

## Codex and Claude parity

| Area | Codex | Claude Code |
| --- | --- | --- |
| Official acquisition | The reviewed optional packaged backend locks 0.166.0 at this base, with bounded allowlisted TLS or an offline archive, archive and ELF verification, trusted evidence, and a root-owned version store. Reviewed package evidence is carried separately from vendor binary bytes. [Codex backend][codex] | HAR-04 has a source-only offline non-executing backend for official artifacts. It checks signed manifest and retained signing key fingerprint, platform, binary hash/size/ELF, lock evidence and trusted store. The pinned evidence is for 2.1.295. The official vendor binary was not tested live by HAR-04. [Claude verification][claude-verify] [Claude backend][claude] |
| Upgrade or rollback | Optional managed backend verifies an explicitly reviewed upgrade and retained rollback. Supervised DEV-03 follows the actual official entrypoint from original agentdev PATH, before injection of wrappers, preserving cwd, arguments and status. Replacing the official supervised executable independently leaves package and credential setup unchanged. | Source backend supports `verify/install/rollback/recover`, explicit upgrade, retained verified rollback and bounded retention. Foreign/shadowed executables and unknown transactions block. No packaged Claude backend, lock or binary, even though packaged doctor knows Claude metadata and selection records. |
| Interactive session and instructions | Real/effective unprivileged agentdev identity is required. Root preflight is separate from `codex-check`, which performs lookup without executing. Confirm the selected official version, complete companion package, real worktree and actual instruction-load observation. | Direct operator-started official Claude is the supervised model. The HAR-03 adapter parses fixtures, and doctor inspects install/selection; neither launches a trusted session. Check support at the selected version, existence of conflicting project files and observed startup and `/context all` evidence. Treat missing observation as UNVERIFIED. [Doctor][doctor] [Instruction observer][instructions] |
| DEV-AUTH and sandbox | Launcher installs bounded Git config and wrapper PATH in inherited environment. The Git/gh executables remain native. A shell/tool invocation through a running App Server may see different context. | Missing DEV-AUTH launch binding. Reuse the exact Git/gh environment at the unprivileged selected invocation boundary, without changing issuer, token scope, sudoers or provider session. Test shell execution and supported approved path independently. |
| Readiness | Source and package tests cover PATH priority, symlink/shim and in-place upgrades, fixed diagnostics, Git protocol and synthetic scope, no real signed-in Codex command execution in those fixtures. [DEV-AUTH tests][dev-auth-tests] | HAR-04 evidence and negative tests cover signed manifest and synthetic store lifecycle. No evidence here of a managed interactive launch, actual agentdev instruction load, credential inheritance, or approved tool invocation. [HAR-04 contract][claude-doc] |

**PROPOSED Worker installation interface:** the Worker must expose a coherent,
package-owned operator entrypoint for both official harnesses, with explicit
harness selection and verify, install, upgrade, rollback and recover stages.
A common runbook documents this interface. The entrypoint may delegate to
independently distributed and verified upstream installation components from
a trusted operator-controlled location. Its verification and dispatch must
bind the intended harness, version, backend, and reviewed release evidence.
A new upstream release must be installable and verifiable without rebuilding
or releasing the Worker package. No new command name or acquisition route has
been approved by this audit.

The optional packaged Codex provisioner retains its own reviewed lock.
Supervised Codex continues to use the official executable selected by the
actual agentdev PATH before DEV-AUTH adds wrappers. For Claude, reuse the
verified HAR-04 offline backend and independently reviewed release evidence.
The backend is **not packaged**. It maintains an internal managed store
pointer, creates no public command link, and provides no PATH integration.
HAR-04 rejects an existing Claude command in the supplied operator PATH or the
system command directories. [Claude collision checks][claude-resolution]

Installation and verification must record the intended executable path,
resolved binary, version, and digest. At session launch, the supervised
DEV-AUTH path must bind execution to that admitted executable and stop on
drift, shadowing, ambiguous resolution or an unresolved install transaction.
For Codex, check that the original agentdev PATH still selects the admitted
entrypoint, preserving vendor shims, arguments, working directory and status.
For Claude, prefer explicit absolute resolution of the verified managed
binary under the HAR-04 store. Do not rely on a PATH link that the current
installer neither creates nor accepts on subsequent checks. If a reviewed
implementation chooses a managed command link instead, update collision
handling narrowly to verify that exact owned link while continuing to reject
foreign commands. Both official harnesses must be installed, independently
verifiable and available through the intended supervised launch paths on
each completed worker baseline before admission. Only one operator-selected
harness is used per session. Installation grants neither provider login nor
DEV-AUTH admission.

### Sandbox, approval and #249

The supervised wrappers arrange an environment, not a sandbox exception.
The issuer runs through a fixed absolute no-argument sudo grant under
`ap-publisher`, with trusted paths and a clean environment. A successful
root configuration check, a Bash command running in the sandbox, a user
approval prompt, and the process that actually invokes Git/gh are separate
checkpoints. Record UID, selected executable/version, expected helper/PATH and
count checks, and sandbox/approval status as redacted facts. Provider sessions
stay separate, operator-owned and outside task workspaces. Keep normal
approval behavior. For Codex, compare invoking, managed and running server
versions when supported; diagnose missing companions separately from control
socket failure. Optional no-daemon diagnostics cannot prove a working command
tool or fix Git authentication. [Supervised workflow][workflow]

**HISTORICAL**: #249 local commit `0a7922c74e8db8f8fbfbff890d0149d97ddee813`
was preserved. The authorized push exited 128 with a username failure and no
Draft PR. RP-01 saw the expected helper, PATH and five Git config entries in
the ordinary sandbox, with `NoNewPrivs=1` and `Seccomp=2`, one filter. The
approved context was unmeasured. Later resume reported a 0.166.0 launcher
and 0.176.0 daemon with refused/reset socket. During the no-daemon attempt
the missing `codex-code-mode-host` blocked command execution before approval.
The exact Git failure cause and remote effect are UNKNOWN until independently
reconciled. DEV-03 changes PATH selection and readiness and does not close
#249. [DEV-02](https://github.com/TechTradeExpress/Agent-Platform/issues/249)
[DEV-03 historical observations](https://github.com/TechTradeExpress/Agent-Platform/issues/250)

For later admitted rehearsals, distinguish CLI resolution/launch, missing
or mismatched companions, daemon startup/resume, instruction load,
ordinary sandbox, approved command path, helper effectiveness, scope/TLS,
native Git push versus gh Draft and ambiguous remote outcomes. Begin with
read-only and no-secret diagnostics in both contexts. A real Mode A test is a
separate human-authorized task on a fresh verified base. Validate the exact
remote feature HEAD and App-attributed Draft; commit author alone provides
no actor proof. Installation tokens are renewable under an admitted grant,
usable by the coding context, and repo-wide for Contents/PR writes plus
Metadata read. The wrapper is not a branch restriction. Establish server-side
protected-ref/merge denial and no bypass, exact installed App and repository,
independent ChatGPT technical review, then human-only merge. Stop on denied
or ambiguous action, preserve local work, and reconcile before retry. No
credential fallback.

## Single-command artifact handoff

The implemented normal form is one interactive workstation
`agent-pull <approved-host> --project <project> --issue <N> --all --export`
for a prepared task on the designated managed installation. This is an
existing source interface. Live use requires admission. `--pending` is an
optional read-only preview. Ordinary list, latest and all without
`--export` retrieve from the published outbox only. A present explicit or
default `export-plan.json` selects the legacy manual-plan branch even when
empty or unrelated. The desired discovery flow requires absence of the
default file on the **actual designated workstation**, verified while
quiescent. No separate preview invocation or manual worker export belongs
in the normal path. [Pull flow][pull]

**Expected-result gap.** `selected_plan` distinguishes a missing
plan from a valid plan with no selected entries. `run_exports` can also
return no pins when discovery succeeds with an empty set, including when
there is no producer declaration. `main` checks for missing output only for
identities represented by its pins. If no rows match and no failure was
recorded, `--all` prints an empty result and exits zero. An old outbox pair
can also be retrieved when no independent expected digest was supplied.
Thus a zero exit says nothing about whether an independently expected report
was verified locally. [Plan and export flow][pull] [Inventory and empty-result branch][pull-main]

**PROPOSED minimal integration:** carry an independently approved expected
host, project, task, basename, size and SHA256 from the producer handoff
into the single managed pull invocation. Bind that expectation to the
existing discovery, export and retrieval checks where applicable. Require
a verified local artifact and basename-bound checksum at the selected
archive destination, including for an exact local replay. Report the exact
destination and fail the expected-report handoff when the pair is absent,
stale, mismatched or only partially copied. A narrow opt-in expected-result
check in the existing integration is sufficient. Keep ordinary read-only
pull, legacy plans and the intentional empty-success default compatible.
No wire, privilege or CLI semantics change in this audit.

1. **One task approval, one exact enrollment.** Capture host/project/task,
   baseline, checkout/worktree/staging and operator authority when assigning
   the task. Reuse ART-09 preview/digests, preparation and readiness with
   ART-06 candidate construction. Verify actual active worker policy and
   actual workstation state via a trusted operator handoff. The local
   coordinator consumes evidence copies. It cannot certify remote live
   state or enroll via the export wrapper. Keep administrator application
   tightly bound to the exact reviewed candidate, fresh active digest,
   quiescence and the verified runtime. Arrange this as part of normal
   assignment intake, with a single standing host setup and one scoped
   administrator decision when the exact task is assigned. Avoid a second
   manual per-report policy edit or SSH login. If root-local integration is
   needed, review the smallest local entrypoint for the existing apply
   primitive and keep the producer preparation unprivileged. Never grant
   generic root execution, pre-enroll a broad workspace, or derive authority
   from the producer or Issue text. [ART-09 integration boundary][art09]
2. **Producer handoff.** Stage the archive and basename-bound checksum in
   the admitted task root. Use the verified producer's `agent-artifact
   declare` for complete-set preview and write, with exact prior manifest
   digest on replacement, stable file checks and independent handoff of
   identity/size/digest. Integrate declaration into the normal Mode B report
   preparation once reviewed. A declaration advertises candidate bytes only.
3. **Workstation approval and bounded transport.** The client binds discovery
   to original query/nonce, freezes exact candidates and requires a
   controlling TTY exact digest approval. Any failed discovery blocks the
   export batch. The fixed verified SSH peers use `devops` and the exact
   no-argument `agent-platform-artifact-discover` and
   `agent-platform-artifact-export` wrappers under `/usr/local/libexec` via
   fixed noninteractive sudo run-as `agentdev`. Validate
   effective least privilege, including read-only authorized outbox access
   and absence of broader sudo routes. Legacy pilot results do not resolve
   the effective privilege gate. DEV-01 reported broad `devops` sudo on
   historical worker01. If present on the designated transport identity, that
   remains a privilege-isolation blocker even when fixed wrappers work.
   Root-owned wrapper/module inventory and
   independent exact task policy bind the worker. Requests cannot change the
   trusted root, add tasks, or provide executable paths. [SSH, bounds and receipt][pull-ssh]
   [Worker authorization][remote]
4. **Publish and retrieve.** Confirm reviewed identity, bytes, size and
   basename sidecar before publication. Keep the source, publish pairs to
   the fixed setgid outbox, enforce size/deadline bounds, no-follow paths,
   regular single links, exact replay and no overwrite. Retrieve through
   the read-only path and verify against approved digest/size through local
   promotion. `VERIFIED_EXISTING` is a verified remote pair, not a recovered
   export receipt. An export error can coexist with independent successful
   read-only pulls; it must retain nonzero failure and unresolved state as
   applicable. [Pair I/O][artifact-files] [Retrieval][retrieve]
5. **Preserve uncertainty.** Managed marker and state must be complete and
   private. Fsync intent before RPC, retain it on unknown/failed/incomplete
   receipt, block subsequent managed writes, and allow ordinary read-only
   inspection. A confirmed export can clear its state even when subsequent
   retrieval fails; that is a retrieval issue. ART-06 supported resolution
   requires the original complete matching successful receipts, independently
   verified quiescent pairs, exact prior state digest and explicit TTY
   approval with durable evidence before clear. Missing original receipts,
   partial conflicts, half-pairs or lost state need separately approved
   recovery. No synthetic receipt, state reset, fallback config or retry to
   make a live failure look complete. [Managed state][state] [Resolution][resolve]

**Deferral disposition.** [#229/#231](https://github.com/TechTradeExpress/Agent-Platform/issues/229)
changed MVP priority toward Standard Publisher and deferred hardened host
work. The [DEV-04 scope](https://github.com/TechTradeExpress/Agent-Platform/issues/252)
explicitly retained the ART-03–06/#231 deferred reconciliation and kept
ART-07–09 inactive. Carry forward historical pending state and pilot closure
items without reopening them or substituting a later successful export.
[ART-08 evidence](https://github.com/TechTradeExpress/Agent-Platform/issues/230#issuecomment-7435261205)
lists final doctor/replay and independent handoff confirmation outstanding.
ART-07 distribution verifies bytes, ART-08 observes evidence without
authority, and ART-09's #235/#240 path is narrowly scoped local source. Those
are inputs to later admission, not authority to activate wrappers, clear
state, deploy a Control Plane or broaden the Standard Publisher pilot.
Retain local `agent-export` as the existing internal/fallback tool for a
separately approved case. The [ART-04 manual installation example][art04]
lists the pre-DEV-04 module tree and would now fail wrapper inventory checks
without `artifact_workspace.py`. Use the exact reviewed AP-ART-DIST/1 inventory
rather than copying stale module lists or selecting the historical standalone
exporter by PATH. The older [P1 provisioning guide][p1-doc] describes a package
without a prerm hook. Revision 10 has a DEV-AUTH retire hook. DEV-02's
historical combined `codex=READY` check is also superseded in the DEV-03
source by separate root and user observations.

## Proposed canonical runbook structure

| Stage | Current interface or proposed boundary | Independent pass and stop evidence |
| --- | --- | --- |
| Preserve and admit hardware | Operator checks existing source, unpublished commits, reports and partial states before disconnecting old workers. Follow the [common template and mount contract][filesystem]. | Record original exact Git identities and recoverable backups, test recovery without rewriting linked-worktree metadata, verify one active identity per worker and the correct clone UUID/device. Wrong, missing or hidden mount stops before writes. |
| Install reviewed bytes | Existing package/candidate verifier and AP-ART-DIST/1 build/verify/prepare/verify-installed. Perform actual installation only with exact operator admission. | Record role, version, source commit/tree, package and manifest digests, pinned repository/release proof, predecessor and rollback set. For ART record role/digest/source Git IDs, exact launcher paths, Python path/hash, module inventory and owner/modes. Verify commands in the intended workstation and agentdev environments, with absolute reviewed paths during drift remediation. |
| Provision local worker | **PROPOSED** supervised profile. Existing Publisher provisioner is separate. | Verify identity/group/quiescence, mount and directory ownership, retained data and idempotent retry rules. Record redacted effective policy and custody status separately. Stop on conflicts or uncertain recovery. |
| Maintain and admit harness | Existing optional Codex backend, supported HAR-04 source workflow for Claude under separate admission, and **PROPOSED** package-owned Worker install and maintenance entrypoint plus admitted Claude DEV-AUTH binding. | Record official release evidence/digest, selected command path and version, trusted store or explicit PATH selection, native startup/resume, instruction evidence, and distinct ordinary/approved tool observations. Repeat after toolchain or package drift. |
| Admit report workflow | Existing ART role preparation and managed operator doctor/init, explicit task review, **PROPOSED** reviewed binding of task preparation to administrator activation. | Verify host key and wrapper provenance/effective rights, confirmed managed state and absent default plan, signed-off active policy digest, exact prepared worktree and staging identity, and producer handoff. No live action on unresolved state. |
| Run a task and recover | Mode B remains local commit and review archive; the operator may later authorize managed report copy. Intended Mode A follows the normative task authorization, exact base, approved writer, native push and one Draft PR. | Record exact task/head/base and test evidence. Verify reported archive preimages and receipts. Stop at local handoff or Draft as applicable. Preserve partial effects and ask the operator for adjudication. Technical review and human merge remain separate. [Development policy][development] [Independent review][review] |

### Template construction, clone setup and admission

Apply the sanitation, provenance and reproducibility contract in
[AP-WB/0.1][template-contract] alongside the approved DEV-04 layout. Keep
the following stages separate and obtain the applicable operator approval
for each.

1. **Clean base image.** Build from independently verified Debian media
   rather than cloning the historical worker. Pin media signature/digest,
   release/architecture, repositories and updates, packages, kernel,
   recipe/tool versions, file/config manifest, source/lockfile and official
   harness provenance. Retain the output image digest and SBOM. Rebuild
   twice in independently approved disposable environments and compare
   outputs under a declared deterministic content and metadata policy.
2. **Template-safe installation and configuration.** Stage the OS and
   standard dependencies, reviewed cloud-init/guest agent, inert Worker
   package, verified artifact tools and development dependencies. Harness
   bytes may be staged under an independently reviewed verified contract
   without login. Include inert filesystem and identity specifications
   for the clone installer, with no writes to the future persistent mount.
   Inspect ownership and the closed manifest, build caches, alternate auth
   locations, all backing image layers, snapshots and recovery surfaces.
   Reject unverifiable parents or residue. Exclude machine identity,
   SSH host keys and user SSH material, provider authentication and
   session/cache state, secrets and tokens, task/worktree/report data,
   DEV-AUTH grants, Publisher state and activation, shell history,
   temporary files and credential-bearing logs or dumps. Use synthetic
   residue checks and clean controls, without inspecting real secrets.
3. **Individual clone identity.** Generate and verify unique machine ID,
   hostname, SSH host keys and approved enrollment identity per clone.
   Compare against the operator's inventory, including old and withdrawn
   systems, before admitting any active peer.
4. **Per-clone persistent disk.** Prepare an independent disk, verify its
   actual backing device and distinct filesystem UUID, and confirm the
   intended ext4 mount at /srv. Verify that workspace and outbox are on
   that mount and not on hidden OS directories or unexpected submounts.
5. **Clone-specific identity and filesystem provisioning.** After verifying
   the actual clone identity and data mount, apply the supervised profile
   to create or verify agentdev, its private group, agent-reports and the
   configured workspace/outbox directories. This is the write-bearing
   stage that the template cannot pre-approve. Complete and verify both
   official harness installations on the clone before admission.
6. **Authentication and credential admission.** The operator separately
   admits provider authentication, worker-specific GitHub App identity,
   private key custody and DEV-AUTH. Preserve all independent runtime,
   Publisher and network/credential gates. The AP-WB product-runtime
   isolation and launch gates remain separate from supervised development's
   own sandbox, issuer and review requirements.

Back up worktrees together with Git metadata and unpublished refs, staged and
published pairs, enrollment/state evidence and exact origin paths. Use
separate custody backups and preserve #249 and historical data. Keep
rebuildable caches outside required restore. Avoid duplicate active hosts.

### Capacity gate

The approved configuration is 4 vCPU and 4096 MiB RAM per worker, with
32 GiB system and 100 GiB persistent data disks. It is an allocation
decision, not measured operational admission. Keep the
[AP-WB conditional criteria][template-capacity]: reserve at least 4 GiB
for the host **plus measured additional existing workload peak needs**,
including guest overhead, ballooning and storage/network services, and
require at least 25 percent guest headroom under the real suite and normal
background load. Verify measured pool capacity, thin allocation and
snapshot growth, backing-chain durability, backup/restore and latency,
with an approved high-water margin and the historical candidate reserve of
at least 20 percent pool free. Set bounded CPU, RAM, PID, disk, output and
time budgets and stop thresholds before any separate workload rehearsal.
Initially allow one task per worker and **at most one active task pool-wide**.
Unmeasured sustained peaks, reserve breaches, OOM or sustained swap pressure
block admission. No capacity measurements, benchmarks or VM operations were
performed here.

## Dependency-ordered delivery slices and acceptance

1. **Supervised bootstrap and installation manifest.** Establish the explicit
   profile described above with distinct clean-image, template-safe, first-boot,
   disk and clone-specific provisioning checks for each role and clone. Build
   byte-reproducible role archives and exercise a
   fresh Debian 13 disposable worker without precooked agentdev/groups or
   Publisher journals. Demonstrate absent identities created, compatible
   identities reused, collision and NSS/UID/GID/home failures, no privilege
   expansion, missing/wrong mount fail-closed, second run no-op, interruption
   and revalidation, compatible upgrade, downgrade/remove/purge retention,
   restore using safe paths, and no secret-bearing package state. Record
   memory peaks, swap/pressure, OOM status and elapsed time during install,
   package/build tests, one realistic work session and report transfer at the
   approved 4 GiB under separate authorization. Evaluate AP-WB host, guest,
   storage and pool-wide concurrency thresholds before admission. Unproven
   workload fit remains UNKNOWN.
2. **Harness maintenance and DEV-AUTH parity.** Depends on slice 1 for live
   admission. Provide the package-owned operator interface and test both
   install/verify/update/rollback/recover flows with independently released,
   reviewed assets and negative evidence. Verify both are present before
   admission, resolve the admitted executable for each harness, and prove
   upstream upgrades without replacing the Worker package. Require
   no auto-login, background updates or unapproved repairs. Exercise
   synthetic PATH shim and actual staged package inventory, same-entrypoint
   upgrade, wrong identity, retained rollback, inherited Git config,
   fixed issuer/gh restrictions and no alternate-harness fallback. Then
   prove official startup/resume and ordinary plus supported approved
   read-only commands in each exact interactive context. Resume #249
   diagnostics only under separate authorization and preserve its old
   worktree/evidence. After the failure is established and addressed,
   separately assign one small Mode A task per harness and confirm exact
   feature ref, App-attributed Draft, protected-ref policy and remote CI
   plus independent review. Roll out to rebuilt worker02 only under its
   own credential, profile and mount admission.
3. **Report preparation and one-command admission.** Depends on slice 1
   for deployment, can proceed independently of live GitHub write parity.
   Package no new roles. Verify existing ART bundles, repair stale runbook
   inventories prospectively, and implement only the missing minimal
   task-assignment/admin integration. Exercise task preview/prepare/activate/
   ready, exact host/project/task/baseline/root denial, wrong policy digest,
   collisions, root and launcher drift, legacy-plan shadowing and marker
   incompleteness. Prove normal declaration and one managed invocation,
   correct controlling-TTY approval and receipt, verified retrieval, replay
   and no-overwrite, checksum/size failures, multi-host mixed eligible
   configurations and ordinary read-only modes doing zero exports. Test an
   absent declaration, empty discovery, missing expected file, stale existing
   artifact, partial transfer and exact replay against an independently pinned
   expected identity/size/SHA256 and the verified local destination. Preserve
   the default empty-success behavior when there is no expected-result check.
   Rehearse lost receipts, wrong host key/peer and component rollback in
   disposable contexts. Negative tests must preserve unresolved state.
   Separately admit a worker01 synthetic live transfer from WSL, independently
   check effective rights and exact bytes/receipts, close its recovery evidence,
   then admit rebuilt worker02 and a mixed-host regression. Leave earlier
   unresolved cases untouched unless separately reviewed.

The authoritative workflow can incorporate these acceptance records as each
slice lands. The current audit performs no disposable installation,
harness authentication, live sandbox/approval or write experiments, live
artifact transport, VM work, or recovery. A controlled lifecycle fixture
cannot substitute for those later operator-admitted measurements.

## Decisions for the next implementation review

- Confirm the supervised profile interface name and the exact compatible
  pre-existing account rules and custody receipt. Retain the current
  `ap-publisher` exact custody contract unless a separately reviewed change
  is required by real host evidence.
- Confirm the package-owned interface, its independently verified backend
  delivery contract and the concrete approved versions for both harnesses. The existing
  optional Codex package pin and the reviewed Claude source lock stay valid
  only for their own scopes. A package version or reported binary name alone
  cannot establish provenance.
- Choose the minimal trusted operator handoff for fresh live policy and
  managed-state facts, and who applies the exact reviewed ART-09 candidate
  as part of assignment. Keep unresolved historic pending state and
  unsupported resolution cases as separate decisions. No auto-enrollment or
  new remote administration transport is required for the proposed path.
- Confirm follow-up live rehearsal scopes and maintain separate approval for
  DEV-AUTH, artifact transport, and deployment. Worker02 stays withdrawn
  until rebuilt and independently admitted. No change to #249, Standard
  Publisher deferral, native runtime and release gates.

[package]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/build_deb.py#L392-L451
[dispatcher]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/worker-provisioning/worker_cli.py#L12-L97
[provision]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/worker-provisioning/provision.py#L435-L610
[workspace]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_workspace.py#L19-L140
[remote]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_remote.py#L174-L283
[dev-auth-check]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/worker-provisioning/dev_auth.py#L93-L259
[dev-auth-mint]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/worker-provisioning/dev_auth.py#L288-L422
[dev-auth-launch]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/worker-provisioning/dev_auth.py#L424-L532
[preinst]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/worker-provisioning/dev_auth_preinst#L1-L32
[prerm]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/worker-provisioning/dev_auth_prerm#L1-L12
[lifecycle]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/debian/dev_auth_lifecycle.sh#L35-L162
[distribution]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/tools/artifact_distribution.py#L49-L95
[wrapper]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/tools/agent-platform-artifact-export#L10-L82
[artifact-operator]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_operator.py#L57-L200
[prepare]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_prepare.py#L217-L440
[pull]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_pull.py#L290-L427
[pull-ssh]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_pull.py#L151-L281
[retrieve]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_pull.py#L429-L509
[state]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_pending_state.py#L16-L81
[resolve]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_operator.py#L202-L313
[observe]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/control_plane_artifact_handoff.py#L224
[filesystem]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/supervised-worker-filesystem.md
[codex]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/provisioning/codex_upstream.py#L678-L800
[claude-verify]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/provisioning/claude_upstream.py#L382-L490
[claude]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/provisioning/claude_upstream.py#L762-L922
[claude-doc]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/claude-toolchain.md
[doctor]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/worker-provisioning/worker_doctor.py#L1458-L1571
[instructions]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/instruction_sources.py#L225-L267
[dev-auth-tests]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/tests/test_dev_auth.py#L319-L485
[workflow]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/supervised-multi-harness-workflow.md
[art09]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/artifact-task-preparation.md#L181-L213
[artifact-files]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_files.py#L101-L240
[art04]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/artifact-remote-export.md#L135-L151
[development]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/development.md
[review]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/solo-maintainer-policy.md
[package-inventory]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/packaging/build_deb.py#L559-L719
[p1-doc]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/worker-provisioning.md#L42-L53
[prepare-tests]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/tests/test_artifact_prepare.py#L118-L176
[pull-tests]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/tests/test_artifact_pending_pull.py#L183-L349
[claude-resolution]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/provisioning/claude_upstream.py#L575-L597
[pull-main]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/src/agent_platform/artifact_pull.py#L594-L651
[template-contract]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/worker-inventory-and-template.md#L176-L230
[template-capacity]: https://github.com/TechTradeExpress/Agent-Platform/blob/58e1cca7c9cd98303629ce9b3eba60d148aa9371/docs/worker-inventory-and-template.md#L277-L320
