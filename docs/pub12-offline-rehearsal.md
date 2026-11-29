# PUB-12 synthetic offline Recovery rehearsal

**SOURCE_ONLY. Actual exact-unit evidence is NOT_TESTED.** The future target
is disposable **rehearsal01, VMID 104**. VMID 103 preserves the PKG-21 failed
installation evidence. Keep both the preserved VM and worker01 outside this
procedure. Use the disconnected-VM path in [PUB-11](worker01-isolated-recovery-rehearsal.md)
and [PUB-09](worker01-recovery-host-rehearsal.md).

The harness is under `tools/`, outside both role packages. The fixture uses
canonical AP-WP/1, observation, pre-spend, role grant, and credential packet
formats. The compiled worker, Issue, App, ref and generation identifiers are
logical format pins. The graph, keys, observations and journal state are
fabricated. The IPv4 placeholder satisfies the structural verifier. The
offline wrapper does not open a transport. The synthetic flow never calls the
production frozen-v4 admission entrypoint, which continues to require its real
held evidence. Neither the staging code nor its successful synthetic outcome
supplies production authority.

## Independent gates before the commands

The operator separately approves the exact VM, clean image, candidate,
operator action and each launch. On the hypervisor, verify VMID 104, a
disconnected NIC and no host shares, forwarded agent or other host integration.
Retain a fresh snapshot and independently verify the boot ID, machine ID, DMI
UUID, and mount inventory against this VM. A hostname or a copied plan cannot
authenticate a hypervisor. The harness verifies PID 1 and rejects controller
namespaces that differ from PID 1, other interfaces, routes, or mount drift.
Independent hypervisor evidence and continued maintenance exclusion are required.
If a prerequisite is missing, **STOP**.

Use the separately approved clean-install acceptance under PKG-21. Current
candidate source pins are `7f92fef50cb3befebe8a9795951cc9d05001dd44` and tree
`7a5a3be2137327b619698843a5684bb264215015`, revision
`0.1.0-9~git7f92fef50cb3befebe8a9795951cc9d05001dd44`.
The operator supplies an independently reproduced and approved archive
digest. Record provenance and verify the installed package. On a review
system, compare the two archives' payload metadata and bytes for both exact
recovery units, wrappers, AppArmor profiles and all publisher runtime modules.
Compare against the deployed candidate's protected archive from PUB-11.
Account for the changed control preinst separately. Do not inspect or
modify worker01. Archive comparison and package installation are separate
steps. This tool installs nothing.

Establish independent role account provisioning, host access exclusion,
resource ceilings and AppArmor loading under separate approval. Use distinct
`ap-publisher` and `ap-publisher-signer` users and groups with no additional
groups, and the synthetic `agentdev` identity. Require AppArmor enforcing
the two exact profiles, cgroup v2, and kernel support/evidence for the
required BPF attachments. No service activation path may compete with the
operator. The process checks declarations and root-owned installed bytes.
Kernel attachment, DAC and profile behavior still require the evidence below.
Apply PUB-11 outer limits of 1 GiB memory, 96 tasks, one CPU, 4 GiB disk
including 32 MiB maximum journal budget, bounded storage I/O and ten minutes
per case. The existing job expires after 240 seconds. Rehearse offline
media steps in advance. No expiry extensions or automatic retries.

## Prepare custody and the plan

Use a separate offline custody machine and a fresh private ledger directory
outside the VM and its snapshot rollback boundary. Run custody operations
as its unprivileged owner. Use a verified checkout and trusted Python with
cryptography available. The same source module is invoked on the VM from a
root-owned reviewed checkout. For example, set `PUB12_SOURCE` to the exact
verified checkout on each system, then define:

```sh
pub12() {
  env -i PATH=/usr/bin:/bin /usr/bin/python3 -IB -c '
import sys
root = sys.argv.pop(1)
sys.path[:0] = [root, root + "/src"]
from tools.pub12_rehearsal import main
raise SystemExit(main())
' "$PUB12_SOURCE" "$@"
}
```

Use only an operator console session without real credential stores, mounted
secrets, history or forwarded agents. Import and ordinary invocation neither
probe the host nor create files. `pub12` and `pub12 dry-run` return
SOURCE_ONLY/STOP.

After the independent case approval, run
`pub12 custody-init "$case_directory" "$case_id"` on custody. The case ID is
an operator-created random 64-character lowercase hex value. The directory
must be new, under an existing non-writable-by-others root or operator
ancestor chain. The command generates independent Ed25519 keys and an
exclusive custody marker. Do not transfer `*.key`, ledger files or any
private material. Transfer only public pins and approved protocol files
using the disconnected-console procedure below. Retain the public SHA256
pins independently. Keep the approved mount inventory and role environment
unchanged throughout the case.

On the VM prepare the root-owned `0700` directory `/root/pub12-209`
with exactly these singly linked root:root `0600` files:

- `candidate.deb` is the exact approved nonsecret archive.
- `approval.pub` and `observer.pub` are the synthetic custody public keys.
- `plan.json` is canonical JSON generated with the existing
  `worker_publish_artifact.encoded`. Obtain the exact approved SHA256 over
  its bytes independently and give it directly to the operator. Do not
  derive approval from a disk file supplied by the fixture.

The plan has these exact fields:

| Field | Value |
| --- | --- |
| `case`, `target`, `vmid` | The custody case string, `rehearsal01`, integer `104` |
| `boot`, `machine`, `dmi` | Exact lines from `/proc/sys/kernel/random/boot_id`, `/etc/machine-id`, and `/sys/class/dmi/id/product_uuid`, without line endings |
| `mounts_sha256` | SHA256 of the exact approved `/proc/1/mountinfo` bytes |
| `candidate_sha256`, `package_version` | Independently approved archive hash and exact version above |
| `keys` | Object with `approval` and `observer` SHA256 public-key pins |
| `payload` | SHA256 mapping for the exact absolute paths in `tools.pub12_rehearsal.PAYLOAD`, derived independently from the approved archive's data manifest |
| `review` | Object with independent nonsecret evidence digests for `hypervisor`, `clean_install`, `maintenance`, `resources`, and `kernel` |
| `expires` | UTC epoch integer, within ten minutes |

For payload approval, read the verified archive's
`./usr/share/doc/agent-platform-worker/manifest.json` from its data tar
and select each exact path in `PAYLOAD` using that manifest's `files` array
and `sha256` field. Independently check the selected entries against the
actual tar bytes and expected owner/mode/type. Verify the protected file's
digest before reading it. Review digests are references to separately
retained evidence and are not proof by themselves. The local process checks
the exact policy files and unit values it can observe, but cannot prove
hypervisor identity, profile confinement, or external custody continuously.

## Disconnected-console transfer and plan preparation

Use the independently authenticated local console for VMID 104 and a
separate offline custody console. Disable recording, transcripts, shell
tracing and persistent clipboard history. Use only a reviewed local keyboard
or paste path into the authenticated hypervisor console, with no guest agent,
NIC, shared mount or forwarded credentials. Frames are ephemeral protocol
material. They never carry private keys, credentials or raw JWTs. Keep them
out of evidence, logs, the repository and outbox.

On custody create the reviewed JSON draft from the plan table with an
approved epoch window and exact archive/payload pins. Canonicalize it under
the fresh custody directory before approving its exact SHA256:

```sh
(
  umask 077
  set -C
  env -i PATH=/usr/bin:/bin /usr/bin/python3 -IB -c '
import sys
import time
root, draft = sys.argv[1:]
sys.path[:0] = [root, root + "/src"]
from tools import pub12_rehearsal as p
with open(draft, "rb") as source:
    raw = source.read(p.LIMIT + 1)
p.art.need(len(raw) <= p.LIMIT)
plan = p.art.decode(raw)
p.plan_check(plan, int(time.time()))
sys.stdout.buffer.write(p.art.encoded(plan))
' "$PUB12_SOURCE" "$reviewed_draft" > "$case_directory/plan.json"
)
sha256sum -- "$case_directory/plan.json"
```

Independently review the canonical bytes and provide the approved hash to the
VM operator. Prepare the root-owned private VM directory and copy the approved
candidate from independently verified read-only bootstrap media. Check the
candidate SHA256 after the copy. Disconnect the media before recording the
approved mount inventory and before the case. No case transfer uses media.

Use the same independently communicated expected digest at both ends. For
the plan, use its approved digest for receipt, preflight and execute:

```sh
# On custody
pub12 console-send "$case_directory" plan.json --sha256 "$approved_plan_sha256"
# On VMID 104
pub12 console-receive /root/pub12-209 plan.json --sha256 "$approved_plan_sha256"
```

Repeat for `approval.pub` and `observer.pub` with their independent pins.
Start the receiver only when the complete sender frame is ready. Paste from
the literal `PUB12/1` line through the final dot line, including its newline.
Each receive is bounded to 15 seconds, 45,000 wire bytes, canonical Base64
using 256-column lines, and 32,768 decoded bytes. The receiver verifies SHA256
before the create-only private write, fsyncs the file and directory and
verifies readback. Unexpected leaves, incomplete or late input, digest
mismatch and present destination files mean **STOP**, without replay.

Prepare both consoles and dry-rehearse all six transfers using fabricated
frames before entering execute. If the approved local console route cannot
reliably deliver every whole frame within the bounds, **STOP**. The existing
240 seconds include the confirmations, three exchanges and both unit
completions. Target the observation response by 75 seconds, Signer completion
by 140 seconds and Publisher response by 220 seconds. Stop earlier if the
next step cannot fit. These checkpoints confer no extension or retry.

## One positive case

1. With an approved root console, run
   `pub12 preflight --plan-sha256 "$approved_plan_sha256"`. This is read-only.
   A preflight success does not activate or approve either unit. Require
   both exact roles loaded and idle, no earlier execution, no drop-ins or
   aliases, and no live unit. Reject path, credential, journal, lock, profile
   or mount ambiguity. Inspect the results of the external resource and
   kernel reviews before proceeding.
2. Under separate launch/staging authorization run
   `pub12 execute --plan-sha256 "$approved_plan_sha256"` in the foreground.
   The first confirmation is required before writes. The controller
   uses an exclusive invocation marker, creates the two empty journals
   and synthetic App key, stages the verified candidate with both exact
   read ACLs, and pins its actual device and inode. No role key or grant
   overwrites an existing file. The controller releases no workspace
   contents to a remote peer.
3. For each displayed phase, in order `observe`, `signer`, `publisher`,
   compute the VM request's digest with
   `sha256sum -- "/root/pub12-209/$phase.request"`.
   Send with
   `pub12 console-send /root/pub12-209 "$phase.request" --sha256 "$request_sha256"`.
   On custody receive with
   `pub12 console-receive "$case_directory" "$phase.request" --sha256 "$request_sha256"`.
   Independently inspect the exact received bytes, case, phase, artifact
   identity and custody scope in the offline custody environment. Approve
   those exact bytes with
   `pub12 custody-respond "$case_directory" "$phase" --request-sha256 "$approved_request_sha256"`.
   Both hashes must describe the same bytes. Under custody lock the responder
   reads, verifies and rechecks the approved bytes. It retains the approval
   digest before pre-spend or signature issuance. Later phases also verify
   the retained observation request. Every ambiguous operation is STOP.

   On custody compute the response digest with
   `sha256sum -- "$case_directory/$phase.response"`. Send with
   `pub12 console-send "$case_directory" "$phase.response" --sha256 "$response_sha256"`.
   Receive on the VM with
   `pub12 console-receive /root/pub12-209 "$phase.response" --sha256 "$response_sha256"`.
   Communicate the digest separately. Enter `response <response_sha256>`
   at the foreground controller, which rechecks the exact bytes and then
   verifies the signed protocol. Retain the ledger outside rollback. Never
   retry a request or expose protocol exchange material in evidence.
4. In a second approved operator console, execute only the exact
   `/usr/bin/systemctl start ...` command displayed for the current phase.
   The harness never runs a start command. Keep its foreground process
   and POSIX liveness lock alive. Start Signer first. The controller checks
   the exact observed successful exit, same journal identity and durable
   terminal Signer handoff before building the Publisher grant. Then run
   the displayed offline Publisher only. The console verifies the exact
   two-record Publisher journal and positive message. Arrange an independent
   observer before starting Publisher. During the exact execution the observer
   can read PID 1's invocation property in a separate approved console with
   `timeout 3 /usr/bin/systemctl show --value --property=InvocationID ap-worker-publisher-recovery.service`.
   Record its association with this exact start, boot and unit. The harness
   uses the ID directly if PID 1 retains it after completion. Otherwise only
   the independently captured ID may be entered as `invocation <id>`.
   A journal message alone does not establish the invocation. Missing or
   ambiguous ID means STOP. The journal message must match the invocation,
   unit, boot and monotonic start boundary. Confirm separately observed zero
   peer events. The expected result is `HANDOFF_VERIFIED` with
   `publication=DISABLED`. Quiescence and results are checked before releasing
   the lock. A delayed button press supplies no authority to start a role.
5. Preserve the bounded redacted evidence on custody. On interruption,
   ambiguity, deadline or any failed check, stop dispatch and preserve all
   fixture state for reconciliation. A timed-out controller does not
   promise PID 1 had no effect. No automatic cleanup, repair, signal,
   retry, snapshot restore or resource changes are in the harness. Before
   separately approved cleanup, verify all actual PIDs and jobs have exited
   and use the ownership-scoped PUB-11 procedure. Do not reset the custody
   ledger. Use a fresh image and a separate external case directory for
   each independently approved case.

## Evidence and negative cases

| Boundary | Evidence the independent operator must retain |
| --- | --- |
| Exact units | Approved package and role payload pins, effective PID 1 properties, invocation IDs, process identities, cgroup membership and absence of drop-ins or replacement commands. Record before and after. |
| PID 1 credentials and DAC | While the original invocation exists record only ownership, mount flags, per-role ACLs with `getfacl -p`, and accessible leaf names. Assert the Signer alone gets the synthetic key copy, no role reads the source, no cross-role access, and neither role reads frozen-path sentinels. Never read or hash credentials for evidence. |
| AppArmor and networking | Capture exact enforced process label, scoped denial records and actual `bpftool cgroup tree /sys/fs/cgroup effective` attachments for the original invocation, along with the VM disconnection and zero-peer observation. Network syscall denial alone does not attribute enforcement to cgroup BPF. Use independently reviewed negative probes as approved. |
| Durable state | Record redacted phases only, claimed and consumed cases, confirmed successful file/directory durability boundaries, stopped controller and no replay. Keep synthetic key, JWT, handoff and key-derived hashes out of evidence, logs, repo and outbox. |
| Scope and retirement | Record resource ceilings, timestamps, post-run quiescence, external ledger retention, image and cleanup disposition. Preserve unrelated historical paths. |

Tests use the canonical verifiers and call the two role functions with
adapted path, credential, liveness and confinement boundaries. They check
missing/invalid ACL, altered grants/artifact identity and signer handoff,
expiry, duplicate state, controller loss before claim, after Signer UNKNOWN,
and after Signer COMPLETE, along with an injected journal fsync failure.
These are simulated control-path cases, not real DAC or AppArmor denials,
and a failed fsync return does not establish power-loss durability.
The offline Publisher records only CLAIM and HANDOFF_VERIFIED. Its local
ambiguous persistence is not a remote UNKNOWN operation.

If exact-service negatives cannot be captured without altering an invocation,
record them as NOT_TESTED. Any adapted probe must be named as such. The harness
accepts only one approved positive VM flow. Fault cases beyond source simulation
need their own separately reviewed, fresh disposable setup and authority.
Do not perform power-loss experiments. PUB-10 live units, peer, CA and traffic
are outside this procedure. #183, #168, #73, #169 and #108 remain gated.
