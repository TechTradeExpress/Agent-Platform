"""Standalone STD-04 Phase B.2 laboratory preparation."""

import argparse
import json
import os
import re
import signal
import stat
import time
from pathlib import Path

import std04_lifecycle as rp

MODE = "STD-04 Phase B.2"
PREVIOUS_LABEL = "std048021db2643e9"
SEED_BLOB = "24205e14d9a7ba84944b4e923cb1c2aae077925c"
TARGET = "52ee95a63b545b4de67a44015d81d13fd5ff7e90"
HISTORY = {
    "label": PREVIOUS_LABEL,
    "plan_sha256": "6e2d6f27aa698b443d4e57157f0228ca43251367a424f6a8e287887d56cf0c3f",
    "archive_sha256": (
        "8d0d2bf97b67ef109d5431e71303ccf80b54c87655472d1dd7473b9fab5a9885"
    ),
    "report_sha256": "2694d1eeeb3b975398493949f9853c7962dd41deff3cf6e24d6ab7c5c3eb9337",
    "creation": {
        "method": "POST",
        "route": rp.ROOT + "/git/trees",
        "trial": "B",
        "status": 201,
        "expected_sha": TARGET,
        "returned_sha": TARGET,
        "payload_sha256": (
            "bdb6754743b8e097e7bdfe17b3fc64615ce3e9700dce9f64aa346c310768a5c2"
        ),
        "response_sha256": (
            "4e4382bc23bd7f965d1d440304a3f849ee128614717b532acb62eadfb9361ff1"
        ),
        "github_request_id": "EA0F:25AF9F:19BB4327:2516215B:6B15780E",
    },
}
CAPS = dict(read=48, object=1, mint=1, ref=0, draft=0, revoke=1)
BASELINE = (0, 2)
AFTER = (0, 2, 10)


def checked_target(target):
    rp.need(
        target.sha == TARGET
        and len(target.content) == 128
        and rp.digest(rp.encode(target.payload))
        == HISTORY["creation"]["payload_sha256"],
        "historical_tree_mismatch",
    )
    return target


def pinned_target():
    control = rp.tree([rp.entry("README.md", "100644", SEED_BLOB)])
    rp.need(control.sha == rp.SEED_TREE, "seed_identity_mismatch")
    target, _ = rp.variant_trees(control, SEED_BLOB, PREVIOUS_LABEL)
    return checked_target(target)


def reconstruct(seed):
    controls, trials = rp.graph(seed, PREVIOUS_LABEL, live=True)
    rp.need(
        controls[0].sha == SEED_BLOB and len(controls[1].content) == 1,
        "historical_tree_mismatch",
    )
    return checked_target(trials["B"][0])


def verify_history(report_path, marker_path):
    with open(report_path, "rb") as stream:
        raw = stream.read(rp.LIMIT + 1)
    rp.need(
        len(raw) <= rp.LIMIT and rp.digest(raw) == HISTORY["report_sha256"],
        "historical_report_digest_mismatch",
    )
    report = rp.strict_json(raw)
    rp.need(
        rp.matches(
            report,
            {
                "label": PREVIOUS_LABEL,
                "plan_sha256": HISTORY["plan_sha256"],
                "repository": rp.REPOSITORY,
                "revocation": "confirmed",
                "final_main": "verified",
                "budget": dict(read=96, object=4, mint=1, ref=0, draft=0, revoke=1),
            },
        )
        and rp.matches(report.get("trials"), {"B": "persistent_404"})
        and isinstance(report.get("events"), list)
        and sum(rp.matches(event, HISTORY["creation"]) for event in report["events"])
        == 1,
        "historical_report_content_mismatch",
    )
    with os.fdopen(
        os.open(marker_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as stream:
        rp.need(
            stat.S_ISREG((marker := os.fstat(stream.fileno())).st_mode)
            and marker.st_uid == os.getuid()
            and marker.st_nlink == 1
            and stat.S_IMODE(marker.st_mode) == 0o600
            and re.fullmatch(rb"[0-9a-f]{64}\n", stream.read(66)),
            "historical_label_consumption_unverified",
        )


def plan(label, *, target=None):
    rp.needs_label(label)
    rp.need(label != PREVIOUS_LABEL, "historical_label_reuse")
    target = pinned_target() if target is None else target
    obj = rp.commit(target.sha, rp.SEED, label)
    ref_route, pulls = rp.inventory_routes(label)
    control_routes = [
        rp.ROOT,
        rp.ROOT + "/branches/main",
        rp.ROOT + "/git/commits/" + rp.SEED,
        rp.ROOT + "/git/blobs/" + SEED_BLOB,
        rp.ROOT + "/git/trees/" + rp.SEED_TREE,
    ]
    return {
        "version": rp.VERSION,
        "experiment": MODE,
        "label": label,
        "repository": rp.REPOSITORY,
        "owner": rp.OWNER,
        "app": rp.APP,
        "app_slug": rp.SLUG,
        "installation": rp.INSTALLATION,
        "permissions": rp.PERMISSIONS,
        "controls": rp.CONTROLS,
        "api_version": rp.API,
        "seed_commit": rp.SEED,
        "seed_tree": rp.SEED_TREE,
        "seed_blob": SEED_BLOB,
        "historical": HISTORY,
        "target_tree_entries": target.content,
        "commit": {
            "sha": obj.sha,
            "payload": obj.payload,
            "payload_sha256": rp.digest(rp.encode(obj.payload)),
        },
        "channels": rp.CHANNELS,
        "baseline_offsets_seconds": BASELINE,
        "post_commit_offsets_seconds": AFTER,
        "allowed_mutations": [
            ["POST", rp.MINT],
            ["POST", obj.collection],
            ["DELETE", rp.REVOKE],
        ],
        "read_sequence": {
            "preflight": [
                ["app", "/app"],
                ["app", rp.AUTH],
                ["observer", "/user"],
                *[["observer", route] for route in control_routes],
                ["writer", "/installation/repositories"],
                *[["writer", route] for route in control_routes],
                *[["writer ordinary", route] for route in control_routes[-2:]],
                ["observer", ref_route],
                ["observer", pulls],
            ],
            "baseline_tree": target.route,
            "baseline_controls": control_routes[-2:],
            "commit_probe_and_readback": obj.route,
            "post_commit_tree": target.route,
            "final_observer": [rp.ROOT + "/branches/main", ref_route, pulls],
        },
        "read_only_inventory": [ref_route, pulls],
        "budget": CAPS,
        "exchange_seconds": 5,
        "session_seconds": 300,
    }


class Budget(rp.Budget):
    def __init__(self, clock=time.monotonic):
        super().__init__(clock)
        self.end = self.start + 300
        self.cleaning = False

    def remaining(self, category):
        return self.end - self.clock() - (0 if self.cleaning else 20)

    def exchange(self, category):
        maximum = CAPS[category] - (
            3 if category == "read" and not self.cleaning else 0
        )
        rp.need(self.counts[category] < maximum, "request_budget_exhausted")
        return super().exchange(category)


class Session(rp.Session):
    def __init__(
        self,
        wire,
        seed,
        label,
        evidence,
        *,
        budget=None,
        sleep=time.sleep,
        journal=None,
    ):
        target = reconstruct(seed)
        manifest = plan(label, target=target)
        super().__init__(
            wire,
            seed,
            label,
            evidence,
            budget=budget or Budget(),
            sleep=sleep,
            journal=journal,
        )
        self.target = target
        self.head = rp.commit(target.sha, rp.SEED, label)
        self.routes["GET"] -= {
            obj.route for group in self.trials.values() for obj in group
        }
        self.trials = {}
        self.routes["GET"].update((target.route, self.head.route))
        self.routes["POST"] = {rp.MINT, self.head.collection}
        self.report.update(
            experiment=MODE,
            plan_sha256=rp.digest(rp.encode(manifest)),
            historical_report_sha256=HISTORY["report_sha256"],
            target_tree=target.sha,
            expected_commit=self.head.sha,
            outcome="CONTROL_FAILURE",
        )

    def request(self, method, route, actor, **kwargs):
        if method == "POST" and route == self.head.collection:
            rp.need(
                self.stage == "commit_create"
                and kwargs.get("obj") is self.head
                and kwargs.get("payload") == self.head.payload,
                "commit_mutation_denied",
            )
        return super().request(method, route, actor, **kwargs)

    def observe_round(self, obj, start, offset):
        while (delay := start + offset - self.budget.clock()) > 0:
            rp.need(not self.interrupted, "interrupted")
            rp.need(delay < self.budget.remaining("read"), "deadline_exhausted")
            self.sleep(min(delay, 1))
        return [self.observe(obj, channel) for channel in rp.CHANNELS]

    def experiment(self):
        self.preflight()
        self.stage = "tree_baseline"
        start = self.budget.clock()
        for offset in BASELINE:
            if 200 in self.observe_round(self.target, start, offset):
                self.report["outcome"] = "BASELINE_CHANGED_TREE_READABLE"
                return
            if offset == 0:
                start = self.budget.clock()
        self.stage = "baseline_controls"
        for channel in rp.CHANNELS:
            for control in self.controls:
                rp.need(self.observe(control, channel) == 200, "lost_seed_read_control")
        self.stage = "commit_collision"
        rp.need(
            self.observe_round(self.head, self.budget.clock(), 0)
            == [404] * len(rp.CHANNELS),
            "preexisting_exact",
        )
        self.stage = "commit_create"
        self.request(
            "POST",
            self.head.collection,
            "writer",
            statuses=(201,),
            obj=self.head,
            payload=self.head.payload,
        )
        self.stage = "commit_readback"
        rp.need(
            self.observe_round(self.head, self.budget.clock(), 0)
            == [200] * len(rp.CHANNELS),
            "commit_readback_404",
        )
        self.report["commit_verified"] = True
        self.stage = "tree_after_commit"
        results = [self.observe_round(self.target, self.budget.clock(), 0)]
        start = self.budget.clock()
        results.extend(
            self.observe_round(self.target, start, offset) for offset in AFTER[1:]
        )
        self.report["outcome"] = (
            "COMMIT_VERIFIED_TREE_READABLE"
            if any(200 in row for row in results)
            else "COMMIT_VERIFIED_TREE_PERSISTENT_404"
        )

    def classify(self, reason):
        event = self.report["events"][-1] if self.report["events"] else {}
        if (
            self.stage
            in {
                "tree_baseline",
                "commit_collision",
                "commit_readback",
                "tree_after_commit",
            }
            and event.get("exact_content") is False
            or reason == "creation_sha_mismatch"
            and event.get("returned_sha")
        ):
            return "CONTENT_MISMATCH"
        if self.stage == "commit_create" and event.get("attempted"):
            if reason == "unexpected_status" and event.get("status") in {
                400,
                401,
                403,
                404,
                409,
                422,
            }:
                return "COMMIT_CREATE_REJECTED"
            return "COMMIT_CREATE_UNKNOWN"
        if self.stage == "commit_readback":
            return "COMMIT_READBACK_UNVERIFIED"
        return "CONTROL_FAILURE"

    def run(self, jwt, observer):
        self.secrets = {"app": jwt, "observer": observer}
        try:
            self.checkpoint({"record": "session_start", **self.report})
            self.experiment()
        except (Exception, KeyboardInterrupt) as error:
            reason = rp.failure_reason(error)
            self.report["outcome"] = self.classify(reason)
            self.record_stop(reason)
        finally:
            self.cleanup()
        return self.report

    def cleanup(self):
        self.checkpoint(
            {"record": "experiment_outcome", "outcome": self.report["outcome"]}
        )
        self.budget.cleaning = True
        self.stage = "revoke"
        cleanup_failure = None
        try:
            if "writer" in self.secrets:
                self.report["revocation"] = "uncertain"
                self.request("DELETE", rp.REVOKE, "writer", statuses=(204,))
                self.report["revocation"] = "confirmed"
            elif self.mint_started:
                self.report["revocation"] = "uncertain_no_token"
                cleanup_failure = "no_safe_writer_token"
        except (Exception, KeyboardInterrupt) as error:
            cleanup_failure = rp.failure_reason(error)
        self.checkpoint(
            {"record": "cleanup_outcome", "revocation": self.report["revocation"]}
        )
        try:
            # Observer reads are safe after a mutation-path failure, including
            # after an interrupt. A fresh signal can still stop these reads.
            interrupted = self.interrupted
            self.interrupted = False
            self.stage = "final_main"
            self.main("observer")
            self.report["final_main"] = "verified"
            self.stage = "final_inventory"
            self.absent_inventory("observer")
            self.report["final_inventory"] = "absent"
            if interrupted:
                self.failure("interrupted")
        except (Exception, KeyboardInterrupt) as error:
            cleanup_failure = cleanup_failure or rp.failure_reason(error)
            self.report[self.stage] = "uncertain"
        finally:
            self.secrets.clear()
        if cleanup_failure or self.interrupted or "evidence_failure" in self.report:
            self.report["experiment_outcome"] = self.report["outcome"]
            self.report["outcome"] = "CLEANUP_UNCERTAIN"
            self.report["cleanup_failure"] = cleanup_failure or (
                "interrupted" if self.interrupted else "journal_write_failed"
            )
            self.failure(self.report["cleanup_failure"])
        self.report["budget"] = dict(self.budget.counts)
        self.report["elapsed_seconds"] = round(
            self.budget.clock() - self.budget.start, 3
        )
        self.checkpoint(
            {
                "record": "session_end",
                **{k: v for k, v in self.report.items() if k != "events"},
            }
        )
        if "evidence_failure" in self.report:
            self.failure("journal_write_failed")


def approval_peer(approval, evidence, manifest):
    rp.need(
        rp.matches(approval, {"experiment": MODE, "ref": False, "draft": False}),
        "phase_b2_approval_required",
    )
    return rp.checked_approval(approval, evidence, manifest, int(time.time()))


def summary(report):
    return f"Phase B.2 outcome: {report['outcome']}\n" + rp.summary(report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("dry-run", "live"))
    parser.add_argument("--label", required=True)
    for name in (
        "seed",
        "historical-report",
        "approval",
        "operator-evidence",
        "evidence-dir",
        "writer-jwt",
        "observer-token",
    ):
        parser.add_argument("--" + name, type=Path)
    args = parser.parse_args()
    try:
        manifest = plan(args.label)
        if args.seed:
            reconstruct(rp.load(args.seed))
        if args.mode == "dry-run":
            print(
                json.dumps(
                    {"plan_sha256": rp.digest(rp.encode(manifest)), "plan": manifest},
                    indent=2,
                )
            )
            return 0
        rp.need(
            all(
                (
                    args.seed,
                    args.historical_report,
                    args.approval,
                    args.operator_evidence,
                    args.evidence_dir,
                    args.writer_jwt,
                    args.observer_token,
                )
            ),
            "live_inputs_required",
        )
        seed = rp.load(args.seed)
        reconstruct(seed)
        evidence, approval = rp.load(args.operator_evidence), rp.load(args.approval)
        peer = approval_peer(approval, evidence, manifest)
        directory = Path.home() / ".std04-lab"
        verify_history(args.historical_report, directory / ("spent-" + PREVIOUS_LABEL))
        jwt = rp.credential(args.writer_jwt, "writer.jwt")
        observer = rp.credential(args.observer_token, "observer.token")
        rp.need(
            jwt != observer and jwt.count(".") == 2, "authentication_context_mismatch"
        )
        args.evidence_dir.mkdir(mode=0o700)
        with (
            rp.exclusive(args.evidence_dir / "report.json") as report_file,
            rp.exclusive(args.evidence_dir / "summary.txt") as summary_file,
            rp.exclusive(args.evidence_dir / "progress.jsonl") as journal,
        ):
            with rp.exclusive(directory / ("spent-" + args.label)) as spent:
                rp.preserve(spent, (rp.digest(rp.encode(approval)) + "\n").encode())
            for path in (directory, args.evidence_dir, args.evidence_dir.parent):
                rp.sync_directory(path)
            approval_peer(approval, evidence, manifest)
            session = Session(
                rp.HTTPS(peer), seed, args.label, evidence, journal=journal
            )
            signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
            previous = {sig: signal.signal(sig, session.interrupt) for sig in signals}
            try:
                report = session.run(jwt, observer)
                rp.preserve(report_file, rp.encode(report) + b"\n")
                rp.preserve(summary_file, summary(report).encode())
            finally:
                for sig, handler in previous.items():
                    signal.signal(sig, handler)
        print(summary(report), end="")
        return int(report["failure"] is not None)
    except rp.Stop as error:
        parser.exit(2, f"STD-04 Phase B.2 stopped: {error.code}\n")
    except (OSError, ValueError, RecursionError):
        parser.exit(2, "STD-04 Phase B.2 stopped: local input or evidence I/O failed\n")


if __name__ == "__main__":
    raise SystemExit(main())
