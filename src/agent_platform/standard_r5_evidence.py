"""Offline evidence contract for the exact reviewed Standard R5 attempt."""

import re
from datetime import datetime

from . import worker_publish_artifact as art
from . import worker_publisher as pub

VERSION = 1
PHASE = "COMPLETE_RECONCILED"
CONTRACT = "standard-worker01"
ATTESTATION = "operator_authenticated_rest_graphql_and_org_audit"
OBSERVATION_LIMIT = 6 * 1024 * 1024
APPROVAL_LIMIT = 4096
AUDIT_LIMIT = 4096
RESULT_LIMIT = 4096
WINDOW = 300
R5 = {
    "job": "7d180cf84601106203f065f6f2436723",
    "job_sha256": "ce5cc1e7a9396ce0d1f8e41e752eba2f2791b92b09fe30a1e09a4c6913a71fb1",
    "candidate_sha256": (
        "40d7143ea4c6dc377cdc27d726c5ad5f660a3a795f8b6517706f8784011273c3"
    ),
    "result_sha256": (
        "f379e23c43fbc986d5b0fcbf85b31720f500fa7f558423793d0b0a151a0e9a57"
    ),
    "journal_sha256": (
        "42bb3c1c48d99695c3534abbf3b74df35f307485644cb32ff0e3fefc9dfd179c"
    ),
    "prefix_sha256": (
        "06852f0e415cd606ce2c41190f9d5a2725b3506435727b6ec81b6c5671f65ccf"
    ),
    "inventory_sha256": (
        "9f6d12e75018937a44d784565934f1fc4f9ea77be3a7336868280aa8f58724b5"
    ),
    "base": "b966e6a38c9705040cae8e53d071fe0e1acf5b92",
    "head": "34ad550435de06f771267f611ae5c6ec2f1cc90e",
    "tree": "1cda5a94b64c7facd868953a2f7c13e1b80f1971",
    "ref": "refs/heads/feature/issue-232-standard-publisher-pilot-r5",
    "repository": "TechTradeExpress/Agent-Platform",
    "repo_node": "R_kgDOVZjJPA",
    "repo_id": 1436076348,
    "org_id": 276109898,
    "issue": 232,
    "issue_id": 6812182996,
    "pr": 243,
    "pr_id": 5680094171,
    "app_id": 5748674,
    "installation_id": 181691110,
    "bot_id": 356363817,
    "bot_login": "tte-agent-worker01[bot]",
    "pr_created_at": "2026-12-06T20:30:32Z",
    "audit_occurred_at": "2026-12-06T20:30:33Z",
}
BINDINGS = {
    "job",
    "job_sha256",
    "candidate_sha256",
    "result_sha256",
    "journal_sha256",
    "prefix_sha256",
    "inventory_sha256",
    "head",
    "tree",
    "ref",
    "issue",
    "pr",
    "pr_id",
}
DIGESTS = {"audit_sha256", "observation_sha256"}


def same(value, expected):
    """Compare normalized typed JSON, keeping booleans distinct from integers."""
    return art.encoded(value) == art.encoded(expected)


def canonical(raw, limit):
    art.need(type(raw) is bytes and 0 < len(raw) <= limit)
    value = art.decode(raw)
    art.need(type(value) is dict and raw == art.encoded(value) + b"\n")
    return value


def bindings():
    return {key: R5[key] for key in BINDINGS}


def approved_fields():
    return bindings() | {"version": VERSION, "phase": PHASE, "attestation": ATTESTATION}


def approval_pins(raw, now):
    value = canonical(raw, APPROVAL_LIMIT)
    expected = approved_fields()
    art.need(
        set(value) == expected.keys() | DIGESTS | {"expires"}
        and same({key: value[key] for key in expected}, expected)
        and all(
            type(value[key]) is str and re.fullmatch(r"[a-f0-9]{64}", value[key])
            for key in DIGESTS
        )
        and type(value["expires"]) is int
        and now < value["expires"] <= now + WINDOW
    )
    return value


def verify_job(job):
    expected = {
        key: R5[key]
        for key in (
            "repository",
            "repo_node",
            "head",
            "tree",
            "base",
            "ref",
            "issue",
            "issue_id",
            "app_id",
            "installation_id",
            "bot_id",
            "bot_login",
        )
    }
    expected |= {
        "id": R5["job"],
        "owner_id": R5["org_id"],
        "app_owner_id": R5["org_id"],
        "artifact_sha256": R5["candidate_sha256"],
        "journal_sha256": R5["prefix_sha256"],
    }
    art.need(same({key: job[key] for key in expected}, expected))


def verify_audit(raw, job, observed_at):
    audit = canonical(raw, AUDIT_LIMIT)
    expected = {
        "action": "pull_request.create",
        "operation_type": "create",
        "timestamp": R5["audit_occurred_at"],
        "actor": R5["bot_login"],
        "actor_id": R5["bot_id"],
        "actor_is_bot": True,
        "programmatic_access_type": "GitHub App server-to-server token",
        "user_agent": "Agent-Platform-PUB-02",
        "pull_request_id": R5["pr_id"],
        "pull_request_number": R5["pr"],
        "repo_id": R5["repo_id"],
        "org_id": R5["org_id"],
    }
    art.need(same(audit, expected))
    created = int(datetime.fromisoformat(R5["pr_created_at"]).timestamp())
    occurred = int(datetime.fromisoformat(audit["timestamp"]).timestamp())
    art.need(
        job["expires"] - WINDOW <= created <= occurred < job["expires"] <= observed_at
    )
    art.need(occurred - created == 1)


def check_observation_window(value, pins, now):
    observed, valid = value.get("observed_at"), value.get("valid_until")
    art.need(
        type(observed) is int
        and type(valid) is int
        and 0 <= observed <= now < valid <= observed + WINDOW
        and pins["expires"] <= valid
    )


def remote_projection():
    return {
        "repository": {
            "id": R5["repo_id"],
            "name": R5["repository"],
            "node": R5["repo_node"],
            "owner_id": R5["org_id"],
            "default_branch": "main",
            "archived": False,
            "disabled": False,
        },
        "main": {"sha": R5["base"], "protected": True},
        "ref": {"name": R5["ref"], "sha": R5["head"], "type": "commit"},
        "pr": {
            "number": R5["pr"],
            "id": R5["pr_id"],
            "state": "open",
            "draft": True,
            "created_at": R5["pr_created_at"],
            "base": "main",
            "base_sha": R5["base"],
            "head": R5["ref"].removeprefix("refs/heads/"),
            "head_sha": R5["head"],
            "head_repo": R5["repo_id"],
            "base_repo": R5["repo_id"],
            "author": {"id": R5["bot_id"], "login": R5["bot_login"], "type": "Bot"},
            "body": f"Closes #{R5['issue']}\n",
            "performed_via_github_app": None,
        },
        "all_state_head_prs": {"numbers": [R5["pr"]], "complete": True, "link": None},
        "app": {
            "id": R5["app_id"],
            "owner_id": R5["org_id"],
            "slug": pub.WORKERS["worker01"][2],
            "permissions": pub.PERMISSIONS,
        },
        "installation": {
            "id": R5["installation_id"],
            "app_id": R5["app_id"],
            "owner_id": R5["org_id"],
            "repositories": [R5["repo_id"]],
            "permissions": pub.PERMISSIONS,
            "selection": "selected",
            "suspended": False,
        },
        "native": {
            "pr": {
                "number": R5["pr"],
                "id": R5["pr_id"],
                "has_next_page": False,
                "closing_issues": [{"number": R5["issue"], "id": R5["issue_id"]}],
            },
            "issue": {
                "number": R5["issue"],
                "id": R5["issue_id"],
                "state": "OPEN",
                "has_next_page": False,
                "closing_prs": [{"number": R5["pr"]}],
            },
        },
    }


def verify_observations(raw, pins, now):
    value = canonical(raw, OBSERVATION_LIMIT)
    expected = {
        "version": VERSION,
        "attestation": ATTESTATION,
        "binding": bindings(),
        "remote": remote_projection(),
    }
    art.need(
        set(value)
        == expected.keys() | {"observed_at", "valid_until", "commit", "graph"}
        and same({key: value[key] for key in expected}, expected)
    )
    check_observation_window(value, pins, now)
    return value
