"""PUB-02 operator-only one-shot publisher. Not an Agent Platform runtime adapter."""

import argparse
import base64
import os
import pwd
import re
import time
from contextlib import contextmanager
from enum import StrEnum
from pathlib import Path
from urllib.parse import quote

from . import worker_publish_artifact as art
from .worker_publish_io import (
    HTTPS,
    ExchangeFailure,
    FailureReason,
    Journal,
    credential_path,
    read_file,
)

HOMELAB = "homelab-supervised"
JOB_PATH = "/etc/ap-publisher/job.json"
HOMELAB_ARTIFACT = "/etc/ap-publisher/homelab-candidate.json"
HOMELAB_STATUS = {"contract": HOMELAB, "external_rollback_protection": "NOT_PROVIDED"}

REPOSITORY = "TechTradeExpress/Agent-Platform"
REPO_ID = 1436076348
WORKERS = {
    "worker01": (5748674, 181691110, "tte-agent-worker01"),
    "worker02": (5748675, 181691061, "tte-agent-worker02"),
}
ROOT = "/repos/" + REPOSITORY
PERMISSIONS = {"contents": "write", "pull_requests": "write", "metadata": "read"}
CAS = (
    "mutation($repository:ID!,$updates:[RefUpdate!]!){updateRefs(input:"
    "{repositoryId:$repository,refUpdates:$updates}){clientMutationId}}"
)
LINKS = (
    "query($owner:String!,$name:String!,$pr:Int!){repository(owner:$owner,name:$name)"
    "{pullRequest(number:$pr){closingIssuesReferences(first:2)"
    "{nodes{fullDatabaseId number} pageInfo{hasNextPage}}}}}"
)
INVENTORY = (
    "query($owner:String!,$name:String!,$issue:Int!){repository(owner:$owner,name:$name)"
    "{issue(number:$issue){fullDatabaseId number state "
    "closedByPullRequestsReferences(first:2,includeClosedPrs:true)"
    "{nodes{number} pageInfo{hasNextPage}}}}}"
)


def head_pulls(job):
    """Bounded all-state listing of PRs whose head is exactly this feature branch.

    The former whole-repository listing grew with every PR (75 PRs were
    1,859,724 bytes on 2026-11-17, close to the 2 MiB response cap) and blocked
    at 100. Closing-Issue claims are checked by the native INVENTORY query.
    """
    return ROOT + f"/pulls?state=all&head=TechTradeExpress:{job['ref'][11:]}&per_page=2"


def database_id(value):
    art.need(type(value) in (int, str))
    if type(value) is str:
        art.need(re.fullmatch(r"[1-9][0-9]{0,18}", value))
    number = int(value)
    art.need(0 < number < 2**63)
    return number


JOB_KEYS = {
    "version",
    "repo_node",
    "id",
    "worker",
    "app_id",
    "installation_id",
    "app_slug",
    "bot_id",
    "bot_login",
    "owner_id",
    "app_owner_id",
    "issue",
    "issue_id",
    "ref",
    "base",
    "old",
    "head",
    "tree",
    "parent",
    "operation",
    "pr",
    "artifact_sha256",
    "expires",
    "publisher_uid",
    "publisher_gid",
    "signer_uid",
    "signer_gid",
    "worker_uid",
    "github_ipv4",
    "peer_cert_sha256",
    "journal_sha256",
    "signer_journal_sha256",
    "approval",
    "gates",
}


HOMELAB_KEYS = JOB_KEYS - {"gates", "approval", "peer_cert_sha256"} | {"contract"}


def homelab(job):
    return job.get("contract") == HOMELAB


def transport(job, *, before_request=None):
    if before_request is not None:
        art.need(homelab(job))
        return HTTPS.homelab(job["github_ipv4"], before_request=before_request)
    if homelab(job):
        return HTTPS.homelab(job["github_ipv4"])
    return HTTPS(job["github_ipv4"], job["peer_cert_sha256"])


def validate_job(job, now):
    art.need(type(job) is dict and job.get("version") == art.VERSION)
    local = homelab(job)
    art.need(set(job) == (HOMELAB_KEYS if local else JOB_KEYS))
    art.need(
        type(job["repo_node"]) is str
        and re.fullmatch(r"[A-Za-z0-9_=-]{1,128}", job["repo_node"])
    )
    art.need(job["worker"] in WORKERS)
    art.need(
        (job["app_id"], job["installation_id"], job["app_slug"])
        == WORKERS[job["worker"]]
    )
    art.need(type(job["id"]) is str and re.fullmatch("[a-f0-9]{32}", job["id"]))
    for k in (
        "app_id",
        "installation_id",
        "bot_id",
        "owner_id",
        "app_owner_id",
        "issue",
        "issue_id",
        "publisher_uid",
        "publisher_gid",
        "signer_uid",
        "signer_gid",
        "worker_uid",
    ):
        art.need(type(job[k]) is int and 0 < job[k] < 2**63)
    art.need(len({job[k] for k in ("publisher_uid", "signer_uid", "worker_uid")}) == 3)
    art.need(job["publisher_gid"] != job["signer_gid"])
    for k in ("base", "head", "tree", "parent"):
        art.need(art.sha(job[k]))
    for k in (
        "artifact_sha256",
        "journal_sha256",
        "signer_journal_sha256",
        *(() if local else ("peer_cert_sha256", "approval")),
    ):
        art.need(type(job[k]) is str and re.fullmatch("[a-f0-9]{64}", job[k]))
    art.need(type(job["expires"]) is int and now < job["expires"] <= now + 300)
    art.need(type(job["ref"]) is str and len(job["ref"]) <= 200)
    art.need(
        re.fullmatch(
            rf"refs/heads/feature/issue-{job['issue']}-[a-z0-9]+(?:-[a-z0-9]+)*",
            job["ref"],
        )
    )
    art.need(
        type(job["app_slug"]) is str
        and re.fullmatch("[a-z0-9-]{1,100}", job["app_slug"])
    )
    art.need(
        type(job["bot_login"]) is str
        and len(job["bot_login"]) <= 100
        and re.fullmatch(r"[a-zA-Z0-9-]+\[bot\]", job["bot_login"])
    )
    if job["operation"] == "create":
        art.need(
            job["old"] == "ABSENT"
            and job["pr"] is None
            and job["parent"] == job["base"]
        )
    else:
        art.need(job["operation"] == "update" and art.sha(job["old"]))
        art.need(
            job["parent"] == job["old"]
            and type(job["pr"]) is int
            and 0 < job["pr"] < 2**31
        )
    if local:
        art.need(
            job["worker"] == "worker01"
            and job["operation"] == "create"
            and job["bot_login"] == job["app_slug"] + "[bot]"
        )
        transport(job)  # structural, never connects
        return job
    # Each digest is independently retained operator evidence, not a model boolean.
    gates = {
        "isolation",
        "independent_custody",
        "continuity",
        "main_app_merge_denied",
        "disposable_pilot",
    }
    art.need(type(job["gates"]) is dict and set(job["gates"]) == gates)
    art.need(
        all(
            type(v) is str and re.fullmatch("[a-f0-9]{64}", v)
            for v in job["gates"].values()
        )
    )
    transport(job)  # structural, never connects
    return job


def confinement(job, role, *, recovery=False, live=False):
    art.need(role in ("publisher", "signer"))
    art.need(
        not any(
            k in os.environ
            for k in (
                "GH_TOKEN",
                "GITHUB_TOKEN",
                "GIT_ASKPASS",
                "SSH_AUTH_SOCK",
                "SSLKEYLOGFILE",
                "SSL_CERT_FILE",
                "SSL_CERT_DIR",
                "OPENSSL_CONF",
                "OPENSSL_MODULES",
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            )
        )
    )
    uid, gid = job[role + "_uid"], job[role + "_gid"]
    art.need(os.getuid() == os.geteuid() == uid and os.getgid() == os.getegid() == gid)
    art.need(
        set(os.getgroups()) <= {gid}
        and len(set(os.getresuid())) == 1
        and len(set(os.getresgid())) == 1
    )
    base = Path(__file__).parent
    for name in (
        "worker_publisher.py",
        "worker_publish_io.py",
        "worker_publish_artifact.py",
        "worker_publish_signer.py",
        "worker_publish_export.py",
    ):
        read_file(str(base / name), 0, 128 * 1024)
    expected = "ap-worker-publisher"
    if recovery:
        expected += "-recovery"
    expected += "-signer" if role == "signer" else ""
    if live:
        art.need(recovery and role == "publisher")
        expected += "-live"
    # Only own process metadata, never another principal or a credential store.
    with open("/proc/self/attr/current", "rb") as f:
        art.need(f.read(256).strip(b"\0\n") == (expected + " (enforce)").encode())
    with open("/proc/self/status", "rb") as f:
        data = f.read(8193)
    art.need(len(data) <= 8192)
    facts = dict(line.split(b":", 1) for line in data.splitlines() if b":" in line)
    for key in (b"CapInh", b"CapPrm", b"CapEff", b"CapAmb"):
        art.need(int(facts[key].strip(), 16) == 0)
    art.need(facts[b"NoNewPrivs"].strip() == b"1")
    art.need(
        pwd.getpwuid(uid).pw_name
        == ("ap-publisher" if role == "publisher" else "ap-publisher-signer")
    )


def receipts(job):
    if homelab(job):
        # The fixed root-owned job is the approval itself, bound to signer output
        # and checked again at each effect. Separate receipts apply to strict mode.
        return
    raw = read_file("/etc/ap-publisher/receipts.json", 0, 32768)
    facts = art.decode(raw)
    art.need(type(facts) is dict and set(facts) == set(job["gates"]))
    for name, expected in job["gates"].items():
        value = facts[name]
        art.need(art.digest(art.encoded(value)) == expected)
        art.need(
            set(value)
            == {
                "repo_id",
                "ref",
                "head",
                "observed_at",
                "expires",
                "verdict",
                "method",
                "app_id",
                "installation_id",
                "worker",
                "job",
            }
        )
        art.need(
            value["repo_id"] == REPO_ID
            and value["ref"] == job["ref"]
            and value["head"] == job["head"]
        )
        art.need(
            all(
                type(value[k]) is type(job[k]) and value[k] == job[k]
                for k in ("app_id", "installation_id", "worker")
            )
        )
        art.need(value["job"] == job["id"])
        art.need(type(value["observed_at"]) is int and type(value["expires"]) is int)
        now = int(time.time())
        art.need(
            now - 300
            <= value["observed_at"]
            <= now
            < value["expires"]
            <= value["observed_at"] + 300
        )
        art.need(value["verdict"] == "VERIFIED_BY_OPERATOR")
        art.need(
            value["method"]
            == (
                "independent_admin_observation"
                if name == "main_app_merge_denied"
                else "independent_negative_controls"
            )
        )


class FailureStage(StrEnum):
    PROBE = "object_probe"
    POST = "object_post"
    POST_RESPONSE = "object_post_response"
    READBACK = "object_readback"
    GRAPH = "commit_addressed_graph"
    MINT = "token_mint"
    DRAFT = "draft_create"
    ATTRIBUTION = "pr_app_attribution"
    REVOKE = "token_revoke"


class PublicationFailure(art.Blocked):
    def __init__(
        self, stage: FailureStage, reason: FailureReason, *, status=None, detail=None
    ):
        super().__init__()
        self.stage = stage
        self.reason = reason
        self.status = status
        self.detail = detail

    def diagnostic(self):
        return {"stage": self.stage, "reason": self.reason}


@contextmanager
def diagnose(stage, default=FailureReason.UNCLASSIFIED):
    try:
        yield
    except PublicationFailure:
        raise
    except ExchangeFailure as exc:
        raise PublicationFailure(
            stage, exc.reason, status=exc.status, detail=exc.detail
        ) from None
    except TimeoutError:
        raise PublicationFailure(stage, FailureReason.TIMEOUT) from None
    except OSError:
        raise PublicationFailure(stage, FailureReason.TRANSPORT) from None
    except Exception:
        raise PublicationFailure(stage, default) from None


def check_object_sha(response, expected, *, status=None):
    if type(response) is not dict or not art.sha(response.get("sha")):
        raise ExchangeFailure(
            FailureReason.RESPONSE, status=status, detail="response_schema"
        )
    if response["sha"] != expected:
        raise ExchangeFailure(FailureReason.SHA, status=status)


class Client:
    """Fixed domain facade. No caller method/path/GraphQL/payload proxy."""

    def __init__(self, job, objects, wire):
        self.job, self.objects, self.wire = job, objects, wire
        self.token = None
        self.jwt = None
        self.deadline = time.monotonic() + 300

    def _additional_read(self, path):
        return False

    def _call(
        self,
        method,
        path,
        body=None,
        *,
        jwt=False,
        missing=False,
        missing_value=None,
        require_not_found=False,
        limit=2 * 1024 * 1024,
    ):
        j = self.job
        reads = {
            "/app",
            f"/app/installations/{j['installation_id']}",
            "/installation/repositories?per_page=2",
            ROOT,
            ROOT + f"/issues/{j['issue']}",
            ROOT + "/branches/main",
            ROOT + "/rules/branches/main",
            ROOT + "/branches/main/protection",
            ROOT + "/git/ref/heads/main",
            ROOT + "/git/ref/" + j["ref"][5:],
            head_pulls(j),
            "/users/" + quote(j["bot_login"], safe=""),
        }
        if j["pr"] is not None:
            reads.add(ROOT + f"/pulls/{j['pr']}")
            reads.add(ROOT + f"/issues/{j['pr']}")
        object_reads = {
            ROOT + f"/git/{kind}s/{s}" for s, (kind, _) in self.objects.items()
        }
        # Prior ancestry reads are added only one pinned parent at a time by ancestry().
        reads |= getattr(self, "ancestry_routes", set())
        reads |= getattr(self, "workflow_routes", set())
        writes = {
            ("POST", f"/app/installations/{j['installation_id']}/access_tokens"),
            ("DELETE", "/installation/token"),
            ("POST", "/graphql"),
            ("POST", ROOT + "/git/blobs"),
            ("POST", ROOT + "/git/trees"),
            ("POST", ROOT + "/git/commits"),
            ("POST", ROOT + "/pulls"),
        }
        art.need(
            (
                method == "GET"
                and (path in reads | object_reads or self._additional_read(path))
            )
            or (method, path) in writes
        )
        if method != "GET":
            art.need(method == "DELETE" or type(body) is dict)
            expected = None
            if path.endswith("/access_tokens"):
                expected = {"repository_ids": [REPO_ID], "permissions": PERMISSIONS}
            elif path == "/graphql" and body.get("query") == LINKS:
                expected = {
                    "query": LINKS,
                    "variables": {
                        "owner": "TechTradeExpress",
                        "name": "Agent-Platform",
                        "pr": j["pr"],
                    },
                }
            elif path == "/graphql" and body.get("query") == INVENTORY:
                expected = {
                    "query": INVENTORY,
                    "variables": {
                        "owner": "TechTradeExpress",
                        "name": "Agent-Platform",
                        "issue": j["issue"],
                    },
                }
            elif path == "/graphql" and body.get("query") == CAS:
                expected = {
                    "query": CAS,
                    "variables": {
                        "repository": self.repository_node,
                        "updates": [
                            {
                                "name": j["ref"],
                                "beforeOid": "0" * 40
                                if j["old"] == "ABSENT"
                                else j["old"],
                                "afterOid": j["head"],
                                "force": False,
                            }
                        ],
                    },
                }
            elif path == ROOT + "/pulls":
                expected = {
                    "title": f"Issue #{j['issue']}: proposed changes",
                    "body": f"Closes #{j['issue']}\n",
                    "head": j["ref"][11:],
                    "base": "main",
                    "draft": True,
                    "maintainer_can_modify": False,
                }
            elif path in (
                ROOT + "/git/blobs",
                ROOT + "/git/trees",
                ROOT + "/git/commits",
            ):
                for kind, raw in self.objects.values():
                    if path != ROOT + "/git/" + kind + "s":
                        continue
                    value = (
                        {
                            "content": base64.b64encode(raw).decode(),
                            "encoding": "base64",
                        }
                        if kind == "blob"
                        else {"tree": art.tree(raw)}
                        if kind == "tree"
                        else art.commit(raw)
                    )
                    if art.encoded(body) == art.encoded(value):
                        expected = value
                        break
            art.need(art.encoded(body) == art.encoded(expected))
        if time.monotonic() >= self.deadline:
            raise ExchangeFailure(FailureReason.TIMEOUT)
        art.need(int(time.time()) < j["expires"])
        status, value = self.wire.exchange(
            method,
            path,
            body,
            self.jwt
            if jwt
            else None
            if path == ROOT + f"/issues/{j['issue']}" or path.startswith("/users/")
            else self.token,
            limit,
        )
        if time.monotonic() >= self.deadline:
            raise ExchangeFailure(FailureReason.TIMEOUT)
        expected_status = (
            201
            if method == "POST" and path != "/graphql"
            else 204
            if method == "DELETE"
            else 200
        )
        if status != expected_status and not (missing and status == 404):
            raise ExchangeFailure(FailureReason.STATUS, status=status)
        if status == 404 and require_not_found:
            if type(value) is not dict or value.get("message") != "Not Found":
                raise ExchangeFailure(
                    FailureReason.RESPONSE, status=status, detail="response_schema"
                )
        return missing_value if status == 404 else value

    def app(self):
        j = self.job
        app = self._call("GET", "/app", jwt=True)
        art.need(
            type(app["id"]) is int
            and app["id"] == j["app_id"]
            and app["slug"] == j["app_slug"]
        )
        art.need(
            app["owner"]["id"] == j["app_owner_id"]
            and app["permissions"] == PERMISSIONS
            and app["events"] == []
        )
        install = self._call(
            "GET", f"/app/installations/{j['installation_id']}", jwt=True
        )
        art.need(
            install["id"] == j["installation_id"] and install["app_id"] == j["app_id"]
        )
        art.need(
            install["account"]["id"] == j["owner_id"]
            and install["repository_selection"] == "selected"
        )
        art.need(
            install["permissions"] == PERMISSIONS
            and install["events"] == []
            and install["suspended_at"] is None
        )
        bot = self._call("GET", "/users/" + quote(j["bot_login"], safe=""))
        art.need(
            bot["id"] == j["bot_id"]
            and bot["login"] == j["bot_login"]
            and bot["type"] == "Bot"
        )

    def mint(self):
        j = self.job
        value = self._call(
            "POST",
            f"/app/installations/{j['installation_id']}/access_tokens",
            {"repository_ids": [REPO_ID], "permissions": PERMISSIONS},
            jwt=True,
        )
        art.need(type(value.get("token")) is str and 0 < len(value["token"]) < 8192)
        self.token = value[
            "token"
        ]  # retain for finally-revocation even if scope validation fails
        art.need(value["permissions"] == PERMISSIONS)
        from datetime import datetime

        expiry = datetime.fromisoformat(
            value["expires_at"].replace("Z", "+00:00")
        ).timestamp()
        art.need(time.time() + 30 < expiry <= time.time() + 3660)
        scope = self._call("GET", "/installation/repositories?per_page=2")
        art.need(scope["total_count"] == 1 and len(scope["repositories"]) == 1)
        art.need(
            scope["repositories"][0]["id"] == REPO_ID
            and scope["repositories"][0]["full_name"] == REPOSITORY
        )
        return b"token_issued"

    def ancestry(self):
        j = self.job
        tip = j["old"] if j["operation"] == "update" else j["base"]
        self.ancestry_routes = set()
        for _ in range(65):
            if tip == j["base"]:
                return
            art.need(art.sha(tip))
            path = ROOT + "/git/commits/" + tip
            self.ancestry_routes.add(path)
            value = self._call("GET", path)
            art.need(value["sha"] == tip and len(value["parents"]) == 1)
            tip = value["parents"][0]["sha"]
        raise art.Blocked()

    def workflows(self, inventory):
        # Contents-only writers may not change workflow files. Prove unchanged
        # against the exact current base before even issuing an installation token.
        j = self.job
        path = ROOT + "/git/commits/" + j["base"]
        self.workflow_routes = {path}
        c = self._call("GET", path)
        art.need(c["sha"] == j["base"] and art.sha(c["tree"]["sha"]))
        path = ROOT + "/git/trees/" + c["tree"]["sha"] + "?recursive=1"
        self.workflow_routes.add(path)
        value = self._call("GET", path)
        art.need(value["sha"] == c["tree"]["sha"] and value["truncated"] is False)
        art.need(type(value["tree"]) is list and len(value["tree"]) <= art.MAX_OBJECTS)
        self.known_objects = {value["sha"], *(e["sha"] for e in value["tree"])}
        actual = sorted(
            (e["path"], e["mode"], e["sha"])
            for e in value["tree"]
            if e["path"].startswith(".github/workflows/") and e["type"] == "blob"
        )
        expected = sorted(e for e in inventory if e[0].startswith(".github/workflows/"))
        art.need(actual == expected)

    def observe(self, tip):
        j = self.job
        repo = self._call("GET", ROOT)
        art.need(
            repo["id"] == REPO_ID
            and repo["full_name"] == REPOSITORY
            and repo["node_id"] == j["repo_node"]
            and repo["owner"]["id"] == j["owner_id"]
        )
        art.need(
            repo["default_branch"] == "main"
            and repo["archived"] is False
            and repo["disabled"] is False
        )
        issue = self._call("GET", ROOT + f"/issues/{j['issue']}")
        art.need(
            issue["id"] == j["issue_id"]
            and issue["number"] == j["issue"]
            and issue["state"] == "open"
            and "pull_request" not in issue
        )
        base = self._call("GET", ROOT + "/git/ref/heads/main")
        art.need(
            base["object"]["sha"] == j["base"] and base["object"]["type"] == "commit"
        )
        main = self._call("GET", ROOT + "/branches/main")
        art.need(main["protected"] is True and main["commit"]["sha"] == j["base"])
        # Classic protection requires Administration access, deliberately absent
        # from these Apps. Root/operator's separately authenticated, expiring
        # receipt is checked by authorize(), never guessed from required checks.
        feature = self._call("GET", ROOT + "/git/ref/" + j["ref"][5:], missing=True)
        art.need(
            (feature is None and tip is None)
            or feature is not None
            and feature["ref"] == j["ref"]
            and feature["object"]["type"] == "commit"
            and feature["object"]["sha"] == tip
        )
        # At most one PR may ever have used this head (any state, any author).
        prs = self._call("GET", head_pulls(j))
        art.need(type(prs) is list and len(prs) <= 1)
        art.need(all(p["head"]["ref"] == j["ref"][11:] for p in prs))
        art.need(len(prs) == (0 if j["pr"] is None else 1))
        if j["pr"] is not None:
            art.need(prs[0]["number"] == j["pr"])
            self.pr(tip, native=self.token is not None)
        if self.token is not None:
            refs = self._call(
                "POST",
                "/graphql",
                {
                    "query": INVENTORY,
                    "variables": {
                        "owner": "TechTradeExpress",
                        "name": "Agent-Platform",
                        "issue": j["issue"],
                    },
                },
            )
            art.need("errors" not in refs)
            node = refs["data"]["repository"]["issue"]
            art.need(
                database_id(node["fullDatabaseId"]) == j["issue_id"]
                and node["number"] == j["issue"]
                and node["state"] == "OPEN"
            )
            refs = node["closedByPullRequestsReferences"]
            art.need(refs["pageInfo"]["hasNextPage"] is False)
            art.need(
                refs["nodes"] == ([] if j["pr"] is None else [{"number": j["pr"]}])
            )
        self.ancestry()
        self.repository_node = repo["node_id"]
        return self.repository_node

    def pr(self, tip, *, native=True):
        j = self.job
        p = self._call("GET", ROOT + f"/pulls/{j['pr']}")
        art.need(p["number"] == j["pr"] and p["state"] == "open" and p["draft"] is True)
        art.need(
            p["head"]["repo"]["id"] == REPO_ID and p["base"]["repo"]["id"] == REPO_ID
        )
        art.need(p["head"]["ref"] == j["ref"][11:] and p["head"]["sha"] == tip)
        art.need(p["base"]["ref"] == "main" and p["base"]["sha"] == j["base"])
        art.need(
            p["user"]["id"] == j["bot_id"] and p["user"]["login"] == j["bot_login"]
        )
        art.need(p["body"] == f"Closes #{j['issue']}\n")
        # Actual PR App attribution, not commit author text or Bot-profile guessing.
        issue_pr = self._call("GET", ROOT + f"/issues/{j['pr']}")
        self.verify_pr_app(issue_pr)
        if not native:
            return
        links = self._call(
            "POST",
            "/graphql",
            {
                "query": LINKS,
                "variables": {
                    "owner": "TechTradeExpress",
                    "name": "Agent-Platform",
                    "pr": j["pr"],
                },
            },
        )
        art.need("errors" not in links)
        refs = links["data"]["repository"]["pullRequest"]["closingIssuesReferences"]
        art.need(refs["pageInfo"]["hasNextPage"] is False and len(refs["nodes"]) == 1)
        node = refs["nodes"][0]
        art.need(
            set(node) == {"fullDatabaseId", "number"}
            and database_id(node["fullDatabaseId"]) == j["issue_id"]
            and node["number"] == j["issue"]
        )

    def verify_pr_app(self, issue_pr):
        art.need(issue_pr["performed_via_github_app"]["id"] == self.job["app_id"])

    def create_object(self, s):
        kind, payload = self.objects[s]
        if kind == "blob":
            body = {"content": base64.b64encode(payload).decode(), "encoding": "base64"}
        elif kind == "tree":
            body = {"tree": art.tree(payload)}
        else:
            body = art.commit(payload)
        try:
            with diagnose(FailureStage.POST):
                v = self._call("POST", ROOT + "/git/" + kind + "s", body)
        except PublicationFailure as exc:
            if exc.reason in (FailureReason.RESPONSE, FailureReason.STATUS):
                raise PublicationFailure(
                    FailureStage.POST_RESPONSE,
                    exc.reason,
                    status=exc.status,
                    detail=exc.detail,
                ) from None
            raise
        with diagnose(FailureStage.POST_RESPONSE):
            check_object_sha(v, s, status=201)

    def upload(self, s):
        self.create_object(s)
        self.verify(s)
        return bytes.fromhex(s)

    def verify(self, s, *, allow_missing=False):
        kind, _ = self.objects[s]
        stage = FailureStage.PROBE if allow_missing else FailureStage.READBACK
        absent = object()
        with diagnose(stage):
            value = self._call(
                "GET",
                ROOT + "/git/" + kind + "s/" + s,
                missing=allow_missing,
                missing_value=absent,
                limit=6 * 1024 * 1024,
            )
        if value is absent:
            return False
        self.check_readback(s, value, stage)
        return True if allow_missing else None

    def check_readback(self, s, value, stage):
        kind, payload = self.objects[s]
        with diagnose(stage):
            check_object_sha(value, s, status=200)
        try:
            self._verify_content(kind, payload, value)
        except art.Blocked:
            raise PublicationFailure(stage, FailureReason.CONTENT, status=200) from None
        except (KeyError, TypeError, ValueError, AttributeError):
            raise PublicationFailure(
                stage, FailureReason.RESPONSE, status=200, detail="response_schema"
            ) from None

    def _verify_content(self, kind, payload, v):
        if kind == "blob":
            art.need(
                v["encoding"] == "base64"
                and base64.b64decode(v["content"], validate=False) == payload
            )
        elif kind == "tree":
            art.need(v.get("truncated", False) is False)
            actual = [
                {k: e[k] for k in ("path", "mode", "type", "sha")} for e in v["tree"]
            ]
            art.need(actual == art.tree(payload))
        else:
            expected = art.commit(payload)
            art.need(
                v["tree"]["sha"] == expected["tree"]
                and [p["sha"] for p in v["parents"]] == expected["parents"]
            )
            art.need(v["message"].rstrip("\n") == expected["message"].rstrip("\n"))
            art.need(
                all(
                    {k: v[who][k] for k in ("name", "email", "date")} == expected[who]
                    for who in ("author", "committer")
                )
            )

    def cas(self, repository_node):
        j = self.job
        v = self._call(
            "POST",
            "/graphql",
            {
                "query": CAS,
                "variables": {
                    "repository": repository_node,
                    "updates": [
                        {
                            "name": j["ref"],
                            "beforeOid": "0" * 40 if j["old"] == "ABSENT" else j["old"],
                            "afterOid": j["head"],
                            "force": False,
                        }
                    ],
                },
            },
        )
        art.need("errors" not in v and v["data"]["updateRefs"] is not None)
        return bytes.fromhex(j["head"])

    def draft(self):
        j = self.job
        v = self._call(
            "POST",
            ROOT + "/pulls",
            {
                "title": f"Issue #{j['issue']}: proposed changes",
                "body": f"Closes #{j['issue']}\n",
                "head": j["ref"][11:],
                "base": "main",
                "draft": True,
                "maintainer_can_modify": False,
            },
        )
        art.need(type(v["number"]) is int and v["number"] > 0)
        return v["number"]

    def revoke(self):
        # Revocation must still be attempted after job expiry; separate fixed 5s call.
        with diagnose(FailureStage.REVOKE):
            status, _ = self.wire.exchange(
                "DELETE", "/installation/token", None, self.token
            )
            if status != 204:
                raise ExchangeFailure(FailureReason.STATUS, status=status)
        self.token = None
        return b"revoked"


def publish(job, data, jwt, journal, client, authorize, *, before_effect=None):
    validate_job(job, int(time.time()))
    art.need(art.digest(data) == job["artifact_sha256"])
    objects, order, inventory, _ = art.validate(
        data, job["head"], job["tree"], job["parent"]
    )
    art.need(client.objects == objects)

    def effect(name, payload, fn, *, cleanup=False):
        if not cleanup:
            authorize()
        journal.append(
            {
                "phase": "UNKNOWN",
                "job": job["id"],
                "operation": name,
                "digest": art.digest(payload),
            }
        )
        if before_effect is not None and not cleanup:
            before_effect()
        value = fn()
        journal.append(
            {
                "phase": "CONFIRMED",
                "job": job["id"],
                "operation": name,
                "digest": art.digest(
                    value if type(value) is bytes else art.encoded(value)
                ),
            }
        )
        return value

    # Replay/stuck-store refusal happens before any network use. The CLAIM itself
    # is appended only after read-only admission, immediately before the first
    # effect: a failed read leaves the journal byte-identical (BLOCKED, not UNKNOWN).
    journal.admissible(job)
    client.jwt = jwt
    pr = job["pr"]
    failure = None
    try:
        authorize()
        client.app()
        # Public reads establish source/main facts before token issuance.
        client.observe(None if job["old"] == "ABSENT" else job["old"])
        client.workflows(inventory)
        journal.claim(job)
        effect(
            "mint",
            art.encoded({"repository_ids": [REPO_ID], "permissions": PERMISSIONS}),
            client.mint,
        )
        for s in order:
            if s in client.known_objects:
                continue
            authorize()
            client.app()
            client.observe(None if job["old"] == "ABSENT" else job["old"])
            effect("object", bytes.fromhex(s), lambda s=s: client.upload(s))
        # Objects listed in the exact base commit's untruncated recursive tree are
        # attested by their content-addressed IDs there and were never uploaded.
        # Every uploaded object is read back after upload and again here.
        for s in order:
            if s not in client.known_objects:
                client.verify(s)
        node = client.observe(None if job["old"] == "ABSENT" else job["old"])

        def change():
            result = client.cas(node)
            client.observe(job["head"])
            return result

        effect(
            "ref",
            art.encoded(
                {"before": job["old"], "after": job["head"], "ref": job["ref"]}
            ),
            change,
        )
        if job["operation"] == "create":
            client.observe(job["head"])

            def create():
                nonlocal pr
                pr = client.draft()
                # Bind only the observed new PR number for independent readback.
                client.job = dict(job, pr=pr)
                client.pr(job["head"])
                client.observe(job["head"])
                return pr

            effect(
                "draft",
                art.encoded({"head": job["head"], "issue": job["issue"]}),
                create,
            )
        for _ in range(2):
            client.pr(job["head"])
    except Exception as exc:
        failure = exc
        raise
    finally:
        try:
            if client.token is not None:
                with diagnose(FailureStage.REVOKE):
                    effect("revoke", b"revoke", client.revoke, cleanup=True)
        except PublicationFailure as cleanup:
            if failure is None:
                raise
            raise failure from cleanup
        finally:
            client.jwt = None
    journal.append(
        {
            "phase": "COMPLETE",
            "job": job["id"],
            "ref": job["ref"],
            "issue": job["issue"],
            "head": job["head"],
            "pr": pr,
        }
    )
    return {
        "status": "PUBLISHED",
        "pr": pr,
        "head": job["head"],
        "runtime": "LIVE_NO_GO",
        **(HOMELAB_STATUS if homelab(job) else {}),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Operator-only one-shot Publisher; dry-run by default."
    )
    parser.add_argument("--job", required=True)
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args(argv)
    journal = None
    start = None
    try:
        original = read_file(args.job, 0, 16384)
        job = validate_job(art.decode(original), int(time.time()))
        artifact_path = args.artifact
        if homelab(job):
            art.need(args.job == JOB_PATH)
            artifact_path = HOMELAB_ARTIFACT
        data = read_file(artifact_path, 0, art.MAX_WIRE)
        art.need(art.digest(data) == job["artifact_sha256"])
        objects, _, inventory, _ = art.validate(
            data, job["head"], job["tree"], job["parent"]
        )
        if not args.execute:
            print(
                art.encoded(
                    {
                        "status": "DRY_RUN",
                        "operation": job["operation"],
                        "head": job["head"],
                        "files": len(inventory),
                        "runtime": "LIVE_NO_GO",
                        **(HOMELAB_STATUS if homelab(job) else {}),
                    }
                ).decode()
            )
            return 0
        confinement(job, "publisher")

        def authorize():
            art.need(
                read_file(args.job, 0, 16384) == original
                and int(time.time()) < job["expires"]
            )
            confinement(job, "publisher")
            receipts(job)

        authorize()
        journal = Journal("/var/lib/ap-publisher/journal", job["journal_sha256"])
        credential = credential_path("publisher")
        bundle = art.decode(
            read_file(str(credential), os.getuid(), 16384, credential=True)
        )
        art.need(type(bundle) is dict and set(bundle) == {"job_sha256", "jwt"})
        art.need(bundle["job_sha256"] == art.digest(original))
        jwt = bundle["jwt"]
        start = len(journal.events)
        result = publish(
            job,
            data,
            jwt,
            journal,
            Client(job, objects, transport(job)),
            authorize,
        )
        print(art.encoded(result).decode())
        return 0
    except Exception as exc:
        # Only a run that appended (or failed to append) a journal record has a
        # store needing reconciliation; read-only failures leave it untouched.
        attempted = start is not None and (
            journal.poisoned or len(journal.events) != start
        )
        print(
            art.encoded(
                {
                    "status": "UNKNOWN_NEEDS_HUMAN" if attempted else "BLOCKED",
                    "code": "publisher_stopped",
                    **(
                        {"failure": exc.diagnostic()}
                        if isinstance(exc, PublicationFailure)
                        else {}
                    ),
                    **(
                        {"cleanup_failure": exc.__cause__.diagnostic()}
                        if isinstance(exc.__cause__, PublicationFailure)
                        and exc.__cause__.stage == FailureStage.REVOKE
                        else {}
                    ),
                    "runtime": "LIVE_NO_GO",
                }
            ).decode()
        )
        return 1
    finally:
        if journal is not None:
            journal.close()


def recovery_main(*, transport_factory=None):
    from .worker_publish_recovery_paths import run_publisher_handoff

    return run_publisher_handoff(transport_factory=transport_factory)


if __name__ == "__main__":
    raise SystemExit(main())
