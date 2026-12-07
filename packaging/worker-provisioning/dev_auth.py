#!/usr/bin/python3 -IB
"""Explicit supervised development admission and credential-only issuance."""

import argparse
import fcntl
import http.client
import json
import os
import pwd
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

PRIVATE = "/usr/lib/agent-platform-worker/dev-auth"
ISSUER = PRIVATE + "/dev_auth.py"
WRAPPERS = PRIVATE + "/bin"
SUDOERS = Path("/etc/sudoers.d")
GRANT = "agent-platform-dev-auth"
PENDING = "." + GRANT + ".pending"
CUSTODIAN = "ap-publisher"
REPOSITORY = "TechTradeExpress/Agent-Platform"
REPO_ID = 1436076348
PERMISSIONS = {"contents": "write", "pull_requests": "write", "metadata": "read"}
WORKERS = {"worker01": (5748674, 181691110), "worker02": (5748675, 181691061)}


def issuer_path(worker):
    return PRIVATE + "/issue-" + worker


RULES = {
    worker: (
        "agentdev ALL=(ap-publisher) NOPASSWD: NOSETENV: NOLOG_INPUT: NOLOG_OUTPUT: "
        + issuer_path(worker)
        + ' ""\n'
    ).encode()
    for worker in WORKERS
}
CLEAN_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
TOKEN = re.compile(r"[A-Za-z0-9_]{20,1024}\Z")


class Blocked(Exception):
    """A fixed diagnostic safe for operator output."""


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def directory(path, owner=0):
    """Check all ancestors before opening a file in a trusted directory."""
    for parent in (*reversed(path.parents), path):
        meta = parent.lstat()
        require(
            stat.S_ISDIR(meta.st_mode)
            and meta.st_uid == (owner if parent == path else 0)
            and not meta.st_mode & 0o022,
            "unsafe_directory",
        )


def leaf(path, uid, mode, limit, *, read=True, gid=None):
    if not read:
        info = path.lstat()
    else:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            data = handle.read(limit + 1) if stat.S_ISREG(info.st_mode) else b""
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == uid
        and (gid is None or info.st_gid == gid)
        and stat.S_IMODE(info.st_mode) == mode
        and 0 <= info.st_size <= limit,
        "unsafe_file",
    )
    if read:
        require(len(data) == info.st_size, "file_changed")
        return data


def worker_profile(selected=None):
    worker = socket.gethostname()
    require(
        worker in WORKERS and (selected is None or worker == selected), "wrong_worker"
    )
    return worker


def key_path(worker, *, read):
    account = pwd.getpwnam(CUSTODIAN)
    agent = pwd.getpwnam("agentdev")
    require(
        0 not in (account.pw_uid, agent.pw_uid) and account.pw_uid != agent.pw_uid,
        "unsafe_accounts",
    )
    key = Path("/etc/ap-standard-publisher/private") / (worker + ".pem")
    directory(key.parent, owner=key.parent.lstat().st_uid)
    require(key.parent.lstat().st_uid in (0, account.pw_uid), "unsafe_key_directory")
    return leaf(key, account.pw_uid, 0o400, 16384, read=read, gid=account.pw_gid)


def file_state(path, *, pending=False):
    try:
        data = leaf(path, 0, 0o440, max(map(len, RULES.values())), gid=0)
    except FileNotFoundError:
        return None
    if pending:
        require(
            any(rule.startswith(data) for rule in RULES.values()),
            "foreign_sudoers_file",
        )
    else:
        require(data in RULES.values(), "foreign_sudoers_file")
    return data


def check_sudoers(path):
    result = subprocess.run(
        ["/usr/sbin/visudo", "-cf", str(path)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=CLEAN_ENV,
        timeout=10,
        check=False,
    )
    require(result.returncode == 0, "sudoers_validation_failed")


def included_grant(worker):
    result = subprocess.run(
        [
            "/usr/bin/sudo",
            "-n",
            "-l",
            "-U",
            "agentdev",
            "-u",
            CUSTODIAN,
            "--",
            issuer_path(worker),
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=CLEAN_ENV,
        timeout=10,
        check=False,
    )
    require(result.returncode in (0, 1), "sudo_policy_unavailable")
    return result.returncode == 0


def manage(action, selected=None):
    require(os.getuid() == os.geteuid() == 0, "operator_root_required")
    if action in ("check", "provision"):
        worker = worker_profile(selected)
        key_path(worker, read=False)
        for executable in (
            ISSUER,
            *(issuer_path(name) for name in WORKERS),
            WRAPPERS + "/gh",
            "/usr/bin/git",
            "/usr/bin/gh",
            "/usr/bin/sudo",
            "/usr/sbin/visudo",
        ):
            p = Path(executable)
            directory(p.parent)
            info = p.lstat()
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_uid == info.st_gid == 0
                and not info.st_mode & 0o022
                and os.access(p, os.X_OK),
                "unsafe_or_missing_dependency",
            )
    directory(SUDOERS.parent)
    if action in ("retire", "package-check") and not os.path.lexists(SUDOERS):
        return "DISABLED"
    directory(SUDOERS)
    fd = os.open(SUDOERS, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    grant, pending = SUDOERS / GRANT, SUDOERS / PENDING
    try:
        fcntl.flock(
            fd,
            (fcntl.LOCK_SH if action in ("check", "package-check") else fcntl.LOCK_EX)
            | fcntl.LOCK_NB,
        )
        active = file_state(grant)
        if action in ("disable", "recover", "retire"):
            if active:
                grant.unlink()
                os.fsync(fd)
            if file_state(pending, pending=True) is None:
                return "DISABLED"
            if action == "disable":
                return "RECOVERY_REQUIRED"
            pending.unlink()
            os.fsync(fd)
            return "DISABLED"
        require(
            file_state(pending, pending=True) is None,
            "interrupted_provisioning_recover_required",
        )
        if action == "package-check":
            return "ENABLED" if active else "DISABLED"
        check_sudoers("/etc/sudoers")
        require(active is None or active == RULES[worker], "worker_identity_conflict")
        for name in WORKERS:
            require(
                included_grant(name) == (active == RULES[name]),
                "conflicting_sudo_policy",
            )
        if active:
            return "ENABLED"
        if action == "check":
            return "READY_DISABLED"
        # The dotfile is ignored by sudo's includedir. Only activate a complete,
        # validated grant. A normal failure rolls back the file we just created.
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        old_umask = os.umask(0o337)
        try:
            staged = os.open(pending, flags, 0o440)
        finally:
            os.umask(old_umask)
        try:
            with os.fdopen(staged, "wb") as handle:
                handle.write(RULES[worker])
                handle.flush()
                os.fsync(handle.fileno())
            check_sudoers(pending)
            pending.rename(grant)
            os.fsync(fd)
            check_sudoers("/etc/sudoers")
            require(included_grant(worker), "sudoers_include_not_effective")
        except Exception:
            if file_state(grant):
                grant.unlink()
            if file_state(pending, pending=True) is not None:
                pending.unlink()
            os.fsync(fd)
            raise
        return "ENABLED"
    finally:
        os.close(fd)


def github(method, route, secret, body=None):
    conn = http.client.HTTPSConnection("api.github.com", timeout=5)
    try:
        conn.request(
            method,
            route,
            json.dumps(body) if body is not None else None,
            {
                "Authorization": "Bearer " + secret,
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "X-GitHub-Api-Version": "2026-03-10",
                "User-Agent": "Agent-Platform-DEV-01",
            },
        )
        result = conn.getresponse()
        require(
            result.status == {"POST": 201, "GET": 200, "DELETE": 204}[method],
            "github_request_failed",
        )
        payload = result.read(131073)
        require(len(payload) <= 131072, "github_response_too_large")
        return None if method == "DELETE" else json.loads(payload)
    finally:
        conn.close()


def mint(worker, key_data, exchange=github, clock=time.time):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    sys.path.insert(0, "/usr/lib/ap-worker-publisher")
    from agent_platform.worker_publish_signer import jwt_for

    app_id, installation = WORKERS[worker]
    now = int(clock())
    key = load_pem_private_key(key_data, None)
    jwt = jwt_for(key, app_id, now + 120, now).decode("ascii")
    issued = exchange(
        "POST",
        f"/app/installations/{installation}/access_tokens",
        jwt,
        {
            "repository_ids": [REPO_ID],
            "permissions": PERMISSIONS,
        },
    )
    token = issued.get("token")
    require(isinstance(token, str) and TOKEN.fullmatch(token), "invalid_token_response")
    try:
        require(issued["permissions"] == PERMISSIONS, "unexpected_token_permissions")
        expiry = datetime.fromisoformat(issued["expires_at"]).timestamp()
        require(clock() + 30 < expiry <= clock() + 3660, "unexpected_token_expiry")
        scope = exchange("GET", "/installation/repositories?per_page=2", token)
        repos = scope["repositories"]
        require(
            scope["total_count"] == len(repos) == 1
            and repos[0]["id"] == REPO_ID
            and repos[0]["full_name"] == REPOSITORY,
            "unexpected_token_repository",
        )
    except Exception:
        try:
            exchange("DELETE", "/installation/token", token)
        except Exception:
            pass
        raise
    return token


def issued_token():
    worker = worker_profile()
    result = subprocess.run(
        ["/usr/bin/sudo", "-n", "-u", CUSTODIAN, "--", issuer_path(worker)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=CLEAN_ENV,
        timeout=25,
        text=True,
        check=False,
    )
    token = result.stdout.removesuffix("\n")
    require(result.returncode == 0 and TOKEN.fullmatch(token), "token_issuance_failed")
    return token


def credential(operation, source, output, issue=issued_token):
    if operation != "get":
        return
    raw = source.read(8193)
    if len(raw) > 8192:
        return
    fields = {}
    for line in raw.split(b"\n"):
        if not line:
            break
        name, sep, value = line.partition(b"=")
        if not sep or name in fields:
            return
        fields[name] = value
    if (
        fields.get(b"protocol") == b"https"
        and fields.get(b"host") == b"github.com"
        and fields.get(b"path")
        in (
            REPOSITORY.encode(),
            (REPOSITORY + ".git").encode(),
        )
        and fields.get(b"username", b"x-access-token") == b"x-access-token"
        and b"url" not in fields
    ):
        output.write("username=x-access-token\npassword=" + issue() + "\n\n")


def gh_args(args):
    require(args[:2] == ["pr", "create"], "only_draft_pr_create_supported")
    parser = argparse.ArgumentParser(prog="gh pr create")
    parser.add_argument("--draft", action="store_true", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--title", required=True)
    body = parser.add_mutually_exclusive_group(required=True)
    body.add_argument("--body")
    body.add_argument("--body-file")
    parsed = parser.parse_args(args[2:])
    for name in (parsed.head, parsed.base):
        require(
            bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._/-]*", name)), "invalid_branch"
        )
    # Use equals-form values so positional content cannot turn into a gh option.
    result = ["pr", "create", "--draft", "--repo=github.com/" + REPOSITORY]
    result += [
        f"--{name}={getattr(parsed, name)}" for name in ("head", "base", "title")
    ]
    result.append(
        "--body=" + parsed.body
        if parsed.body is not None
        else "--body-file=" + parsed.body_file
    )
    return result


def gh(args):
    if args in (["--version"], ["version"]):
        os.execve("/usr/bin/gh", ["gh", "--version"], CLEAN_ENV)
    command = gh_args(args)
    with tempfile.TemporaryDirectory(prefix="ap-dev-auth-gh-") as config:
        # gh has a clean configuration and no proxy, tracing or alternate-host
        # inputs. The token exists only in the native command's environment.
        env = {
            **CLEAN_ENV,
            "GH_CONFIG_DIR": config,
            "HOME": config,
            "GH_HOST": "github.com",
            "GH_TOKEN": issued_token(),
            "GH_PROMPT_DISABLED": "1",
            "GH_NO_UPDATE_NOTIFIER": "1",
        }
        return subprocess.run(
            ["/usr/bin/gh", *command], env=env, check=False
        ).returncode


def trusted_codex(entry=Path("/usr/local/bin/codex")):
    try:
        directory(entry.parent)
        require(entry.lstat().st_uid == 0, "unsafe_codex")
        release = entry.resolve(strict=True)
        directory(release.parent)
        info = release.lstat()
    except FileNotFoundError:
        raise Blocked("codex_missing") from None
    except (OSError, RuntimeError):
        raise Blocked("unsafe_codex") from None
    require(
        stat.S_ISREG(info.st_mode)
        and info.st_uid == 0
        and not info.st_mode & 0o022
        and info.st_mode & stat.S_IXOTH,
        "unsafe_codex",
    )
    # The operator's root check and agentdev launcher must agree on access.
    require(
        all(parent.stat().st_mode & stat.S_IXOTH for parent in release.parents),
        "unsafe_codex",
    )
    return release


def check_readiness(worker):
    credentials = manage("check", worker)
    try:
        trusted_codex()
    except Blocked as error:
        return credentials, str(error), "BLOCKED"
    return (
        credentials,
        "READY",
        ("READY_FOR_SUPERVISED_DEVELOPMENT" if credentials == "ENABLED" else "BLOCKED"),
    )


def codex(args):
    require(os.getuid() == pwd.getpwnam("agentdev").pw_uid, "agentdev_required")
    release = trusted_codex()
    env = dict(os.environ)
    env["PATH"] = WRAPPERS + ":" + env.get("PATH", CLEAN_ENV["PATH"])
    for key in (
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "GH_ENTERPRISE_TOKEN",
        "GITHUB_ENTERPRISE_TOKEN",
        "GIT_CONFIG_PARAMETERS",
        "GIT_SSL_NO_VERIFY",
        "GIT_TRACE_CURL",
        "GIT_CURL_VERBOSE",
        "GIT_TRACE_PACKET",
        "GIT_TRACE",
    ):
        env.pop(key, None)
    config = {
        "credential.helper": "",
        "credential.https://github.com.useHttpPath": "true",
        "credential.https://github.com.helper": "!" + ISSUER + " git-credential",
        "http.https://github.com.followRedirects": "false",
        "http.https://github.com.sslVerify": "true",
    }
    env["GIT_CONFIG_COUNT"] = str(len(config))
    for index, (key, value) in enumerate(config.items()):
        env[f"GIT_CONFIG_KEY_{index}"] = key
        env[f"GIT_CONFIG_VALUE_{index}"] = value
    os.execve(release, ["codex", *args], env)


def main(args):
    if len(args) == 2 and args[0] == "issue":
        require(
            os.getuid() == os.geteuid() == pwd.getpwnam(CUSTODIAN).pw_uid,
            "custodian_required",
        )
        os.environ.clear()
        os.environ.update(CLEAN_ENV)
        os.chdir("/")
        signal.alarm(20)
        worker = worker_profile(args[1])
        print(mint(worker, key_path(worker, read=True)))
        return 0
    if args in (["retire"], ["package-check"]):
        manage(args[0])
        return 0
    action, *rest = args
    if action == "git-credential" and len(rest) == 1:
        credential(rest[0], sys.stdin.buffer, sys.stdout)
        return 0
    if action == "gh":
        return gh(rest)
    if action == "codex":
        codex(rest)
        return 0
    parser = argparse.ArgumentParser(prog="agent-platform-worker dev-auth")
    parser.add_argument("action", choices=("check", "provision", "disable", "recover"))
    parser.add_argument("--worker", choices=WORKERS)
    parser.add_argument("--approve", action="store_true")
    options = parser.parse_args(args)
    require(options.action == "check" or options.approve, "explicit_approval_required")
    require(
        options.action not in ("check", "provision") or options.worker,
        "explicit_worker_required",
    )
    if options.action == "check":
        credentials, codex_status, readiness = check_readiness(options.worker)
        print(f"credentials={credentials}")
        print(f"codex={codex_status}")
        print(f"supervised_development={readiness}")
    else:
        print(manage(options.action, options.worker))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Blocked as error:
        print("dev-auth: " + str(error), file=sys.stderr)
    except Exception:
        print("dev-auth: operation_failed", file=sys.stderr)
    raise SystemExit(1)
