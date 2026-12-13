import base64
import io
import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from test_pkg09_versioning import ROOT, load

auth = load("dev_auth_test", "packaging/worker-provisioning/dev_auth.py")
builder = load("dev_auth_builder", "packaging/build_deb.py")
candidate = load("dev_auth_candidate", "ci/verify_dev_candidate.py")
run = load("dev_auth_run", "ci/verify_dev_run.py")
SYNTHETIC_TOKEN = "fixture_" + "q" * 24
COMMAND = [
    "pr",
    "create",
    "--draft",
    "--head",
    "feature/demo",
    "--base",
    "main",
    "--title",
    "A test",
    "--body",
    "Only a test",
]


@pytest.fixture(scope="module")
def pem():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


@pytest.mark.parametrize("worker", sorted(auth.WORKERS))
@pytest.mark.parametrize("allowed", [True, False])
def test_installation_token_scope(worker, allowed, pem):
    events = []
    now = 1760000000
    app, installation = auth.WORKERS[worker]

    def exchange(method, path, secret, body=None):
        events.append(method)
        if method == "POST":
            assert path == f"/app/installations/{installation}/access_tokens"
            jwt_payload = secret.split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(jwt_payload + "==="))
            assert claims == {"iss": str(app), "iat": now - 60, "exp": now + 120}
            assert body == {
                "repository_ids": [1436076348],
                "permissions": auth.PERMISSIONS,
            }
            return {
                "token": SYNTHETIC_TOKEN,
                "permissions": auth.PERMISSIONS,
                "expires_at": datetime.fromtimestamp(now + 3600, UTC).isoformat(),
            }
        assert secret == SYNTHETIC_TOKEN
        if method == "GET":
            assert path == "/installation/repositories?per_page=2"
            return {
                "total_count": 1,
                "repositories": [
                    {"id": 1436076348 if allowed else 99, "full_name": auth.REPOSITORY}
                ],
            }
        assert path == "/installation/token"

    if allowed:
        assert auth.mint(worker, pem, exchange, lambda: now) == SYNTHETIC_TOKEN
        assert events == ["POST", "GET"]
    else:
        with pytest.raises(auth.Blocked, match="unexpected_token_repository") as caught:
            auth.mint(worker, pem, exchange, lambda: now)
        assert SYNTHETIC_TOKEN not in str(caught.value)
        assert events == ["POST", "GET", "DELETE"]


def test_native_git_credential_round_trip(tmp_path):
    helper = tmp_path / "git-fixture"
    auth_path = ROOT / "packaging/worker-provisioning/dev_auth.py"
    helper.write_text(
        f"#!{os.sys.executable}\n"
        "import runpy, sys\n"
        f"definitions = runpy.run_path({str(auth_path)!r})\n"
        "definitions['credential'](sys.argv[1], sys.stdin.buffer, sys.stdout, "
        f"lambda: {SYNTHETIC_TOKEN!r})\n"
    )
    helper.chmod(0o700)
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "GIT_TERMINAL_PROMPT": "0"}
    cmd = [
        "git",
        "-c",
        f"credential.https://github.com.helper={helper}",
        "-c",
        "credential.https://github.com.useHttpPath=true",
        "credential",
        "fill",
    ]
    for protocol, host, path, accepted in (
        ("https", "github.com", auth.REPOSITORY + ".git", True),
        ("https", "github.com", auth.REPOSITORY, True),
        ("https", "github.com", auth.REPOSITORY + "-foreign", False),
        ("https", "github.com.example", auth.REPOSITORY, False),
        ("http", "github.com", auth.REPOSITORY, False),
    ):
        result = subprocess.run(
            cmd,
            input=f"protocol={protocol}\nhost={host}\npath={path}\n\n",
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
        assert (result.returncode == 0) == accepted
        assert (SYNTHETIC_TOKEN in result.stdout) == accepted
        assert SYNTHETIC_TOKEN not in result.stderr
    output = io.StringIO()
    auth.credential(
        "store", io.BytesIO(), output, lambda: pytest.fail("unexpected mint")
    )
    assert not output.getvalue()


def test_gh_execution_does_not_inherit_alternate_destinations(monkeypatch, capsys):
    monkeypatch.setenv("GH_HOST", "foreign.example")
    monkeypatch.setenv("GH_DEBUG", "api")
    monkeypatch.setenv("HTTPS_PROXY", "https://foreign.example")
    monkeypatch.setattr(auth, "issued_token", lambda: SYNTHETIC_TOKEN)
    config_path = None

    def execute(args, *, env, check):
        nonlocal config_path
        assert args[0:4] == ["/usr/bin/gh", "pr", "create", "--draft"]
        assert "--repo=github.com/" + auth.REPOSITORY in args
        assert SYNTHETIC_TOKEN not in str(args)
        assert env["GH_TOKEN"] == SYNTHETIC_TOKEN and env["GH_HOST"] == "github.com"
        assert not {"GH_DEBUG", "HTTPS_PROXY"} & env.keys()
        config_path = Path(env["GH_CONFIG_DIR"])
        assert config_path.stat().st_mode & 0o777 == 0o700
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(auth.subprocess, "run", execute)
    assert auth.gh(COMMAND) == 0
    assert not config_path.exists()
    assert SYNTHETIC_TOKEN not in str(capsys.readouterr())
    with pytest.raises(SystemExit):
        auth.gh_args([*COMMAND, "--repo", "foreign.example/owner/repo"])
    with pytest.raises(auth.Blocked):
        auth.gh_args(["api", "https://foreign.example"])


def test_managed_grant_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setattr(auth, "SUDOERS", tmp_path)
    monkeypatch.setattr(auth, "directory", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(auth.os, "getuid", lambda: 0)
    monkeypatch.setattr(auth.os, "geteuid", lambda: 0)
    # Provision preflight is exercised against actual Debian paths by lifecycle CI.
    # Here exercise the managed-file primitives as this unprivileged test owner.
    original_leaf = auth.leaf
    owner = tmp_path.stat().st_uid
    group = tmp_path.stat().st_gid

    def managed_leaf(path, _owner, mode, limit, **kwargs):
        return original_leaf(path, owner, mode, limit, gid=group)

    monkeypatch.setattr(auth, "leaf", managed_leaf)
    grant = tmp_path / auth.GRANT
    pending = tmp_path / auth.PENDING
    pending.touch()
    pending.chmod(0o440)
    assert auth.manage("recover") == "DISABLED"
    assert not pending.exists()
    grant.symlink_to(tmp_path / "foreign")
    with pytest.raises(OSError):
        auth.manage("retire")
    assert grant.is_symlink()
    grant.unlink()
    grant.write_bytes(auth.RULES["worker01"])
    grant.chmod(0o440)
    assert auth.manage("package-check") == "ENABLED"
    assert auth.manage("disable") == "DISABLED"
    assert not grant.exists()


def test_candidate_reproducibility_and_exact_inventory(tmp_path):
    sha, tree = "a" * 40, "b" * 40
    output, rebuilt = tmp_path / "candidate", tmp_path / "rebuilt"
    for target in (output, rebuilt):
        archives = builder.build(
            ROOT,
            target,
            10,
            sha,
            1700000000,
            candidate=True,
            source_tree=tree,
            development_serial=101,
        )
    version = candidate.verify(
        output, sha, tree, candidate.digest(output / "SHA256SUMS")
    )
    assert version == builder.development_version(sha, 101)
    for path in output.iterdir():
        assert candidate.digest(path) == candidate.digest(rebuilt / path.name)
    for prior in ("0.1.0-9", builder.development_version("f" * 40, 100)):
        subprocess.run(["dpkg", "--compare-versions", version, "gt", prior], check=True)
    subprocess.run(
        ["dpkg", "--compare-versions", version, "lt", "0.1.0-10"], check=True
    )
    contents = {
        role: subprocess.check_output(["dpkg-deb", "-c", path], text=True)
        for role, path in archives.items()
    }
    assert "/dev-auth/dev_auth.py" in contents["worker"]
    assert "/dev-auth/" not in contents["control"]
    assert "sudo" in subprocess.check_output(
        ["dpkg-deb", "-f", archives["worker"], "Depends"], text=True
    )
    with pytest.raises(ValueError):
        candidate.verify(output, sha, tree, "c" * 64)
    (output / "foreign").touch()
    with pytest.raises(ValueError, match="inventory"):
        candidate.verify(output, sha, tree)


def test_promotion_rejects_noncanonical_runs():
    repository = "TechTradeExpress/Agent-Platform"
    sha = "a" * 40
    metadata = {
        "workflow_id": 123,
        "head_sha": sha,
        "event": "push",
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": repository},
        "head_repository": {"full_name": repository},
        "run_attempt": 2,
    }
    assert run.attempt_for(metadata, repository, 123, sha) == 2
    for field, value in (
        ("event", "pull_request"),
        ("head_branch", "feature/demo"),
        ("status", "in_progress"),
        ("conclusion", "failure"),
        ("workflow_id", 9),
        ("head_sha", "b" * 40),
        ("head_repository", {"full_name": "foreign/fork"}),
    ):
        with pytest.raises(ValueError):
            run.attempt_for({**metadata, field: value}, repository, 123, sha)


@pytest.fixture
def promotion_runs():
    repository = "TechTradeExpress/Agent-Platform"
    sha = "a" * 40
    metadata = {
        "head_sha": sha,
        "event": "push",
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
        "repository": {"full_name": repository},
        "head_repository": {"full_name": repository},
    }
    package = {**metadata, "workflow_id": 123, "run_attempt": 3}
    ci = {**metadata, "workflow_id": 456, "run_attempt": 1}
    return package, ci, repository, sha


def test_promotion_accepts_both_exact_runs_and_uses_package_attempt(promotion_runs):
    package, ci, repository, sha = promotion_runs
    assert run.package_attempt(package, 123, ci, 456, repository, sha) == 3
    with pytest.raises(ValueError):
        run.package_attempt(package, 123, package, 123, repository, sha)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("status", "in_progress"),
        ("conclusion", "failure"),
        ("conclusion", "cancelled"),
        ("conclusion", None),
        ("head_sha", "b" * 40),
        ("head_branch", "feature/demo"),
        ("event", "pull_request"),
        ("workflow_id", 123),
        ("repository", {"full_name": "foreign/fork"}),
        ("head_repository", {"full_name": "foreign/fork"}),
    ],
)
def test_promotion_rejects_ineligible_canonical_ci(promotion_runs, key, value):
    package, ci, repository, sha = promotion_runs
    with pytest.raises(ValueError):
        run.package_attempt(package, 123, {**ci, key: value}, 456, repository, sha)


@pytest.mark.parametrize("ci", [None, {}, {"message": "Not Found"}])
def test_promotion_requires_canonical_ci_evidence(promotion_runs, ci):
    package, _, repository, sha = promotion_runs
    with pytest.raises(ValueError):
        run.package_attempt(package, 123, ci, 456, repository, sha)


@pytest.mark.parametrize("credentials", ["READY_DISABLED", "ENABLED"])
def test_root_check_only_reports_credential_configuration(
    monkeypatch, capsys, credentials
):
    def manage(action, worker):
        assert (action, worker) == ("check", "worker01")
        return credentials

    monkeypatch.setattr(auth, "manage", manage)
    monkeypatch.setattr(
        auth, "select_codex", lambda *_: pytest.fail("unexpected PATH lookup")
    )
    assert auth.main(["check", "--worker", "worker01"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"credentials={credentials}",
        "codex=NOT_CHECKED_RUN_AS_AGENTDEV",
    ]


@pytest.mark.parametrize(("uid", "euid"), [(0, 0), (1000, 0), (0, 1000), (1001, 1001)])
def test_codex_paths_require_unprivileged_agentdev(monkeypatch, uid, euid):
    monkeypatch.setattr(auth.os, "getuid", lambda: uid)
    monkeypatch.setattr(auth.os, "geteuid", lambda: euid)
    monkeypatch.setattr(auth.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=1000))
    monkeypatch.setattr(
        auth, "select_codex", lambda *_: pytest.fail("unexpected PATH lookup")
    )
    for args in (["codex"], ["codex-check"]):
        with pytest.raises(auth.Blocked, match="agentdev_required"):
            auth.main(args)


def test_codex_lookup_diagnostics(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(auth, "agentdev_required", lambda: None)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", "")
    with pytest.raises(auth.Blocked, match="codex_missing"):
        auth.main(["codex-check"])
    entry = tmp_path / "codex"
    entry.symlink_to("missing")
    with pytest.raises(auth.Blocked, match="codex_unusable"):
        auth.main(["codex"])
    entry.unlink()
    entry.touch()
    with pytest.raises(auth.Blocked, match="codex_unusable"):
        auth.main(["codex-check"])
    entry.chmod(0o700)
    assert auth.main(["codex-check"]) == 0
    assert capsys.readouterr().out.splitlines() == [
        "codex=PATH_SELECTED",
        "entrypoint='./codex'",
        "execution=NOT_RUN",
    ]
    with pytest.raises(auth.Blocked, match="^codex_exec_failed$"):
        auth.main(["codex"])


@pytest.fixture
def synthetic_codex_launcher():
    auth_path = ROOT / "packaging/worker-provisioning/dev_auth.py"
    launch = """
import runpy
import sys
from types import SimpleNamespace

auth = runpy.run_path(sys.argv[1])
auth["os"].getuid = auth["os"].geteuid = lambda: 1000
auth["pwd"].getpwnam = lambda name: SimpleNamespace(pw_uid=1000)
try:
    auth["main"](sys.argv[2:])
except auth["Blocked"] as error:
    sys.exit("dev-auth: " + str(error))
"""
    return [os.sys.executable, "-IB", "-c", launch, str(auth_path), "codex"]


def test_codex_exec_preserves_vendor_entrypoint_and_session(
    tmp_path, synthetic_codex_launcher
):
    credential_helper = f"!{auth.ISSUER} git-credential"
    vendor = tmp_path / "vendor"
    vendor.mkdir()
    for folder, version in (("v1", "1.0.0"), ("v2", "2.0.0")):
        directory = tmp_path / folder
        directory.mkdir()
        shim = vendor / folder
        shim.write_text(
            "#!/bin/sh\n"
            f"""printf '%s\\n' {version} "$0" "$PWD" "$@"\n"""
            'test "$GIT_CONFIG_COUNT" = 5 || exit 1\n'
            f"""test "$GIT_CONFIG_VALUE_2" = '{credential_helper}' || exit 2\n"""
            'test -z "$GH_TOKEN" || exit 3\n'
            f'test "${{PATH%%:*}}" = {auth.WRAPPERS} || exit 4\n'
            "exit 37\n"
        )
        shim.chmod(0o700)
        (directory / "codex").symlink_to(shim)
    for path, first, version, args in (
        ("v1:v2", "v1", "1.0.0", ["resume", "a session", "--no-daemon"]),
        ("v2:v1", "v2", "2.0.0", ["fork", "--last", "two words"]),
    ):
        result = subprocess.run(
            [*synthetic_codex_launcher, *args],
            cwd=tmp_path,
            env={"PATH": path, "GH_TOKEN": SYNTHETIC_TOKEN},
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        assert result.returncode == 37, result.stderr
        assert result.stdout.splitlines() == [
            version,
            f"{first}/codex",
            str(tmp_path),
            *args,
        ]

    invalid = tmp_path / "codex"
    invalid.write_text("invalid executable format")
    invalid.chmod(0o700)
    result = subprocess.run(
        synthetic_codex_launcher,
        cwd=tmp_path,
        env={"PATH": ".:v2"},
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 1
    assert result.stderr.strip() == "dev-auth: codex_exec_failed"
    assert not result.stdout


def test_codex_picks_up_in_place_vendor_upgrade(tmp_path, synthetic_codex_launcher):
    entry = tmp_path / "codex"
    for version in ("1.0.0", "2.0.0"):
        vendor = tmp_path / version
        vendor.write_text(
            f"#!{os.sys.executable}\n"
            "import json, os, sys\n"
            "count = int(os.environ['GIT_CONFIG_COUNT'])\n"
            "config = {os.environ[f'GIT_CONFIG_KEY_{i}']: "
            "os.environ[f'GIT_CONFIG_VALUE_{i}'] for i in range(count)}\n"
            f"print(json.dumps([{version!r}, sys.argv[0], config]))\n"
        )
        vendor.chmod(0o700)

    command = [*synthetic_codex_launcher, "--version"]
    env = {"PATH": str(tmp_path)}
    entry.symlink_to("1.0.0")
    before = subprocess.check_output(command, cwd=tmp_path, env=env, timeout=10)
    upgraded = tmp_path / "new-codex-link"
    upgraded.symlink_to("2.0.0")
    upgraded.replace(entry)
    after = subprocess.check_output(command, cwd=tmp_path, env=env, timeout=10)

    expected_config = {
        "credential.helper": "",
        "credential.https://github.com.useHttpPath": "true",
        "credential.https://github.com.helper": f"!{auth.ISSUER} git-credential",
        "http.https://github.com.followRedirects": "false",
        "http.https://github.com.sslVerify": "true",
    }
    assert json.loads(before) == ["1.0.0", str(entry), expected_config]
    assert json.loads(after) == ["2.0.0", str(entry), expected_config]


def test_worker_role_check_clears_dash_cache(tmp_path):
    control = tmp_path / "agent-platform-control"
    control.write_text("#!/bin/sh\nexit 0\n")
    control.chmod(0o700)
    (tmp_path / "status").touch()
    lifecycle = (ROOT / "packaging/debian/dev_auth_lifecycle.sh").read_text()
    helper = lifecycle.split("assert_control_absent() {", 1)[1].split("\n}", 1)[0]
    script = (
        "assert_control_absent() {"
        + helper.replace("/usr/bin/agent-platform-control", '"$CONTROL_PROBE"')
        + "\n}\n"
        "agent-platform-control\n"
        '/usr/bin/rm -- "$CONTROL_PROBE"\n'
        'test "$(command -v agent-platform-control)" = "$CONTROL_PROBE"\n'
        "assert_control_absent\n"
    )
    subprocess.run(
        ["/bin/dash", "-ec", script],
        env={
            "PATH": f"{tmp_path}:/usr/bin:/bin",
            "CONTROL_PROBE": str(control),
            "DPKG_ADMINDIR": str(tmp_path),
        },
        check=True,
        timeout=10,
    )
