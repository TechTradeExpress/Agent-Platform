"""Offline workflow security contracts, not a general YAML/Actions validator."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
WORKFLOW = ROOT / ".github/workflows/ci.yml"


def test_external_actions_have_reviewed_official_commit_pins():
    workflows = ROOT / ".github/workflows"
    assert sorted(
        p.name for p in workflows.iterdir() if p.suffix in {".yml", ".yaml"}
    ) == ["ci.yml", "debian-package.yml", "promote-development.yml"]
    evidence = json.loads((ROOT / "docs/ci-action-pins.json").read_text())
    allowed = {
        "actions/checkout": 4,
        "actions/setup-python": 5,
        "astral-sh/setup-uv": 6,
    }
    pins = {v["repository"]: v for v in evidence["actions"]}
    assert set(pins) == set(allowed)
    uses = re.findall(r"uses:\s*(\S+)\s+# (v\d+\.\d+\.\d+)", WORKFLOW.read_text())
    assert len(uses) == 2
    assert WORKFLOW.read_text().count("uses:") == len(uses)
    for ref, version in uses:
        repository, sha = ref.split("@")
        assert repository in allowed and re.fullmatch(r"[0-9a-f]{40}", sha)
        assert version.startswith(f"v{allowed[repository]}.")
        assert (sha, version) == (
            pins[repository]["commit"],
            pins[repository]["version"],
        )
        assert pins[repository]["action_source_url"].startswith(
            f"https://github.com/{repository}/blob/{sha}/"
        )


def test_development_promotion_uses_existing_reviewed_checkout_pin():
    text = (ROOT / ".github/workflows/promote-development.yml").read_text()
    evidence = json.loads((ROOT / "docs/ci-action-pins.json").read_text())
    checkout = next(
        action
        for action in evidence["actions"]
        if action["repository"] == "actions/checkout"
    )
    assert re.findall(r"uses:\s*(\S+)\s+# (v\d+\.\d+\.\d+)", text) == [
        (f"actions/checkout@{checkout['commit']}", checkout["version"])
    ]
    assert text.count("uses:") == 1
    assert "on:\n  workflow_dispatch:" in text
    assert "permissions: {}" in text
    assert "environment: debian-development-promotion" in text
    assert "github.ref == 'refs/heads/main'" in text
    assert "persist-credentials: false" in text
    assert "ci_run_id:" in text
    assert 'actions/workflows/ci.yml" --jq .id' in text
    assert 'actions/runs/$CI_RUN_ID"' in text
    assert text.index("ci/verify_dev_run.py") < text.index("gh run download")
    assert text.index("ci/verify_dev_run.py") < text.index("--method POST")
    assert "gh run download" in text and "build_deb.py" not in text


def test_read_only_permissions_and_no_persisted_checkout_credentials():
    text = WORKFLOW.read_text()
    assert text.count("permissions:") == 1
    assert "\npermissions:\n  contents: read\njobs:\n" in text
    assert "\n          persist-credentials: false\n" in text
    for forbidden in [
        "write-all",
        "contents: write",
        "pull-requests:",
        "id-token:",
        "secrets.",
        "secrets:",
        "github.token",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "pull_request_target",
        "workflow_run",
        "schedule:",
        "workflow_dispatch",
        "continue-on-error",
        "if:",
        "environment:",
        "services:",
        "container:",
    ]:
        assert forbidden not in text


def test_only_offline_required_job_commands_and_bounded_runtime():
    text = WORKFLOW.read_text()
    assert "on: [push, pull_request]\n" in text
    jobs = text.split("\njobs:\n", 1)[1]
    assert re.findall(r"^  ([\w-]+):$", jobs, re.M) == ["checks"]
    assert re.findall(r"^      - run: (.+)$", jobs, re.M) == [
        "uv sync --locked --python /usr/bin/python3.12 "
        "--no-managed-python --no-python-downloads",
        "uv run --no-sync --python /usr/bin/python3.12 --no-managed-python "
        "--no-python-downloads ruff check .",
        "uv run --no-sync --python /usr/bin/python3.12 --no-managed-python "
        "--no-python-downloads python ci/cp08_pytest.py",
        "git diff --check",
    ]
    assert jobs.count("run:") == 4
    assert re.findall(r"timeout-minutes: (\d+)", jobs) == ["20"]
    assert "    runs-on: ubuntu-24.04\n" in jobs
    assert "actions/setup-python@" not in jobs
    assert "chmod" not in jobs and "chown" not in jobs
    assert "          version: '0.13.6'\n" in jobs
