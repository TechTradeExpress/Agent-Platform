#!/usr/bin/env python3
"""Verify successful main push runs from both promotion prerequisite workflows."""

import json
import sys
from pathlib import Path


def attempt_for(run, repository, workflow, source):
    identity = {
        "workflow_id": workflow,
        "head_sha": source,
        "event": "push",
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
    }
    attempt = run.get("run_attempt") if isinstance(run, dict) else None
    if (
        not isinstance(run, dict)
        or any(run.get(key) != value for key, value in identity.items())
        or any(
            not isinstance(run.get(key), dict)
            or run[key].get("full_name") != repository
            for key in ("head_repository", "repository")
        )
        or type(attempt) is not int
        or attempt < 1
    ):
        raise ValueError("run is not an eligible successful main push")
    return attempt


def package_attempt(package, package_workflow, ci, ci_workflow, repository, source):
    if package_workflow == ci_workflow:
        raise ValueError("distinct Debian package and canonical CI workflows required")
    attempt_for(ci, repository, ci_workflow, source)
    return attempt_for(package, repository, package_workflow, source)


if __name__ == "__main__":
    package, package_id, ci, ci_id, repo, sha = sys.argv[1:]
    print(
        package_attempt(
            json.loads(Path(package).read_text()),
            int(package_id),
            json.loads(Path(ci).read_text()),
            int(ci_id),
            repo,
            sha,
        )
    )
