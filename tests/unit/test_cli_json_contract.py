"""Contract tests for CLI machine-readable --json output guarantees (CLI.md:109-119, #718)."""

from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta, timezone
from typing import Callable

import pytest
from typer.testing import CliRunner

from doberman.cli.main import app
from doberman.config import save_policy
from doberman.policy.checklist import recommend_policy
from doberman.storage.approval_memory import remember
from doberman.storage.policy_catalogue import read_versions

runner = CliRunner()


@pytest.fixture
def seeded_repo(tmp_path) -> str:
    root = str(tmp_path)
    save_policy(recommend_policy().with_mode("strict"), root)
    save_policy(recommend_policy().with_mode("balanced"), root)
    return root


@pytest.mark.parametrize(
    "command_args_fn",
    [
        lambda root: ["status", "--path", root, "--json"],
        lambda root: ["scan", "--path", root, "--json"],
        lambda root: ["doctor", "--path", root, "--json"],
        lambda root: ["policy-history", "--path", root, "--json"],
        lambda root: ["policy-versions", "--path", root, "--json"],
        lambda root: [
            "policy-versions",
            "--path",
            root,
            "--show",
            read_versions(root)[0]["version"],
            "--json",
        ],
        lambda root: ["tune", "--path", root, "--json"],
        lambda root: ["approvals", "status", "--path", root, "--json"],
    ],
    ids=[
        "status",
        "scan",
        "doctor",
        "policy-history",
        "policy-versions",
        "policy-versions-show",
        "tune",
        "approvals-status",
    ],
)
def test_cli_json_modes_satisfy_contract(
    seeded_repo: str, command_args_fn: Callable[[str], list[str]]
) -> None:
    args = command_args_fn(seeded_repo)
    result = runner.invoke(app, args)
    assert result.stdout, f"Empty stdout for {args}"
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 1, (
        f"Expected compact single-line JSON, got {len(lines)} lines: {result.stdout}"
    )

    # Parses as JSON
    data = json.loads(result.stdout)
    assert isinstance(data, (dict, list))

    # Compact separators: no whitespace around delimiters
    assert '", "' not in result.stdout
    assert '": "' not in result.stdout

    # Deterministic sorted keys and compact separators
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"))
    assert result.stdout.strip() == canonical

    # Determinism: byte-for-byte identical on a rerun
    rerun = runner.invoke(app, args)
    assert rerun.stdout == result.stdout


def test_approvals_status_json_reports_enabled_memory(tmp_path) -> None:
    root = str(tmp_path)
    save_policy(recommend_policy().with_approval_memory_seconds(300), root)

    result = runner.invoke(app, ["approvals", "status", "--path", root, "--json"])

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert set(data) == {"enabled", "ttl_seconds", "live_entries"}
    assert data["enabled"] is True
    assert data["ttl_seconds"] == 300
    assert isinstance(data["ttl_seconds"], int)
    assert data["live_entries"] == 0
    assert isinstance(data["live_entries"], int)


def test_approvals_status_json_reports_disabled_memory(tmp_path) -> None:
    root = str(tmp_path)
    save_policy(recommend_policy().with_approval_memory_seconds(0), root)

    result = runner.invoke(app, ["approvals", "status", "--path", root, "--json"])

    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["enabled"] is False
    assert data["ttl_seconds"] == 0
    assert data["live_entries"] == 0


def test_approvals_status_json_never_prints_fingerprints(tmp_path) -> None:
    root = str(tmp_path)
    now = datetime.now(timezone.utc)
    asyncio.run(
        remember(
            "hmac:json-contract",
            repo_root=root,
            session_id=None,
            required_tier="local_auth",
            action_type="shell_exec",
            method="local_auth",
            approved_at=now,
            expires_at=now + timedelta(minutes=5),
        )
    )

    result = runner.invoke(app, ["approvals", "status", "--path", root, "--json"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["live_entries"] == 1
    assert "hmac:json-contract" not in result.stdout
