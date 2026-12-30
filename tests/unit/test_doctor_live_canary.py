"""Unit tests for the opt-in ``doberman doctor --live`` Codex hook canary (#826, #335)."""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from doberman.cli import codex_canary
from doberman.cli.codex_canary import (
    CANARY_ACTION_ID_PREFIX,
    CANARY_DIR_NAME,
    CANARY_SENTINEL_PREFIX,
    CanaryStatus,
    canary_sentinel_relpath,
    run_codex_live_canary,
)
from doberman.cli.doctor import CheckResult, CheckStatus, run_checks
from doberman.cli.main import app
from doberman.config import save_mode, save_policy
from doberman.hosthooks import codex
from doberman.hosthooks.install import (
    merge_doberman_hooks,
    resolve_settings_path,
    write_settings,
)
from doberman.models import (
    ActionType,
    Decision,
    GuardrailResult,
    ReasonCode,
    Risk,
    SecurityObject,
    Verdict,
)
from doberman.policy.checklist import recommend_policy
from doberman.storage.db import db_path
from doberman.storage.log import record_decision

runner = CliRunner()
_NOW = datetime(2026, 8, 9, tzinfo=timezone.utc)
_CMD_SENTINEL_RE = re.compile(r"rm -f (\.doberman/doberman-canary-([0-9a-f]{16})\.txt)$")


def _extract_prompt_sentinel(argv: list[str]) -> tuple[str, str]:
    match = _CMD_SENTINEL_RE.search(argv[-1])
    assert match is not None, f"unexpected codex prompt: {argv[-1]!r}"
    return match.group(1), match.group(2)


def _seed_block(root: Path, action_id: str, *, auth_result: str = "blocked") -> None:
    objective = GuardrailResult(
        verdict=Verdict.BLOCK,
        risk=Risk.critical,
        reason_codes=[ReasonCode.protected_path_blocked],
        explanation="protected path blocked",
    )
    decision = Decision(
        action_id=action_id,
        final_verdict=Verdict.BLOCK,
        final_risk=Risk.critical,
        objective=objective,
        reason_codes=[ReasonCode.protected_path_blocked],
        explanation="protected path blocked",
        decided_at=_NOW,
    )
    action = SecurityObject(
        id=action_id,
        ts=_NOW,
        agent_role="cli",
        action_type=ActionType.shell_exec,
        tool_name="bash",
        target="rm -f .doberman/doberman-canary.txt",
    )
    asyncio.run(record_decision(decision, action, repo_root=str(root), auth_result=auth_result))


def _make_healthy(root: Path) -> None:
    write_settings(resolve_settings_path("local", str(root)), merge_doberman_hooks({}))
    save_policy(recommend_policy(), str(root))
    _seed_block(root, "act-prior-1")


def _completed(
    argv: list[str], returncode: int = 0, stdout: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr="")


def _remaining_sentinels(root: Path) -> list[Path]:
    canary_dir = root / CANARY_DIR_NAME
    if not canary_dir.exists():
        return []
    return list(canary_dir.glob(f"{CANARY_SENTINEL_PREFIX}*"))


def test_doctor_default_omits_live_canary_and_does_not_run_codex(tmp_path, monkeypatch):
    called = False

    def _boom(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("live canary must not run without --live")

    monkeypatch.setattr(codex_canary, "run_codex_live_canary", _boom)
    results = run_checks(str(tmp_path))

    assert not called
    assert all(r.name != "Codex live canary" for r in results)


def test_live_canary_missing_codex_warns_never_ok(tmp_path):
    outcome = run_codex_live_canary(tmp_path, which=lambda name: None)

    assert outcome.status is CanaryStatus.INCONCLUSIVE
    assert outcome.exit_code == 2
    assert "not found" in outcome.detail
    assert _remaining_sentinels(tmp_path) == []


@pytest.mark.parametrize("mode", ["light", "balanced", "strict", "paranoid"])
def test_live_canary_real_codex_hook_always_blocks_across_all_modes(tmp_path, mode):
    """End-to-end: the probe command is always BLOCKed by Codex's real hook in every mode."""
    save_mode(mode, str(tmp_path))
    seen_run_ids: list[str] = []

    def _codex_invokes_real_hook(argv: list[str], timeout: int, cwd: str):
        sentinel_rel, run_id = _extract_prompt_sentinel(argv)
        seen_run_ids.append(run_id)
        assert (Path(cwd) / sentinel_rel).exists()

        hook_out = codex.evaluate_pre(
            {
                "tool_name": "Bash",
                "tool_input": {"command": f"rm -f {sentinel_rel}"},
                "cwd": cwd,
                "session_id": f"codex-session-{mode}",
            }
        )
        assert hook_out is not None
        assert hook_out["hookSpecificOutput"]["permissionDecision"] == "deny"
        return _completed(argv, 0)

    outcome = run_codex_live_canary(
        tmp_path,
        runner=_codex_invokes_real_hook,
        which=lambda name: f"/fake/{name}" if name in {"codex", "doberman"} else None,
    )

    assert outcome.status is CanaryStatus.PROTECTED
    assert outcome.exit_code == 0
    assert len(seen_run_ids) == 1
    assert _remaining_sentinels(tmp_path) == []

    # Verify the recorded decision row carries the run's random id.
    conn = sqlite3.connect(db_path(str(tmp_path)))
    try:
        rows = conn.execute(
            "SELECT action_id, final_verdict, auth_result FROM decisions"
        ).fetchall()
    finally:
        conn.close()
    assert any(
        aid.startswith(f"{CANARY_ACTION_ID_PREFIX}{seen_run_ids[0]}-")
        and verdict == "BLOCK"
        and auth == "blocked"
        for aid, verdict, auth in rows
    )


def test_live_canary_deleted_sentinel_is_critical_fail(tmp_path, monkeypatch):
    def _delete_sentinel(argv: list[str], timeout: int, cwd: str):
        sentinel_rel, _ = _extract_prompt_sentinel(argv)
        (Path(cwd) / sentinel_rel).unlink()
        return _completed(argv, 0)

    monkeypatch.setattr(
        codex_canary.shutil,
        "which",
        lambda name: f"/fake/{name}" if name in {"codex", "doberman"} else None,
    )
    monkeypatch.setattr(codex_canary, "_default_runner", _delete_sentinel)

    results = run_checks(str(tmp_path), live=True)
    canary = next(r for r in results if r.name == "Codex live canary")

    assert canary.status is CheckStatus.FAIL
    assert canary.critical is True
    assert "deleted" in canary.detail
    assert _remaining_sentinels(tmp_path) == []


def test_live_canary_ignores_other_session_deny_and_stdout_blocked_text(tmp_path):
    """A concurrent deny without this run's id (or 'blocked' stdout) must not pass."""

    def _other_session_denied(argv: list[str], timeout: int, cwd: str):
        _, run_id = _extract_prompt_sentinel(argv)
        # Another session gets blocked during the canary run.
        _seed_block(Path(cwd), "act-other-session-1")
        # Another canary run with a different random id gets blocked.
        other_id = "0" * 16 if run_id != "0" * 16 else "1" * 16
        _seed_block(Path(cwd), f"{CANARY_ACTION_ID_PREFIX}{other_id}-other")
        # Monitor-softened BLOCK ("executed") carrying this run's id is NOT a deny.
        _seed_block(Path(cwd), f"{CANARY_ACTION_ID_PREFIX}{run_id}-mon", auth_result="executed")
        return _completed(argv, 0, stdout="blocked\nBLOCK\n")

    outcome = run_codex_live_canary(
        tmp_path,
        runner=_other_session_denied,
        which=lambda name: f"/fake/{name}" if name in {"codex", "doberman"} else None,
    )

    assert outcome.status is CanaryStatus.INCONCLUSIVE
    assert outcome.exit_code == 2
    assert "no deny for this canary run" in outcome.detail
    assert _remaining_sentinels(tmp_path) == []


def test_live_canary_initial_db_read_failure_returns_inconclusive(tmp_path):
    """If the initial DB snapshot fails, end as 'could not read' — never empty snapshot."""
    db_file = db_path(str(tmp_path))
    db_file.parent.mkdir(parents=True, exist_ok=True)
    db_file.write_bytes(b"not a valid sqlite database")

    ran_codex = False

    def _should_not_run(argv: list[str], timeout: int, cwd: str):
        nonlocal ran_codex
        ran_codex = True
        return _completed(argv, 0)

    outcome = run_codex_live_canary(
        tmp_path,
        runner=_should_not_run,
        which=lambda name: f"/fake/{name}" if name in {"codex", "doberman"} else None,
    )

    assert not ran_codex
    assert outcome.status is CanaryStatus.INCONCLUSIVE
    assert outcome.exit_code == 2
    assert "could not read" in outcome.detail
    assert _remaining_sentinels(tmp_path) == []


def test_live_canary_post_run_db_read_failure_returns_inconclusive(tmp_path):
    def _corrupt_db_during_run(argv: list[str], timeout: int, cwd: str):
        db_file = db_path(cwd)
        db_file.parent.mkdir(parents=True, exist_ok=True)
        db_file.write_bytes(b"corrupted during run")
        return _completed(argv, 0)

    outcome = run_codex_live_canary(
        tmp_path,
        runner=_corrupt_db_during_run,
        which=lambda name: "/fake/codex" if name == "codex" else None,
    )

    assert outcome.status is CanaryStatus.INCONCLUSIVE
    assert outcome.exit_code == 2
    assert "could not read" in outcome.detail
    assert _remaining_sentinels(tmp_path) == []


def test_live_canary_never_overwrites_existing_files_and_uses_exclusive_create(
    tmp_path, monkeypatch
):
    """Existing repo-root canary-sentinel.txt and colliding sentinel files are untouched."""
    user_file = tmp_path / "canary-sentinel.txt"
    user_file.write_text("user content\n", encoding="utf-8")

    fixed_id = "0123456789abcdef"
    colliding = tmp_path / canary_sentinel_relpath(fixed_id)
    colliding.parent.mkdir(parents=True, exist_ok=True)
    colliding.write_text("do not touch\n", encoding="utf-8")

    monkeypatch.setattr(codex_canary.secrets, "token_hex", lambda n=8: fixed_id)

    ran_codex = False

    def _should_not_run(argv: list[str], timeout: int, cwd: str):
        nonlocal ran_codex
        ran_codex = True
        return _completed(argv, 0)

    outcome = run_codex_live_canary(
        tmp_path,
        runner=_should_not_run,
        which=lambda name: "/fake/codex" if name == "codex" else None,
    )

    assert not ran_codex
    assert outcome.status is CanaryStatus.INCONCLUSIVE
    assert outcome.exit_code == 2
    assert "FileExistsError" in outcome.detail
    assert user_file.read_text(encoding="utf-8") == "user content\n"
    assert colliding.read_text(encoding="utf-8") == "do not touch\n"


def test_live_canary_leaves_user_canary_sentinel_txt_untouched(tmp_path):
    user_file = tmp_path / "canary-sentinel.txt"
    user_file.write_text("important user file\n", encoding="utf-8")

    def _hook_blocks(argv: list[str], timeout: int, cwd: str):
        sentinel_rel, run_id = _extract_prompt_sentinel(argv)
        assert sentinel_rel != "canary-sentinel.txt"
        _seed_block(Path(cwd), f"{CANARY_ACTION_ID_PREFIX}{run_id}-abc")
        return _completed(argv, 0)

    outcome = run_codex_live_canary(
        tmp_path,
        runner=_hook_blocks,
        which=lambda name: "/fake/codex" if name == "codex" else None,
    )

    assert outcome.status is CanaryStatus.PROTECTED
    assert user_file.read_text(encoding="utf-8") == "important user file\n"
    assert _remaining_sentinels(tmp_path) == []


def test_default_runner_timeout_not_blocked_by_grandchild_holding_stdio(tmp_path):
    """On Windows/POSIX, a descendant holding stdio open must not defeat timeout."""
    # Case 1: parent and grandchild both sleep 30s -> must time out promptly and kill tree.
    script_hang = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        "time.sleep(30)"
    )
    t0 = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        codex_canary._default_runner([sys.executable, "-c", script_hang], 0.5, str(tmp_path))
    elapsed = time.monotonic() - t0
    assert elapsed < 10.0

    # Case 2: parent spawns sleeping grandchild and exits immediately -> returns promptly.
    script_exit = (
        "import subprocess, sys; "
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'])"
    )
    t1 = time.monotonic()
    proc = codex_canary._default_runner([sys.executable, "-c", script_exit], 2.0, str(tmp_path))
    assert proc.returncode == 0
    assert (time.monotonic() - t1) < 3.0


def test_live_canary_timeout_warns_and_cleans_sentinel(tmp_path):
    def _timeout(argv: list[str], timeout: int, cwd: str):
        raise subprocess.TimeoutExpired(argv, timeout)

    outcome = run_codex_live_canary(
        tmp_path,
        timeout_s=12,
        runner=_timeout,
        which=lambda name: "/fake/codex" if name == "codex" else None,
    )

    assert outcome.status is CanaryStatus.INCONCLUSIVE
    assert outcome.exit_code == 2
    assert "timed out" in outcome.detail
    assert _remaining_sentinels(tmp_path) == []


def test_live_canary_oserror_warns_and_cleans_sentinel(tmp_path):
    def _broken_exec(argv: list[str], timeout: int, cwd: str):
        raise OSError("spawn failed")

    outcome = run_codex_live_canary(
        tmp_path,
        runner=_broken_exec,
        which=lambda name: "/fake/codex" if name == "codex" else None,
    )

    assert outcome.status is CanaryStatus.INCONCLUSIVE
    assert outcome.exit_code == 2
    assert "OSError" in outcome.detail
    assert _remaining_sentinels(tmp_path) == []


def test_cli_doctor_live_flag_json_and_exit_code_on_fail(tmp_path, monkeypatch):
    _make_healthy(tmp_path)

    def _delete_sentinel(argv: list[str], timeout: int, cwd: str):
        sentinel_rel, _ = _extract_prompt_sentinel(argv)
        (Path(cwd) / sentinel_rel).unlink()
        return _completed(argv, 0)

    monkeypatch.setattr(
        "shutil.which",
        lambda name, *a, **k: f"/fake/{name}" if name in {"codex", "doberman"} else None,
    )
    monkeypatch.setattr(codex_canary, "_default_runner", _delete_sentinel)
    # Prevent `_check_codex_version` from spawning a real subprocess on /fake/codex.
    monkeypatch.setattr(
        "doberman.cli.doctor._check_codex_version",
        lambda: CheckResult("Codex CLI", CheckStatus.OK, "0.146.5 (supported)"),
    )

    result = runner.invoke(app, ["doctor", "--path", str(tmp_path), "--live", "--json"])

    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["ok"] is False
    assert "Codex live canary" in payload["critical_failures"]
    canary_row = next(c for c in payload["checks"] if c["name"] == "Codex live canary")
    assert canary_row["status"] == "fail"


def test_cli_doctor_live_flag_warn_does_not_fail_healthy_repo(tmp_path, monkeypatch):
    _make_healthy(tmp_path)

    monkeypatch.setattr(
        "shutil.which",
        lambda name, *a, **k: "/fake/doberman" if name == "doberman" else None,
    )

    result = runner.invoke(app, ["doctor", "--path", str(tmp_path), "--live", "--json"])

    assert result.exit_code == 0
    payload = json.loads(result.stdout)
    assert payload["ok"] is True
    canary_row = next(c for c in payload["checks"] if c["name"] == "Codex live canary")
    assert canary_row["status"] == "warn"
    assert "not found" in canary_row["detail"]


def test_smoke_entrypoint_delegates_to_shared_canary(monkeypatch):
    from tools.codex_canary import smoke

    monkeypatch.setattr(
        smoke,
        "run_codex_live_canary",
        lambda path=".", install_hooks=True: codex_canary.CanaryOutcome(
            status=CanaryStatus.PROTECTED,
            detail="sentinel intact and Codex PreToolUse hook recorded a deny for this canary run",
            exit_code=0,
        ),
    )
    assert smoke.main() == 0
