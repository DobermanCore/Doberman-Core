"""Keep the optional pre-commit hooks identical to the lint commands CI runs."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def test_hooks_run_the_ci_lint_commands() -> None:
    config = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))

    hooks = [hook for repo in config["repos"] for hook in repo["hooks"]]
    entries = [hook["entry"] for hook in hooks]
    assert entries == ["ruff check .", "ruff format --check .", "lint-imports"]

    # An exact match also rules out --fix and other flags that change files.
    ci_commands = [step.get("run") for step in workflow["jobs"]["static"]["steps"]]
    assert set(entries) <= set(ci_commands)

    # Each hook checks the whole repository on every commit, like CI.
    assert all(hook["pass_filenames"] is False and hook["always_run"] is True for hook in hooks)
