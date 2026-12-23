"""Prepare writable runtime files for policy and local data."""

from __future__ import annotations

import shutil
from pathlib import Path

from privacy_gateway.settings import Settings


def _example_policy() -> Path:
    return Path(__file__).resolve().parents[2] / "config" / "example_policy.yaml"


def prepare_runtime(settings: Settings) -> Path:
    data_dir = settings.resolve_path(settings.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    policy_path = settings.resolve_path(settings.policy_path)
    example = _example_policy()

    # Never write Decode UI policy edits back onto the committed example file.
    if example.exists() and policy_path.resolve() == example.resolve():
        runtime_policy = data_dir / "policy.yaml"
        if not runtime_policy.exists():
            shutil.copyfile(example, runtime_policy)
        settings.policy_path = str(runtime_policy)
        policy_path = runtime_policy

    if not policy_path.exists() and example.exists():
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(example, policy_path)

    default_snapshot = data_dir / "policy.default.yaml"
    if policy_path.exists() and not default_snapshot.exists():
        shutil.copyfile(policy_path, default_snapshot)
    return policy_path
