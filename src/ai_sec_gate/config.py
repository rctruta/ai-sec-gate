"""Declarative configuration loader merging built-in rules.toml with repo overrides."""
from __future__ import annotations

import pathlib
import tomllib
from typing import Any

RULES_PATH = pathlib.Path(__file__).with_name("rules.toml")


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


def load_config(target_root: pathlib.Path) -> dict[str, Any]:
    """Load default rules.toml and merge [tool.ai_sec_gate] overrides if present."""
    with RULES_PATH.open("rb") as f:
        base = tomllib.load(f)

    override: dict[str, Any] = {}
    dedicated = target_root / ".ai-sec-gate.toml"
    pyproject = target_root / "pyproject.toml"

    if dedicated.is_file():
        with dedicated.open("rb") as f:
            data = tomllib.load(f)
        override = data.get("tool", {}).get("ai_sec_gate", data)
    elif pyproject.is_file():
        with pyproject.open("rb") as f:
            data = tomllib.load(f)
        override = data.get("tool", {}).get("ai_sec_gate", {})

    return _deep_merge(base, override)
