"""Declarative configuration loader merging built-in rules.toml with allowlisted repo overrides."""
from __future__ import annotations

import pathlib
import tomllib
from typing import Any

from ai_sec_gate.safety import MAX_CONFIG_FILE_BYTES, safe_read_bytes

RULES_PATH = pathlib.Path(__file__).with_name("rules.toml")

_MAX_LIST_ITEMS = 200
_MAX_PATTERN_LEN = 256
_MAX_RULE_ID_LEN = 64
_MAX_PATH_LEN = 512


def _clean_str_list(raw: Any, *, max_len: int, single_segment: bool = False) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw[:_MAX_LIST_ITEMS]:
        if not isinstance(item, str):
            continue
        val = item.strip()
        if not val or len(val) > max_len or "\x00" in val:
            continue
        if single_segment and ("/" in val or "\\" in val or val in (".", "..")):
            continue
        out.append(val)
    return out


def _sanitize_repo_override(raw_override: Any) -> dict[str, Any]:
    """Extract only safe, type-validated repo overrides; never allow overriding engine rules, probes, or remote policy."""
    if not isinstance(raw_override, dict):
        return {}

    sanitized: dict[str, Any] = {}

    raw_scan = raw_override.get("scan")
    if isinstance(raw_scan, dict):
        scan_out: dict[str, Any] = {}
        if "exclude" in raw_scan:
            scan_out["exclude"] = _clean_str_list(raw_scan["exclude"], max_len=_MAX_PATTERN_LEN)
        if "disable_rules" in raw_scan:
            scan_out["disable_rules"] = _clean_str_list(raw_scan["disable_rules"], max_len=_MAX_RULE_ID_LEN)
        if "baseline" in raw_scan and isinstance(raw_scan["baseline"], str):
            bval = raw_scan["baseline"].strip()
            if bval and len(bval) <= _MAX_PATH_LEN and "\x00" not in bval:
                scan_out["baseline"] = bval
        if "min_level" in raw_scan:
            ml = raw_scan["min_level"]
            if isinstance(ml, int) and not isinstance(ml, bool) and 1 <= ml <= 4:
                scan_out["min_level"] = ml
        if "max_snippets" in raw_scan:
            ms = raw_scan["max_snippets"]
            if isinstance(ms, int) and not isinstance(ms, bool) and 0 <= ms <= 200:
                scan_out["max_snippets"] = ms
        if scan_out:
            sanitized["scan"] = scan_out

    raw_posture = raw_override.get("posture")
    if isinstance(raw_posture, dict) and "ignore_dirs" in raw_posture:
        extra_dirs = _clean_str_list(raw_posture["ignore_dirs"], max_len=128, single_segment=True)
        if extra_dirs:
            sanitized["posture"] = {"ignore_dirs": extra_dirs}

    raw_context = raw_override.get("context")
    if isinstance(raw_context, dict) and "tooling_dirs" in raw_context:
        extra_tooling = _clean_str_list(raw_context["tooling_dirs"], max_len=128, single_segment=True)
        if extra_tooling:
            sanitized["context"] = {"tooling_dirs": extra_tooling}

    return sanitized


def load_config(
    target_root: pathlib.Path,
    *,
    trust_repo_config: bool = True,
) -> dict[str, Any]:
    """Load built-in rules.toml and merge strictly allowlisted local repo overrides when trusted."""
    with RULES_PATH.open("rb") as f:
        base = tomllib.load(f)

    if not trust_repo_config:
        return base

    raw_override: Any = {}
    dedicated = target_root / ".ai-sec-gate.toml"
    pyproject = target_root / "pyproject.toml"

    dedicated_bytes = safe_read_bytes(dedicated, root=target_root, max_bytes=MAX_CONFIG_FILE_BYTES)
    if dedicated_bytes is not None:
        try:
            data = tomllib.loads(dedicated_bytes.decode("utf-8"))
            if isinstance(data, dict):
                tool_tbl = data.get("tool")
                if isinstance(tool_tbl, dict) and isinstance(tool_tbl.get("ai_sec_gate"), dict):
                    raw_override = tool_tbl["ai_sec_gate"]
                else:
                    raw_override = data
        except (UnicodeDecodeError, tomllib.TOMLDecodeError):
            raw_override = {}
    else:
        pyproject_bytes = safe_read_bytes(pyproject, root=target_root, max_bytes=MAX_CONFIG_FILE_BYTES)
        if pyproject_bytes is not None:
            try:
                data = tomllib.loads(pyproject_bytes.decode("utf-8"))
                if isinstance(data, dict):
                    tool_tbl = data.get("tool")
                    if isinstance(tool_tbl, dict):
                        raw_override = tool_tbl.get("ai_sec_gate", {})
            except (UnicodeDecodeError, tomllib.TOMLDecodeError):
                raw_override = {}

    safe_override = _sanitize_repo_override(raw_override)
    if not safe_override:
        return base

    merged = dict(base)
    if "scan" in safe_override:
        merged["scan"] = dict(safe_override["scan"])
    if "posture" in safe_override:
        posture_tbl = dict(base.get("posture", {}))
        base_dirs = list(posture_tbl.get("ignore_dirs", []))
        for d in safe_override["posture"]["ignore_dirs"]:
            if d not in base_dirs:
                base_dirs.append(d)
        posture_tbl["ignore_dirs"] = base_dirs
        merged["posture"] = posture_tbl
    if "context" in safe_override:
        ctx_tbl = dict(base.get("context", {}))
        base_tooling = list(ctx_tbl.get("tooling_dirs", []))
        for d in safe_override["context"]["tooling_dirs"]:
            if d not in base_tooling:
                base_tooling.append(d)
        ctx_tbl["tooling_dirs"] = base_tooling
        merged["context"] = ctx_tbl

    return merged
