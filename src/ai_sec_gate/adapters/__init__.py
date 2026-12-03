"""Registry of language and AI-surface security adapters."""
from __future__ import annotations

from ai_sec_gate.adapters.agent_adapter import AgentSurfaceAdapter
from ai_sec_gate.adapters.base import LanguageAdapter
from ai_sec_gate.adapters.go_adapter import GoAdapter
from ai_sec_gate.adapters.js_adapter import JavaScriptAdapter
from ai_sec_gate.adapters.python_adapter import PythonAdapter
from ai_sec_gate.adapters.rust_adapter import RustAdapter


def get_adapters() -> list[LanguageAdapter]:
    """Return all registered security adapters in deterministic order."""
    return [
        AgentSurfaceAdapter(),
        PythonAdapter(),
        JavaScriptAdapter(),
        RustAdapter(),
        GoAdapter(),
    ]


__all__ = [
    "AgentSurfaceAdapter",
    "GoAdapter",
    "JavaScriptAdapter",
    "LanguageAdapter",
    "PythonAdapter",
    "RustAdapter",
    "get_adapters",
]
