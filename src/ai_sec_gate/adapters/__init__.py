"""Registry of language security adapters."""
from __future__ import annotations

from ai_sec_gate.adapters.base import LanguageAdapter
from ai_sec_gate.adapters.js_adapter import JavaScriptAdapter
from ai_sec_gate.adapters.python_adapter import PythonAdapter
from ai_sec_gate.adapters.rust_adapter import RustAdapter


def get_adapters() -> list[LanguageAdapter]:
    """Return all registered language adapters in deterministic order."""
    return [
        PythonAdapter(),
        JavaScriptAdapter(),
        RustAdapter(),
    ]


__all__ = [
    "JavaScriptAdapter",
    "LanguageAdapter",
    "PythonAdapter",
    "RustAdapter",
    "get_adapters",
]
