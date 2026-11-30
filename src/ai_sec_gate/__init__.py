"""ai-sec-gate: security posture verifier, semantic AST scanner, and hook prover."""
from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("ai-sec-gate")
except PackageNotFoundError:
    __version__ = "0.0.0-dev"

__all__ = ["__version__"]
